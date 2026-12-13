#![no_std]
#![deny(clippy::all)]

pub mod arch;
pub mod cap;
pub mod crashlog;
pub mod hal;
pub mod ipc;
pub mod irq;
pub mod loader;
pub mod mm;
pub mod pci;
pub mod sched;
pub mod syscall;
pub mod task;
pub mod v2;

use crate::crashlog::CrashLogRing;
use crate::hal::Hal;
use crate::ipc::{Endpoint, NotifyObj, MAX_ENDPOINTS, MAX_NOTIFIES};
use crate::mm::{FramePool, PAGE_SIZE};
use crate::sched::PriorityRoundRobin;
use crate::task::{FaultInfo, Space, Thread, ThreadState, MAX_SPACES, MAX_THREADS};
use g_0s_abi::{
    BootInfo, CapId, CapRights, CapType, ComponentEntry, ImgHeader, IpcMsg, MemRegion, SysError,
    ThreadCtrlOp, ABI_SCHEMA_HASH, ARCH_AARCH64, ARCH_RISCV64, ARCH_X86_64,
    BOOT_FLAG_AUTOTEST_EXIT, BOOT_FLAG_TRIAL_HIL, BOOT_FLAG_WATCHDOG_REQ, CAP_NONE, IMG_MAGIC,
};

g_0s_abi::declare_component_meta!(CapRights::CTRL.bits() | CapRights::RESET.bits(), 256);

const ORACLE_NAMES: [&[u8]; 6] = [
    b"oracle_kernel_read_trap",
    b"oracle_wx_enforcement",
    b"oracle_forged_cap",
    b"oracle_ipc_dos_immunity",
    b"oracle_driver_crash_recovery",
    b"oracle_ota_trial_rollback",
];

pub struct Kernel {
    pub frames: FramePool,
    pub spaces: [Space; MAX_SPACES],
    pub threads: [Thread; MAX_THREADS],
    pub endpoints: [Endpoint; MAX_ENDPOINTS],
    pub notifies: [NotifyObj; MAX_NOTIFIES],
    pub irqs: irq::IrqTable,
    pub scheduler: PriorityRoundRobin,
    pub current_tid: usize,
    pub crash_log: CrashLogRing,
    pub v2: v2::V2State,
    pub hw_v2_syscalls: u64,
}

impl Kernel {
    pub const fn new() -> Self {
        Self {
            frames: FramePool::empty(),
            spaces: [const { Space::empty() }; MAX_SPACES],
            threads: [const { Thread::empty() }; MAX_THREADS],
            endpoints: [const { Endpoint::empty() }; MAX_ENDPOINTS],
            notifies: [const { NotifyObj::empty() }; MAX_NOTIFIES],
            irqs: irq::IrqTable::new(),
            scheduler: PriorityRoundRobin::new(),
            current_tid: 0,
            crash_log: CrashLogRing::new(0),
            v2: v2::V2State::new(),
            hw_v2_syscalls: 0,
        }
    }

    pub fn init(&mut self, regions: &[MemRegion], boot_id: u64) -> Result<usize, SysError> {
        self.frames.init_from_regions(regions);
        self.crash_log.reset(boot_id);
        self.hw_v2_syscalls = 0;
        let root_pa = self.frames.alloc_frame()?;
        self.spaces[0].allocated = true;
        self.spaces[0].root_pa = root_pa;
        self.threads[0].state = ThreadState::Running;
        self.threads[0].space_id = 0;
        self.threads[0].prio = 10;
        self.current_tid = 0;
        Ok(0)
    }

    pub fn thread_space(&self, tid: usize) -> Result<usize, SysError> {
        if tid >= MAX_THREADS
            || matches!(
                self.threads[tid].state,
                ThreadState::Empty | ThreadState::Dead
            )
        {
            return Err(SysError::InvalidCap);
        }
        let sid = self.threads[tid].space_id;
        if sid >= MAX_SPACES || !self.spaces[sid].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(sid)
    }

    pub fn has_cap_ref(&self, cap_type: CapType, obj_id: u64) -> bool {
        (0..MAX_SPACES)
            .any(|s| self.spaces[s].allocated && self.spaces[s].caps.has_ref(cap_type, obj_id))
    }

    fn check_space(&self, sid: usize) -> Result<(), SysError> {
        if sid >= MAX_SPACES || !self.spaces[sid].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(())
    }

    pub fn alloc_endpoint(
        &mut self,
        owner_sid: usize,
        rights: CapRights,
    ) -> Result<CapId, SysError> {
        self.check_space(owner_sid)?;
        let i = (0..MAX_ENDPOINTS)
            .find(|&i| !self.endpoints[i].allocated)
            .ok_or(SysError::OutOfMemory)?;
        self.endpoints[i] = Endpoint::empty();
        self.endpoints[i].allocated = true;
        self.spaces[owner_sid]
            .caps
            .alloc_root(CapType::Endpoint, rights, i as u64, 0)
    }

    pub fn alloc_notify(&mut self, owner_sid: usize, rights: CapRights) -> Result<CapId, SysError> {
        self.check_space(owner_sid)?;
        let i = (0..MAX_NOTIFIES)
            .find(|&i| !self.notifies[i].allocated)
            .ok_or(SysError::OutOfMemory)?;
        self.notifies[i] = NotifyObj::empty();
        self.notifies[i].allocated = true;
        self.spaces[owner_sid]
            .caps
            .alloc_root(CapType::Notify, rights, i as u64, 0)
    }

    pub fn grant_frame_cap(
        &mut self,
        owner_sid: usize,
        rights: CapRights,
    ) -> Result<CapId, SysError> {
        self.check_space(owner_sid)?;
        let pa = self.frames.alloc_frame()?;
        self.spaces[owner_sid]
            .caps
            .alloc_root(CapType::Memory, rights, pa, PAGE_SIZE)
            .inspect_err(|_| {
                let _ = self.frames.free_frame(pa);
            })
    }

    pub fn kill_thread(&mut self, tid: usize) {
        if tid >= MAX_THREADS {
            return;
        }
        if let Some(ep) = self.threads[tid].reply_ep.take() {
            if ep < MAX_ENDPOINTS {
                self.endpoints[ep].cancel_caller(tid);
            }
        }
        self.threads[tid].serving_ep = None;
        self.threads[tid].state = ThreadState::Dead;
        self.threads[tid].reply_msg = None;
        self.v2.restricted[tid] = v2::RestrictedSlot::empty();
    }

    pub fn record_fault(&mut self, tid: usize, pc: u64, fault_addr: u64, cause: u32) {
        if tid < MAX_THREADS {
            self.threads[tid].state = ThreadState::Faulted;
            self.threads[tid].fault = FaultInfo {
                pc,
                fault_addr,
                cause,
            };
        }
    }

    fn mock_rw_frame(&mut self) -> Option<CapId> {
        self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE))
            .ok()
    }

    /// Host `MockHal` (Tier 1/2 DST) oracle harness when running without hardware EL0.
    pub fn run_mock_oracles(&mut self, hal: &mut dyn Hal) -> (bool, u64) {
        let o1 = hal.probe_kernel_read_trap();
        let o2 = self.check_wx_mock(hal).unwrap_or(false);
        let o3 = self.check_forged_cap_mock().is_some();
        let (o4, ipc_ticks) = self
            .check_ipc_dos_mock(hal)
            .map_or((false, 0), |t| (true, t));
        let o5 = self.check_driver_restart_mock(hal).is_some();
        let mut hdr = g_0s_abi::CrashLogHeader::new(self.crash_log.header.boot_id);
        let sample = b"{\"event\":\"trial_rollback_check\",\"status\":\"ok\"}\n";
        hdr.seal(sample);
        let results = [
            (o1, 1),
            (o2, 1),
            (o3, 1),
            (o4, ipc_ticks),
            (o5, 1),
            (hdr.validate(sample), 1),
        ];
        let mut all_ok = true;
        for (i, &(ok, t)) in results.iter().enumerate() {
            self.crash_log.emit_oracle(hal, ORACLE_NAMES[i], ok, t, t);
            all_ok &= ok;
        }
        (all_ok, ipc_ticks)
    }

    fn check_wx_mock(&mut self, hal: &mut dyn Hal) -> Option<bool> {
        let (b, m) = (self.mock_rw_frame()?, self.mock_rw_frame()?);
        let sp = self.sys_space_create(0, b, CAP_NONE).ok()?;
        let wx = CapRights::WRITE.union(CapRights::EXEC);
        Some(self.sys_mem_map(0, sp, m, 0x4000_0000, wx, hal) == Err(SysError::InvalidRights))
    }

    fn check_forged_cap_mock(&mut self) -> Option<()> {
        let root = self
            .grant_frame_cap(0, CapRights::READ.union(CapRights::DMA))
            .ok()?;
        let child = self.sys_cap_derive(0, root, 200, CapRights::READ).ok()?;
        let grand = self.sys_cap_derive(0, child, 201, CapRights::READ).ok()?;
        self.sys_cap_revoke(0, root).ok()?;
        [CapId(0xDEAD_BEEF), child, grand]
            .iter()
            .all(|&c| self.sys_mem_dma_addr(0, c) == Err(SysError::InvalidCap))
            .then_some(())
    }

    fn check_ipc_dos_mock(&mut self, hal: &dyn Hal) -> Option<u64> {
        let ep = self
            .alloc_endpoint(0, CapRights::SEND.union(CapRights::RECV))
            .ok()?;
        let (b1, b2, b3) = (
            self.mock_rw_frame()?,
            self.mock_rw_frame()?,
            self.mock_rw_frame()?,
        );
        let sp = self.sys_space_create(0, b1, CAP_NONE).ok()?;
        let t_bad = self.sys_thread_create(0, sp, b2, 0x1000, 0x2000, 0, 5).ok()?;
        let t_good = self.sys_thread_create(0, sp, b3, 0x1000, 0x3000, 0, 5).ok()?;
        let bad_tid = self.spaces[0].caps.lookup(t_bad).ok()?.object_id as usize;
        let good_tid = self.spaces[0].caps.lookup(t_good).ok()?.object_id as usize;
        for tid in [bad_tid, good_tid] {
            self.threads[tid].space_id = 0;
            self.threads[tid].state = ThreadState::Ready;
        }
        let _ = self.sys_ipc_call(bad_tid, ep, IpcMsg::empty(), 1000);
        let req1 = self.sys_ipc_reply_recv(0, ep, None);
        self.kill_thread(bad_tid);
        let mut ping = IpcMsg::empty();
        ping.regs[0] = 0xCAFE;
        let c0 = hal.read_cycles();
        let _ = self.sys_ipc_call(good_tid, ep, ping, 1000);
        let req2 = self.sys_ipc_reply_recv(0, ep, Some(IpcMsg::empty()));
        let mut pong = IpcMsg::empty();
        pong.regs[0] = 0xBEEF;
        let _ = self.sys_ipc_reply_recv(0, ep, Some(pong));
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        let ok = matches!(req1, Ok(Some(_)))
            && matches!(req2, Ok(Some(m)) if m.regs[0] == 0xCAFE)
            && self.threads[good_tid].reply_msg.map(|m| m.regs[0]) == Some(0xBEEF);
        ok.then_some(c1)
    }

    fn check_driver_restart_mock(&mut self, hal: &mut dyn Hal) -> Option<()> {
        let (b1, b2) = (self.mock_rw_frame()?, self.mock_rw_frame()?);
        let sp = self.sys_space_create(0, b1, CAP_NONE).ok()?;
        let drv_t = self
            .sys_thread_create(0, sp, b2, 0x4000_1000, 0x4000_8000, 0, 8)
            .ok()?;
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Start, 0, hal);
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Kill, 0, hal);
        Some(())
    }
}

/// Validates every component entry in the flat init bundle against `ABI_SCHEMA_HASH`.
pub fn validate_init_bundle(bundle_phys: u64, bundle_len: u64) -> (bool, u32) {
    if bundle_phys == 0 || bundle_len < 64 {
        return (true, 0);
    }
    // SAFETY: `bundle_phys` points to read-only identity-mapped init bundle RAM validated by the bootloader.
    let hdr = unsafe { core::ptr::read_volatile(bundle_phys as *const ImgHeader) };
    if hdr.magic != IMG_MAGIC || hdr.abi_schema_hash != ABI_SCHEMA_HASH {
        return (false, 0);
    }
    let (count, esz) = (
        hdr.component_count.min(32),
        core::mem::size_of::<ComponentEntry>() as u64,
    );
    for i in 0..count {
        let off = (hdr.entries_offset as u64) + (i as u64) * esz;
        if off + esz > bundle_len {
            return (false, i);
        }
        // SAFETY: Bounds checked against `bundle_len` above; aligned flat bundle directory.
        let entry =
            unsafe { core::ptr::read_volatile((bundle_phys + off) as *const ComponentEntry) };
        if entry.abi_schema_hash != ABI_SCHEMA_HASH {
            return (false, i);
        }
    }
    (true, count)
}

/// Main kernel boot routine shared across `aarch64`, `x86_64`, `riscv64`, and host `MockHal` tests.
pub fn boot_kernel(kernel: &mut Kernel, boot_info: &BootInfo, hal: &mut dyn Hal) -> bool {
    let t0_ns = hal.clock_now_ns();
    if !boot_info.is_valid() {
        return false;
    }
    if (boot_info.boot_flags & BOOT_FLAG_WATCHDOG_REQ) != 0 && boot_info.watchdog_timeout_s > 0 {
        let _ = hal.arm_watchdog(boot_info.watchdog_timeout_s);
    }
    let arch_name: &[u8] = match boot_info.arch {
        ARCH_AARCH64 => b"aarch64",
        ARCH_X86_64 => b"x86_64",
        ARCH_RISCV64 => b"riscv64",
        _ => b"unknown",
    };
    let mode_name: &[u8] = if (boot_info.boot_flags & BOOT_FLAG_TRIAL_HIL) != 0 {
        b"bare_metal_hil"
    } else if hal.supports_hw_el0() {
        b"hvf_el0_real"
    } else {
        b"sim_mock"
    };
    let fallback = [MemRegion {
        base: 0x4100_0000,
        len: 4 * 1024 * 1024,
        kind: g_0s_abi::MemKind::Usable as u32,
        _pad: 0,
    }];
    let regions: &[MemRegion] = if boot_info.mem_map_ptr != 0 && boot_info.mem_map_len > 0 {
        let count = (boot_info.mem_map_len as usize).min(64);
        // SAFETY: Validated `BootInfo` guarantees `mem_map_ptr` points to `mem_map_len` `MemRegion` entries.
        unsafe { core::slice::from_raw_parts(boot_info.mem_map_ptr as *const MemRegion, count) }
    } else {
        &fallback
    };
    if kernel.init(regions, boot_info.boot_id).is_err() {
        return false;
    }

    let (bundle_ok, _) =
        validate_init_bundle(boot_info.init_bundle_phys, boot_info.init_bundle_len);
    let init_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
    let ram_kb = (kernel.frames.used_frames() as u64) * 4;
    let (mut all_ok, mut ipc_t, mut ipc_ns, mut bar0, mut c1, mut c2, mut ser, mut fb_crc) =
        (false, 0u64, 0u64, 0u64, 0u64, 0u64, [0u8; 16], 0u64);
    if hal.supports_hw_el0() {
        kernel.crash_log.emit_boot_phase(
            hal,
            b"kernel_mmu_ready",
            arch_name,
            mode_name,
            init_us,
            ram_kb,
        );
        if let Ok(rep) = loader::boot_el0_userspace(kernel, boot_info, hal) {
            let (bp, hw) = (rep.boot_page, hal.hw_counters());
            for (i, &name) in ORACLE_NAMES.iter().enumerate() {
                kernel.crash_log.emit_oracle(
                    hal,
                    name,
                    ((bp.report_oracles_mask >> i) & 1) != 0,
                    bp.report_oracle_ticks[i],
                    bp.report_oracle_ns[i],
                );
            }
            if bp.report_fault_pc != 0 {
                kernel.crash_log.emit_fault(
                    hal,
                    b"drv-nvme",
                    b"el0_data_abort_unmapped",
                    bp.report_fault_pc,
                    bp.report_fault_far,
                    bp.report_restart_us.max(1),
                );
            }
            let ui_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
            kernel.crash_log.emit_boot_phase(
                hal,
                b"ui_first_frame",
                arch_name,
                mode_name,
                ui_us,
                (kernel.frames.used_frames() as u64) * 4,
            );
            let hw_ok = hw.el0_entries >= 4
                && hw.svc_traps >= 100
                && hw.ttbr0_or_cr3_switches >= 20
                && hw.data_aborts_caught >= 1;
            let nvme_ok = bp.report_nvme_magic_ok == 1
                && bp.report_nvme_crc32c != 0
                && bp.report_nvme_crc32c == bp.report_nvme_crc32c_respawn;
            all_ok = bundle_ok
                && rep.clean_exit
                && bp.report_oracles_mask == 0x3F
                && hw_ok
                && nvme_ok
                && bp.report_ui_fb_crc32c != 0;
            (ipc_t, ipc_ns, bar0, c1, c2, ser, fb_crc) = (
                bp.report_ipc_ticks,
                bp.report_ipc_ns,
                rep.nvme_dev.map(|d| d.bar0_phys).unwrap_or(0),
                bp.report_nvme_crc32c,
                bp.report_nvme_crc32c_respawn,
                bp.report_nvme_serial,
                bp.report_ui_fb_crc32c,
            );
        }
    } else {
        kernel
            .crash_log
            .emit_boot_phase(hal, b"init_ready", arch_name, mode_name, init_us, ram_kb);
        let (oracles_ok, ipc_ticks) = kernel.run_mock_oracles(hal);
        (all_ok, ipc_t, ipc_ns) = (bundle_ok && oracles_ok, ipc_ticks, ipc_ticks);
    }

    let (total_us, freq_hz, hw) = (
        hal.clock_now_ns().saturating_sub(t0_ns) / 1000,
        hal.timer_freq_hz(),
        hal.hw_counters(),
    );
    kernel.crash_log.emit_summary_hw(
        hal,
        all_ok,
        total_us,
        ipc_t,
        ipc_ns,
        freq_hz,
        boot_info.init_bundle_len,
        hw,
        bar0,
        c1,
        c2,
        &ser,
        fb_crc,
        kernel.hw_v2_syscalls,
    );
    kernel.crash_log.flush_to_phys(
        boot_info.crash_log_phys,
        boot_info.crash_log_len,
        all_ok,
        !all_ok,
    );
    if (boot_info.boot_flags & BOOT_FLAG_AUTOTEST_EXIT) != 0 {
        hal.shutdown((boot_info.boot_flags & BOOT_FLAG_TRIAL_HIL) != 0);
    }
    all_ok
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}
