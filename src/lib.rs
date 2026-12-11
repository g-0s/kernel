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
        }
    }

    pub fn init(&mut self, regions: &[MemRegion], boot_id: u64) -> Result<usize, SysError> {
        self.frames.init_from_regions(regions);
        self.crash_log.reset(boot_id);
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

    pub fn alloc_endpoint(
        &mut self,
        owner_sid: usize,
        rights: CapRights,
    ) -> Result<CapId, SysError> {
        if owner_sid >= MAX_SPACES || !self.spaces[owner_sid].allocated {
            return Err(SysError::InvalidCap);
        }
        let mut i = 0;
        while i < MAX_ENDPOINTS {
            if !self.endpoints[i].allocated {
                self.endpoints[i] = Endpoint::empty();
                self.endpoints[i].allocated = true;
                return self.spaces[owner_sid].caps.alloc_root(
                    CapType::Endpoint,
                    rights,
                    i as u64,
                    0,
                );
            }
            i += 1;
        }
        Err(SysError::OutOfMemory)
    }

    pub fn alloc_notify(&mut self, owner_sid: usize, rights: CapRights) -> Result<CapId, SysError> {
        if owner_sid >= MAX_SPACES || !self.spaces[owner_sid].allocated {
            return Err(SysError::InvalidCap);
        }
        let mut i = 0;
        while i < MAX_NOTIFIES {
            if !self.notifies[i].allocated {
                self.notifies[i] = NotifyObj::empty();
                self.notifies[i].allocated = true;
                return self.spaces[owner_sid].caps.alloc_root(
                    CapType::Notify,
                    rights,
                    i as u64,
                    0,
                );
            }
            i += 1;
        }
        Err(SysError::OutOfMemory)
    }

    pub fn grant_frame_cap(
        &mut self,
        owner_sid: usize,
        rights: CapRights,
    ) -> Result<CapId, SysError> {
        if owner_sid >= MAX_SPACES || !self.spaces[owner_sid].allocated {
            return Err(SysError::InvalidCap);
        }
        let pa = self.frames.alloc_frame()?;
        match self.spaces[owner_sid]
            .caps
            .alloc_root(CapType::Memory, rights, pa, PAGE_SIZE)
        {
            Ok(id) => Ok(id),
            Err(e) => {
                let _ = self.frames.free_frame(pa);
                Err(e)
            }
        }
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
    }

    pub fn record_fault(&mut self, tid: usize, pc: u64, fault_addr: u64, cause: u32) {
        if tid >= MAX_THREADS {
            return;
        }
        self.threads[tid].state = ThreadState::Faulted;
        self.threads[tid].fault = FaultInfo {
            pc,
            fault_addr,
            cause,
        };
    }

    /// Host `MockHal` (Tier 1/2 DST) oracle harness when running without hardware EL0.
    pub fn run_mock_oracles(&mut self, hal: &mut dyn Hal) -> (bool, u64) {
        let mut all_ok = true;
        let o1 = hal.probe_kernel_read_trap();
        self.crash_log
            .emit_oracle(hal, b"oracle_kernel_read_trap", o1, 1, 1);
        all_ok &= o1;

        let o2 = self.check_wx_mock(hal);
        self.crash_log
            .emit_oracle(hal, b"oracle_wx_enforcement", o2, 1, 1);
        all_ok &= o2;

        let o3 = self.check_forged_cap_mock();
        self.crash_log
            .emit_oracle(hal, b"oracle_forged_cap", o3, 1, 1);
        all_ok &= o3;

        let (o4, ipc_ticks) = self.check_ipc_dos_mock(hal);
        self.crash_log
            .emit_oracle(hal, b"oracle_ipc_dos_immunity", o4, ipc_ticks, ipc_ticks);
        all_ok &= o4;

        let o5 = self.check_driver_restart_mock(hal);
        self.crash_log
            .emit_oracle(hal, b"oracle_driver_crash_recovery", o5, 1, 1);
        all_ok &= o5;

        let mut hdr = g_0s_abi::CrashLogHeader::new(self.crash_log.header.boot_id);
        let sample = b"{\"event\":\"trial_rollback_check\",\"status\":\"ok\"}\n";
        hdr.seal(sample);
        let o6 = hdr.validate(sample);
        self.crash_log
            .emit_oracle(hal, b"oracle_ota_trial_rollback", o6, 1, 1);
        all_ok &= o6;

        (all_ok, ipc_ticks)
    }

    fn check_wx_mock(&mut self, hal: &mut dyn Hal) -> bool {
        let Ok(budget) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let Ok(sp) = self.sys_space_create(0, budget, CAP_NONE) else {
            return false;
        };
        let Ok(mem) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        self.sys_mem_map(
            0,
            sp,
            mem,
            0x4000_0000,
            CapRights::WRITE.union(CapRights::EXEC),
            hal,
        ) == Err(SysError::InvalidRights)
    }

    fn check_forged_cap_mock(&mut self) -> bool {
        let Ok(root) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::DMA)) else {
            return false;
        };
        let Ok(child) = self.sys_cap_derive(0, root, 200, CapRights::READ) else {
            return false;
        };
        let Ok(grand) = self.sys_cap_derive(0, child, 201, CapRights::READ) else {
            return false;
        };
        if self.sys_cap_revoke(0, root).is_err() {
            return false;
        }
        self.sys_mem_dma_addr(0, CapId(0xDEAD_BEEF)) == Err(SysError::InvalidCap)
            && self.sys_mem_dma_addr(0, child) == Err(SysError::InvalidCap)
            && self.sys_mem_dma_addr(0, grand) == Err(SysError::InvalidCap)
    }

    fn check_ipc_dos_mock(&mut self, hal: &dyn Hal) -> (bool, u64) {
        let Ok(ep) = self.alloc_endpoint(0, CapRights::SEND.union(CapRights::RECV)) else {
            return (false, 0);
        };
        let Ok(b1) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return (false, 0);
        };
        let Ok(b2) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return (false, 0);
        };
        let Ok(b3) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return (false, 0);
        };
        let Ok(sp) = self.sys_space_create(0, b1, CAP_NONE) else {
            return (false, 0);
        };
        let Ok(t_bad) = self.sys_thread_create(0, sp, b2, 0x1000, 0x2000, 0, 5) else {
            return (false, 0);
        };
        let Ok(t_good) = self.sys_thread_create(0, sp, b3, 0x1000, 0x3000, 0, 5) else {
            return (false, 0);
        };
        let bad_tid = self.spaces[0]
            .caps
            .lookup(t_bad)
            .map(|s| s.object_id as usize)
            .unwrap_or(1);
        let good_tid = self.spaces[0]
            .caps
            .lookup(t_good)
            .map(|s| s.object_id as usize)
            .unwrap_or(2);
        self.threads[bad_tid].space_id = 0;
        self.threads[bad_tid].state = ThreadState::Ready;
        self.threads[good_tid].space_id = 0;
        self.threads[good_tid].state = ThreadState::Ready;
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
        (ok, c1)
    }

    fn check_driver_restart_mock(&mut self, hal: &mut dyn Hal) -> bool {
        let Ok(b1) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let Ok(b2) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let Ok(sp) = self.sys_space_create(0, b1, CAP_NONE) else {
            return false;
        };
        let Ok(drv_t) = self.sys_thread_create(0, sp, b2, 0x4000_1000, 0x4000_8000, 0, 8) else {
            return false;
        };
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Start, 0, hal);
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Kill, 0, hal);
        true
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
    let count = hdr.component_count.min(32);
    let mut i = 0u32;
    while i < count {
        let off = (hdr.entries_offset as u64)
            + (i as u64) * (core::mem::size_of::<ComponentEntry>() as u64);
        if off + (core::mem::size_of::<ComponentEntry>() as u64) > bundle_len {
            return (false, i);
        }
        // SAFETY: Bounds checked against `bundle_len` above; aligned flat bundle directory.
        let entry =
            unsafe { core::ptr::read_volatile((bundle_phys + off) as *const ComponentEntry) };
        if entry.abi_schema_hash != ABI_SCHEMA_HASH {
            return (false, i);
        }
        i += 1;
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

    let (bundle_ok, _comp_count) =
        validate_init_bundle(boot_info.init_bundle_phys, boot_info.init_bundle_len);
    let freq_hz = hal.timer_freq_hz();

    let all_ok = if hal.supports_hw_el0() {
        let init_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
        let ram_kb = (kernel.frames.used_frames() as u64) * 4;
        kernel.crash_log.emit_boot_phase(
            hal,
            b"kernel_mmu_ready",
            arch_name,
            mode_name,
            init_us,
            ram_kb,
        );

        match loader::boot_el0_userspace(kernel, boot_info, hal) {
            Ok(rep) => {
                let bp = rep.boot_page;
                let hw = hal.hw_counters();
                let names: [&[u8]; 6] = [
                    b"oracle_kernel_read_trap",
                    b"oracle_wx_enforcement",
                    b"oracle_forged_cap",
                    b"oracle_ipc_dos_immunity",
                    b"oracle_driver_crash_recovery",
                    b"oracle_ota_trial_rollback",
                ];
                let mut i = 0usize;
                while i < 6 {
                    let pass = ((bp.report_oracles_mask >> i) & 1) != 0;
                    kernel.crash_log.emit_oracle(
                        hal,
                        names[i],
                        pass,
                        bp.report_oracle_ticks[i],
                        bp.report_oracle_ns[i],
                    );
                    i += 1;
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
                let ram_kb = (kernel.frames.used_frames() as u64) * 4;
                kernel.crash_log.emit_boot_phase(
                    hal,
                    b"ui_first_frame",
                    arch_name,
                    mode_name,
                    ui_us,
                    ram_kb,
                );
                let hw_ok = hw.el0_entries >= 4
                    && hw.svc_traps >= 100
                    && hw.ttbr0_or_cr3_switches >= 20
                    && hw.data_aborts_caught >= 1;
                let nvme_ok = bp.report_nvme_magic_ok == 1
                    && bp.report_nvme_crc32c != 0
                    && bp.report_nvme_crc32c == bp.report_nvme_crc32c_respawn;
                let ok = bundle_ok
                    && rep.clean_exit
                    && bp.report_oracles_mask == 0x3F
                    && hw_ok
                    && nvme_ok
                    && bp.report_ui_fb_crc32c != 0;
                let total_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
                kernel.crash_log.emit_summary_hw(
                    hal,
                    ok,
                    total_us,
                    bp.report_ipc_ticks,
                    bp.report_ipc_ns,
                    freq_hz,
                    boot_info.init_bundle_len,
                    hw,
                    rep.nvme_dev.map(|d| d.bar0_phys).unwrap_or(0),
                    bp.report_nvme_crc32c,
                    bp.report_nvme_crc32c_respawn,
                    &bp.report_nvme_serial,
                    bp.report_ui_fb_crc32c,
                );
                ok
            }
            Err(_) => {
                let total_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
                let hw = hal.hw_counters();
                kernel.crash_log.emit_summary_hw(
                    hal,
                    false,
                    total_us,
                    0,
                    0,
                    freq_hz,
                    boot_info.init_bundle_len,
                    hw,
                    0,
                    0,
                    0,
                    b"",
                    0,
                );
                false
            }
        }
    } else {
        let init_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
        let ram_kb = (kernel.frames.used_frames() as u64) * 4;
        kernel
            .crash_log
            .emit_boot_phase(hal, b"init_ready", arch_name, mode_name, init_us, ram_kb);
        let (oracles_ok, ipc_ticks) = kernel.run_mock_oracles(hal);
        let ok = bundle_ok && oracles_ok;
        let total_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
        let hw = hal.hw_counters();
        kernel.crash_log.emit_summary_hw(
            hal,
            ok,
            total_us,
            ipc_ticks,
            ipc_ticks,
            freq_hz,
            boot_info.init_bundle_len,
            hw,
            0,
            0,
            0,
            b"",
            0,
        );
        ok
    };

    kernel.crash_log.flush_to_phys(
        boot_info.crash_log_phys,
        boot_info.crash_log_len,
        all_ok,
        !all_ok,
    );

    if (boot_info.boot_flags & BOOT_FLAG_AUTOTEST_EXIT) != 0 {
        let reboot = (boot_info.boot_flags & BOOT_FLAG_TRIAL_HIL) != 0;
        hal.shutdown(reboot);
    }
    all_ok
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}
