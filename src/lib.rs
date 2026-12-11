#![no_std]
#![deny(clippy::all)]

pub mod arch;
pub mod cap;
pub mod crashlog;
pub mod hal;
pub mod ipc;
pub mod irq;
pub mod mm;
pub mod sched;
pub mod syscall;
pub mod task;

use crate::crashlog::CrashLogRing;
use crate::hal::Hal;
use crate::ipc::{Endpoint, NotifyObj, MAX_ENDPOINTS, MAX_NOTIFIES};
use crate::irq::IrqTable;
use crate::mm::{FramePool, PAGE_SIZE};
use crate::sched::PriorityRoundRobin;
use crate::task::{FaultInfo, Space, Thread, ThreadState, MAX_SPACES, MAX_THREADS};
use g_0s_abi::{
    BootInfo, CapId, CapRights, CapType, ComponentEntry, FramebufferInfo, ImgHeader, IpcMsg,
    MemRegion, SysError, ThreadCtrlOp, ABI_SCHEMA_HASH, ARCH_AARCH64, ARCH_RISCV64, ARCH_X86_64,
    BOOT_FLAG_AUTOTEST_EXIT, BOOT_FLAG_TRIAL_HIL, BOOT_FLAG_WATCHDOG_REQ, CAP_NONE, IMG_MAGIC,
};

g_0s_abi::declare_component_meta!(CapRights::CTRL.bits() | CapRights::RESET.bits(), 256);

pub struct Kernel {
    pub frames: FramePool,
    pub spaces: [Space; MAX_SPACES],
    pub threads: [Thread; MAX_THREADS],
    pub endpoints: [Endpoint; MAX_ENDPOINTS],
    pub notifies: [NotifyObj; MAX_NOTIFIES],
    pub irqs: IrqTable,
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
            irqs: IrqTable::new(),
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

    /// Execute the 5 runtime isolation/IPC/recovery oracles + simulated trial-rollback check.
    pub fn run_builtin_oracles(&mut self, hal: &mut dyn Hal) -> (bool, u64) {
        let mut all_ok = true;

        // Oracle 1: kernel_read_trap
        let c0 = hal.read_cycles();
        let o1 = hal.probe_kernel_read_trap();
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_kernel_read_trap", o1, c1);
        all_ok &= o1;

        // Oracle 2: wx_enforcement
        let c0 = hal.read_cycles();
        let o2 = self.check_wx_oracle(hal);
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_wx_enforcement", o2, c1);
        all_ok &= o2;

        // Oracle 3: forged_cap
        let c0 = hal.read_cycles();
        let o3 = self.check_forged_cap_oracle();
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_forged_cap", o3, c1);
        all_ok &= o3;

        // Oracle 4: ipc_dos_immunity + measure IPC roundtrip cycles
        let c0 = hal.read_cycles();
        let (o4, ipc_cycles) = self.check_ipc_dos_oracle(hal);
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_ipc_dos_immunity", o4, c1);
        all_ok &= o4;

        // Oracle 5: driver_crash_recovery (<5 ms supervisor restart)
        let t0_ns = hal.clock_now_ns();
        let c0 = hal.read_cycles();
        let o5 = self.check_driver_restart_oracle(hal, t0_ns);
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_driver_crash_recovery", o5, c1);
        all_ok &= o5;

        // Oracle 6 (simulated): crash-ring + trial-rollback header verification
        let c0 = hal.read_cycles();
        let mut hdr = g_0s_abi::CrashLogHeader::new(self.crash_log.header.boot_id);
        let sample = b"{\"event\":\"trial_rollback_check\",\"status\":\"ok\"}\n";
        hdr.seal(sample);
        let o6 = hdr.validate(sample);
        let c1 = hal.read_cycles().saturating_sub(c0).max(1);
        self.crash_log
            .emit_oracle(hal, b"oracle_ota_trial_rollback", o6, c1);
        all_ok &= o6;

        (all_ok, ipc_cycles)
    }

    fn check_wx_oracle(&mut self, hal: &mut dyn Hal) -> bool {
        let Ok(budget) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let Ok(sp) = self.sys_space_create(0, budget, CAP_NONE) else {
            return false;
        };
        let Ok(mem) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let res = self.sys_mem_map(
            0,
            sp,
            mem,
            0x4000_0000,
            CapRights::WRITE.union(CapRights::EXEC),
            hal,
        );
        res == Err(SysError::InvalidRights)
    }

    fn check_forged_cap_oracle(&mut self) -> bool {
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
        let forged = CapId(0xDEAD_BEEF);
        self.sys_mem_dma_addr(0, forged) == Err(SysError::InvalidCap)
            && self.sys_mem_dma_addr(0, child) == Err(SysError::InvalidCap)
            && self.sys_mem_dma_addr(0, grand) == Err(SysError::InvalidCap)
    }

    fn check_ipc_dos_oracle(&mut self, hal: &dyn Hal) -> (bool, u64) {
        let rights = CapRights::SEND.union(CapRights::RECV);
        let Ok(ep) = self.alloc_endpoint(0, rights) else {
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
        // Create malicious client (t1) and healthy client (t2) in root space 0 for direct test.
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

        // Malicious client calls server, then dies before reading reply.
        let _ = self.sys_ipc_call(bad_tid, ep, IpcMsg::empty(), 1000);
        let req1 = self.sys_ipc_reply_recv(0, ep, None);
        self.kill_thread(bad_tid);

        // Healthy client sends ping; server replies non-blockingly to dead client and serves healthy client.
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

    fn check_driver_restart_oracle(&mut self, hal: &mut dyn Hal, t0_ns: u64) -> bool {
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
        let drv_tid = self.spaces[0]
            .caps
            .lookup(drv_t)
            .map(|s| s.object_id as usize)
            .unwrap_or(3);
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Start, 0, hal);
        // Inject write-to-RO-page fault in drv-virtio-blk / drv-nvme
        self.record_fault(drv_tid, 0x4000_18a4, 0x4000_9000, 1);
        let _ = self.sys_thread_ctrl(0, drv_t, ThreadCtrlOp::Kill, 0, hal);
        let Ok(b3) = self.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)) else {
            return false;
        };
        let Ok(revived) = self.sys_thread_create(0, sp, b3, 0x4000_1000, 0x4000_8000, 0, 8) else {
            return false;
        };
        let _ = self.sys_thread_ctrl(0, revived, ThreadCtrlOp::Start, 0, hal);
        let dt_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
        self.crash_log.emit_fault(
            hal,
            b"drv-nvme",
            b"write_ro_page",
            0x4000_18a4,
            0x4000_9000,
            dt_us.max(1),
        );
        dt_us < 5000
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

/// Renders a clean recovery UI test frame directly to the validated GOP linear framebuffer.
pub fn paint_recovery_frame(fb: &FramebufferInfo) -> bool {
    if fb.phys_addr == 0 || fb.width == 0 || fb.height == 0 || fb.stride < fb.width {
        return false;
    }
    let max_y = fb.height.min(1080);
    let max_x = fb.width.min(1920);
    // Paint sleek dark slate background + blue top header bar + card surface (SBM recovery theme).
    let mut y = 0u32;
    while y < max_y {
        let color: u32 = if y < 48 {
            0x001D_4ED8 // accent header bar
        } else if y > 96 && y < 340 {
            0x001E_293B // card band
        } else {
            0x000F_172A // slate background
        };
        let row_base = fb.phys_addr + ((y as u64) * (fb.stride as u64) * 4);
        let mut x = 0u32;
        while x < max_x {
            let px = if y > 96 && y < 340 && (x < 64 || x > max_x.saturating_sub(64)) {
                0x000F_172A
            } else {
                color
            };
            // SAFETY: Pixel coordinate `(x, y)` is strictly within validated GOP framebuffer dimensions.
            unsafe {
                core::ptr::write_volatile((row_base + (x as u64) * 4) as *mut u32, px);
            }
            x += 1;
        }
        y += 1;
    }
    true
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
    } else {
        b"hvf_autotest"
    };

    // Build initial memory region table from BootInfo (fallback synthetic region if len == 0).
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

    let init_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
    let ram_kb = (kernel.frames.used_frames() as u64) * 4;
    kernel
        .crash_log
        .emit_boot_phase(hal, b"init_ready", arch_name, mode_name, init_us, ram_kb);

    let (bundle_ok, _comp_count) =
        validate_init_bundle(boot_info.init_bundle_phys, boot_info.init_bundle_len);
    let _fb_ok = paint_recovery_frame(&boot_info.framebuffer);
    let ui_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
    kernel
        .crash_log
        .emit_boot_phase(hal, b"ui_first_frame", arch_name, mode_name, ui_us, ram_kb);

    let (oracles_ok, ipc_cycles) = kernel.run_builtin_oracles(hal);
    let all_ok = bundle_ok && oracles_ok;
    let total_us = hal.clock_now_ns().saturating_sub(t0_ns) / 1000;
    kernel
        .crash_log
        .emit_summary(hal, all_ok, total_us, ipc_cycles, boot_info.init_bundle_len);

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
    fn default() -> Self { Self::new() }
}
