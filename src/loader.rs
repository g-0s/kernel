use crate::hal::{Hal, TrapFrame, UserTrap};
use crate::mm::{align_up, PAGE_SIZE};
use crate::pci::{discover_nvme_controller, PciNvmeDevice};
use crate::sched::SchedPolicy;
use crate::syscall::write_ipc_to_tf;
use crate::task::{ThreadState, MAX_SPACES, MAX_THREADS};
use crate::Kernel;
use g_0s_abi::{
    BootInfo, CapId, CapRights, CapType, ComponentEntry, ImgHeader, IpcMsg, SysError, SyscallNum,
    ThreadCtrlOp, ABI_SCHEMA_HASH, ARCH_AARCH64, IMG_MAGIC,
};

pub const USER_BOOT_PAGE_VA: u64 = 0x0080_0000;
pub const USER_STACK_BASE: u64 = 0x00A0_0000;
pub const USER_STACK_PAGES: usize = 16; // 64 KiB per EL0 thread
pub const USER_STACK_TOP: u64 = USER_STACK_BASE + (USER_STACK_PAGES as u64) * PAGE_SIZE;

pub const USER_MMIO_VA: u64 = 0x0100_0000;
pub const USER_DMA_VA: u64 = 0x0200_0000;
pub const USER_FB_VA: u64 = 0x0300_0000;
pub const USER_SHARED_FB_VA: u64 = 0x0380_0000;
pub const USER_BUNDLE_VA: u64 = 0x0400_0000;

pub const USER_BOOT_MAGIC: u64 = 0x4730_5342_4F4F_5431; // "G0SBOOT1"
pub const SHARED_FB_MAX_W: u32 = 640;
pub const SHARED_FB_MAX_H: u32 = 480;
pub const SHARED_FB_PAGES: usize = 304; // 1,245,184 bytes (> 640*480*4 = 1,228,800)

/// Shared page mapped RW at `USER_BOOT_PAGE_VA` in every EL0/Ring-3 Space.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct UserBootPage {
    pub magic: u64,
    pub role: u64,
    pub timer_freq_hz: u64,
    pub cap_self_thread: u32,
    pub cap_self_space: u32,
    pub cap_ep_main: u32, pub cap_ep_aux1: u32, pub cap_ep_aux2: u32, pub cap_ep_aux3: u32,
    pub cap_fault_ep: u32, pub cap_notify: u32,
    pub cap_mem0: u32, pub cap_mem1: u32, pub cap_mem2: u32, pub cap_mem3: u32,
    pub cap_mem4: u32, pub cap_mem5: u32, pub cap_mem6: u32, pub cap_mem7: u32,
    pub cap_extra0: u32, pub cap_extra1: u32, pub cap_extra2: u32, pub cap_extra3: u32,
    pub cap_code_rx: u32, pub _pad_cap: u32,
    pub mmio_va: u64, pub mmio_phys: u64, pub mmio_len: u64,
    pub dma_va: u64, pub dma_phys: u64, pub dma_len: u64,
    pub fb_va: u64, pub fb_phys: u64, pub fb_width: u32, pub fb_height: u32, pub fb_stride: u32, pub fb_fmt: u32,
    pub shared_fb_va: u64,
    pub shared_fb_len: u64,
    pub bundle_va: u64,
    pub bundle_len: u64,
    pub nvme_bar_found: u64,
    pub boot_id: u64,
    pub hhdm_probe_va: u64,
    // Output telemetry filled by EL0 g-0s-init before invoking SysReset:
    pub report_oracles_mask: u64,
    pub report_ipc_ticks: u64,
    pub report_ipc_ns: u64,
    pub report_ipc_iters: u64,
    pub report_nvme_crc32c: u64,
    pub report_nvme_crc32c_respawn: u64,
    pub report_nvme_serial: [u8; 16],
    pub report_ui_fb_crc32c: u64,
    pub report_restart_us: u64,
    pub report_fault_pc: u64,
    pub report_fault_far: u64,
    pub report_probe_far: u64,
    pub report_boot_to_ui_us: u64,
    pub report_oracle_ticks: [u64; 6],
    pub report_oracle_ns: [u64; 6],
    pub report_nvme_magic_ok: u64,
}

impl UserBootPage {
    pub const fn zero() -> Self {
        Self {
            magic: USER_BOOT_MAGIC, role: 0, timer_freq_hz: 24_000_000,
            cap_self_thread: 0, cap_self_space: 0, cap_ep_main: 0, cap_ep_aux1: 0, cap_ep_aux2: 0,
            cap_ep_aux3: 0, cap_fault_ep: 0, cap_notify: 0, cap_mem0: 0, cap_mem1: 0, cap_mem2: 0,
            cap_mem3: 0, cap_mem4: 0, cap_mem5: 0, cap_mem6: 0, cap_mem7: 0, cap_extra0: 0,
            cap_extra1: 0, cap_extra2: 0, cap_extra3: 0, cap_code_rx: 0, _pad_cap: 0,
            mmio_va: 0, mmio_phys: 0, mmio_len: 0, dma_va: 0, dma_phys: 0, dma_len: 0,
            fb_va: 0, fb_phys: 0, fb_width: 0, fb_height: 0, fb_stride: 0, fb_fmt: 0,
            shared_fb_va: 0, shared_fb_len: 0, bundle_va: 0, bundle_len: 0, nvme_bar_found: 0,
            boot_id: 0, hhdm_probe_va: 0, report_oracles_mask: 0, report_ipc_ticks: 0,
            report_ipc_ns: 0, report_ipc_iters: 0, report_nvme_crc32c: 0, report_nvme_crc32c_respawn: 0,
            report_nvme_serial: [0u8; 16], report_ui_fb_crc32c: 0, report_restart_us: 0,
            report_fault_pc: 0, report_fault_far: 0, report_probe_far: 0, report_boot_to_ui_us: 0,
            report_oracle_ticks: [0u64; 6], report_oracle_ns: [0u64; 6], report_nvme_magic_ok: 0,
        }
    }
}

pub struct El0RunReport {
    pub clean_exit: bool,
    pub boot_page: UserBootPage,
    pub nvme_dev: Option<PciNvmeDevice>,
}

fn read_phys_struct<T: Copy>(phys: u64) -> T {
    // SAFETY: `phys` points to identity-mapped kernel RAM allocated from FramePool or verified BootInfo.
    unsafe { core::ptr::read_volatile(phys as *const T) }
}

fn write_phys_struct<T>(phys: u64, val: T) {
    // SAFETY: `phys` points to a page-aligned frame allocated from FramePool in identity-mapped RAM.
    unsafe { core::ptr::write_volatile(phys as *mut T, val) }
}

fn zero_phys(phys: u64, len: usize) {
    // SAFETY: `phys..phys+len` is freshly allocated identity-mapped RAM from FramePool.
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, len) }
}

fn copy_phys(dst: u64, src: u64, len: usize) {
    // SAFETY: `dst` and `src` are non-overlapping validated physical memory regions in kernel RAM.
    unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len) }
}

fn r16(base: u64, off: usize) -> u16 {
    let b: [u8; 2] = read_phys_struct(base + off as u64);
    u16::from_le_bytes(b)
}
fn r32(base: u64, off: usize) -> u32 {
    let b: [u8; 4] = read_phys_struct(base + off as u64);
    u32::from_le_bytes(b)
}
fn r64(base: u64, off: usize) -> u64 {
    let b: [u8; 8] = read_phys_struct(base + off as u64);
    u64::from_le_bytes(b)
}

fn name_matches(raw: &[u8; 32], target: &[u8]) -> bool {
    if target.len() > 32 {
        return false;
    }
    let mut i = 0;
    while i < target.len() {
        if raw[i] != target[i] {
            return false;
        }
        i += 1;
    }
    target.len() == 32 || raw[target.len()] == 0
}

/// Locates an ELF component inside the signed `g-0s.img` flat bundle.
pub fn find_component_elf(bundle_phys: u64, bundle_len: u64, name: &[u8]) -> Option<(u64, usize)> {
    if bundle_phys == 0 || bundle_len < 4096 {
        return None;
    }
    let hdr: ImgHeader = read_phys_struct(bundle_phys);
    if hdr.magic != IMG_MAGIC || hdr.abi_schema_hash != ABI_SCHEMA_HASH {
        return None;
    }
    let count = hdr.component_count.min(32);
    let mut i = 0u32;
    while i < count {
        let off = (hdr.entries_offset as u64)
            + (i as u64) * (core::mem::size_of::<ComponentEntry>() as u64);
        if off + (core::mem::size_of::<ComponentEntry>() as u64) > bundle_len {
            return None;
        }
        let e: ComponentEntry = read_phys_struct(bundle_phys + off);
        if e.abi_schema_hash == ABI_SCHEMA_HASH
            && name_matches(&e.name, name)
            && e.offset.saturating_add(e.len) <= bundle_len
        {
            return Some((bundle_phys + e.offset, e.len as usize));
        }
        i += 1;
    }
    None
}

/// Loads all `PT_LOAD` segments of an ELF64 into `space_id`'s hardware 4-level page table
/// enforcing strict hardware W^X (`UXN`/`PXN` on AArch64, `NX` on x86_64).
pub fn load_user_elf(
    kernel: &mut Kernel,
    hal: &mut dyn Hal,
    space_id: usize,
    elf_phys: u64,
    elf_len: usize,
) -> Result<u64, SysError> {
    if elf_len < 64 {
        return Err(SysError::InvalidArg);
    }
    let magic: [u8; 4] = read_phys_struct(elf_phys);
    if &magic != b"\x7FELF" {
        return Err(SysError::InvalidArg);
    }
    let entry = r64(elf_phys, 24);
    let phoff = r64(elf_phys, 32) as usize;
    let phentsize = r16(elf_phys, 54) as usize;
    let phnum = r16(elf_phys, 56) as usize;
    let root_pa = kernel.spaces[space_id].root_pa;

    let mut i = 0;
    while i < phnum {
        let off = phoff + i * phentsize;
        if off + 56 > elf_len {
            return Err(SysError::InvalidArg);
        }
        if r32(elf_phys, off) == 1 {
            let p_flags = r32(elf_phys, off + 4);
            let p_offset = r64(elf_phys, off + 8);
            let p_vaddr = r64(elf_phys, off + 16);
            let p_filesz = r64(elf_phys, off + 32);
            let p_memsz = r64(elf_phys, off + 40);
            if p_offset.saturating_add(p_filesz) > elf_len as u64 || p_memsz < p_filesz {
                return Err(SysError::InvalidArg);
            }
            let is_exec = (p_flags & 1) != 0;
            let is_write = (p_flags & 2) != 0;
            if is_exec && is_write {
                return Err(SysError::InvalidRights);
            }
            let rights = if is_exec {
                CapRights::READ.union(CapRights::EXEC)
            } else if is_write {
                CapRights::READ.union(CapRights::WRITE)
            } else {
                CapRights::READ
            };

            let seg_va_start = p_vaddr & !0xFFF;
            let seg_va_end = align_up(p_vaddr.saturating_add(p_memsz), PAGE_SIZE);
            let mut va = seg_va_start;
            while va < seg_va_end {
                let frame_pa = kernel.frames.alloc_frame()?;
                zero_phys(frame_pa, PAGE_SIZE as usize);
                let file_va_end = p_vaddr.saturating_add(p_filesz);
                let copy_start = va.max(p_vaddr);
                let copy_end = (va + PAGE_SIZE).min(file_va_end);
                if copy_end > copy_start {
                    let dst_off = copy_start - va;
                    let src_off = p_offset + (copy_start - p_vaddr);
                    copy_phys(
                        frame_pa + dst_off,
                        elf_phys + src_off,
                        (copy_end - copy_start) as usize,
                    );
                }
                hal.map_page_with_pool(root_pa, va, frame_pa, rights, &mut kernel.frames)?;
                kernel.spaces[space_id].mapped_pages =
                    kernel.spaces[space_id].mapped_pages.saturating_add(1);
                va += PAGE_SIZE;
            }
        }
        i += 1;
    }
    hal.flush_icache();
    Ok(entry)
}

fn alloc_user_space(kernel: &mut Kernel, hal: &mut dyn Hal) -> Result<usize, SysError> {
    let mut sid = None;
    let mut i = 1; // Space 0 is kernel
    while i < MAX_SPACES {
        if !kernel.spaces[i].allocated {
            sid = Some(i);
            break;
        }
        i += 1;
    }
    let sid = sid.ok_or(SysError::OutOfMemory)?;
    let root_pa = kernel.frames.alloc_frame()?;
    hal.init_user_space_root(root_pa, &mut kernel.frames)?;
    kernel.spaces[sid].allocated = true;
    kernel.spaces[sid].root_pa = root_pa;
    kernel.spaces[sid].mapped_pages = 0;
    Ok(sid)
}

fn alloc_user_thread(
    kernel: &mut Kernel,
    sid: usize,
    entry: u64,
    sp: u64,
    arg: u64,
    prio: u8,
) -> Result<usize, SysError> {
    let mut tid = None;
    let mut i = 1;
    while i < MAX_THREADS {
        if kernel.threads[i].state == ThreadState::Empty {
            tid = Some(i);
            break;
        }
        i += 1;
    }
    let tid = tid.ok_or(SysError::OutOfMemory)?;
    kernel.threads[tid].state = ThreadState::Ready;
    kernel.threads[tid].space_id = sid;
    kernel.threads[tid].entry = entry;
    kernel.threads[tid].sp = sp;
    kernel.threads[tid].arg = arg;
    kernel.threads[tid].prio = prio;
    kernel.threads[tid].tf = TrapFrame::zero();
    kernel.threads[tid].tf.pc = entry;
    kernel.threads[tid].tf.sp = sp;
    kernel.threads[tid].tf.regs[0] = arg;
    Ok(tid)
}

fn spawn_component(
    kernel: &mut Kernel,
    hal: &mut dyn Hal,
    bundle_phys: u64,
    bundle_len: u64,
    name: &[u8],
    prio: u8,
) -> Result<(usize, usize, u64), SysError> {
    let (elf_phys, elf_len) =
        find_component_elf(bundle_phys, bundle_len, name).ok_or(SysError::InvalidArg)?;
    let sid = alloc_user_space(kernel, hal)?;
    let entry = load_user_elf(kernel, hal, sid, elf_phys, elf_len)?;
    let root_pa = kernel.spaces[sid].root_pa;

    // Map 64 KiB RW stack (strictly non-exec)
    let stack_pa = kernel.frames.alloc_contiguous(USER_STACK_PAGES)?;
    zero_phys(stack_pa, USER_STACK_PAGES * (PAGE_SIZE as usize));
    let mut p = 0usize;
    while p < USER_STACK_PAGES {
        hal.map_page_with_pool(
            root_pa,
            USER_STACK_BASE + (p as u64) * PAGE_SIZE,
            stack_pa + (p as u64) * PAGE_SIZE,
            CapRights::READ.union(CapRights::WRITE),
            &mut kernel.frames,
        )?;
        p += 1;
    }

    // Map UserBootPage RW at USER_BOOT_PAGE_VA
    let boot_pa = kernel.frames.alloc_frame()?;
    zero_phys(boot_pa, PAGE_SIZE as usize);
    hal.map_page_with_pool(
        root_pa,
        USER_BOOT_PAGE_VA,
        boot_pa,
        CapRights::READ.union(CapRights::WRITE),
        &mut kernel.frames,
    )?;

    let tid = alloc_user_thread(kernel, sid, entry, USER_STACK_TOP, USER_BOOT_PAGE_VA, prio)?;
    Ok((sid, tid, boot_pa))
}

fn grant_mem_cap(
    kernel: &mut Kernel,
    sid: usize,
    pa: u64,
    len: u64,
    rights: CapRights,
) -> Result<CapId, SysError> {
    kernel.spaces[sid]
        .caps
        .alloc_root(CapType::Memory, rights, pa, len)
}

fn alloc_ep_idx(kernel: &mut Kernel) -> Result<u64, SysError> {
    let mut i = 0;
    while i < crate::ipc::MAX_ENDPOINTS {
        if !kernel.endpoints[i].allocated {
            kernel.endpoints[i] = crate::ipc::Endpoint::empty();
            kernel.endpoints[i].allocated = true;
            return Ok(i as u64);
        }
        i += 1;
    }
    Err(SysError::OutOfMemory)
}

fn grant_ep(
    kernel: &mut Kernel,
    sid: usize,
    ep_idx: u64,
    rights: CapRights,
) -> Result<CapId, SysError> {
    kernel.spaces[sid]
        .caps
        .alloc_root(CapType::Endpoint, rights, ep_idx, 0)
}

fn read_ipc_from_tf(tf: &TrapFrame) -> IpcMsg {
    IpcMsg {
        regs: [
            tf.regs[1], tf.regs[2], tf.regs[3], tf.regs[4], tf.regs[5], tf.regs[6],
        ],
        caps: [
            CapId((tf.regs[7] & 0xFFFF_FFFF) as u32),
            CapId(((tf.regs[7] >> 32) & 0xFFFF_FFFF) as u32),
        ],
    }
}

fn handle_syscall(kernel: &mut Kernel, hal: &mut dyn Hal, tid: usize) -> Option<u64> {
    let tf = kernel.threads[tid].tf;
    let num = tf.regs[8] as u32;
    let Some(sc) = SyscallNum::from_u32(num) else {
        kernel.threads[tid].tf.regs[0] = (SysError::InvalidSyscall as i64) as u64;
        return None;
    };

    match sc {
        SyscallNum::Yield => {
            kernel.threads[tid].tf.regs[0] = 0;
            kernel.threads[tid].state = ThreadState::Ready;
        }
        SyscallNum::ClockNow => {
            kernel.threads[tid].tf.regs[0] = hal.clock_now_ns();
            kernel.threads[tid].tf.regs[1] = hal.read_cycles();
            kernel.threads[tid].tf.regs[2] = hal.timer_freq_hz();
        }
        SyscallNum::IpcCall => {
            let ep = CapId(tf.regs[0] as u32);
            let msg = read_ipc_from_tf(&tf);
            let timeout = tf.regs[9];
            match kernel.sys_ipc_call(tid, ep, msg, timeout) {
                Ok(Some(rep)) => {
                    write_ipc_to_tf(&mut kernel.threads[tid].tf, &rep);
                    kernel.threads[tid].state = ThreadState::Ready;
                }
                Ok(None) => {}
                Err(e) => {
                    kernel.threads[tid].tf.regs[0] = (e as i64) as u64;
                }
            }
        }
        SyscallNum::IpcReplyRecv => {
            let ep = CapId((tf.regs[0] & 0xFFFF_FFFF) as u32);
            let has_reply = (tf.regs[0] >> 32) != 0;
            let rep = if has_reply {
                Some(read_ipc_from_tf(&tf))
            } else {
                None
            };
            match kernel.sys_ipc_reply_recv(tid, ep, rep) {
                Ok(Some(req)) => write_ipc_to_tf(&mut kernel.threads[tid].tf, &req),
                Ok(None) => {}
                Err(e) => {
                    kernel.threads[tid].tf.regs[0] = (e as i64) as u64;
                }
            }
        }
        SyscallNum::Notify => {
            let cap = CapId(tf.regs[0] as u32);
            let bits = tf.regs[1];
            kernel.threads[tid].tf.regs[0] = match kernel.sys_notify(tid, cap, bits, hal) {
                Ok(()) => 0,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::Wait => {
            let cap = CapId(tf.regs[0] as u32);
            let timeout = tf.regs[1];
            match kernel.sys_wait(tid, cap, timeout) {
                Ok(bits) => kernel.threads[tid].tf.regs[0] = bits,
                Err(SysError::WouldBlock) => {}
                Err(e) => kernel.threads[tid].tf.regs[0] = (e as i64) as u64,
            }
        }
        SyscallNum::CapDerive => {
            let res = kernel.sys_cap_derive(
                tid,
                CapId(tf.regs[0] as u32),
                tf.regs[1] as u32,
                CapRights(tf.regs[2] as u32),
            );
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(c) => c.0 as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::CapRevoke => {
            let res = kernel.sys_cap_revoke(tid, CapId(tf.regs[0] as u32));
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(n) => n as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::MemMap => {
            let res = kernel.sys_mem_map(
                tid,
                CapId(tf.regs[0] as u32),
                CapId(tf.regs[1] as u32),
                tf.regs[2],
                CapRights(tf.regs[3] as u32),
                hal,
            );
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(()) => 0,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::MemUnmap => {
            let res = kernel.sys_mem_unmap(
                tid,
                CapId(tf.regs[0] as u32),
                tf.regs[1],
                tf.regs[2] as u32,
                hal,
            );
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(()) => 0,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::MemDmaAddr => {
            let res = kernel.sys_mem_dma_addr(tid, CapId(tf.regs[0] as u32));
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(pa) => pa,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::SpaceCreate => {
            let res = kernel.sys_space_create_hw(
                tid,
                CapId(tf.regs[0] as u32),
                CapId(tf.regs[1] as u32),
                hal,
            );
            match res {
                Ok((c, child_ep)) => {
                    kernel.threads[tid].tf.regs[0] = c.0 as u64;
                    kernel.threads[tid].tf.regs[1] = child_ep.0 as u64;
                }
                Err(e) => kernel.threads[tid].tf.regs[0] = (e as i64) as u64,
            }
        }
        SyscallNum::ThreadCreate => {
            let res = kernel.sys_thread_create(
                tid,
                CapId(tf.regs[0] as u32),
                CapId(tf.regs[1] as u32),
                tf.regs[2],
                tf.regs[3],
                tf.regs[4],
                (tf.regs[5] & 0xFF) as u8,
            );
            kernel.threads[tid].tf.regs[0] = match res {
                Ok(c) => c.0 as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        SyscallNum::ThreadCtrl => {
            let cap = CapId(tf.regs[0] as u32);
            let Some(op) = ThreadCtrlOp::from_u32(tf.regs[1] as u32) else {
                kernel.threads[tid].tf.regs[0] = (SysError::InvalidArg as i64) as u64;
                return None;
            };
            let arg = tf.regs[2];
            match kernel.sys_thread_ctrl(tid, cap, op, arg, hal) {
                Ok(val) => {
                    if op == ThreadCtrlOp::SysReset {
                        return Some(val);
                    }
                    kernel.threads[tid].tf.regs[0] = val;
                    if op == ThreadCtrlOp::ReadFaultRegs {
                        if let Ok(sid) = kernel.thread_space(tid) {
                            if let Ok(slot) = kernel.spaces[sid].caps.lookup(cap) {
                                let target = slot.object_id as usize;
                                if target < MAX_THREADS {
                                    kernel.threads[tid].tf.regs[1] =
                                        kernel.threads[target].fault.fault_addr;
                                    kernel.threads[tid].tf.regs[2] =
                                        kernel.threads[target].fault.cause as u64;
                                }
                            }
                        }
                    }
                }
                Err(e) => kernel.threads[tid].tf.regs[0] = (e as i64) as u64,
            }
        }
        SyscallNum::EarlySerial => {
            let len = (tf.regs[0] as usize).min(40);
            let mut buf = [0u8; 40];
            let mut r = 0usize;
            while r < 5 {
                let bytes = tf.regs[1 + r].to_le_bytes();
                let mut b = 0;
                while b < 8 {
                    buf[r * 8 + b] = bytes[b];
                    b += 1;
                }
                r += 1;
            }
            hal.put_bytes(&buf[..len]);
            kernel.threads[tid].tf.regs[0] = len as u64;
        }
    }
    None
}

fn handle_user_fault(kernel: &mut Kernel, tid: usize, far: u64, esr: u64) {
    let pc = kernel.threads[tid].tf.pc;
    kernel.record_fault(tid, pc, far, esr as u32);
    if let Some(ep_idx) = kernel.threads[tid].serving_ep.take() {
        if ep_idx < crate::ipc::MAX_ENDPOINTS {
            if let Some(caller) = kernel.endpoints[ep_idx].active_caller_tid.take() {
                if caller < MAX_THREADS
                    && kernel.threads[caller].state == ThreadState::BlockedIpcSend
                {
                    kernel.threads[caller].tf.regs[0] = (SysError::PeerDead as i64) as u64;
                    kernel.threads[caller].reply_ep = None;
                    kernel.threads[caller].state = ThreadState::Ready;
                }
            }
        }
    }
}

/// Boots REAL isolated EL0/Ring-3 userspace (`g-0s-init`, `drv-nvme`, `drv-gop`, `ui-sbm`)
/// from `g-0s.img`, runs the hardware trap/scheduler loop, and returns the verified report.
pub fn boot_el0_userspace(
    kernel: &mut Kernel,
    boot_info: &BootInfo,
    hal: &mut dyn Hal,
) -> Result<El0RunReport, SysError> {
    let k_root = hal.init_hw_mmu(&mut kernel.frames)?;
    kernel.spaces[0].root_pa = k_root;
    kernel.threads[0].state = ThreadState::Suspended;

    let nvme_dev = discover_nvme_controller(hal.arch_id());

    let nvme_ep = alloc_ep_idx(kernel)?;
    let gop_ep = alloc_ep_idx(kernel)?;
    let ui_ep = alloc_ep_idx(kernel)?;
    let fault_ep = alloc_ep_idx(kernel)?;
    let respawn_ep = alloc_ep_idx(kernel)?;
    let test_ep = alloc_ep_idx(kernel)?;

    let nvme_dma_pa = kernel.frames.alloc_contiguous(16)?;
    zero_phys(nvme_dma_pa, 16 * PAGE_SIZE as usize);
    let shared_fb_pa = kernel.frames.alloc_contiguous(SHARED_FB_PAGES)?;
    zero_phys(shared_fb_pa, SHARED_FB_PAGES * PAGE_SIZE as usize);

    let r_sp_budget = kernel.frames.alloc_frame()?;
    let r_th_budget = kernel.frames.alloc_frame()?;
    let r_code_pa = kernel.frames.alloc_contiguous(16)?;
    let r_data_pa = kernel.frames.alloc_contiguous(16)?;
    let r_stack_pa = kernel.frames.alloc_contiguous(16)?;
    let r_boot_pa = kernel.frames.alloc_frame()?;
    let probe_budget = kernel.frames.alloc_frame()?;
    let dos_budget = kernel.frames.alloc_frame()?;
    let test_mem_pa = kernel.frames.alloc_frame()?;
    zero_phys(r_code_pa, 16 * PAGE_SIZE as usize);
    zero_phys(r_data_pa, 16 * PAGE_SIZE as usize);
    zero_phys(r_stack_pa, 16 * PAGE_SIZE as usize);
    zero_phys(r_boot_pa, PAGE_SIZE as usize);

    let (init_sid, init_tid, init_boot_pa) = spawn_component(
        kernel,
        hal,
        boot_info.init_bundle_phys,
        boot_info.init_bundle_len,
        b"g-0s-init",
        10,
    )?;
    let (nvme_sid, nvme_tid, nvme_boot_pa) = spawn_component(
        kernel,
        hal,
        boot_info.init_bundle_phys,
        boot_info.init_bundle_len,
        b"drv-nvme",
        12,
    )?;
    let (gop_sid, _gop_tid, gop_boot_pa) = spawn_component(
        kernel,
        hal,
        boot_info.init_bundle_phys,
        boot_info.init_bundle_len,
        b"drv-gop",
        12,
    )?;
    let (ui_sid, _ui_tid, ui_boot_pa) = spawn_component(
        kernel,
        hal,
        boot_info.init_bundle_phys,
        boot_info.init_bundle_len,
        b"ui-sbm",
        11,
    )?;

    let rw = CapRights::READ.union(CapRights::WRITE);
    let rx = CapRights::READ.union(CapRights::EXEC);
    let sr = CapRights::SEND.union(CapRights::RECV);
    let srg = sr.union(CapRights::GRANT);
    let mmio_r = rw.union(CapRights::MMIO).union(CapRights::GRANT);
    let dma_r = rw.union(CapRights::DMA).union(CapRights::GRANT);

    // Space 2 (drv-nvme)
    let mut nb = UserBootPage::zero();
    nb.role = 2;
    nb.timer_freq_hz = hal.timer_freq_hz();
    nb.cap_self_space = kernel.spaces[nvme_sid]
        .caps
        .alloc_root(CapType::Space, CapRights::CTRL, nvme_sid as u64, 0)?
        .0;
    nb.cap_ep_main = grant_ep(kernel, nvme_sid, nvme_ep, sr)?.0;
    nb.cap_mem1 = grant_mem_cap(kernel, nvme_sid, nvme_dma_pa, 16 * PAGE_SIZE, dma_r)?.0;
    nb.dma_va = USER_DMA_VA;
    nb.dma_phys = nvme_dma_pa;
    nb.dma_len = 16 * PAGE_SIZE;
    if let Some(dev) = nvme_dev {
        nb.nvme_bar_found = 1;
        nb.mmio_va = USER_MMIO_VA;
        nb.mmio_phys = dev.bar0_phys;
        nb.mmio_len = dev.bar0_size;
        nb.cap_mem0 = grant_mem_cap(kernel, nvme_sid, dev.bar0_phys, dev.bar0_size, mmio_r)?.0;
    }
    write_phys_struct(nvme_boot_pa, nb);

    // Space 3 (drv-gop)
    let mut gb = UserBootPage::zero();
    gb.role = 3;
    gb.timer_freq_hz = hal.timer_freq_hz();
    gb.cap_self_space = kernel.spaces[gop_sid]
        .caps
        .alloc_root(CapType::Space, CapRights::CTRL, gop_sid as u64, 0)?
        .0;
    gb.cap_ep_main = grant_ep(kernel, gop_sid, gop_ep, sr)?.0;
    gb.fb_width = boot_info.framebuffer.width;
    gb.fb_height = boot_info.framebuffer.height;
    gb.fb_stride = boot_info.framebuffer.stride;
    gb.fb_fmt = boot_info.framebuffer.pixel_format;
    gb.fb_phys = boot_info.framebuffer.phys_addr;
    gb.fb_va = USER_FB_VA;
    if boot_info.framebuffer.phys_addr != 0 && boot_info.framebuffer.stride > 0 {
        let fb_bytes = align_up(
            (boot_info.framebuffer.stride as u64) * (boot_info.framebuffer.height as u64) * 4,
            PAGE_SIZE,
        )
        .min(8 * 1024 * 1024);
        gb.cap_mem0 = grant_mem_cap(
            kernel,
            gop_sid,
            boot_info.framebuffer.phys_addr,
            fb_bytes,
            rw,
        )?
        .0;
    }
    gb.shared_fb_va = USER_SHARED_FB_VA;
    gb.shared_fb_len = (SHARED_FB_PAGES as u64) * PAGE_SIZE;
    gb.cap_mem1 = grant_mem_cap(kernel, gop_sid, shared_fb_pa, gb.shared_fb_len, rw)?.0;
    write_phys_struct(gop_boot_pa, gb);

    // Space 4 (ui-sbm)
    let mut ub = UserBootPage::zero();
    ub.role = 4;
    ub.timer_freq_hz = hal.timer_freq_hz();
    ub.cap_self_space = kernel.spaces[ui_sid]
        .caps
        .alloc_root(CapType::Space, CapRights::CTRL, ui_sid as u64, 0)?
        .0;
    ub.cap_ep_main = grant_ep(kernel, ui_sid, ui_ep, sr)?.0;
    ub.cap_ep_aux1 = grant_ep(kernel, ui_sid, gop_ep, CapRights::SEND)?.0;
    ub.fb_width = boot_info.framebuffer.width.clamp(320, SHARED_FB_MAX_W);
    ub.fb_height = boot_info.framebuffer.height.clamp(240, SHARED_FB_MAX_H);
    ub.shared_fb_va = USER_SHARED_FB_VA;
    ub.shared_fb_len = (SHARED_FB_PAGES as u64) * PAGE_SIZE;
    ub.cap_mem0 = grant_mem_cap(kernel, ui_sid, shared_fb_pa, ub.shared_fb_len, rw)?.0;
    write_phys_struct(ui_boot_pa, ub);

    // Space 1 (g-0s-init)
    let mut ib = UserBootPage::zero();
    ib.role = 1;
    ib.timer_freq_hz = hal.timer_freq_hz();
    ib.boot_id = boot_info.boot_id;
    ib.hhdm_probe_va = if hal.arch_id() == ARCH_AARCH64 {
        0xFFFF_8000_4800_0000
    } else {
        0xFFFF_8000_0020_0000
    };
    ib.cap_self_thread = kernel.spaces[init_sid]
        .caps
        .alloc_root(
            CapType::Thread,
            CapRights::CTRL.union(CapRights::RESET),
            init_tid as u64,
            0,
        )?
        .0;
    ib.cap_self_space = kernel.spaces[init_sid]
        .caps
        .alloc_root(CapType::Space, CapRights::CTRL, init_sid as u64, 0)?
        .0;
    ib.cap_ep_main = grant_ep(kernel, init_sid, nvme_ep, srg)?.0;
    ib.cap_ep_aux1 = grant_ep(kernel, init_sid, gop_ep, srg)?.0;
    ib.cap_ep_aux2 = grant_ep(kernel, init_sid, ui_ep, srg)?.0;
    ib.cap_ep_aux3 = grant_ep(kernel, init_sid, respawn_ep, srg)?.0;
    ib.cap_fault_ep = grant_ep(kernel, init_sid, fault_ep, srg)?.0;
    ib.cap_notify = kernel
        .alloc_notify(init_sid, CapRights::SIGNAL.union(CapRights::WAIT))?
        .0;
    ib.bundle_va = USER_BUNDLE_VA;
    ib.bundle_len = boot_info.init_bundle_len;
    ib.cap_mem0 = grant_mem_cap(
        kernel,
        init_sid,
        boot_info.init_bundle_phys,
        align_up(boot_info.init_bundle_len, PAGE_SIZE),
        CapRights::READ,
    )?
    .0;
    ib.cap_mem1 = grant_mem_cap(kernel, init_sid, r_sp_budget, PAGE_SIZE, rw)?.0;
    ib.cap_mem2 = grant_mem_cap(kernel, init_sid, r_th_budget, PAGE_SIZE, rw)?.0;
    // Strict W^X capability pair for respawned drv-nvme code frames: RW (write then unmap+revoke) + RX (map into Space 5).
    ib.cap_mem3 = grant_mem_cap(kernel, init_sid, r_code_pa, 16 * PAGE_SIZE, rw)?.0;
    ib.cap_code_rx = grant_mem_cap(kernel, init_sid, r_code_pa, 16 * PAGE_SIZE, rx)?.0;
    ib.cap_mem4 = grant_mem_cap(kernel, init_sid, r_data_pa, 16 * PAGE_SIZE, rw)?.0;
    ib.cap_mem5 = grant_mem_cap(kernel, init_sid, r_stack_pa, 16 * PAGE_SIZE, rw)?.0;
    ib.cap_mem6 = grant_mem_cap(kernel, init_sid, r_boot_pa, PAGE_SIZE, rw)?.0;
    ib.cap_mem7 = grant_mem_cap(
        kernel,
        init_sid,
        test_mem_pa,
        PAGE_SIZE,
        rw.union(CapRights::DMA),
    )?
    .0;
    ib.cap_extra0 = kernel.spaces[init_sid]
        .caps
        .alloc_root(CapType::Thread, CapRights::CTRL, nvme_tid as u64, 0)?
        .0;
    ib.cap_extra1 = grant_mem_cap(kernel, init_sid, probe_budget, PAGE_SIZE, rw)?.0;
    ib.cap_extra2 = grant_mem_cap(kernel, init_sid, dos_budget, PAGE_SIZE, rw)?.0;
    ib.cap_extra3 = grant_ep(kernel, init_sid, test_ep, srg)?.0;
    ib.dma_va = USER_DMA_VA;
    ib.dma_phys = nvme_dma_pa;
    ib.dma_len = 16 * PAGE_SIZE;
    ib.fb_height = grant_mem_cap(kernel, init_sid, nvme_dma_pa, 16 * PAGE_SIZE, dma_r)?.0;
    if let Some(dev) = nvme_dev {
        ib.nvme_bar_found = 1;
        ib.mmio_va = USER_MMIO_VA;
        ib.mmio_phys = dev.bar0_phys;
        ib.mmio_len = dev.bar0_size;
        ib.fb_width = grant_mem_cap(kernel, init_sid, dev.bar0_phys, dev.bar0_size, mmio_r)?.0;
    }
    write_phys_struct(init_boot_pa, ib);

    // Run real hardware EL0/Ring-3 scheduler loop!
    let mut cur_tid = 0usize;
    let mut steps = 0u32;
    let mut clean_exit = false;
    while steps < 200_000 {
        steps += 1;
        let Some(next) = kernel.scheduler.pick_next(&kernel.threads, cur_tid) else {
            break;
        };
        if next == 0 {
            break;
        }
        cur_tid = next;
        kernel.current_tid = next;
        kernel.threads[next].state = ThreadState::Running;
        let sid = kernel.threads[next].space_id;
        let root_pa = kernel.spaces[sid].root_pa;
        hal.switch_address_space(root_pa);
        let trap = hal.enter_user(&mut kernel.threads[next].tf);
        match trap {
            UserTrap::Svc => {
                if kernel.threads[next].state == ThreadState::Running {
                    kernel.threads[next].state = ThreadState::Ready;
                }
                if handle_syscall(kernel, hal, next).is_some() {
                    clean_exit = true;
                    break;
                }
            }
            UserTrap::DataAbort { far, esr } | UserTrap::InstAbort { far, esr } => {
                handle_user_fault(kernel, next, far, esr);
                if next == init_tid {
                    break;
                }
            }
            UserTrap::IllegalInst { esr } | UserTrap::Unknown { esr } => {
                handle_user_fault(kernel, next, 0, esr);
                if next == init_tid {
                    break;
                }
            }
        }
    }

    hal.switch_address_space(k_root);
    let final_bp: UserBootPage = read_phys_struct(init_boot_pa);
    Ok(El0RunReport {
        clean_exit,
        boot_page: final_bp,
        nvme_dev,
    })
}
