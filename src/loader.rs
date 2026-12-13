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
#[derive(Clone, Copy, Default)]
pub struct UserBootPage {
    pub magic: u64,
    pub role: u64,
    pub timer_freq_hz: u64,
    pub cap_self_thread: u32,
    pub cap_self_space: u32,
    pub cap_ep_main: u32,
    pub cap_ep_aux1: u32,
    pub cap_ep_aux2: u32,
    pub cap_ep_aux3: u32,
    pub cap_fault_ep: u32,
    pub cap_notify: u32,
    pub cap_mem0: u32,
    pub cap_mem1: u32,
    pub cap_mem2: u32,
    pub cap_mem3: u32,
    pub cap_mem4: u32,
    pub cap_mem5: u32,
    pub cap_mem6: u32,
    pub cap_mem7: u32,
    pub cap_extra0: u32,
    pub cap_extra1: u32,
    pub cap_extra2: u32,
    pub cap_extra3: u32,
    pub cap_code_rx: u32,
    pub _pad_cap: u32,
    pub mmio_va: u64,
    pub mmio_phys: u64,
    pub mmio_len: u64,
    pub dma_va: u64,
    pub dma_phys: u64,
    pub dma_len: u64,
    pub fb_va: u64,
    pub fb_phys: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub fb_fmt: u32,
    pub shared_fb_va: u64,
    pub shared_fb_len: u64,
    pub bundle_va: u64,
    pub bundle_len: u64,
    pub nvme_bar_found: u64,
    pub boot_id: u64,
    pub hhdm_probe_va: u64,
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
    pub cap_guest_code_rw: u32,
    pub cap_guest_code_rx: u32,
    pub cap_guest_stack_rw: u32,
    pub _pad_guest: u32,
    pub report_linux_guest_ok: u64,
}
const _: () = assert!(core::mem::size_of::<UserBootPage>() == 4096);

impl UserBootPage {
    pub fn zero() -> Self {
        Self { magic: USER_BOOT_MAGIC, timer_freq_hz: 24_000_000, ..Self::default() }
    }
}

pub struct El0RunReport {
    pub clean_exit: bool,
    pub boot_page: UserBootPage,
    pub nvme_dev: Option<PciNvmeDevice>,
}

fn read_phys<T: Copy>(phys: u64) -> T {
    // SAFETY: `phys` points to identity-mapped kernel RAM allocated from FramePool or verified BootInfo.
    unsafe { core::ptr::read_volatile(phys as *const T) }
}

fn write_phys<T>(phys: u64, val: T) {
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

fn r16(b: u64, o: usize) -> u16 {
    u16::from_le_bytes(read_phys(b + o as u64))
}
fn r32(b: u64, o: usize) -> u32 {
    u32::from_le_bytes(read_phys(b + o as u64))
}
fn r64(b: u64, o: usize) -> u64 {
    u64::from_le_bytes(read_phys(b + o as u64))
}

fn name_matches(raw: &[u8; 32], target: &[u8]) -> bool {
    target.len() <= 32
        && raw[..target.len()] == *target
        && (target.len() == 32 || raw[target.len()] == 0)
}

/// Locates an ELF component inside the signed `g-0s.img` flat bundle.
pub fn find_component_elf(bundle_phys: u64, bundle_len: u64, name: &[u8]) -> Option<(u64, usize)> {
    if bundle_phys == 0 || bundle_len < 4096 {
        return None;
    }
    let hdr: ImgHeader = read_phys(bundle_phys);
    if hdr.magic != IMG_MAGIC || hdr.abi_schema_hash != ABI_SCHEMA_HASH {
        return None;
    }
    let entry_sz = core::mem::size_of::<ComponentEntry>() as u64;
    for i in 0..hdr.component_count.min(32) {
        let off = (hdr.entries_offset as u64) + (i as u64) * entry_sz;
        if off + entry_sz > bundle_len {
            return None;
        }
        let e: ComponentEntry = read_phys(bundle_phys + off);
        if e.abi_schema_hash == ABI_SCHEMA_HASH
            && name_matches(&e.name, name)
            && e.offset.saturating_add(e.len) <= bundle_len
        {
            return Some((bundle_phys + e.offset, e.len as usize));
        }
    }
    None
}

/// Loads all `PT_LOAD` segments of an ELF64 into `space_id`'s hardware 4-level page table enforcing W^X.
pub fn load_user_elf(kernel: &mut Kernel, hal: &mut dyn Hal, space_id: usize, elf_phys: u64, elf_len: usize) -> Result<u64, SysError> {
    if elf_len < 64 || &read_phys::<[u8; 4]>(elf_phys) != b"\x7FELF" {
        return Err(SysError::InvalidArg);
    }
    let (entry, phoff, phentsize, phnum) = (
        r64(elf_phys, 24), r64(elf_phys, 32) as usize, r16(elf_phys, 54) as usize, r16(elf_phys, 56) as usize,
    );
    let root_pa = kernel.spaces[space_id].root_pa;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + 56 > elf_len { return Err(SysError::InvalidArg); }
        if r32(elf_phys, off) != 1 { continue; }
        let (p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = (
            r32(elf_phys, off + 4), r64(elf_phys, off + 8), r64(elf_phys, off + 16), r64(elf_phys, off + 32), r64(elf_phys, off + 40),
        );
        if p_offset.saturating_add(p_filesz) > elf_len as u64 || p_memsz < p_filesz {
            return Err(SysError::InvalidArg);
        }
        let (is_exec, is_write) = ((p_flags & 1) != 0, (p_flags & 2) != 0);
        if is_exec && is_write { return Err(SysError::InvalidRights); }
        let extra = if is_exec { CapRights::EXEC } else if is_write { CapRights::WRITE } else { CapRights::NONE };
        let rights = CapRights::READ.union(extra);
        let (mut va, seg_va_end) = (p_vaddr & !0xFFF, align_up(p_vaddr.saturating_add(p_memsz), PAGE_SIZE));
        while va < seg_va_end {
            let frame_pa = kernel.frames.alloc_frame()?;
            zero_phys(frame_pa, PAGE_SIZE as usize);
            let copy_start = va.max(p_vaddr);
            let copy_end = (va + PAGE_SIZE).min(p_vaddr.saturating_add(p_filesz));
            if copy_end > copy_start {
                copy_phys(frame_pa + (copy_start - va), elf_phys + p_offset + (copy_start - p_vaddr), (copy_end - copy_start) as usize);
            }
            hal.map_page_with_pool(root_pa, va, frame_pa, rights, &mut kernel.frames)?;
            kernel.spaces[space_id].mapped_pages = kernel.spaces[space_id].mapped_pages.saturating_add(1);
            va += PAGE_SIZE;
        }
    }
    hal.flush_icache();
    Ok(entry)
}

fn alloc_zero(k: &mut Kernel, pages: usize) -> Result<u64, SysError> {
    let pa = k.frames.alloc_contiguous(pages)?;
    zero_phys(pa, pages * PAGE_SIZE as usize);
    Ok(pa)
}

fn spawn_component(kernel: &mut Kernel, hal: &mut dyn Hal, bundle_phys: u64, bundle_len: u64, name: &[u8], prio: u8) -> Result<(usize, usize, u64), SysError> {
    let (elf_phys, elf_len) = find_component_elf(bundle_phys, bundle_len, name).ok_or(SysError::InvalidArg)?;
    let sid = (1..MAX_SPACES).find(|&i| !kernel.spaces[i].allocated).ok_or(SysError::OutOfMemory)?;
    let root_pa = kernel.frames.alloc_frame()?;
    hal.init_user_space_root(root_pa, &mut kernel.frames)?;
    (kernel.spaces[sid].allocated, kernel.spaces[sid].root_pa, kernel.spaces[sid].mapped_pages) = (true, root_pa, 0);

    let entry = load_user_elf(kernel, hal, sid, elf_phys, elf_len)?;
    let rw = CapRights::READ.union(CapRights::WRITE);
    let stack_pa = alloc_zero(kernel, USER_STACK_PAGES)?;
    for p in 0..USER_STACK_PAGES {
        hal.map_page_with_pool(root_pa, USER_STACK_BASE + (p as u64) * PAGE_SIZE, stack_pa + (p as u64) * PAGE_SIZE, rw, &mut kernel.frames)?;
    }
    let boot_pa = alloc_zero(kernel, 1)?;
    hal.map_page_with_pool(root_pa, USER_BOOT_PAGE_VA, boot_pa, rw, &mut kernel.frames)?;

    let tid = (1..MAX_THREADS).find(|&i| kernel.threads[i].state == ThreadState::Empty).ok_or(SysError::OutOfMemory)?;
    let t = &mut kernel.threads[tid];
    (t.state, t.space_id, t.entry, t.sp, t.arg, t.prio) = (ThreadState::Ready, sid, entry, USER_STACK_TOP, USER_BOOT_PAGE_VA, prio);
    t.tf = TrapFrame::zero();
    (t.tf.pc, t.tf.sp, t.tf.regs[0]) = (entry, USER_STACK_TOP, USER_BOOT_PAGE_VA);
    Ok((sid, tid, boot_pa))
}

fn gcap(k: &mut Kernel, sid: usize, ty: CapType, r: CapRights, id: u64, len: u64) -> Result<u32, SysError> {
    Ok(k.spaces[sid].caps.alloc_root(ty, r, id, len)?.0)
}
fn gmem(k: &mut Kernel, sid: usize, pa: u64, len: u64, r: CapRights) -> Result<u32, SysError> {
    gcap(k, sid, CapType::Memory, r, pa, len)
}
fn gep(k: &mut Kernel, sid: usize, ep_idx: u64, r: CapRights) -> Result<u32, SysError> {
    gcap(k, sid, CapType::Endpoint, r, ep_idx, 0)
}
fn bp_base(k: &mut Kernel, sid: usize, role: u64, ep: u64, sr: CapRights, hal: &dyn Hal) -> Result<UserBootPage, SysError> {
    let mut b = UserBootPage::zero();
    (b.role, b.timer_freq_hz) = (role, hal.timer_freq_hz());
    b.cap_self_space = gcap(k, sid, CapType::Space, CapRights::CTRL, sid as u64, 0)?;
    b.cap_ep_main = gep(k, sid, ep, sr)?;
    Ok(b)
}

fn alloc_ep_idx(kernel: &mut Kernel) -> Result<u64, SysError> {
    let i = (0..crate::ipc::MAX_ENDPOINTS)
        .find(|&i| !kernel.endpoints[i].allocated)
        .ok_or(SysError::OutOfMemory)?;
    kernel.endpoints[i] = crate::ipc::Endpoint::empty();
    kernel.endpoints[i].allocated = true;
    Ok(i as u64)
}

fn read_ipc_from_tf(tf: &TrapFrame) -> IpcMsg {
    IpcMsg {
        regs: [
            tf.regs[1], tf.regs[2], tf.regs[3], tf.regs[4], tf.regs[5], tf.regs[6],
        ],
        caps: [CapId(tf.regs[7] as u32), CapId((tf.regs[7] >> 32) as u32)],
    }
}

pub(crate) fn handle_syscall(kernel: &mut Kernel, hal: &mut dyn Hal, tid: usize) -> Option<u64> {
    let tf = kernel.threads[tid].tf;
    let a = tf.regs;
    let Some(sc) = SyscallNum::from_u32(a[8] as u32) else {
        kernel.threads[tid].tf.regs[0] = (SysError::InvalidSyscall as i64) as u64;
        return None;
    };
    if matches!(sc, SyscallNum::IommuCtrl | SyscallNum::VmEnter | SyscallNum::RestrictedEnter | SyscallNum::WaitMany) {
        kernel.hw_v2_syscalls = kernel.hw_v2_syscalls.saturating_add(1);
    }
    let (c0, c1) = (CapId(a[0] as u32), CapId(a[1] as u32));
    let res: Result<Option<u64>, SysError> = match sc {
        SyscallNum::Yield => {
            kernel.threads[tid].state = ThreadState::Ready;
            Ok(Some(0))
        }
        SyscallNum::ClockNow => {
            kernel.threads[tid].tf.regs[1] = hal.read_cycles();
            kernel.threads[tid].tf.regs[2] = hal.timer_freq_hz();
            Ok(Some(hal.clock_now_ns()))
        }
        SyscallNum::IpcCall => kernel
            .sys_ipc_call(tid, c0, read_ipc_from_tf(&tf), a[9])
            .map(|r| {
                if let Some(rep) = r {
                    write_ipc_to_tf(&mut kernel.threads[tid].tf, &rep);
                    kernel.threads[tid].state = ThreadState::Ready;
                }
                None
            }),
        SyscallNum::IpcReplyRecv => {
            let rep = ((a[0] >> 32) != 0).then(|| read_ipc_from_tf(&tf));
            kernel.sys_ipc_reply_recv(tid, c0, rep).map(|r| {
                if let Some(req) = r {
                    write_ipc_to_tf(&mut kernel.threads[tid].tf, &req);
                }
                None
            })
        }
        SyscallNum::Notify => kernel.sys_notify(tid, c0, a[1], hal).map(|()| Some(0)),
        SyscallNum::Wait => match kernel.sys_wait(tid, c0, a[1]) {
            Ok(bits) => Ok(Some(bits)),
            Err(SysError::WouldBlock) => Ok(None),
            Err(e) => Err(e),
        },
        SyscallNum::CapDerive => kernel
            .sys_cap_derive(tid, c0, a[1] as u32, CapRights(a[2] as u32))
            .map(|c| Some(c.0 as u64)),
        SyscallNum::CapRevoke => kernel.sys_cap_revoke(tid, c0).map(|n| Some(n as u64)),
        SyscallNum::MemMap => kernel
            .sys_mem_map(tid, c0, c1, a[2], CapRights(a[3] as u32), hal)
            .map(|()| Some(0)),
        SyscallNum::MemUnmap => kernel
            .sys_mem_unmap(tid, c0, a[1], a[2] as u32, hal)
            .map(|()| Some(0)),
        SyscallNum::MemDmaAddr => kernel.sys_mem_dma_addr(tid, c0).map(Some),
        SyscallNum::SpaceCreate => kernel.sys_space_create_hw(tid, c0, c1, hal).map(|(c, ep)| {
            kernel.threads[tid].tf.regs[1] = ep.0 as u64;
            Some(c.0 as u64)
        }),
        SyscallNum::ThreadCreate => kernel
            .sys_thread_create(tid, c0, c1, a[2], a[3], a[4], (a[5] & 0xFF) as u8)
            .map(|c| Some(c.0 as u64)),
        SyscallNum::ThreadCtrl => match ThreadCtrlOp::from_u32(a[1] as u32) {
            None => Err(SysError::InvalidArg),
            Some(op) => match kernel.sys_thread_ctrl(tid, c0, op, a[2], hal) {
                Ok(val) if op == ThreadCtrlOp::SysReset => return Some(val),
                Ok(val) => {
                    if op == ThreadCtrlOp::ReadFaultRegs {
                        if let Ok(s) = kernel.thread_space(tid) {
                            if let Ok(sl) = kernel.spaces[s].caps.lookup(c0) {
                                let t = sl.object_id as usize;
                                if t < MAX_THREADS {
                                    let f = kernel.threads[t].fault;
                                    kernel.threads[tid].tf.regs[1] = f.fault_addr;
                                    kernel.threads[tid].tf.regs[2] = f.cause as u64;
                                }
                            }
                        }
                    }
                    Ok(Some(val))
                }
                Err(e) => Err(e),
            },
        },
        SyscallNum::EarlySerial => {
            let len = (a[0] as usize).min(40);
            let mut buf = [0u8; 40];
            for r in 0..5 {
                buf[r * 8..(r + 1) * 8].copy_from_slice(&a[1 + r].to_le_bytes());
            }
            hal.put_bytes(&buf[..len]);
            Ok(Some(len as u64))
        }
        SyscallNum::IommuCtrl => kernel.sys_iommu_ctrl(tid, a[0] as u32, a[1], a[2], a[3]).map(Some),
        SyscallNum::VmEnter => kernel.sys_vm_ctrl(tid, a[0] as u32, a[1], a[2], a[3]).map(Some),
        SyscallNum::RestrictedEnter => kernel.sys_restricted_enter_hw(tid, c0, a[1], hal).map(Some),
        SyscallNum::WaitMany => kernel.sys_wait_many(tid, a[0], a[1] as u32, a[2]).map(Some),
    };
    match res {
        Ok(Some(v)) => kernel.threads[tid].tf.regs[0] = v,
        Ok(None) => {}
        Err(e) => kernel.threads[tid].tf.regs[0] = (e as i64) as u64,
    }
    None
}

fn handle_user_fault(kernel: &mut Kernel, tid: usize, far: u64, esr: u64) {
    let pc = kernel.threads[tid].tf.pc;
    kernel.record_fault(tid, pc, far, esr as u32);
    let Some(ep) = kernel.threads[tid].serving_ep.take().filter(|&e| e < crate::ipc::MAX_ENDPOINTS) else {
        return;
    };
    let Some(caller) = kernel.endpoints[ep].active_caller_tid.take().filter(|&c| c < MAX_THREADS) else {
        return;
    };
    if kernel.threads[caller].state == ThreadState::BlockedIpcSend {
        kernel.threads[caller].tf.regs[0] = (SysError::PeerDead as i64) as u64;
        kernel.threads[caller].reply_ep = None;
        kernel.threads[caller].state = ThreadState::Ready;
    }
}

fn fill_nvme_info(
    k: &mut Kernel,
    sid: usize,
    b: &mut UserBootPage,
    dev: Option<PciNvmeDevice>,
    dma_pa: u64,
    mmio_r: CapRights,
) -> Result<u32, SysError> {
    b.dma_va = USER_DMA_VA;
    b.dma_phys = dma_pa;
    b.dma_len = 16 * PAGE_SIZE;
    if let Some(d) = dev {
        b.nvme_bar_found = 1;
        b.mmio_va = USER_MMIO_VA;
        b.mmio_phys = d.bar0_phys;
        b.mmio_len = d.bar0_size;
        return gmem(k, sid, d.bar0_phys, d.bar0_size, mmio_r);
    }
    Ok(0)
}

/// Boots REAL isolated EL0/Ring-3 userspace from `g-0s.img`, runs the trap/scheduler loop, and returns the report.
pub fn boot_el0_userspace(
    kernel: &mut Kernel,
    boot_info: &BootInfo,
    hal: &mut dyn Hal,
) -> Result<El0RunReport, SysError> {
    let k_root = hal.init_hw_mmu(&mut kernel.frames)?;
    kernel.spaces[0].root_pa = k_root;
    kernel.threads[0].state = ThreadState::Suspended;
    let nvme_dev = discover_nvme_controller(hal.arch_id());

    let mut eps = [0u64; 6];
    for e in &mut eps {
        *e = alloc_ep_idx(kernel)?;
    }
    let [nvme_ep, gop_ep, ui_ep, fault_ep, respawn_ep, test_ep] = eps;
    let (nvme_dma_pa, shared_fb_pa) = (alloc_zero(kernel, 16)?, alloc_zero(kernel, SHARED_FB_PAGES)?);
    let mut fr = [0u64; 5];
    for p in &mut fr {
        *p = kernel.frames.alloc_frame()?;
    }
    let [r_sp_budget, r_th_budget, probe_budget, dos_budget, test_mem_pa] = fr;
    let r_boot_pa = alloc_zero(kernel, 1)?;
    let (guest_code_pa, guest_stack_pa) = (alloc_zero(kernel, 1)?, alloc_zero(kernel, 1)?);
    let (r_code_pa, r_data_pa, r_stack_pa) = (alloc_zero(kernel, 16)?, alloc_zero(kernel, 16)?, alloc_zero(kernel, 16)?);

    let (bp, bl) = (boot_info.init_bundle_phys, boot_info.init_bundle_len);
    let (init_sid, init_tid, init_boot_pa) =
        spawn_component(kernel, hal, bp, bl, b"g-0s-init", 10)?;
    let (nvme_sid, nvme_tid, nvme_boot_pa) = spawn_component(kernel, hal, bp, bl, b"drv-nvme", 12)?;
    let (gop_sid, _gop_tid, gop_boot_pa) = spawn_component(kernel, hal, bp, bl, b"drv-gop", 12)?;
    let (ui_sid, _ui_tid, ui_boot_pa) = spawn_component(kernel, hal, bp, bl, b"ui-sbm", 11)?;

    let rw = CapRights::READ.union(CapRights::WRITE);
    let rx = CapRights::READ.union(CapRights::EXEC);
    let sr = CapRights::SEND.union(CapRights::RECV);
    let srg = sr.union(CapRights::GRANT);
    let mmio_r = rw.union(CapRights::MMIO).union(CapRights::GRANT);
    let dma_r = rw.union(CapRights::DMA).union(CapRights::GRANT);
    let sfb_len = (SHARED_FB_PAGES as u64) * PAGE_SIZE;

    let mut nb = bp_base(kernel, nvme_sid, 2, nvme_ep, sr, hal)?;
    nb.cap_mem1 = gmem(kernel, nvme_sid, nvme_dma_pa, 16 * PAGE_SIZE, dma_r)?;
    nb.cap_mem0 = fill_nvme_info(kernel, nvme_sid, &mut nb, nvme_dev, nvme_dma_pa, mmio_r)?;
    write_phys(nvme_boot_pa, nb);

    let fb = &boot_info.framebuffer;
    let mut gb = bp_base(kernel, gop_sid, 3, gop_ep, sr, hal)?;
    (gb.fb_width, gb.fb_height, gb.fb_stride, gb.fb_fmt) =
        (fb.width, fb.height, fb.stride, fb.pixel_format);
    (gb.fb_phys, gb.fb_va, gb.shared_fb_va, gb.shared_fb_len) =
        (fb.phys_addr, USER_FB_VA, USER_SHARED_FB_VA, sfb_len);
    if fb.phys_addr != 0 && fb.stride > 0 {
        let fb_bytes =
            align_up((fb.stride as u64) * (fb.height as u64) * 4, PAGE_SIZE).min(8 * 1024 * 1024);
        gb.cap_mem0 = gmem(kernel, gop_sid, fb.phys_addr, fb_bytes, rw)?;
    }
    gb.cap_mem1 = gmem(kernel, gop_sid, shared_fb_pa, sfb_len, rw)?;
    write_phys(gop_boot_pa, gb);

    let mut ub = bp_base(kernel, ui_sid, 4, ui_ep, sr, hal)?;
    ub.cap_ep_aux1 = gep(kernel, ui_sid, gop_ep, CapRights::SEND)?;
    ub.fb_width = fb.width.clamp(320, SHARED_FB_MAX_W);
    ub.fb_height = fb.height.clamp(240, SHARED_FB_MAX_H);
    (ub.shared_fb_va, ub.shared_fb_len) = (USER_SHARED_FB_VA, sfb_len);
    ub.cap_mem0 = gmem(kernel, ui_sid, shared_fb_pa, sfb_len, rw)?;
    write_phys(ui_boot_pa, ub);

    let mut ib = bp_base(kernel, init_sid, 1, nvme_ep, srg, hal)?;
    ib.boot_id = boot_info.boot_id;
    ib.hhdm_probe_va = if hal.arch_id() == ARCH_AARCH64 {
        0xFFFF_8000_4800_0000
    } else {
        0xFFFF_8000_0020_0000
    };
    let cr = CapRights::CTRL.union(CapRights::RESET);
    let sw = CapRights::SIGNAL.union(CapRights::WAIT);
    let (bl_al, rdma) = (align_up(bl, PAGE_SIZE), rw.union(CapRights::DMA));
    ib.cap_self_thread = gcap(kernel, init_sid, CapType::Thread, cr, init_tid as u64, 0)?;
    ib.cap_ep_aux1 = gep(kernel, init_sid, gop_ep, srg)?;
    ib.cap_ep_aux2 = gep(kernel, init_sid, ui_ep, srg)?;
    ib.cap_ep_aux3 = gep(kernel, init_sid, respawn_ep, srg)?;
    ib.cap_fault_ep = gep(kernel, init_sid, fault_ep, srg)?;
    ib.cap_notify = kernel.alloc_notify(init_sid, sw)?.0;
    (ib.bundle_va, ib.bundle_len) = (USER_BUNDLE_VA, bl);
    ib.cap_mem0 = gmem(kernel, init_sid, bp, bl_al, CapRights::READ)?;
    ib.cap_mem1 = gmem(kernel, init_sid, r_sp_budget, PAGE_SIZE, rw)?;
    ib.cap_mem2 = gmem(kernel, init_sid, r_th_budget, PAGE_SIZE, rw)?;
    ib.cap_mem3 = gmem(kernel, init_sid, r_code_pa, 16 * PAGE_SIZE, rw)?;
    ib.cap_code_rx = gmem(kernel, init_sid, r_code_pa, 16 * PAGE_SIZE, rx)?;
    ib.cap_mem4 = gmem(kernel, init_sid, r_data_pa, 16 * PAGE_SIZE, rw)?;
    ib.cap_mem5 = gmem(kernel, init_sid, r_stack_pa, 16 * PAGE_SIZE, rw)?;
    ib.cap_mem6 = gmem(kernel, init_sid, r_boot_pa, PAGE_SIZE, rw)?;
    ib.cap_mem7 = gmem(kernel, init_sid, test_mem_pa, PAGE_SIZE, rdma)?;
    ib.cap_extra0 = gcap(kernel, init_sid, CapType::Thread, CapRights::CTRL, nvme_tid as u64, 0)?;
    ib.cap_extra1 = gmem(kernel, init_sid, probe_budget, PAGE_SIZE, rw)?;
    ib.cap_extra2 = gmem(kernel, init_sid, dos_budget, PAGE_SIZE, rw)?;
    ib.cap_extra3 = gep(kernel, init_sid, test_ep, srg)?;
    ib.fb_height = gmem(kernel, init_sid, nvme_dma_pa, 16 * PAGE_SIZE, dma_r)?;
    ib.fb_width = fill_nvme_info(kernel, init_sid, &mut ib, nvme_dev, nvme_dma_pa, mmio_r)?;
    ib.cap_guest_code_rw = gmem(kernel, init_sid, guest_code_pa, PAGE_SIZE, rw)?;
    ib.cap_guest_code_rx = gmem(kernel, init_sid, guest_code_pa, PAGE_SIZE, rx)?;
    ib.cap_guest_stack_rw = gmem(kernel, init_sid, guest_stack_pa, PAGE_SIZE, rw)?;
    ib.report_linux_guest_ok = 0;
    write_phys(init_boot_pa, ib);

    let (mut cur_tid, mut clean_exit) = (0usize, false);
    for _ in 0..200_000 {
        let Some(next) = kernel.scheduler.pick_next(&kernel.threads, cur_tid) else {
            break;
        };
        if next == 0 {
            break;
        }
        cur_tid = next;
        kernel.current_tid = next;
        kernel.threads[next].state = ThreadState::Running;
        hal.switch_address_space(kernel.spaces[kernel.threads[next].space_id].root_pa);
        match hal.enter_user(&mut kernel.threads[next].tf) {
            UserTrap::Svc => {
                if kernel.threads[next].state == ThreadState::Running {
                    kernel.threads[next].state = ThreadState::Ready;
                }
                if handle_syscall(kernel, hal, next).is_some() {
                    clean_exit = true;
                    break;
                }
            }
            trap => {
                let (far, esr) = match trap {
                    UserTrap::DataAbort { far, esr } | UserTrap::InstAbort { far, esr } => {
                        (far, esr)
                    }
                    UserTrap::IllegalInst { esr } | UserTrap::Unknown { esr } => (0, esr),
                    UserTrap::Svc => unreachable!(),
                };
                handle_user_fault(kernel, next, far, esr);
                if next == init_tid {
                    break;
                }
            }
        }
    }

    hal.switch_address_space(k_root);
    Ok(El0RunReport {
        clean_exit,
        boot_page: read_phys(init_boot_pa),
        nvme_dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use g_0s_abi::{MemKind, MemRegion, RestrictedReason, RestrictedState, VmCtrlOp, VmExitInfo, VmExitReason, WaitItem, CAP_NONE};

    struct MockHal;
    impl Hal for MockHal {
        fn arch_id(&self) -> u32 { ARCH_AARCH64 }
        fn put_byte(&mut self, _b: u8) {}
        fn clock_now_ns(&self) -> u64 { 42 }
        fn read_cycles(&self) -> u64 { 99 }
        fn arm_watchdog(&mut self, _s: u16) -> bool { false }
        fn kick_watchdog(&mut self) {}
        fn map_page(&mut self, _r: u64, _va: u64, _pa: u64, _rt: CapRights) -> Result<(), SysError> { Ok(()) }
        fn unmap_page(&mut self, _r: u64, _va: u64) -> Result<(), SysError> { Ok(()) }
        fn flush_tlb(&mut self, _va: u64) {}
        fn ack_irq(&mut self, _irq: u32) {}
        fn shutdown(&mut self, _r: bool) {}
        fn probe_kernel_read_trap(&mut self) -> bool { true }
    }

    #[test]
    fn handle_syscall_tracks_only_v2_syscalls_and_verifies_at_four() {
        extern crate alloc;
        let mut k = alloc::boxed::Box::new(Kernel::new());
        let regions = [MemRegion { base: 0x4100_0000, len: 16 << 20, kind: MemKind::Usable as u32, _pad: 0 }];
        assert_eq!(k.init(&regions, 1), Ok(0));
        let mut hal = MockHal;

        // V1 and invalid syscalls must NOT increment hw_v2_syscalls.
        k.threads[0].tf.regs[8] = SyscallNum::Yield as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.hw_v2_syscalls, 0);

        k.threads[0].tf.regs[8] = SyscallNum::ClockNow as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], 42);
        assert_eq!(k.hw_v2_syscalls, 0);

        k.threads[0].tf.regs[8] = 0xDEAD;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.hw_v2_syscalls, 0);

        // 1. IommuCtrl (alloc domain)
        k.threads[0].tf = TrapFrame::zero();
        k.threads[0].tf.regs[0] = 0; // op = alloc_domain
        k.threads[0].tf.regs[1] = 0x0100;
        k.threads[0].tf.regs[8] = SyscallNum::IommuCtrl as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.hw_v2_syscalls, 1);

        // 2. VmEnter (via unified VmCtrlOp::Enter)
        let vm_cap = k.alloc_vm(0, CapRights::CTRL).expect("vm");
        let mut exit_info = VmExitInfo::default();
        k.threads[0].tf = TrapFrame::zero();
        k.threads[0].tf.regs[0] = VmCtrlOp::Enter as u64;
        k.threads[0].tf.regs[1] = vm_cap.0 as u64;
        k.threads[0].tf.regs[2] = &mut exit_info as *mut _ as u64;
        k.threads[0].tf.regs[3] = 1;
        k.threads[0].tf.regs[8] = SyscallNum::VmEnter as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], VmExitReason::Unknown as u64);
        assert_eq!(k.hw_v2_syscalls, 2);

        // 3. RestrictedEnter
        let budget = k.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)).expect("budget");
        let space_cap = k.sys_space_create(0, budget, CAP_NONE).expect("space");
        let mut rstate = RestrictedState { pc: 0x0040_1000, sp: 0x00A0_FF00, ..RestrictedState::default() };
        k.threads[0].tf = TrapFrame::zero();
        k.threads[0].tf.regs[0] = space_cap.0 as u64;
        k.threads[0].tf.regs[1] = &mut rstate as *mut _ as u64;
        k.threads[0].tf.regs[8] = SyscallNum::RestrictedEnter as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], RestrictedReason::Syscall as u64);
        assert_eq!(k.hw_v2_syscalls, 3);

        // 4. WaitMany
        let notify = k.alloc_notify(0, CapRights::SIGNAL.union(CapRights::WAIT)).expect("notify");
        k.sys_notify(0, notify, 0b0101, &mut hal).expect("sig");
        let mut items = [WaitItem { cap: notify, mask: 0b0100, observed: 0 }];
        k.threads[0].tf = TrapFrame::zero();
        k.threads[0].tf.regs[0] = items.as_mut_ptr() as u64;
        k.threads[0].tf.regs[1] = 1;
        k.threads[0].tf.regs[2] = 0;
        k.threads[0].tf.regs[8] = SyscallNum::WaitMany as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], 1);
        assert_eq!(items[0].observed, 0b0100);
        assert_eq!(k.hw_v2_syscalls, 4);
    }

    #[test]
    fn user_boot_page_guest_fields_layout_is_4096_bytes() {
        assert_eq!(core::mem::size_of::<UserBootPage>(), 4096);
        let bp = UserBootPage::zero();
        let base = &bp as *const UserBootPage as usize;
        assert_eq!((&bp.report_nvme_magic_ok as *const u64 as usize) - base, 456);
        assert_eq!((&bp.cap_guest_code_rw as *const u32 as usize) - base, 464);
        assert_eq!((&bp.cap_guest_code_rx as *const u32 as usize) - base, 468);
        assert_eq!((&bp.cap_guest_stack_rw as *const u32 as usize) - base, 472);
        assert_eq!((&bp._pad_guest as *const u32 as usize) - base, 476);
        assert_eq!((&bp.report_linux_guest_ok as *const u64 as usize) - base, 480);
    }

    #[test]
    fn handle_syscall_restricted_enter_hw_dispatches_guest_traps() {
        extern crate alloc;
        struct HwHal {
            switches: alloc::vec::Vec<u64>,
            trap_idx: usize,
        }
        impl Hal for HwHal {
            fn arch_id(&self) -> u32 { ARCH_AARCH64 }
            fn put_byte(&mut self, _b: u8) {}
            fn clock_now_ns(&self) -> u64 { 10 }
            fn read_cycles(&self) -> u64 { 20 }
            fn arm_watchdog(&mut self, _s: u16) -> bool { false }
            fn kick_watchdog(&mut self) {}
            fn map_page(&mut self, _r: u64, _va: u64, _pa: u64, _rt: CapRights) -> Result<(), SysError> { Ok(()) }
            fn unmap_page(&mut self, _r: u64, _va: u64) -> Result<(), SysError> { Ok(()) }
            fn flush_tlb(&mut self, _va: u64) {}
            fn ack_irq(&mut self, _irq: u32) {}
            fn shutdown(&mut self, _r: bool) {}
            fn probe_kernel_read_trap(&mut self) -> bool { true }
            fn supports_hw_el0(&self) -> bool { true }
            fn switch_address_space(&mut self, root_pa: u64) { self.switches.push(root_pa); }
            fn enter_user(&mut self, tf: &mut TrapFrame) -> UserTrap {
                self.trap_idx += 1;
                if self.trap_idx == 1 {
                    tf.pc += 4;
                    tf.regs[8] = 64; // SYS_write
                    UserTrap::Svc
                } else {
                    UserTrap::DataAbort { far: 0x1234_5000, esr: 0x9200_0007 }
                }
            }
        }

        let mut k = alloc::boxed::Box::new(Kernel::new());
        let regions = [MemRegion { base: 0x4100_0000, len: 16 << 20, kind: MemKind::Usable as u32, _pad: 0 }];
        assert_eq!(k.init(&regions, 1), Ok(0));
        let sup_root = k.spaces[0].root_pa;
        let budget = k.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)).expect("budget");
        let guest_root = k.spaces[0].caps.lookup(budget).expect("slot").object_id;
        let space_cap = k.sys_space_create(0, budget, CAP_NONE).expect("space");

        let mut rstate = RestrictedState { pc: 0x0040_0000, sp: 0x0040_1F00, ..RestrictedState::default() };
        let mut hal = HwHal { switches: alloc::vec::Vec::new(), trap_idx: 0 };

        k.threads[0].tf = TrapFrame::zero();
        k.threads[0].tf.pc = 0x0050_0100;
        k.threads[0].tf.regs[0] = space_cap.0 as u64;
        k.threads[0].tf.regs[1] = &mut rstate as *mut _ as u64;
        k.threads[0].tf.regs[8] = SyscallNum::RestrictedEnter as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], RestrictedReason::Syscall as u64);
        assert_eq!(k.threads[0].tf.pc, 0x0050_0100);
        assert_eq!((k.hw_v2_syscalls, k.hw_restricted_exits), (1, 1));
        assert_eq!((rstate.pc, rstate.trap_code, rstate.trap_addr), (0x0040_0004, 64, 0));
        assert_eq!(hal.switches.as_slice(), &[guest_root, sup_root]);

        hal.switches.clear();
        k.threads[0].tf.regs[0] = space_cap.0 as u64;
        k.threads[0].tf.regs[1] = &mut rstate as *mut _ as u64;
        k.threads[0].tf.regs[8] = SyscallNum::RestrictedEnter as u64;
        assert_eq!(handle_syscall(&mut k, &mut hal, 0), None);
        assert_eq!(k.threads[0].tf.regs[0], RestrictedReason::Exception as u64);
        assert_eq!((k.hw_v2_syscalls, k.hw_restricted_exits), (2, 2));
        assert_eq!((rstate.trap_code, rstate.trap_addr), (0x9200_0007, 0x1234_5000));
        assert_eq!(k.threads[0].state, ThreadState::Running);
        assert_eq!(hal.switches.as_slice(), &[guest_root, sup_root]);
    }
}
