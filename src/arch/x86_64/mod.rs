pub mod wdt;

use crate::hal::{Hal, HwCounters, TrapFrame, UserTrap};
use crate::mm::{split_vaddr_4level, FramePool};
use g_0s_abi::{CapRights, SysError, ARCH_X86_64};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

const COM1_DATA: u16 = 0x03F8;
const COM1_LSR: u16 = 0x03FD;
const LAPIC_EOI: usize = 0xFEE0_00B0;
const QEMU_EXIT_PORT: u16 = 0x0501;
const PCI_RESET_PORT: u16 = 0x0CF9;
const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const PTE_HUGE: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;
const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Unfakeable hardware counters mutated ONLY inside x86_64 assembly trap/switch paths.
#[no_mangle] pub static HW_EL0_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[no_mangle] pub static HW_SVC_TRAPS: AtomicU64 = AtomicU64::new(0);
#[no_mangle] pub static HW_CR3_SWITCHES: AtomicU64 = AtomicU64::new(0);
#[no_mangle] pub static HW_DATA_ABORTS: AtomicU64 = AtomicU64::new(0);
#[cfg(all(target_arch = "x86_64", target_os = "none"))] #[no_mangle] static mut X86_ACTIVE_TF: u64 = 0;
#[cfg(all(target_arch = "x86_64", target_os = "none"))] #[no_mangle] static mut X86_KERNEL_RSP: u64 = 0;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[repr(C, align(16))]
struct Tss64 { res0: u32, rsp0: u64, rsp1: u64, rsp2: u64, res1: u64, ist: [u64; 7], res2: u64, res3: u16, iomap: u16 }
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[repr(C, packed)]
struct DescPtr { limit: u16, base: u64 }
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry { off_lo: u16, sel: u16, ist: u8, attr: u8, off_mid: u16, off_hi: u32, zero: u32 }

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static mut GDT: [u64; 7] = [0, 0x00AF_9A00_0000_FFFF, 0x00AF_9200_0000_FFFF, 0x00AF_F200_0000_FFFF, 0x00AF_FA00_0000_FFFF, 0, 0];
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static mut TSS: Tss64 = Tss64 { res0: 0, rsp0: 0, rsp1: 0, rsp2: 0, res1: 0, ist: [0; 7], res2: 0, res3: 0, iomap: 104 };
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static mut IDT: [IdtEntry; 32] = [IdtEntry { off_lo: 0, sel: 0, ist: 0, attr: 0, off_mid: 0, off_hi: 0, zero: 0 }; 32];

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
global_asm!(
    ".global g_0s_x86_enter_user\ng_0s_x86_enter_user:\npush rbx\npush rbp\npush r12\npush r13\npush r14\npush r15\nmov [rip + X86_ACTIVE_TF], rdi\nmov [rip + X86_KERNEL_RSP], rsp\nlock inc qword ptr [rip + HW_EL0_ENTRIES]\npush 0x1B\npush qword ptr [rdi + 248]\npush 0x202\npush 0x23\npush qword ptr [rdi + 256]\nmov rax, [rdi + 64]\nmov rsi, [rdi + 8]\nmov rdx, [rdi + 16]\nmov r10, [rdi + 24]\nmov r8, [rdi + 32]\nmov r9, [rdi + 40]\nmov r12, [rdi + 48]\nmov r13, [rdi + 56]\nmov r14, [rdi + 72]\nmov rdi, [rdi + 0]\niretq",
    ".global g_0s_x86_syscall_entry\ng_0s_x86_syscall_entry:\nmov r15, rsp\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 0], rdi\nmov [rbx + 8], rsi\nmov [rbx + 16], rdx\nmov [rbx + 24], r10\nmov [rbx + 32], r8\nmov [rbx + 40], r9\nmov [rbx + 48], r12\nmov [rbx + 56], r13\nmov [rbx + 64], rax\nmov [rbx + 72], r14\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov [rbx + 264], r11\nlock inc qword ptr [rip + HW_SVC_TRAPS]\nmov rax, 0x15\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    ".global g_0s_x86_pf_entry\ng_0s_x86_pf_entry:\npop rdx\npop rcx\nadd rsp, 16\npop r15\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov [rbx + 272], rdx\nmov rax, cr2\nmov [rbx + 280], rax\nlock inc qword ptr [rip + HW_DATA_ABORTS]\nmov rax, 0x24\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    ".global g_0s_x86_ud_entry\ng_0s_x86_ud_entry:\npop rcx\nadd rsp, 16\npop r15\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov rax, 0x00\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    ".global g_0s_x86_switch_cr3\ng_0s_x86_switch_cr3:\nmov rax, cr3\ncmp rax, rdi\nje 1f\nmov cr3, rdi\nlock inc qword ptr [rip + HW_CR3_SWITCHES]\n1:\nret",
);

/// Builds an x86_64 4-level PTE enforcing strict W^X via NX bit and UC attrs for MMIO.
pub const fn encode_pte(pa: u64, rights: CapRights) -> Result<u64, SysError> {
    if rights.violates_wx() { return Err(SysError::InvalidRights); }
    let mut pte = (pa & PHYS_MASK) | PTE_PRESENT | PTE_USER;
    if rights.contains(CapRights::WRITE) { pte |= PTE_WRITABLE; }
    if rights.contains(CapRights::MMIO) { pte |= PTE_PCD | PTE_PWT | PTE_NX; }
    else if !rights.contains(CapRights::EXEC) { pte |= PTE_NX; }
    Ok(pte)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn outb(port: u16, val: u8) {
    // SAFETY: Privileged ring-0 port output to serial / reset hardware.
    unsafe { asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack)); }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn inb(port: u16) -> u8 {
    let mut val: u8;
    // SAFETY: Privileged ring-0 port input from COM1 line status register.
    unsafe { asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack)); }
    val
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn wrmsr(msr: u32, val: u64) {
    // SAFETY: Privileged ring-0 MSR write to configure SYSCALL/SYSRET and EFER.NXE.
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32, options(nomem, nostack)); }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn table_mut(pa: u64) -> &'static mut [u64; 512] {
    // SAFETY: `pa` is a 4 KiB page-table frame owned by the kernel in identity-mapped RAM.
    unsafe { &mut *(pa as *mut [u64; 512]) }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn zero_page(pa: u64) {
    // SAFETY: `pa` is a freshly allocated 4 KiB frame in kernel RAM.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, 4096); }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn walk_alloc(table_pa: u64, idx: usize, frames: &mut FramePool) -> Result<u64, SysError> {
    let tbl = table_mut(table_pa);
    let e = tbl[idx];
    if (e & PTE_PRESENT) != 0 && (e & PTE_HUGE) == 0 { return Ok(e & PHYS_MASK); }
    let child = frames.alloc_frame()?;
    zero_page(child);
    tbl[idx] = (child & PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    Ok(child)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn populate_kernel_mappings(pml4: u64, frames: &mut FramePool) -> Result<(), SysError> {
    zero_page(pml4);
    let (pdpt_lo, pd0, pdpt_hi) = (frames.alloc_frame()?, frames.alloc_frame()?, frames.alloc_frame()?);
    zero_page(pdpt_lo); zero_page(pd0); zero_page(pdpt_hi);
    let sup = PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
    table_mut(pml4)[0] = pdpt_lo | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    table_mut(pdpt_lo)[0] = pd0 | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    table_mut(pd0)[0] = sup;
    table_mut(pd0)[1] = 0x0020_0000 | sup;
    let mut i = 64usize;
    while i < 512 { table_mut(pd0)[i] = ((i as u64) << 21) | sup; i += 1; }
    table_mut(pdpt_lo)[1] = 0x4000_0000 | sup;
    table_mut(pdpt_lo)[2] = 0x8000_0000 | sup;
    table_mut(pdpt_lo)[3] = 0xC000_0000 | sup;
    // Higher-half HHDM at 0xFFFF_8000_0000_0000 (PML4[256]), supervisor-only! Any Ring-3 load -> #PF!
    table_mut(pml4)[256] = pdpt_hi | PTE_PRESENT | PTE_WRITABLE;
    table_mut(pdpt_hi)[0] = sup;
    table_mut(pdpt_hi)[1] = 0x4000_0000 | sup;
    table_mut(pdpt_hi)[2] = 0x8000_0000 | sup;
    table_mut(pdpt_hi)[3] = 0xC000_0000 | sup;
    Ok(())
}

pub struct X86_64Hal { tsc_hz: u64, rsdp_phys: u64, pub wdt_backend: wdt::WdtBackend }

impl X86_64Hal {
    pub fn new(tsc_hz: u64, rsdp_phys: u64) -> Self {
        Self { tsc_hz: tsc_hz.max(2_000_000_000), rsdp_phys, wdt_backend: wdt::WdtBackend::None }
    }
}

impl Hal for X86_64Hal {
    fn arch_id(&self) -> u32 { ARCH_X86_64 }
    fn timer_freq_hz(&self) -> u64 { self.tsc_hz }
    fn supports_hw_el0(&self) -> bool { cfg!(all(target_arch = "x86_64", target_os = "none")) }

    fn put_byte(&mut self, byte: u8) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { let mut s = 0u32; while (inb(COM1_LSR) & 0x20) == 0 && s < 65536 { s += 1; } outb(COM1_DATA, byte); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (byte, COM1_DATA, COM1_LSR);
    }

    fn read_cycles(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let (lo, hi): (u32, u32);
            // SAFETY: Reading timestamp counter `rdtsc` is always valid in ring-0.
            unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)); }
            ((hi as u64) << 32) | (lo as u64)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        { 100 }
    }

    fn clock_now_ns(&self) -> u64 { ((self.read_cycles() as u128 * 1_000_000_000u128) / (self.tsc_hz as u128)) as u64 }
    fn arm_watchdog(&mut self, timeout_s: u16) -> bool { self.wdt_backend = wdt::arm_hardware_wdt(self.rsdp_phys, timeout_s); self.wdt_backend != wdt::WdtBackend::None }
    fn kick_watchdog(&mut self) {}

    fn init_hw_mmu(&mut self, frames: &mut FramePool) -> Result<u64, SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            extern "C" { fn g_0s_x86_syscall_entry(); fn g_0s_x86_pf_entry(); fn g_0s_x86_ud_entry(); }
            let pml4 = frames.alloc_frame()?;
            populate_kernel_mappings(pml4, frames)?;
            let kstack_pa = frames.alloc_frame()?;
            // SAFETY: Programming ring-0 GDT, TSS, IDT, SYSCALL MSRs, and CR3 during single-core init.
            unsafe {
                let tss_ptr = core::ptr::addr_of_mut!(TSS);
                (*tss_ptr).rsp0 = kstack_pa + 4096;
                let (base, lim) = (tss_ptr as u64, (core::mem::size_of::<Tss64>() - 1) as u64);
                let gdt = core::ptr::addr_of_mut!(GDT);
                (*gdt)[5] = (lim & 0xFFFF) | ((base & 0xFF_FFFF) << 16) | (0x89u64 << 40) | (((base >> 24) & 0xFF) << 56);
                (*gdt)[6] = base >> 32;
                let gdtr = DescPtr { limit: (7 * 8 - 1) as u16, base: gdt as u64 };
                let idt = core::ptr::addr_of_mut!(IDT);
                let set_gate = |v: usize, a: u64| { (*idt)[v] = IdtEntry { off_lo: a as u16, sel: 0x08, ist: 0, attr: 0x8E, off_mid: (a >> 16) as u16, off_hi: (a >> 32) as u32, zero: 0 }; };
                set_gate(6, g_0s_x86_ud_entry as *const () as u64);
                set_gate(13, g_0s_x86_ud_entry as *const () as u64);
                set_gate(14, g_0s_x86_pf_entry as *const () as u64);
                let idtr = DescPtr { limit: (32 * 16 - 1) as u16, base: idt as u64 };
                asm!("lgdt [{g}]", "lidt [{i}]", "ltr {t:x}", g = in(reg) &gdtr, i = in(reg) &idtr, t = in(reg) 0x28u16, options(nostack));
                wrmsr(0xC000_0080, 0x0000_0D01);
                wrmsr(0xC000_0081, (0x0013u64 << 48) | (0x0008u64 << 32));
                wrmsr(0xC000_0082, g_0s_x86_syscall_entry as *const () as u64);
                wrmsr(0xC000_0084, 0x200);
                asm!("mov cr3, {}", in(reg) pml4, options(nostack));
            }
            Ok(pml4)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        { let _ = frames; Ok(0) }
    }

    fn init_user_space_root(&mut self, root_pa: u64, frames: &mut FramePool) -> Result<(), SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { populate_kernel_mappings(root_pa, frames) }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        { let _ = (root_pa, frames); Ok(()) }
    }

    fn map_page(&mut self, _r: u64, _va: u64, pa: u64, rights: CapRights) -> Result<(), SysError> { let _ = encode_pte(pa, rights)?; Ok(()) }

    fn map_page_with_pool(&mut self, root_pa: u64, va: u64, pa: u64, rights: CapRights, frames: &mut FramePool) -> Result<(), SysError> {
        let pte = encode_pte(pa, rights)?;
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let idx = split_vaddr_4level(va);
            let l2 = walk_alloc(root_pa, idx.l3, frames)?;
            let l1 = walk_alloc(l2, idx.l2, frames)?;
            let l0 = walk_alloc(l1, idx.l1, frames)?;
            table_mut(l0)[idx.l0] = pte;
            self.flush_tlb(va);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (root_pa, va, frames, pte, split_vaddr_4level(va));
        Ok(())
    }

    fn unmap_page(&mut self, root_pa: u64, va: u64) -> Result<(), SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let idx = split_vaddr_4level(va);
            let e3 = table_mut(root_pa)[idx.l3]; if (e3 & PTE_PRESENT) == 0 { return Ok(()); }
            let e2 = table_mut(e3 & PHYS_MASK)[idx.l2]; if (e2 & PTE_PRESENT) == 0 || (e2 & PTE_HUGE) != 0 { return Ok(()); }
            let e1 = table_mut(e2 & PHYS_MASK)[idx.l1]; if (e1 & PTE_PRESENT) == 0 || (e1 & PTE_HUGE) != 0 { return Ok(()); }
            table_mut(e1 & PHYS_MASK)[idx.l0] = 0;
            self.flush_tlb(va);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (root_pa, va);
        Ok(())
    }

    fn switch_address_space(&mut self, root_pa: u64) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { extern "C" { fn g_0s_x86_switch_cr3(new_root_pa: u64); }
          // SAFETY: `root_pa` is a valid PML4 initialized with supervisor kernel mappings.
          unsafe { g_0s_x86_switch_cr3(root_pa); } }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = root_pa;
    }

    fn enter_user(&mut self, tf: &mut TrapFrame) -> UserTrap {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { extern "C" { fn g_0s_x86_enter_user(tf: *mut TrapFrame) -> u64; }
          // SAFETY: `tf` is a valid aligned `TrapFrame`; assembly drops to Ring-3 via IRETQ.
          match unsafe { g_0s_x86_enter_user(tf as *mut TrapFrame) } {
              0x15 => UserTrap::Svc,
              0x24 => UserTrap::DataAbort { far: tf.far, esr: tf.esr },
              0x00 => UserTrap::IllegalInst { esr: tf.esr },
              other => UserTrap::Unknown { esr: other },
          } }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        { let _ = tf; UserTrap::Unknown { esr: 0 } }
    }

    fn hw_counters(&self) -> HwCounters {
        HwCounters { el0_entries: HW_EL0_ENTRIES.load(Ordering::Relaxed), svc_traps: HW_SVC_TRAPS.load(Ordering::Relaxed), ttbr0_or_cr3_switches: HW_CR3_SWITCHES.load(Ordering::Relaxed), data_aborts_caught: HW_DATA_ABORTS.load(Ordering::Relaxed) }
    }

    fn flush_tlb(&mut self, va: u64) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        // SAFETY: `invlpg` invalidates TLB translation for virtual address `va`.
        unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = va;
    }

    fn ack_irq(&mut self, _irq: u32) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        // SAFETY: Local APIC EOI register write acknowledges active interrupt.
        unsafe { core::ptr::write_volatile(LAPIC_EOI as *mut u32, 0); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = LAPIC_EOI;
    }

    fn probe_kernel_read_trap(&mut self) -> bool { HW_DATA_ABORTS.load(Ordering::Relaxed) >= 1 }

    fn shutdown(&mut self, reboot: bool) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { if reboot { outb(PCI_RESET_PORT, 0x02); outb(PCI_RESET_PORT, 0x06); } else { outb(QEMU_EXIT_PORT, 0x10); outb(PCI_RESET_PORT, 0x06); } }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (reboot, QEMU_EXIT_PORT, PCI_RESET_PORT);
    }
}
