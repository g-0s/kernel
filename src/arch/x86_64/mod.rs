pub mod iommu;
pub mod vm;
pub mod wdt;

use crate::hal::{Hal, HwCounters, TrapFrame, UserTrap};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::mm::HHDM_BASE;
use crate::mm::{split_vaddr_4level, FramePool};
use g_0s_abi::{CapRights, SysError, ARCH_X86_64};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::{asm, global_asm};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};

const COM1_DATA: u16 = 0x03F8;
const COM1_LSR: u16 = 0x03FD;
const LAPIC_EOI: u64 = 0xFEE0_00B0;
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
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const HHDM_SPAN: u64 = 1u64 << 40; // 1 TiB direct map covering 16-64+ GiB RAM + 64-bit MMIO/GOP

/// Unfakeable hardware counters mutated ONLY inside x86_64 assembly trap/switch paths.
#[cfg_attr(target_os = "none", no_mangle)] pub static HW_EL0_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[cfg_attr(target_os = "none", no_mangle)] pub static HW_SVC_TRAPS: AtomicU64 = AtomicU64::new(0);
#[cfg_attr(target_os = "none", no_mangle)] pub static HW_CR3_SWITCHES: AtomicU64 = AtomicU64::new(0);
#[cfg_attr(target_os = "none", no_mangle)] pub static HW_DATA_ABORTS: AtomicU64 = AtomicU64::new(0);
#[cfg(all(target_arch = "x86_64", target_os = "none"))] #[no_mangle] static mut X86_ACTIVE_TF: u64 = 0;
#[cfg(all(target_arch = "x86_64", target_os = "none"))] #[no_mangle] static mut X86_KERNEL_RSP: u64 = 0;
#[cfg(all(target_arch = "x86_64", target_os = "none"))] static HHDM_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(all(target_arch = "x86_64", target_os = "none"))] static KERNEL_PDPT_HI0: AtomicU64 = AtomicU64::new(0);
#[cfg(all(target_arch = "x86_64", target_os = "none"))] static KERNEL_PDPT_HI1: AtomicU64 = AtomicU64::new(0);

/// Hardware 104-byte 64-bit TSS layout (`RSP0` at exact byte offset 4, `IOMAP` at offset 102).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[repr(C, align(16))]
struct Tss64 { words: [u32; 26] }
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const _: () = assert!(core::mem::size_of::<Tss64>() >= 104);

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
static mut TSS: Tss64 = Tss64 { words: [0; 26] };
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static mut IDT: [IdtEntry; 32] = [IdtEntry { off_lo: 0, sel: 0, ist: 0, attr: 0, off_mid: 0, off_hi: 0, zero: 0 }; 32];

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
global_asm!(
    // Enter Ring-3 with RFLAGS = 0x002 (IF=0, interrupts masked) so unmasked PIC/APIC IRQs >= 32 never triple-fault.
    ".global g_0s_x86_enter_user\ng_0s_x86_enter_user:\npush rbx\npush rbp\npush r12\npush r13\npush r14\npush r15\nmov [rip + X86_ACTIVE_TF], rdi\nmov [rip + X86_KERNEL_RSP], rsp\nlock inc qword ptr [rip + HW_EL0_ENTRIES]\npush 0x1B\npush qword ptr [rdi + 248]\npush 0x002\npush 0x23\npush qword ptr [rdi + 256]\nmov rax, [rdi + 64]\nmov rsi, [rdi + 8]\nmov rdx, [rdi + 16]\nmov r10, [rdi + 24]\nmov r8, [rdi + 32]\nmov r9, [rdi + 40]\nmov r12, [rdi + 48]\nmov r13, [rdi + 56]\nmov r14, [rdi + 72]\nmov rdi, [rdi + 0]\niretq",
    ".global g_0s_x86_syscall_entry\ng_0s_x86_syscall_entry:\nmov r15, rsp\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 0], rdi\nmov [rbx + 8], rsi\nmov [rbx + 16], rdx\nmov [rbx + 24], r10\nmov [rbx + 32], r8\nmov [rbx + 40], r9\nmov [rbx + 48], r12\nmov [rbx + 56], r13\nmov [rbx + 64], rax\nmov [rbx + 72], r14\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov [rbx + 264], r11\nlock inc qword ptr [rip + HW_SVC_TRAPS]\nmov rax, 0x15\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    // Vector 14 (#PF): hardware pushes error code before RIP.
    ".global g_0s_x86_pf_entry\ng_0s_x86_pf_entry:\npop rdx\npop rcx\nadd rsp, 16\npop r15\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov [rbx + 272], rdx\nmov rax, cr2\nmov [rbx + 280], rax\nlock inc qword ptr [rip + HW_DATA_ABORTS]\nmov rax, 0x24\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    // Vector 13 (#GP): hardware pushes error code before RIP; dedicated entry pops error code first.
    ".global g_0s_x86_gp_entry\ng_0s_x86_gp_entry:\npop rdx\npop rcx\nadd rsp, 16\npop r15\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov [rbx + 272], rdx\nmov qword ptr [rbx + 280], 0\nmov rax, 0x00\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
    // Vector 6 (#UD): no hardware error code pushed.
    ".global g_0s_x86_ud_entry\ng_0s_x86_ud_entry:\npop rcx\nadd rsp, 16\npop r15\nmov rsp, [rip + X86_KERNEL_RSP]\nmov rbx, [rip + X86_ACTIVE_TF]\nmov [rbx + 248], r15\nmov [rbx + 256], rcx\nmov qword ptr [rbx + 272], 6\nmov qword ptr [rbx + 280], 0\nmov rax, 0x00\npop r15\npop r14\npop r13\npop r12\npop rbp\npop rbx\nret",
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
pub(crate) fn phys_to_ptr(pa: u64) -> u64 {
    if HHDM_ACTIVE.load(Ordering::Acquire) && pa < HHDM_SPAN { HHDM_BASE + pa } else { pa }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub(crate) fn phys_to_ptr(pa: u64) -> u64 { pa }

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

#[cfg(all(target_arch = "x86_64", target_os = "none"))] fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: Privileged ring-0 MSR read (e.g. IA32_EFER before RMW).
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack)); }
    ((hi as u64) << 32) | (lo as u64)
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))] fn wrmsr(msr: u32, val: u64) {
    // SAFETY: Privileged ring-0 MSR write to configure SYSCALL/SYSRET and EFER.NXE.
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32, options(nomem, nostack)); }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn calibrate_tsc_hz() -> u64 {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_leaf >= 0x15 {
        let c = core::arch::x86_64::__cpuid(0x15);
        if c.eax != 0 && c.ebx != 0 && c.ecx != 0 { return (c.ecx as u64).saturating_mul(c.ebx as u64) / (c.eax as u64); }
    }
    if max_leaf >= 0x16 {
        let base_mhz = (core::arch::x86_64::__cpuid(0x16).eax & 0xFFFF) as u64;
        if base_mhz != 0 { return base_mhz * 1_000_000; }
    }
    2_000_000_000
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))] fn table_mut(pa: u64) -> &'static mut [u64; 512] {
    let ptr = phys_to_ptr(pa) as *mut [u64; 512];
    // SAFETY: `pa` is a 4 KiB page-table frame owned by the kernel in HHDM/identity-mapped RAM.
    unsafe { &mut *ptr }
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))] fn zero_page(pa: u64) {
    let ptr = phys_to_ptr(pa) as *mut u8;
    // SAFETY: `pa` is a freshly allocated 4 KiB frame in kernel RAM.
    unsafe { core::ptr::write_bytes(ptr, 0, 4096); }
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
fn init_hhdm_pdpts(pdpt_hi0: u64, pdpt_hi1: u64) {
    zero_page(pdpt_hi0); zero_page(pdpt_hi1);
    let sup = PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
    for g in 0usize..512 {
        table_mut(pdpt_hi0)[g] = ((g as u64) << 30) | sup;
        table_mut(pdpt_hi1)[g] = (((g as u64) + 512) << 30) | sup;
    }
    KERNEL_PDPT_HI0.store(pdpt_hi0, Ordering::Release); KERNEL_PDPT_HI1.store(pdpt_hi1, Ordering::Release);
}

/// Populates 1 TiB supervisor-only HHDM (`PML4[256..258]`) and identity mappings.
/// Kernel PML4 (`user_space == false`) maps full 0..1 TiB including 4..96 MiB so UEFI boot structures
/// (`g-0s.img`, `FramePool`, ACPI, GOP, boot stack) stay mapped across `mov cr3`.
/// User PML4 (`user_space == true`) leaves `0x0040_0000..0x0600_0000` (`pd0[2..48]`) clear for user VAs.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn populate_kernel_mappings(pml4: u64, frames: &mut FramePool, user_space: bool) -> Result<(), SysError> {
    zero_page(pml4);
    let (pdpt_lo, pd0) = (frames.alloc_frame()?, frames.alloc_frame()?);
    zero_page(pdpt_lo); zero_page(pd0);
    let sup = PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
    let lo_flags = PTE_PRESENT | PTE_WRITABLE | if user_space { PTE_USER } else { 0 };
    table_mut(pml4)[0] = pdpt_lo | lo_flags;
    table_mut(pdpt_lo)[0] = pd0 | lo_flags;
    for i in 0usize..512 { if !user_space || !(2..48).contains(&i) { table_mut(pd0)[i] = ((i as u64) << 21) | sup; } }
    for g in 1usize..512 { table_mut(pdpt_lo)[g] = ((g as u64) << 30) | sup; }
    let (hi0, hi1) = (KERNEL_PDPT_HI0.load(Ordering::Acquire), KERNEL_PDPT_HI1.load(Ordering::Acquire));
    if hi1 != 0 { table_mut(pml4)[1] = hi1 | PTE_PRESENT | PTE_WRITABLE; table_mut(pml4)[257] = hi1 | PTE_PRESENT | PTE_WRITABLE; }
    // Higher-half HHDM at 0xFFFF_8000_0000_0000 (PML4[256..258]), supervisor-only! Any Ring-3 load -> #PF!
    if hi0 != 0 { table_mut(pml4)[256] = hi0 | PTE_PRESENT | PTE_WRITABLE; }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn try_acpi_fadt_reset(rsdp_phys: u64) {
    let Some(fadt) = wdt::find_acpi_table(rsdp_phys, *b"FACP") else { return };
    if wdt::read_phys_unaligned::<u32>(fadt + 4) < 129 { return; }
    if (wdt::read_phys_unaligned::<u32>(fadt + 112) & (1 << 10)) == 0 { return; }
    let space = wdt::read_phys_unaligned::<u8>(fadt + 116);
    let (addr, val) = (wdt::read_phys_unaligned::<u64>(fadt + 120), wdt::read_phys_unaligned::<u8>(fadt + 128));
    if addr == 0 { return; }
    if space == 1 && addr <= 0xFFFF { outb(addr as u16, val); } else if space == 0 { wdt::mmio_write(addr, 1, val as u32); } else { return; }
    for _ in 0..65536u32 { core::hint::spin_loop(); }
}

pub struct X86_64Hal { tsc_hz: u64, rsdp_phys: u64, pub wdt_backend: wdt::WdtBackend }

impl X86_64Hal {
    pub fn new(tsc_hz: u64, rsdp_phys: u64) -> Self {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))] let hz = if tsc_hz != 0 { tsc_hz } else { calibrate_tsc_hz() };
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] let hz = if tsc_hz != 0 { tsc_hz } else { 2_000_000_000 };
        Self { tsc_hz: hz, rsdp_phys, wdt_backend: wdt::WdtBackend::None }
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
        { let (lo, hi): (u32, u32);
          // SAFETY: Reading timestamp counter `rdtsc` is always valid in ring-0.
          unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)); }
          ((hi as u64) << 32) | (lo as u64) }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] { 100 }
    }

    fn clock_now_ns(&self) -> u64 { ((self.read_cycles() as u128 * 1_000_000_000u128) / (self.tsc_hz.max(1) as u128)) as u64 }
    fn arm_watchdog(&mut self, timeout_s: u16) -> bool { self.wdt_backend = wdt::arm_hardware_wdt(self.rsdp_phys, timeout_s); self.wdt_backend != wdt::WdtBackend::None }
    fn kick_watchdog(&mut self) {}

    fn init_hw_mmu(&mut self, frames: &mut FramePool) -> Result<u64, SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            extern "C" { fn g_0s_x86_syscall_entry(); fn g_0s_x86_pf_entry(); fn g_0s_x86_gp_entry(); fn g_0s_x86_ud_entry(); }
            let (pml4, pdpt_hi0, pdpt_hi1) = (frames.alloc_frame()?, frames.alloc_frame()?, frames.alloc_frame()?);
            init_hhdm_pdpts(pdpt_hi0, pdpt_hi1);
            populate_kernel_mappings(pml4, frames, false)?;
            let kstack_pa = frames.alloc_frame()?;
            // SAFETY: Programming ring-0 GDT/segments, TSS, IDT, SSE (CR0/CR4), EFER, SYSCALL MSRs, and CR3 during single-core init.
            unsafe {
                let (tss_ptr, gdt, idt) = (core::ptr::addr_of_mut!(TSS), core::ptr::addr_of_mut!(GDT), core::ptr::addr_of_mut!(IDT));
                let rsp0 = HHDM_BASE + kstack_pa + 4096;
                ((*tss_ptr).words[1], (*tss_ptr).words[2], (*tss_ptr).words[25]) = (rsp0 as u32, (rsp0 >> 32) as u32, 104u32 << 16);
                let (base, lim) = (tss_ptr as u64, 103u64);
                (*gdt)[5] = (lim & 0xFFFF) | ((base & 0xFF_FFFF) << 16) | (0x89u64 << 40) | (((base >> 24) & 0xFF) << 56);
                (*gdt)[6] = base >> 32;
                let gdtr = DescPtr { limit: (7 * 8 - 1) as u16, base: gdt as u64 };
                let set_gate = |v: usize, a: u64| { (*idt)[v] = IdtEntry { off_lo: a as u16, sel: 0x08, ist: 0, attr: 0x8E, off_mid: (a >> 16) as u16, off_hi: (a >> 32) as u32, zero: 0 }; };
                set_gate(6, g_0s_x86_ud_entry as *const () as u64); set_gate(13, g_0s_x86_gp_entry as *const () as u64); set_gate(14, g_0s_x86_pf_entry as *const () as u64);
                let idtr = DescPtr { limit: (32 * 16 - 1) as u16, base: idt as u64 };
                asm!(
                    "cli", "lgdt [{g}]", "push 0x08", "lea rax, [rip + 2f]", "push rax", "retfq", "2:",
                    "mov ax, 0x10", "mov ds, ax", "mov es, ax", "mov ss, ax", "xor eax, eax", "mov fs, ax", "mov gs, ax",
                    "lidt [{i}]", "ltr {t:x}", "mov rax, cr0", "and rax, -13", "or rax, 0x2", "mov cr0, rax",
                    "mov rax, cr4", "or rax, 0x600", "mov cr4, rax",
                    g = in(reg) &gdtr, i = in(reg) &idtr, t = in(reg) 0x28u16, out("rax") _,
                );
                wrmsr(0xC000_0080, rdmsr(0xC000_0080) | (1 << 0) | (1 << 11));
                wrmsr(0xC000_0081, (0x0013u64 << 48) | (0x0008u64 << 32));
                wrmsr(0xC000_0082, g_0s_x86_syscall_entry as *const () as u64); wrmsr(0xC000_0084, 0x700);
                asm!("mov cr3, {}", in(reg) pml4, options(nostack)); HHDM_ACTIVE.store(true, Ordering::Release);
            }
            Ok(pml4)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        { let _ = frames; Ok(0) }
    }

    fn init_user_space_root(&mut self, root_pa: u64, frames: &mut FramePool) -> Result<(), SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))] { populate_kernel_mappings(root_pa, frames, true) }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] { let _ = (root_pa, frames); Ok(()) }
    }
    fn map_page(&mut self, _r: u64, _va: u64, pa: u64, rights: CapRights) -> Result<(), SysError> { let _ = encode_pte(pa, rights)?; Ok(()) }
    fn map_page_with_pool(&mut self, root_pa: u64, va: u64, pa: u64, rights: CapRights, frames: &mut FramePool) -> Result<(), SysError> {
        let pte = encode_pte(pa, rights)?;
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { let idx = split_vaddr_4level(va);
          let l2 = walk_alloc(root_pa, idx.l3, frames)?; let l1 = walk_alloc(l2, idx.l2, frames)?; let l0 = walk_alloc(l1, idx.l1, frames)?;
          table_mut(l0)[idx.l0] = pte; self.flush_tlb(va); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] let _ = (root_pa, va, frames, pte, split_vaddr_4level(va));
        Ok(())
    }
    fn unmap_page(&mut self, root_pa: u64, va: u64) -> Result<(), SysError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { let idx = split_vaddr_4level(va);
          let e3 = table_mut(root_pa)[idx.l3]; if (e3 & PTE_PRESENT) == 0 { return Ok(()); }
          let e2 = table_mut(e3 & PHYS_MASK)[idx.l2]; if (e2 & PTE_PRESENT) == 0 || (e2 & PTE_HUGE) != 0 { return Ok(()); }
          let e1 = table_mut(e2 & PHYS_MASK)[idx.l1]; if (e1 & PTE_PRESENT) == 0 || (e1 & PTE_HUGE) != 0 { return Ok(()); }
          table_mut(e1 & PHYS_MASK)[idx.l0] = 0; self.flush_tlb(va); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] let _ = (root_pa, va);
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

    fn read_user_tls(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))] { rdmsr(0xC000_0100) }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] { 0 }
    }

    fn write_user_tls(&mut self, tls: u64) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))] { wrmsr(0xC000_0100, tls); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))] { let _ = tls; }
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
        unsafe { core::ptr::write_volatile(phys_to_ptr(LAPIC_EOI) as *mut u32, 0); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = LAPIC_EOI;
    }

    fn probe_kernel_read_trap(&mut self) -> bool { HW_DATA_ABORTS.load(Ordering::Relaxed) >= 1 }

    fn shutdown(&mut self, reboot: bool) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        { if reboot { try_acpi_fadt_reset(self.rsdp_phys); outb(PCI_RESET_PORT, 0x02); outb(PCI_RESET_PORT, 0x06); }
          else { outb(QEMU_EXIT_PORT, 0x10); outb(PCI_RESET_PORT, 0x06); } }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (reboot, QEMU_EXIT_PORT, PCI_RESET_PORT);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn vm_hypervisor_available() -> bool {
    let cr4: u64;
    // SAFETY: Reading CR4 in ring-0 checks whether VMXE is enabled without side effects.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)); }
    (cr4 & (1 << 13)) != 0 || (rdmsr(0xC000_0080) & (1 << 12)) != 0
}
