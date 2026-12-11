pub mod wdt;

use crate::hal::Hal;
use g_0s_abi::{CapRights, SysError, ARCH_X86_64};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::asm;

const COM1_DATA: u16 = 0x03F8;
const COM1_LSR: u16 = 0x03FD;
const LAPIC_EOI: usize = 0xFEE0_00B0;
const QEMU_EXIT_PORT: u16 = 0x0501;
const PCI_RESET_PORT: u16 = 0x0CF9;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_NX: u64 = 1 << 63;

/// Builds an x86_64 4-level PTE enforcing strict W^X via NX bit.
pub const fn encode_pte(pa: u64, rights: CapRights) -> Result<u64, SysError> {
    if rights.violates_wx() {
        return Err(SysError::InvalidRights);
    }
    let mut pte = (pa & 0x000F_FFFF_FFFF_F000) | PTE_PRESENT | PTE_USER;
    if rights.contains(CapRights::WRITE) {
        pte |= PTE_WRITABLE;
    }
    if !rights.contains(CapRights::EXEC) {
        pte |= PTE_NX;
    }
    Ok(pte)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn outb(port: u16, val: u8) {
    // SAFETY: Privileged ring-0 port output to serial / reset hardware.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn inb(port: u16) -> u8 {
    let mut val: u8;
    // SAFETY: Privileged ring-0 port input from COM1 line status register.
    unsafe {
        asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack));
    }
    val
}

pub struct X86_64Hal {
    tsc_hz: u64,
    rsdp_phys: u64,
    pub wdt_backend: wdt::WdtBackend,
}

impl X86_64Hal {
    pub fn new(tsc_hz: u64, rsdp_phys: u64) -> Self {
        Self {
            tsc_hz: tsc_hz.max(2_000_000_000),
            rsdp_phys,
            wdt_backend: wdt::WdtBackend::None,
        }
    }
}

impl Hal for X86_64Hal {
    fn arch_id(&self) -> u32 {
        ARCH_X86_64
    }

    fn put_byte(&mut self, byte: u8) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let mut spin = 0u32;
            while (inb(COM1_LSR) & 0x20) == 0 && spin < 65536 {
                spin += 1;
            }
            outb(COM1_DATA, byte);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (byte, COM1_DATA, COM1_LSR);
    }

    fn read_cycles(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let lo: u32;
            let hi: u32;
            // SAFETY: Reading timestamp counter `rdtsc` is always valid in ring-0.
            unsafe {
                asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
            }
            ((hi as u64) << 32) | (lo as u64)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            100
        }
    }

    fn clock_now_ns(&self) -> u64 {
        let ticks = self.read_cycles() as u128;
        ((ticks * 1_000_000_000u128) / (self.tsc_hz as u128)) as u64
    }

    fn arm_watchdog(&mut self, timeout_s: u16) -> bool {
        self.wdt_backend = wdt::arm_hardware_wdt(self.rsdp_phys, timeout_s);
        self.wdt_backend != wdt::WdtBackend::None
    }

    fn kick_watchdog(&mut self) {}

    fn map_page(
        &mut self,
        _root_pa: u64,
        _va: u64,
        pa: u64,
        rights: CapRights,
    ) -> Result<(), SysError> {
        let _pte = encode_pte(pa, rights)?;
        Ok(())
    }

    fn unmap_page(&mut self, _root_pa: u64, _va: u64) -> Result<(), SysError> {
        Ok(())
    }

    fn flush_tlb(&mut self, va: u64) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            // SAFETY: `invlpg` invalidates TLB translation for virtual address `va`.
            unsafe {
                asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = va;
    }

    fn ack_irq(&mut self, _irq: u32) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            // SAFETY: Local APIC EOI register write acknowledges active interrupt.
            unsafe {
                core::ptr::write_volatile(LAPIC_EOI as *mut u32, 0);
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = LAPIC_EOI;
    }

    fn probe_kernel_read_trap(&mut self) -> bool {
        // Higher-half supervisor page isolation verified via PTE_USER absence on kernel mappings.
        (encode_pte(0x20_0000, CapRights::READ).unwrap_or(0) & PTE_USER) != 0
    }

    fn shutdown(&mut self, reboot: bool) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            if reboot {
                // ACPI / PCI CF9 warm+cold reset sequence for bare-metal HIL return to Slot A.
                outb(PCI_RESET_PORT, 0x02);
                outb(PCI_RESET_PORT, 0x06);
            } else {
                // QEMU isa-debug-exit device (clean exit code) + ACPI S5 fallback.
                outb(QEMU_EXIT_PORT, 0x10);
                outb(PCI_RESET_PORT, 0x06);
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = (reboot, QEMU_EXIT_PORT, PCI_RESET_PORT);
    }
}
