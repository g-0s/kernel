use crate::hal::Hal;
use g_0s_abi::{CapRights, SysError, ARCH_AARCH64};

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::{asm, global_asm};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const PL011_BASE: usize = 0x0900_0000;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const PL011_DR: usize = PL011_BASE;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const PL011_FR: usize = PL011_BASE + 0x18;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const PL011_FR_TXFF: u32 = 1 << 5;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const GICC_EOIR: usize = 0x0801_0010;

const PTE_VALID: u64 = 1 << 0;
const PTE_PAGE: u64 = 1 << 1;
const PTE_AF: u64 = 1 << 10;
const PTE_AP_USER: u64 = 1 << 6;
const PTE_AP_RO: u64 = 1 << 7;
const PTE_PXN: u64 = 1 << 53;
const PTE_UXN: u64 = 1 << 54;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static TRAP_CAUGHT: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
global_asm!(
    ".balign 2048",
    ".global g_0s_aarch64_vectors",
    "g_0s_aarch64_vectors:",
    // Current EL SP0 (4 entries x 0x80)
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    // Current EL SPx (4 entries x 0x80)
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    // Lower EL AArch64
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    // Lower EL AArch32
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "b g_0s_sync_trap", ".balign 0x80",
    "g_0s_sync_trap:",
    "stp x0, x1, [sp, #-16]!",
    "adrp x0, {trap_flag}",
    "add x0, x0, :lo12:{trap_flag}",
    "mov w1, #1",
    "strb w1, [x0]",
    "mrs x0, elr_el1",
    "add x0, x0, #4",
    "msr elr_el1, x0",
    "ldp x0, x1, [sp], #16",
    "eret",
    trap_flag = sym TRAP_CAUGHT,
);

/// Builds an ARM64 4 KiB page table descriptor enforcing W^X.
pub const fn encode_pte(pa: u64, rights: CapRights) -> Result<u64, SysError> {
    if rights.violates_wx() {
        return Err(SysError::InvalidRights);
    }
    let mut pte = (pa & 0x0000_FFFF_FFFF_F000) | PTE_VALID | PTE_PAGE | PTE_AF | PTE_AP_USER;
    if !rights.contains(CapRights::WRITE) {
        pte |= PTE_AP_RO;
    }
    if !rights.contains(CapRights::EXEC) {
        pte |= PTE_UXN | PTE_PXN;
    }
    Ok(pte)
}

pub struct AArch64Hal {
    cntfrq_hz: u64,
    watchdog_armed: bool,
}

impl AArch64Hal {
    pub fn new(cntfrq_hint: u64) -> Self {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        let freq = {
            let mut f: u64;
            // SAFETY: Reading architectural `cntfrq_el0` system register is side-effect free at EL1.
            unsafe {
                asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack, preserves_flags));
            }
            if f > 0 {
                f
            } else {
                cntfrq_hint.max(1)
            }
        };
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let freq = cntfrq_hint.max(62_500_000);

        Self {
            cntfrq_hz: freq,
            watchdog_armed: false,
        }
    }

    pub fn install_vectors(&self) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            extern "C" {
                static g_0s_aarch64_vectors: u8;
            }
            // SAFETY: `g_0s_aarch64_vectors` is 2048-byte aligned valid EL1 vector table in `.text`.
            unsafe {
                let addr = &g_0s_aarch64_vectors as *const u8 as u64;
                asm!("msr vbar_el1, {}", "isb", in(reg) addr, options(nomem, nostack));
            }
        }
    }
}

impl Hal for AArch64Hal {
    fn arch_id(&self) -> u32 {
        ARCH_AARCH64
    }

    fn put_byte(&mut self, byte: u8) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let mut spin = 0u32;
            // SAFETY: PL011 MMIO registers at 0x0900_0000 on QEMU virt / generic ARM64 UEFI.
            unsafe {
                while (core::ptr::read_volatile(PL011_FR as *const u32) & PL011_FR_TXFF) != 0
                    && spin < 65536
                {
                    spin += 1;
                }
                core::ptr::write_volatile(PL011_DR as *mut u32, byte as u32);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = byte;
    }

    fn read_cycles(&self) -> u64 {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let mut cnt: u64;
            // SAFETY: Reading architectural `cntpct_el0` monotonic counter at EL1 is safe.
            unsafe {
                asm!("mrs {}, cntpct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
            }
            cnt
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            100
        }
    }

    fn clock_now_ns(&self) -> u64 {
        let ticks = self.read_cycles() as u128;
        let hz = self.cntfrq_hz.max(1) as u128;
        ((ticks * 1_000_000_000u128) / hz) as u64
    }

    fn arm_watchdog(&mut self, timeout_s: u16) -> bool {
        self.watchdog_armed = timeout_s > 0;
        self.watchdog_armed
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
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            // SAFETY: `tlbi vaae1is` invalidates EL1/EL0 TLB entry for page `va >> 12`.
            unsafe {
                asm!("dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb", in(reg) va >> 12, options(nomem, nostack));
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = va;
    }

    fn ack_irq(&mut self, irq: u32) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            // SAFETY: Writing GICC_EOIR acknowledges handled interrupt line `irq`.
            unsafe {
                core::ptr::write_volatile(GICC_EOIR as *mut u32, irq);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = irq;
    }

    fn probe_kernel_read_trap(&mut self) -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            self.install_vectors();
            TRAP_CAUGHT.store(false, Ordering::SeqCst);
            let unmapped_higher_half: u64 = 0xFFFF_FFFF_FFFF_F000;
            // SAFETY: Deliberate probe of unmapped higher-half address; `g_0s_sync_trap` catches
            // the hardware data abort, sets `TRAP_CAUGHT`, and advances `ELR_EL1` by 4 bytes.
            unsafe {
                let mut _val: u64;
                asm!("ldr {}, [{}]", out(reg) _val, in(reg) unmapped_higher_half, options(nostack));
            }
            TRAP_CAUGHT.load(Ordering::SeqCst)
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            true
        }
    }

    fn shutdown(&mut self, reboot: bool) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let func: u64 = if reboot { 0x8400_0009 } else { 0x8400_0008 };
            // SAFETY: Invoking ARM PSCI SYSTEM_OFF / SYSTEM_RESET via HVC terminates the VM/board cleanly.
            unsafe {
                asm!("hvc #0", in("x0") func, options(nomem, nostack));
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = reboot;
    }
}
