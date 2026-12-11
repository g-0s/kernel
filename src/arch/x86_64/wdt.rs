/// Hardware watchdog driver for bare-metal x86_64 (<= 150 LOC).
/// Priority order per RFC-0001 Section 10:
/// 1. ACPI WDAT (Watchdog Action Table)
/// 2. Intel iTCO watchdog fallback
/// 3. AMD SP5100 MMIO watchdog fallback

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::asm;

const WDAT_SIG: [u8; 4] = *b"WDAT";
const SP5100_WDT_MMIO: usize = 0xFEB0_0000;
const INTEL_TCO_BASE: u16 = 0x0460;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV2 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_addr: u32,
    length: u32,
    xsdt_addr: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct AcpiSdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_rev: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WdatHeader {
    sdt: AcpiSdtHeader,
    wdt_hdr_len: u32,
    pci_seg: u16,
    pci_bus: u8,
    pci_dev: u8,
    pci_func: u8,
    _res0: [u8; 3],
    timer_period_ms: u32,
    max_count: u32,
    min_count: u32,
    flags: u8,
    _res1: [u8; 3],
    num_entries: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WdatEntry {
    action: u8,
    instruction: u8,
    _res: u16,
    addr_space: u8,
    bit_width: u8,
    bit_offset: u8,
    access_size: u8,
    address: u64,
    value: u32,
    mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WdtBackend {
    None,
    AcpiWdat,
    IntelItco,
    AmdSp5100,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn outw(port: u16, val: u16) {
    // SAFETY: Privileged ring-0 I/O port write to legacy hardware WDT register.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack));
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn inw(port: u16) -> u16 {
    let mut val: u16;
    // SAFETY: Privileged ring-0 I/O port read from legacy hardware WDT register.
    unsafe {
        asm!("in ax, dx", out("ax") val, in("dx") port, options(nomem, nostack));
    }
    val
}

pub fn arm_hardware_wdt(rsdp_phys: u64, timeout_s: u16) -> WdtBackend {
    if timeout_s == 0 {
        return WdtBackend::None;
    }
    if try_arm_acpi_wdat(rsdp_phys, timeout_s) {
        return WdtBackend::AcpiWdat;
    }
    if try_arm_intel_itco(timeout_s) {
        return WdtBackend::IntelItco;
    }
    if try_arm_amd_sp5100(timeout_s) {
        return WdtBackend::AmdSp5100;
    }
    WdtBackend::None
}

fn try_arm_acpi_wdat(rsdp_phys: u64, timeout_s: u16) -> bool {
    if rsdp_phys == 0 {
        return false;
    }
    // SAFETY: `rsdp_phys` is the UEFI-provided identity-mapped ACPI RSDP physical address.
    let rsdp = unsafe { core::ptr::read_unaligned(rsdp_phys as *const RsdpV2) };
    if &rsdp.signature != b"RSD PTR " {
        return false;
    }
    let sdt_phys = if rsdp.revision >= 2 && rsdp.xsdt_addr != 0 {
        rsdp.xsdt_addr
    } else {
        rsdp.rsdt_addr as u64
    };
    if sdt_phys == 0 {
        return false;
    }
    // SAFETY: XSDT/RSDT header located at firmware-validated ACPI address.
    let sdt = unsafe { core::ptr::read_unaligned(sdt_phys as *const AcpiSdtHeader) };
    let entry_size: u64 = if rsdp.revision >= 2 && rsdp.xsdt_addr != 0 {
        8
    } else {
        4
    };
    let hdr_len = core::mem::size_of::<AcpiSdtHeader>() as u64;
    let count = ((sdt.length as u64).saturating_sub(hdr_len) / entry_size).min(64);

    let mut i = 0u64;
    while i < count {
        let ptr_addr = sdt_phys + hdr_len + i * entry_size;
        // SAFETY: Entry offset is bounded by ACPI SDT header length and capped at 64 entries.
        let tbl_phys = unsafe {
            if entry_size == 8 {
                core::ptr::read_unaligned(ptr_addr as *const u64)
            } else {
                core::ptr::read_unaligned(ptr_addr as *const u32) as u64
            }
        };
        if tbl_phys != 0 {
            // SAFETY: Validated ACPI sub-table pointer from XSDT/RSDT.
            let thdr = unsafe { core::ptr::read_unaligned(tbl_phys as *const AcpiSdtHeader) };
            if thdr.signature == WDAT_SIG {
                return exec_wdat_arm(tbl_phys, timeout_s);
            }
        }
        i += 1;
    }
    false
}

fn exec_wdat_arm(wdat_phys: u64, timeout_s: u16) -> bool {
    // SAFETY: Signature `WDAT` verified by caller before reading `WdatHeader`.
    let wdat = unsafe { core::ptr::read_unaligned(wdat_phys as *const WdatHeader) };
    let period_ms = wdat.timer_period_ms.max(1);
    let ticks = ((timeout_s as u32).saturating_mul(1000) / period_ms)
        .clamp(wdat.min_count, wdat.max_count.max(1));
    let entries_base = wdat_phys + core::mem::size_of::<WdatHeader>() as u64;
    let n = wdat.num_entries.min(64);
    let mut armed = false;
    let mut i = 0u32;
    while i < n {
        let e_addr = entries_base + (i as u64) * (core::mem::size_of::<WdatEntry>() as u64);
        // SAFETY: Index bounded by `num_entries.min(64)` within WDAT table.
        let e = unsafe { core::ptr::read_unaligned(e_addr as *const WdatEntry) };
        // Action 0x06 = SET_COUNTDOWN, 0x0A = SET_RUNNING_STATE, 0x01 = RESET
        if (e.action == 0x06 || e.action == 0x0A || e.action == 0x01)
            && e.addr_space == 0
            && e.address != 0
        {
            let val = if e.action == 0x06 { ticks } else { e.value };
            // SAFETY: ACPI WDAT MMIO register address specified by platform firmware.
            unsafe {
                let cur = core::ptr::read_volatile(e.address as *const u32);
                core::ptr::write_volatile(e.address as *mut u32, (cur & !e.mask) | (val & e.mask));
            }
            armed = true;
        }
        i += 1;
    }
    armed
}

fn try_arm_intel_itco(timeout_s: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // iTCO ticks at ~0.6 s per tick; clamp to valid 10-bit countdown range.
        let ticks = ((timeout_s as u16).saturating_mul(10) / 6).clamp(4, 1023);
        let cnt = inw(INTEL_TCO_BASE + 0x08);
        if cnt == 0xFFFF {
            return false;
        }
        outw(INTEL_TCO_BASE + 0x12, ticks); // TCO_TMR
        outw(INTEL_TCO_BASE + 0x00, 0x0001); // TCO_RLD reload
        outw(INTEL_TCO_BASE + 0x08, cnt & !(1 << 11)); // Clear TCO_TMR_HLT
        true
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = (timeout_s, INTEL_TCO_BASE);
        false
    }
}

fn try_arm_amd_sp5100(timeout_s: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: Probing AMD SP5100 watchdog MMIO control register at fixed FCH address.
        let ctrl = unsafe { core::ptr::read_volatile(SP5100_WDT_MMIO as *const u32) };
        if ctrl == 0xFFFF_FFFF {
            return false;
        }
        // SAFETY: Writing countdown and enable bit (1 Hz mode) to SP5100 WDT MMIO.
        unsafe {
            core::ptr::write_volatile((SP5100_WDT_MMIO + 0x04) as *mut u32, timeout_s as u32);
            core::ptr::write_volatile(
                SP5100_WDT_MMIO as *mut u32,
                (ctrl & !0x03) | 0x01 | (1 << 7),
            );
        }
        true
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = (timeout_s, SP5100_WDT_MMIO);
        false
    }
}
