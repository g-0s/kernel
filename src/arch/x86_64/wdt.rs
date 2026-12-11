//! Hardware watchdog driver for bare-metal x86_64.
//! Priority order per RFC-0001 Section 10:
//! 1. ACPI WDAT (Watchdog Action Table, MMIO + System I/O, full opcode/preserve handling)
//! 2. Intel iTCO watchdog fallback (gated on PCI 00:1f.0 vendor 0x8086)
//! 3. AMD SP5100 MMIO watchdog fallback (gated on PCI 00:14.3 vendor 0x1022)

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::asm;

const WDAT_SIG: [u8; 4] = *b"WDAT";
const SP5100_WDT_MMIO: u64 = 0xFEB0_0000;
const INTEL_TCO_BASE: u16 = 0x0460;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV2 {
    signature: [u8; 8], checksum: u8, oem_id: [u8; 6], revision: u8,
    rsdt_addr: u32, length: u32, xsdt_addr: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct AcpiSdtHeader {
    signature: [u8; 4], length: u32, revision: u8, checksum: u8,
    oem_id: [u8; 6], oem_table_id: [u8; 8], oem_revision: u32, creator_id: u32, creator_rev: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WdatHeader {
    sdt: AcpiSdtHeader, wdt_hdr_len: u32, pci_seg: u16, pci_bus: u8, pci_dev: u8, pci_func: u8,
    _res0: [u8; 3], timer_period_ms: u32, max_count: u32, min_count: u32,
    flags: u8, _res1: [u8; 3], num_entries: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WdatEntry {
    action: u8, instruction: u8, _res: u16, addr_space: u8, bit_width: u8,
    bit_offset: u8, access_size: u8, address: u64, value: u32, mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WdtBackend { None, AcpiWdat, IntelItco, AmdSp5100 }

pub(crate) fn read_phys_unaligned<T: Copy>(phys: u64) -> T {
    let ptr = super::phys_to_ptr(phys) as *const T;
    // SAFETY: Caller verified `phys` is a firmware-validated ACPI structure address within table bounds.
    unsafe { core::ptr::read_unaligned(ptr) }
}

fn io_read(port: u16, width: u8) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    // SAFETY: Privileged ring-0 I/O port read from firmware-described WDAT/iTCO register.
    unsafe {
        match width {
            1 => { let v: u8; asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack)); v as u32 }
            2 => { let v: u16; asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack)); v as u32 }
            _ => { let v: u32; asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack)); v }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (port, width); 0xFFFF_FFFF }
}

fn io_write(port: u16, width: u8, val: u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    // SAFETY: Privileged ring-0 I/O port write to firmware-described WDAT/iTCO register.
    unsafe {
        match width {
            1 => asm!("out dx, al", in("dx") port, in("al") val as u8, options(nomem, nostack)),
            2 => asm!("out dx, ax", in("dx") port, in("ax") val as u16, options(nomem, nostack)),
            _ => asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack)),
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = (port, width, val);
}

fn mmio_read(phys: u64, width: u8) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let ptr = super::phys_to_ptr(phys);
        // SAFETY: Privileged ring-0 MMIO read from verified ACPI WDAT or AMD SP5100 register.
        unsafe {
            match width {
                1 => core::ptr::read_volatile(ptr as *const u8) as u32,
                2 => core::ptr::read_volatile(ptr as *const u16) as u32,
                _ => core::ptr::read_volatile(ptr as *const u32),
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (phys, width); 0xFFFF_FFFF }
}

pub(crate) fn mmio_write(phys: u64, width: u8, val: u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let ptr = super::phys_to_ptr(phys);
        // SAFETY: Privileged ring-0 MMIO write to verified ACPI WDAT/FADT or AMD SP5100 register.
        unsafe {
            match width {
                1 => core::ptr::write_volatile(ptr as *mut u8, val as u8),
                2 => core::ptr::write_volatile(ptr as *mut u16, val as u16),
                _ => core::ptr::write_volatile(ptr as *mut u32, val),
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = (phys, width, val);
}

pub(crate) fn find_acpi_table(rsdp_phys: u64, sig: [u8; 4]) -> Option<u64> {
    if rsdp_phys == 0 { return None; }
    let rsdp = read_phys_unaligned::<RsdpV2>(rsdp_phys);
    if &rsdp.signature != b"RSD PTR " { return None; }
    let use_xsdt = rsdp.revision >= 2 && rsdp.xsdt_addr != 0;
    let sdt_phys = if use_xsdt { rsdp.xsdt_addr } else { rsdp.rsdt_addr as u64 };
    if sdt_phys == 0 { return None; }
    let sdt = read_phys_unaligned::<AcpiSdtHeader>(sdt_phys);
    let entry_size: u64 = if use_xsdt { 8 } else { 4 };
    let hdr_len = core::mem::size_of::<AcpiSdtHeader>() as u64;
    let count = ((sdt.length as u64).saturating_sub(hdr_len) / entry_size).min(64);
    let mut i = 0u64;
    while i < count {
        let ptr_addr = sdt_phys + hdr_len + i * entry_size;
        let tbl_phys = if use_xsdt { read_phys_unaligned::<u64>(ptr_addr) } else { read_phys_unaligned::<u32>(ptr_addr) as u64 };
        if tbl_phys != 0 && read_phys_unaligned::<AcpiSdtHeader>(tbl_phys).signature == sig { return Some(tbl_phys); }
        i += 1;
    }
    None
}

pub fn arm_hardware_wdt(rsdp_phys: u64, timeout_s: u16) -> WdtBackend {
    if timeout_s == 0 { return WdtBackend::None; }
    if let Some(wdat_phys) = find_acpi_table(rsdp_phys, WDAT_SIG) {
        if exec_wdat_arm(wdat_phys, timeout_s) { return WdtBackend::AcpiWdat; }
    }
    if try_arm_intel_itco(timeout_s) { return WdtBackend::IntelItco; }
    if try_arm_amd_sp5100(timeout_s) { return WdtBackend::AmdSp5100; }
    WdtBackend::None
}

fn wdat_width(e: &WdatEntry) -> u8 {
    match e.access_size {
        1 => 1, 2 => 2, 3 => 4,
        _ if e.bit_width <= 8 => 1,
        _ if e.bit_width <= 16 => 2,
        _ => 4,
    }
}

fn wdat_read(e: &WdatEntry, width: u8) -> u32 {
    if e.addr_space == 1 { io_read(e.address as u16, width) } else { mmio_read(e.address, width) }
}

fn wdat_write(e: &WdatEntry, width: u8, val: u32) {
    if e.addr_space == 1 { io_write(e.address as u16, width, val); } else { mmio_write(e.address, width, val); }
}

fn exec_wdat_arm(wdat_phys: u64, timeout_s: u16) -> bool {
    let wdat = read_phys_unaligned::<WdatHeader>(wdat_phys);
    let period_ms = wdat.timer_period_ms.max(1);
    let ticks = ((timeout_s as u32).saturating_mul(1000) / period_ms).clamp(wdat.min_count, wdat.max_count.max(1));
    let entries_base = wdat_phys + core::mem::size_of::<WdatHeader>() as u64;
    let n = wdat.num_entries.min(64);
    // Execute WDAT arming sequence: SET_COUNTDOWN (0x06), SET_RUNNING_STATE (0x0A), RESET (0x01).
    let actions = [0x06u8, 0x0A, 0x01];
    let mut armed = false;
    let mut a = 0usize;
    while a < actions.len() {
        let target = actions[a];
        let mut i = 0u32;
        while i < n {
            let e_addr = entries_base + (i as u64) * (core::mem::size_of::<WdatEntry>() as u64);
            let e = read_phys_unaligned::<WdatEntry>(e_addr);
            let valid_space = (e.addr_space == 0 && e.address != 0)
                || (e.addr_space == 1 && e.address != 0 && e.address <= 0xFFFF);
            if e.action == target && valid_space {
                let width = wdat_width(&e);
                let op = e.instruction & 0x7F;
                let preserve = (e.instruction & 0x80) != 0;
                let shift = (e.bit_offset as u32).min(31);
                match op {
                    0x00 | 0x01 => { let _ = (wdat_read(&e, width) >> shift) & e.mask; }
                    0x02 | 0x03 => {
                        let raw = if op == 0x03 { ticks } else { e.value };
                        let shifted_mask = e.mask.wrapping_shl(shift);
                        let shifted_val = (raw & e.mask).wrapping_shl(shift);
                        let out = if preserve { (wdat_read(&e, width) & !shifted_mask) | shifted_val } else { shifted_val };
                        wdat_write(&e, width, out);
                        armed = true;
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        a += 1;
    }
    armed
}

fn try_arm_intel_itco(timeout_s: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // Gate on Intel LPC/ISA bridge (00:1f.0) vendor ID 0x8086 so unknown chipsets are never poked.
        if (crate::pci::pci_read32(0, 0x1F, 0, 0x00) & 0xFFFF) != 0x8086 { return false; }
        let ticks = (timeout_s.saturating_mul(10) / 6).clamp(4, 1023) as u32;
        let cnt = io_read(INTEL_TCO_BASE + 0x08, 2);
        if cnt == 0xFFFF { return false; }
        io_write(INTEL_TCO_BASE + 0x12, 2, ticks); // TCO_TMR
        io_write(INTEL_TCO_BASE, 2, 0x0001); // TCO_RLD reload
        io_write(INTEL_TCO_BASE + 0x08, 2, cnt & !(1 << 11)); // Clear TCO_TMR_HLT
        true
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (timeout_s, INTEL_TCO_BASE); false }
}

fn try_arm_amd_sp5100(timeout_s: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // Gate on AMD FCH LPC/ISA bridge (00:14.3) vendor ID 0x1022 so unknown chipsets are never poked.
        if (crate::pci::pci_read32(0, 0x14, 3, 0x00) & 0xFFFF) != 0x1022 { return false; }
        let ctrl = mmio_read(SP5100_WDT_MMIO, 4);
        if ctrl == 0xFFFF_FFFF { return false; }
        mmio_write(SP5100_WDT_MMIO + 0x04, 4, timeout_s as u32);
        mmio_write(SP5100_WDT_MMIO, 4, (ctrl & !0x03) | 0x01 | (1 << 7));
        true
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (timeout_s, SP5100_WDT_MMIO); false }
}
