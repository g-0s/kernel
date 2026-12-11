#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::mm::HHDM_BASE;
use g_0s_abi::ARCH_AARCH64;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const QEMU_VIRT_ECAM_PHYS: u64 = 0x40_1000_0000;
const QEMU_VIRT_PCIE_MMIO_FALLBACK: u64 = 0x1000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciNvmeDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_phys: u64,
    pub bar0_size: u64,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn ecam_addr(bus: u8, dev: u8, func: u8, offset: u16) -> u64 {
    HHDM_BASE + QEMU_VIRT_ECAM_PHYS + ((bus as u64) << 20) + ((dev as u64) << 15) + ((func as u64) << 12) + ((offset as u64) & 0xFFC)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(crate) fn pci_read32(bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
    // SAFETY: `ecam_addr` lies in the EL1-only TTBR1_EL1 HHDM Device-nGnRnE mapping of QEMU virt PCIe ECAM.
    unsafe { core::ptr::read_volatile(ecam_addr(bus, dev, func, offset) as *const u32) }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn pci_write32(bus: u8, dev: u8, func: u8, offset: u16, val: u32) {
    // SAFETY: `ecam_addr` lies in the EL1-only TTBR1_EL1 HHDM Device-nGnRnE mapping of QEMU virt PCIe ECAM.
    unsafe { core::ptr::write_volatile(ecam_addr(bus, dev, func, offset) as *mut u32, val) }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn pci_cfg_addr(bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
    0x8000_0000u32 | ((bus as u32) << 16) | ((dev as u32) << 11) | ((func as u32) << 8) | ((offset as u32) & 0xFC)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) fn pci_read32(bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
    let mut val: u32;
    // SAFETY: Standard PCI configuration mechanism #1 ports 0xCF8/0xCFC in ring-0.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xCF8u16, in("eax") pci_cfg_addr(bus, dev, func, offset), options(nomem, nostack));
        core::arch::asm!("in eax, dx", out("eax") val, in("dx") 0xCFCu16, options(nomem, nostack));
    }
    val
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn pci_write32(bus: u8, dev: u8, func: u8, offset: u16, val: u32) {
    // SAFETY: Standard PCI configuration mechanism #1 ports 0xCF8/0xCFC in ring-0.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xCF8u16, in("eax") pci_cfg_addr(bus, dev, func, offset), options(nomem, nostack));
        core::arch::asm!("out dx, eax", in("dx") 0xCFCu16, in("eax") val, options(nomem, nostack));
    }
}

#[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))]
pub(crate) fn pci_read32(_b: u8, _d: u8, _f: u8, _o: u16) -> u32 { 0xFFFF_FFFF }
#[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))]
fn pci_write32(_b: u8, _d: u8, _f: u8, _o: u16, _v: u32) {}

/// Scans PCIe buses 0..=255 via ECAM / config space for NVMe (01:08:02), enables Bus Master + MMIO.
pub fn discover_nvme_controller(arch_id: u32) -> Option<PciNvmeDevice> {
    let mut bus = 0u16;
    while bus < 256 {
        let b = bus as u8;
        let mut dev = 0u8;
        while dev < 32 {
            let (mut func, mut max_func) = (0u8, 1u8);
            while func < max_func {
                let vd = pci_read32(b, dev, func, 0x00);
                let vendor_id = (vd & 0xFFFF) as u16;
                if vendor_id == 0xFFFF || vendor_id == 0x0000 {
                    if func == 0 { break; }
                    func += 1; continue;
                }
                if func == 0 && ((pci_read32(b, dev, 0, 0x0C) >> 16) & 0x80) != 0 { max_func = 8; }
                let device_id = ((vd >> 16) & 0xFFFF) as u16;
                let cls = pci_read32(b, dev, func, 0x08);
                if ((cls >> 24) & 0xFF) == 0x01 && ((cls >> 16) & 0xFF) == 0x08 && ((cls >> 8) & 0xFF) == 0x02 {
                    let b0 = pci_read32(b, dev, func, 0x10);
                    let is64 = ((b0 >> 1) & 0x3) == 0x2;
                    let b1 = if is64 { pci_read32(b, dev, func, 0x14) } else { 0 };
                    let mut bar0 = (((b1 as u64) << 32) | ((b0 as u64) & !0xFu64)) & !0xFFFu64;
                    if bar0 == 0 && arch_id == ARCH_AARCH64 {
                        bar0 = QEMU_VIRT_PCIE_MMIO_FALLBACK;
                        pci_write32(b, dev, func, 0x10, bar0 as u32);
                        if is64 { pci_write32(b, dev, func, 0x14, (bar0 >> 32) as u32); }
                    }
                    let cmd = pci_read32(b, dev, func, 0x04);
                    pci_write32(b, dev, func, 0x04, (cmd & 0xFFFF) | 0x0006);
                    return Some(PciNvmeDevice { bus: b, dev, func, vendor_id, device_id, bar0_phys: bar0, bar0_size: 16384 });
                }
                func += 1;
            }
            dev += 1;
        }
        bus += 1;
    }
    None
}
