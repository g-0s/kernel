//! Intel VT-d & AMD-Vi hardware leaf: pure-safe MMIO register offsets and DMA table codecs.

// Intel VT-d MMIO register offsets (DMAR hardware unit).
pub const VER_REG: u64 = 0x000;
pub const CAP_REG: u64 = 0x008;
pub const ECAP_REG: u64 = 0x010;
pub const GCMD_REG: u64 = 0x018;
pub const GSTS_REG: u64 = 0x01C;
pub const RTADDR_REG: u64 = 0x020;
pub const CCMD_REG: u64 = 0x028;
pub const FSTS_REG: u64 = 0x034;
pub const FECTL_REG: u64 = 0x038;

pub const VTD_AGAW_48BIT: u64 = 0b010;
pub const VTD_PTE_R: u64 = 1 << 0;
pub const VTD_PTE_W: u64 = 1 << 1;
pub const VTD_PTE_SUPER_PAGE: u64 = 1 << 7;
pub const VTD_PTE_SNP: u64 = 1 << 11;

const PAGE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// 16-byte Intel VT-d Root Entry mapping a PCI bus to its Context Table.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdRootEntry {
    pub dwords: [u64; 2],
}
const _: () = assert!(core::mem::size_of::<VtdRootEntry>() == 16);

impl VtdRootEntry {
    pub const fn fault_abort() -> Self { Self { dwords: [0, 0] } }
    pub const fn new(ctx_table_pa: u64) -> Self {
        Self { dwords: [(ctx_table_pa & PAGE_ADDR_MASK) | 1, 0] }
    }
    pub const fn is_present(&self) -> bool { (self.dwords[0] & 1) != 0 }
    pub const fn context_table_pa(&self) -> u64 { self.dwords[0] & PAGE_ADDR_MASK }
}

/// 16-byte Intel VT-d Context Entry binding a PCI devfn to a 4-level 48-bit SLPT domain.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdContextEntry {
    pub dwords: [u64; 2],
}
const _: () = assert!(core::mem::size_of::<VtdContextEntry>() == 16);

impl VtdContextEntry {
    pub const fn fault_abort() -> Self { Self { dwords: [0, 0] } }
    pub const fn new_4level(slpt_pa: u64, domain_id: u16) -> Self {
        Self { dwords: [(slpt_pa & PAGE_ADDR_MASK) | 1, VTD_AGAW_48BIT | ((domain_id as u64) << 8)] }
    }
    pub const fn is_present(&self) -> bool { (self.dwords[0] & 1) != 0 }
    pub const fn slpt_pa(&self) -> u64 { self.dwords[0] & PAGE_ADDR_MASK }
    pub const fn agaw(&self) -> u8 { (self.dwords[1] & 0x7) as u8 }
    pub const fn domain_id(&self) -> u16 { ((self.dwords[1] >> 8) & 0xFFFF) as u16 }
}

/// 8-byte Intel VT-d Second-Level Page Table Entry (SL-PTE).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdSlPte(pub u64);
const _: () = assert!(core::mem::size_of::<VtdSlPte>() == 8);

impl VtdSlPte {
    pub const fn new(pa: u64, read: bool, write: bool, super_page: bool, snp: bool) -> Self {
        let mut v = pa & PAGE_ADDR_MASK;
        if read { v |= VTD_PTE_R; }
        if write { v |= VTD_PTE_W; }
        if super_page { v |= VTD_PTE_SUPER_PAGE; }
        if snp { v |= VTD_PTE_SNP; }
        Self(v)
    }
    pub const fn can_read(self) -> bool { (self.0 & VTD_PTE_R) != 0 }
    pub const fn can_write(self) -> bool { (self.0 & VTD_PTE_W) != 0 }
    pub const fn is_super_page(self) -> bool { (self.0 & VTD_PTE_SUPER_PAGE) != 0 }
    pub const fn is_snoop(self) -> bool { (self.0 & VTD_PTE_SNP) != 0 }
    pub const fn phys_addr(self) -> u64 { self.0 & PAGE_ADDR_MASK }
}

/// Decoded 128-bit Intel VT-d Fault Recording Register (`FRCD_REG`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdFaultRecord {
    pub fault: bool,
    pub is_read: bool,
    pub reason: u8,
    pub source_id: u16,
    pub fault_addr: u64,
}

impl VtdFaultRecord {
    pub const fn decode(lo: u64, hi: u64) -> Self {
        Self {
            fault: (hi & (1 << 63)) != 0,
            is_read: (hi & (1 << 62)) != 0,
            reason: ((hi >> 32) & 0xFF) as u8,
            source_id: (hi & 0xFFFF) as u16,
            fault_addr: lo & !0xFFF,
        }
    }
}

// AMD-Vi MMIO register offsets.
pub const DEV_TAB_BASE: u64 = 0x0000;
pub const CMD_BUF_BASE: u64 = 0x0008;
pub const EVT_LOG_BASE: u64 = 0x0010;
pub const CTRL_REG: u64 = 0x0018;
pub const STATUS_REG: u64 = 0x2020;

pub const AMD_DTE_V: u64 = 1 << 0;
pub const AMD_DTE_TV: u64 = 1 << 1;
pub const AMD_DTE_MODE_4LEVEL: u8 = 0b100;
pub const AMD_DTE_IR: u64 = 1 << 61;
pub const AMD_DTE_IW: u64 = 1 << 62;
pub const AMD_EVT_IO_PAGE_FAULT: u8 = 0x2;

/// 256-bit (32-byte) AMD-Vi Device Table Entry (DTE).
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdDte {
    pub dwords: [u64; 4],
}
const _: () = assert!(core::mem::size_of::<AmdDte>() == 32);

impl AmdDte {
    pub const fn fault_abort() -> Self { Self { dwords: [AMD_DTE_V | AMD_DTE_TV, 0, 0, 0] } }
    pub const fn new(host_pte_root: u64, mode: u8, domain_id: u16, ir: bool, iw: bool) -> Self {
        let mut d0 = AMD_DTE_V | AMD_DTE_TV | (((mode as u64) & 0x7) << 9) | (host_pte_root & PAGE_ADDR_MASK);
        if ir { d0 |= AMD_DTE_IR; }
        if iw { d0 |= AMD_DTE_IW; }
        Self { dwords: [d0, domain_id as u64, 0, 0] }
    }
    pub const fn is_valid(&self) -> bool { (self.dwords[0] & AMD_DTE_V) != 0 }
    pub const fn is_tv(&self) -> bool { (self.dwords[0] & AMD_DTE_TV) != 0 }
    pub const fn mode(&self) -> u8 { ((self.dwords[0] >> 9) & 0x7) as u8 }
    pub const fn host_pte_root(&self) -> u64 { self.dwords[0] & PAGE_ADDR_MASK }
    pub const fn ir(&self) -> bool { (self.dwords[0] & AMD_DTE_IR) != 0 }
    pub const fn iw(&self) -> bool { (self.dwords[0] & AMD_DTE_IW) != 0 }
    pub const fn domain_id(&self) -> u16 { (self.dwords[1] & 0xFFFF) as u16 }
}

/// Decoded 128-bit AMD-Vi Event Log fault record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdEventRecord {
    pub code: u8,
    pub device_id: u16,
    pub is_write: bool,
    pub fault_addr: u64,
}

impl AmdEventRecord {
    pub const fn decode(raw: [u64; 2]) -> Self {
        Self {
            code: ((raw[0] >> 60) & 0xF) as u8,
            device_id: (raw[0] & 0xFFFF) as u16,
            is_write: (raw[0] & (1 << 53)) != 0,
            fault_addr: raw[1],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vtd_registers_and_root_context_entries() {
        assert_eq!(VER_REG, 0x000);
        assert_eq!(CAP_REG, 0x008);
        assert_eq!(ECAP_REG, 0x010);
        assert_eq!(GCMD_REG, 0x018);
        assert_eq!(GSTS_REG, 0x01C);
        assert_eq!(RTADDR_REG, 0x020);
        assert_eq!(CCMD_REG, 0x028);
        assert_eq!(FSTS_REG, 0x034);
        assert_eq!(FECTL_REG, 0x038);

        assert_eq!(core::mem::size_of::<VtdRootEntry>(), 16);
        assert_eq!(core::mem::size_of::<VtdContextEntry>(), 16);

        let r_abort = VtdRootEntry::fault_abort();
        assert!(!r_abort.is_present());
        let root = VtdRootEntry::new(0x1234_5000);
        assert!(root.is_present());
        assert_eq!(root.context_table_pa(), 0x1234_5000);

        let c_abort = VtdContextEntry::fault_abort();
        assert!(!c_abort.is_present());
        let ctx = VtdContextEntry::new_4level(0x5678_9000, 0x42);
        assert!(ctx.is_present());
        assert_eq!(ctx.slpt_pa(), 0x5678_9000);
        assert_eq!(ctx.agaw(), VTD_AGAW_48BIT as u8);
        assert_eq!(ctx.domain_id(), 0x42);
    }

    #[test]
    fn vtd_sl_pte_and_fault_decoder() {
        let pte = VtdSlPte::new(0x8000_2000, true, true, true, true);
        assert!(pte.can_read());
        assert!(pte.can_write());
        assert!(pte.is_super_page());
        assert!(pte.is_snoop());
        assert_eq!(pte.phys_addr(), 0x8000_2000);

        let ro = VtdSlPte::new(0x9000_3000, true, false, false, false);
        assert!(ro.can_read());
        assert!(!ro.can_write());
        assert!(!ro.is_super_page());
        assert!(!ro.is_snoop());

        let hi = (1u64 << 63) | (1u64 << 62) | (0x06u64 << 32) | 0x0108u64;
        let rec = VtdFaultRecord::decode(0xDEAD_BEEF_1000 | 0x2, hi);
        assert!(rec.fault);
        assert!(rec.is_read);
        assert_eq!(rec.reason, 0x06);
        assert_eq!(rec.source_id, 0x0108);
        assert_eq!(rec.fault_addr, 0xDEAD_BEEF_1000);
    }

    #[test]
    fn amd_vi_registers_dte_and_event_decoder() {
        assert_eq!(DEV_TAB_BASE, 0x0000);
        assert_eq!(CMD_BUF_BASE, 0x0008);
        assert_eq!(EVT_LOG_BASE, 0x0010);
        assert_eq!(CTRL_REG, 0x0018);
        assert_eq!(STATUS_REG, 0x2020);
        assert_eq!(core::mem::size_of::<AmdDte>(), 32);

        let abort = AmdDte::fault_abort();
        assert!(abort.is_valid());
        assert!(abort.is_tv());
        assert_eq!(abort.mode(), 0);
        assert!(!abort.ir());
        assert!(!abort.iw());

        let dte = AmdDte::new(0x4123_4000, AMD_DTE_MODE_4LEVEL, 0x0077, true, true);
        assert!(dte.is_valid());
        assert!(dte.is_tv());
        assert_eq!(dte.mode(), AMD_DTE_MODE_4LEVEL);
        assert_eq!(dte.host_pte_root(), 0x4123_4000);
        assert!(dte.ir());
        assert!(dte.iw());
        assert_eq!(dte.domain_id(), 0x0077);

        let raw_evt = [
            ((AMD_EVT_IO_PAGE_FAULT as u64) << 60) | (1u64 << 53) | 0x0210u64,
            0xCAFE_BABE_4000,
        ];
        let evt = AmdEventRecord::decode(raw_evt);
        assert_eq!(evt.code, AMD_EVT_IO_PAGE_FAULT);
        assert_eq!(evt.device_id, 0x0210);
        assert!(evt.is_write);
        assert_eq!(evt.fault_addr, 0xCAFE_BABE_4000);
    }
}
