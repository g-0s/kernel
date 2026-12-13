//! AArch64 EL2 virtualization leaf: pure-safe Stage-2 PTE, VTCR/HCR builders, and ESR_EL2 exit decoder.

use g_0s_abi::{CapRights, SysError, VmExitInfo, VmExitReason};

pub const S2_VALID: u64 = 1 << 0;
pub const S2_PAGE: u64 = 1 << 1;
pub const S2_MEMATTR_DEVICE: u64 = 0b0000 << 2;
pub const S2_MEMATTR_NORMAL_WB: u64 = 0b1111 << 2;
pub const S2_AP_R: u64 = 1 << 6;
pub const S2_AP_W: u64 = 1 << 7;
pub const S2_SH_INNER: u64 = 0b11 << 8;
pub const S2_AF: u64 = 1 << 10;
pub const S2_XN: u64 = 1 << 54;
const S2_PHYS_MASK: u64 = 0x0000_FFFF_FFFF_F000;

pub const HCR_VM: u64 = 1 << 0;
pub const HCR_SWIO: u64 = 1 << 1;
pub const HCR_FMO: u64 = 1 << 3;
pub const HCR_IMO: u64 = 1 << 4;
pub const HCR_AMO: u64 = 1 << 5;
pub const HCR_TWI: u64 = 1 << 13;
pub const HCR_TWE: u64 = 1 << 14;
pub const HCR_RW: u64 = 1 << 31;

pub const VTCR_TG0_4K: u64 = 0b00 << 14;
pub const VTCR_SH0_ISH: u64 = 0b11 << 12;
pub const VTCR_ORGN0_WBWA: u64 = 0b01 << 10;
pub const VTCR_IRGN0_WBWA: u64 = 0b01 << 8;
pub const VTCR_RES1: u64 = 1 << 31;

pub const EC_WFI_WFE: u8 = 0x01;
pub const EC_HVC64: u8 = 0x16;
pub const EC_SMC64: u8 = 0x17;
pub const EC_MSR_MRS: u8 = 0x18;
pub const EC_INST_ABORT_LOWER: u8 = 0x20;
pub const EC_DATA_ABORT_LOWER: u8 = 0x24;

/// AArch64 Stage-2 4 KiB page / block / table descriptor enforcing strict W^X.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S2Pte(pub u64);
const _: () = assert!(core::mem::size_of::<S2Pte>() == 8);

impl S2Pte {
    const fn build(pa: u64, rights: CapRights, leaf_type: u64) -> Result<Self, SysError> {
        if rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        let mut v = (pa & S2_PHYS_MASK) | S2_VALID | leaf_type | S2_AF;
        if rights.contains(CapRights::MMIO) {
            v |= S2_MEMATTR_DEVICE | S2_XN;
        } else {
            v |= S2_MEMATTR_NORMAL_WB | S2_SH_INNER;
        }
        if rights.contains(CapRights::READ) {
            v |= S2_AP_R;
        }
        if rights.contains(CapRights::WRITE) {
            v |= S2_AP_W;
        }
        if !rights.contains(CapRights::EXEC) {
            v |= S2_XN;
        }
        Ok(Self(v))
    }

    pub const fn page(pa: u64, rights: CapRights) -> Result<Self, SysError> {
        Self::build(pa, rights, S2_PAGE)
    }

    pub const fn block(pa: u64, rights: CapRights) -> Result<Self, SysError> {
        Self::build(pa, rights, 0)
    }

    pub const fn table(next_table_pa: u64) -> Self {
        Self((next_table_pa & S2_PHYS_MASK) | S2_VALID | S2_PAGE)
    }

    pub const fn bits(self) -> u64 { self.0 }
    pub const fn is_valid(self) -> bool { (self.0 & S2_VALID) != 0 }
    pub const fn is_page(self) -> bool { (self.0 & (S2_VALID | S2_PAGE)) == (S2_VALID | S2_PAGE) }
    pub const fn can_read(self) -> bool { (self.0 & S2_AP_R) != 0 }
    pub const fn can_write(self) -> bool { (self.0 & S2_AP_W) != 0 }
    pub const fn can_exec(self) -> bool { (self.0 & S2_XN) == 0 }
    pub const fn is_device(self) -> bool { ((self.0 >> 2) & 0xF) == 0 }
    pub const fn phys_addr(self) -> u64 { self.0 & S2_PHYS_MASK }
}

/// Pure-safe builder for `HCR_EL2` hypervisor configuration register.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HcrEl2(pub u64);

impl HcrEl2 {
    pub const fn guest_el1_aarch64() -> Self {
        Self(HCR_VM | HCR_SWIO | HCR_AMO | HCR_IMO | HCR_FMO | HCR_RW)
    }

    pub const fn with_trap_wfi_wfe(self) -> Self {
        Self(self.0 | HCR_TWI | HCR_TWE)
    }

    pub const fn bits(self) -> u64 { self.0 }
    pub const fn vm_enabled(self) -> bool { (self.0 & HCR_VM) != 0 }
    pub const fn is_aarch64_el1(self) -> bool { (self.0 & HCR_RW) != 0 }
    pub const fn routes_async_exceptions(self) -> bool {
        (self.0 & (HCR_AMO | HCR_IMO | HCR_FMO)) == (HCR_AMO | HCR_IMO | HCR_FMO)
    }
}

/// Pure-safe builder for `VTCR_EL2` Stage-2 translation control register (4 KiB granule).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtcrEl2(pub u64);

impl VtcrEl2 {
    pub const fn new_4k(t0sz: u8, ps: u8) -> Self {
        let sz = (t0sz as u64) & 0x3F;
        let sl0 = if sz <= 24 { 0b10u64 } else { 0b01u64 };
        let v = sz
            | (sl0 << 6)
            | VTCR_IRGN0_WBWA
            | VTCR_ORGN0_WBWA
            | VTCR_SH0_ISH
            | VTCR_TG0_4K
            | (((ps as u64) & 0x7) << 16)
            | VTCR_RES1;
        Self(v)
    }

    pub const fn bits(self) -> u64 { self.0 }
    pub const fn t0sz(self) -> u8 { (self.0 & 0x3F) as u8 }
    pub const fn sl0(self) -> u8 { ((self.0 >> 6) & 0x3) as u8 }
    pub const fn tg0(self) -> u8 { ((self.0 >> 14) & 0x3) as u8 }
    pub const fn ps(self) -> u8 { ((self.0 >> 16) & 0x7) as u8 }
}

/// Decodes AArch64 `ESR_EL2`, `HPFAR_EL2`, and `FAR_EL2` into an ABI `VmExitInfo`.
pub const fn decode_esr_el2(esr: u64, hpfar: u64, far: u64) -> VmExitInfo {
    let ec = ((esr >> 26) & 0x3F) as u8;
    let fault_gpa = ((hpfar & 0x0000_FFFF_FFFF_FFF0) << 8) | (far & 0xFFF);
    let (reason, gpa) = match ec {
        EC_WFI_WFE => (VmExitReason::Hlt, 0),
        EC_HVC64 | EC_SMC64 => (VmExitReason::Hypercall, 0),
        EC_DATA_ABORT_LOWER => {
            let r = if (esr & (1 << 6)) != 0 {
                VmExitReason::MmioWrite
            } else {
                VmExitReason::MmioRead
            };
            (r, fault_gpa)
        }
        EC_INST_ABORT_LOWER => (VmExitReason::Fault, fault_gpa),
        EC_MSR_MRS => {
            let r = if (esr & 1) != 0 {
                VmExitReason::IoPortIn
            } else {
                VmExitReason::IoPortOut
            };
            (r, 0)
        }
        _ => (VmExitReason::Unknown, 0),
    };
    VmExitInfo {
        reason: reason as u32,
        _pad: 0,
        gpa,
        info0: esr,
        info1: far,
    }
}

/// Returns true only when executing at AArch64 EL2 hypervisor privilege.
pub fn el2_available() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        super::vm_hypervisor_available()
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s2_pte_enforces_wx_and_encodes_page_block_mmio() {
        let wx = CapRights::WRITE.union(CapRights::EXEC);
        assert_eq!(S2Pte::page(0x4100_0000, wx), Err(SysError::InvalidRights));
        assert_eq!(S2Pte::block(0x4100_0000, wx), Err(SysError::InvalidRights));

        let rw = CapRights::READ.union(CapRights::WRITE);
        let p_rw = S2Pte::page(0x4100_2000, rw).expect("rw page");
        assert!(p_rw.is_valid() && p_rw.is_page());
        assert!(p_rw.can_read() && p_rw.can_write() && !p_rw.can_exec());
        assert!(!p_rw.is_device());
        assert_eq!(p_rw.phys_addr(), 0x4100_2000);
        assert_ne!(p_rw.bits() & S2_AF, 0);
        assert_eq!(p_rw.bits() & S2_SH_INNER, S2_SH_INNER);

        let rx = CapRights::READ.union(CapRights::EXEC);
        let p_rx = S2Pte::page(0x4200_3000, rx).expect("rx page");
        assert!(p_rx.can_read() && !p_rx.can_write() && p_rx.can_exec());

        let mmio = rw.union(CapRights::MMIO);
        let blk = S2Pte::block(0x0900_0000, mmio).expect("mmio block");
        assert!(blk.is_valid() && !blk.is_page());
        assert!(blk.is_device() && !blk.can_exec());
        assert_eq!(blk.phys_addr(), 0x0900_0000);
    }

    #[test]
    fn hcr_el2_and_vtcr_el2_bitfields() {
        let hcr = HcrEl2::guest_el1_aarch64().with_trap_wfi_wfe();
        assert!(hcr.vm_enabled());
        assert!(hcr.is_aarch64_el1());
        assert!(hcr.routes_async_exceptions());
        assert_ne!(hcr.bits() & HCR_SWIO, 0);
        assert_ne!(hcr.bits() & (HCR_TWI | HCR_TWE), 0);

        let vtcr48 = VtcrEl2::new_4k(16, 0b101);
        assert_eq!(vtcr48.t0sz(), 16);
        assert_eq!(vtcr48.sl0(), 0b10);
        assert_eq!(vtcr48.tg0(), 0);
        assert_eq!(vtcr48.ps(), 0b101);
        assert_ne!(vtcr48.bits() & VTCR_RES1, 0);

        let vtcr36 = VtcrEl2::new_4k(28, 0b010);
        assert_eq!(vtcr36.sl0(), 0b01);
        assert_eq!(vtcr36.ps(), 0b010);
    }

    #[test]
    fn decode_esr_el2_maps_mmio_hvc_wfi_inst_abort_and_sysreg() {
        let hpfar = 0x0000_0000_0009_0010; // IPA page 0x0900_1000 >> 8
        let far = 0xFFFF_0000_0000_0018;

        // DataAbortLower write (WnR=1)
        let dabt_w = ((EC_DATA_ABORT_LOWER as u64) << 26) | (1 << 6);
        let e_w = decode_esr_el2(dabt_w, hpfar, far);
        assert_eq!(e_w.reason, VmExitReason::MmioWrite as u32);
        assert_eq!(e_w.gpa, 0x0900_1018);

        // DataAbortLower read (WnR=0)
        let dabt_r = (EC_DATA_ABORT_LOWER as u64) << 26;
        let e_r = decode_esr_el2(dabt_r, hpfar, far);
        assert_eq!(e_r.reason, VmExitReason::MmioRead as u32);
        assert_eq!(e_r.gpa, 0x0900_1018);

        // HVC & SMC
        let hvc = decode_esr_el2((EC_HVC64 as u64) << 26, 0, 0);
        assert_eq!(hvc.reason, VmExitReason::Hypercall as u32);
        let smc = decode_esr_el2((EC_SMC64 as u64) << 26, 0, 0);
        assert_eq!(smc.reason, VmExitReason::Hypercall as u32);

        // WFI/WFE
        let wfi = decode_esr_el2((EC_WFI_WFE as u64) << 26, 0, 0);
        assert_eq!(wfi.reason, VmExitReason::Hlt as u32);

        // Instruction Abort Lower
        let iabt = decode_esr_el2((EC_INST_ABORT_LOWER as u64) << 26, 0x0041_0000, 0x040);
        assert_eq!(iabt.reason, VmExitReason::Fault as u32);
        assert_eq!(iabt.gpa, 0x4100_0040);

        // MSR/MRS trap
        let mrs = decode_esr_el2(((EC_MSR_MRS as u64) << 26) | 1, 0, 0);
        assert_eq!(mrs.reason, VmExitReason::IoPortIn as u32);
        let msr = decode_esr_el2((EC_MSR_MRS as u64) << 26, 0, 0);
        assert_eq!(msr.reason, VmExitReason::IoPortOut as u32);

        // Unknown EC
        let unk = decode_esr_el2(0x3Fu64 << 26, 0, 0);
        assert_eq!(unk.reason, VmExitReason::Unknown as u32);
        assert!(!el2_available());
    }
}
