//! x86_64 VMX/SVM virtualization leaf: pure-safe EPT/NPT PTE builders and VM-exit decoders.

use g_0s_abi::{CapRights, SysError, VmExitInfo, VmExitReason};

pub const EPT_R: u64 = 1 << 0;
pub const EPT_W: u64 = 1 << 1;
pub const EPT_X: u64 = 1 << 2;
pub const EPT_MT_UC: u64 = 0 << 3;
pub const EPT_MT_WB: u64 = 6 << 3;
pub const EPT_IPAT: u64 = 1 << 6;
pub const EPT_LARGE_PAGE: u64 = 1 << 7;

pub const NPT_P: u64 = 1 << 0;
pub const NPT_RW: u64 = 1 << 1;
pub const NPT_US: u64 = 1 << 2;
pub const NPT_PWT: u64 = 1 << 3;
pub const NPT_PCD: u64 = 1 << 4;
pub const NPT_NX: u64 = 1 << 63;

const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

pub const VMX_EXIT_EXT_INTR: u32 = 1;
pub const VMX_EXIT_INTR_WINDOW: u32 = 7;
pub const VMX_EXIT_HLT: u32 = 12;
pub const VMX_EXIT_VMCALL: u32 = 18;
pub const VMX_EXIT_IO: u32 = 30;
pub const VMX_EXIT_EPT_VIOLATION: u32 = 48;
pub const VMX_EXIT_EPT_MISCONFIG: u32 = 49;

pub const SVM_EXIT_INTR: u64 = 0x60;
pub const SVM_EXIT_HLT: u64 = 0x78;
pub const SVM_EXIT_IOIO: u64 = 0x7B;
pub const SVM_EXIT_VMMCALL: u64 = 0x81;
pub const SVM_EXIT_NPF: u64 = 0x400;

/// Intel VT-x Extended Page Table (EPT) 4 KiB leaf/table descriptor enforcing W^X.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EptPte(pub u64);
const _: () = assert!(core::mem::size_of::<EptPte>() == 8);

impl EptPte {
    pub const fn new(pa: u64, rights: CapRights) -> Result<Self, SysError> {
        if rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        let mut v = pa & PHYS_MASK;
        if rights.contains(CapRights::READ) {
            v |= EPT_R;
        }
        if rights.contains(CapRights::WRITE) {
            v |= EPT_W;
        }
        if rights.contains(CapRights::MMIO) {
            v |= EPT_MT_UC | EPT_IPAT;
        } else {
            v |= EPT_MT_WB;
            if rights.contains(CapRights::EXEC) {
                v |= EPT_X;
            }
        }
        Ok(Self(v))
    }

    pub const fn table(next_pa: u64) -> Self {
        Self((next_pa & PHYS_MASK) | EPT_R | EPT_W | EPT_X)
    }

    pub const fn bits(self) -> u64 { self.0 }
    pub const fn can_read(self) -> bool { (self.0 & EPT_R) != 0 }
    pub const fn can_write(self) -> bool { (self.0 & EPT_W) != 0 }
    pub const fn can_exec(self) -> bool { (self.0 & EPT_X) != 0 }
    pub const fn mem_type(self) -> u8 { ((self.0 >> 3) & 0x7) as u8 }
    pub const fn phys_addr(self) -> u64 { self.0 & PHYS_MASK }
}

/// Decodes an Intel VMX exit reason, exit qualification, and guest physical address.
pub const fn decode_vmx_exit(basic_reason: u32, qual: u64, guest_phys: u64) -> VmExitInfo {
    let (reason, gpa) = match basic_reason {
        VMX_EXIT_HLT => (VmExitReason::Hlt, 0),
        VMX_EXIT_VMCALL => (VmExitReason::Hypercall, 0),
        VMX_EXIT_IO => {
            let r = if (qual & (1 << 3)) != 0 {
                VmExitReason::IoPortIn
            } else {
                VmExitReason::IoPortOut
            };
            (r, 0)
        }
        VMX_EXIT_EPT_VIOLATION => {
            let r = if (qual & (1 << 1)) != 0 {
                VmExitReason::MmioWrite
            } else {
                VmExitReason::MmioRead
            };
            (r, guest_phys)
        }
        VMX_EXIT_EPT_MISCONFIG => (VmExitReason::Fault, guest_phys),
        VMX_EXIT_EXT_INTR | VMX_EXIT_INTR_WINDOW => (VmExitReason::IrqWindow, 0),
        _ => (VmExitReason::Unknown, 0),
    };
    VmExitInfo {
        reason: reason as u32,
        _pad: 0,
        gpa,
        info0: qual,
        info1: basic_reason as u64,
    }
}

/// AMD-V Nested Page Table (NPT) 4 KiB descriptor enforcing strict W^X.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptPte(pub u64);
const _: () = assert!(core::mem::size_of::<NptPte>() == 8);

impl NptPte {
    pub const fn new(pa: u64, rights: CapRights) -> Result<Self, SysError> {
        if rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        let mut v = (pa & PHYS_MASK) | NPT_P | NPT_US;
        if rights.contains(CapRights::WRITE) {
            v |= NPT_RW;
        }
        if rights.contains(CapRights::MMIO) {
            v |= NPT_PCD | NPT_PWT | NPT_NX;
        } else if !rights.contains(CapRights::EXEC) {
            v |= NPT_NX;
        }
        Ok(Self(v))
    }

    pub const fn table(next_pa: u64) -> Self {
        Self((next_pa & PHYS_MASK) | NPT_P | NPT_RW | NPT_US)
    }

    pub const fn bits(self) -> u64 { self.0 }
    pub const fn is_present(self) -> bool { (self.0 & NPT_P) != 0 }
    pub const fn is_writable(self) -> bool { (self.0 & NPT_RW) != 0 }
    pub const fn is_user(self) -> bool { (self.0 & NPT_US) != 0 }
    pub const fn is_nx(self) -> bool { (self.0 & NPT_NX) != 0 }
    pub const fn phys_addr(self) -> u64 { self.0 & PHYS_MASK }
}

/// Decodes an AMD SVM `VMEXIT` code, `EXITINFO1`, and `EXITINFO2`.
pub const fn decode_svm_exit(exit_code: u64, info1: u64, info2: u64) -> VmExitInfo {
    let (reason, gpa) = match exit_code {
        SVM_EXIT_HLT => (VmExitReason::Hlt, 0),
        SVM_EXIT_VMMCALL => (VmExitReason::Hypercall, 0),
        SVM_EXIT_IOIO => {
            let r = if (info1 & 1) != 0 {
                VmExitReason::IoPortIn
            } else {
                VmExitReason::IoPortOut
            };
            (r, 0)
        }
        SVM_EXIT_NPF => {
            let r = if (info1 & (1 << 1)) != 0 {
                VmExitReason::MmioWrite
            } else {
                VmExitReason::MmioRead
            };
            (r, info2)
        }
        SVM_EXIT_INTR => (VmExitReason::IrqWindow, 0),
        _ => (VmExitReason::Unknown, 0),
    };
    VmExitInfo {
        reason: reason as u32,
        _pad: 0,
        gpa,
        info0: info1,
        info1: info2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ept_and_npt_enforce_wx_and_encode_permissions() {
        let wx = CapRights::WRITE.union(CapRights::EXEC);
        assert_eq!(EptPte::new(0x1000_0000, wx), Err(SysError::InvalidRights));
        assert_eq!(NptPte::new(0x1000_0000, wx), Err(SysError::InvalidRights));

        let rw = CapRights::READ.union(CapRights::WRITE);
        let ept_rw = EptPte::new(0x2000_4000, rw).expect("ept rw");
        assert!(ept_rw.can_read() && ept_rw.can_write() && !ept_rw.can_exec());
        assert_eq!(ept_rw.mem_type(), 6);
        assert_eq!(ept_rw.phys_addr(), 0x2000_4000);

        let rx = CapRights::READ.union(CapRights::EXEC);
        let ept_rx = EptPte::new(0x2000_5000, rx).expect("ept rx");
        assert!(ept_rx.can_read() && !ept_rx.can_write() && ept_rx.can_exec());

        let mmio = rw.union(CapRights::MMIO);
        let ept_mmio = EptPte::new(0xFED0_0000, mmio).expect("ept mmio");
        assert_eq!(ept_mmio.mem_type(), 0);
        assert!(!ept_mmio.can_exec());

        let npt_rw = NptPte::new(0x3000_1000, rw).expect("npt rw");
        assert!(npt_rw.is_present() && npt_rw.is_writable() && npt_rw.is_user() && npt_rw.is_nx());
        assert_eq!(npt_rw.phys_addr(), 0x3000_1000);

        let npt_rx = NptPte::new(0x3000_2000, rx).expect("npt rx");
        assert!(npt_rx.is_present() && !npt_rx.is_writable() && !npt_rx.is_nx());

        let npt_mmio = NptPte::new(0xFEE0_0000, mmio).expect("npt mmio");
        assert!(npt_mmio.is_nx());
        assert_ne!(npt_mmio.bits() & (NPT_PCD | NPT_PWT), 0);
    }

    #[test]
    fn decode_vmx_and_svm_exits() {
        assert_eq!(decode_vmx_exit(12, 0, 0).reason, VmExitReason::Hlt as u32);
        assert_eq!(decode_vmx_exit(18, 0, 0).reason, VmExitReason::Hypercall as u32);
        assert_eq!(decode_vmx_exit(30, 1 << 3, 0).reason, VmExitReason::IoPortIn as u32);
        assert_eq!(decode_vmx_exit(30, 0, 0).reason, VmExitReason::IoPortOut as u32);

        let ept_w = decode_vmx_exit(48, 1 << 1, 0xFEC0_0010);
        assert_eq!((ept_w.reason, ept_w.gpa), (VmExitReason::MmioWrite as u32, 0xFEC0_0010));
        let ept_r = decode_vmx_exit(48, 1 << 0, 0xFEC0_0000);
        assert_eq!((ept_r.reason, ept_r.gpa), (VmExitReason::MmioRead as u32, 0xFEC0_0000));
        let mis = decode_vmx_exit(49, 0, 0x5000_0000);
        assert_eq!((mis.reason, mis.gpa), (VmExitReason::Fault as u32, 0x5000_0000));
        assert_eq!(decode_vmx_exit(1, 0, 0).reason, VmExitReason::IrqWindow as u32);
        assert_eq!(decode_vmx_exit(7, 0, 0).reason, VmExitReason::IrqWindow as u32);
        assert_eq!(decode_vmx_exit(99, 0, 0).reason, VmExitReason::Unknown as u32);

        assert_eq!(decode_svm_exit(0x78, 0, 0).reason, VmExitReason::Hlt as u32);
        assert_eq!(decode_svm_exit(0x81, 0, 0).reason, VmExitReason::Hypercall as u32);
        assert_eq!(decode_svm_exit(0x7B, 1, 0).reason, VmExitReason::IoPortIn as u32);
        assert_eq!(decode_svm_exit(0x7B, 0, 0).reason, VmExitReason::IoPortOut as u32);
        let npf_w = decode_svm_exit(0x400, 1 << 1, 0x4000_2000);
        assert_eq!((npf_w.reason, npf_w.gpa), (VmExitReason::MmioWrite as u32, 0x4000_2000));
        let npf_r = decode_svm_exit(0x400, 0, 0x4000_1000);
        assert_eq!((npf_r.reason, npf_r.gpa), (VmExitReason::MmioRead as u32, 0x4000_1000));
        assert_eq!(decode_svm_exit(0x60, 0, 0).reason, VmExitReason::IrqWindow as u32);
        assert_eq!(decode_svm_exit(0x999, 0, 0).reason, VmExitReason::Unknown as u32);
    }
}
