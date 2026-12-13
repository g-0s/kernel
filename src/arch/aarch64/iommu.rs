//! ARM SMMUv3 hardware leaf: register offsets, STE/CD builders, CMDQ/EventQ codecs, bounded MMIO probe.

pub const IDR0: u64 = 0x0000;
pub const IDR1: u64 = 0x0004;
pub const IDR5: u64 = 0x0014;
pub const CR0: u64 = 0x0020;
pub const CR0ACK: u64 = 0x0024;
pub const GERROR: u64 = 0x0060;
pub const STRTAB_BASE: u64 = 0x0080;
pub const STRTAB_BASE_CFG: u64 = 0x0088;
pub const CMDQ_BASE: u64 = 0x0090;
pub const CMDQ_PROD: u64 = 0x0098;
pub const CMDQ_CONS: u64 = 0x009C;
pub const EVENTQ_BASE: u64 = 0x00A0;
pub const EVENTQ_PROD: u64 = 0x00A8;
pub const EVENTQ_CONS: u64 = 0x00AC;

pub const STE_VALID: u64 = 1 << 0;
pub const STE_CFG_ABORT: u64 = 0b000 << 1;
pub const STE_CFG_BYPASS: u64 = 0b100 << 1;
pub const STE_CFG_S1: u64 = 0b101 << 1;
pub const STE_CFG_S2: u64 = 0b110 << 1;
pub const STE_CFG_S1_S2: u64 = 0b111 << 1;

pub const TG0_4K: u64 = 0;
pub const SH0_ISH: u64 = 0b11;

pub const CD_VALID: u64 = 1 << 31;
pub const CD_AA64: u64 = 1 << 41;
pub const CD_R: u64 = 1 << 45;
pub const CD_A: u64 = 1 << 46;

pub const CMD_CFGI_STE: u8 = 0x03;
pub const CMD_CFGI_ALL: u8 = 0x04;
pub const CMD_TLBI_NH_ALL: u8 = 0x10;
pub const CMD_SYNC: u8 = 0x46;

const PHYS_51_4: u64 = 0x000F_FFFF_FFFF_FFF0;
const PHYS_51_6: u64 = 0x000F_FFFF_FFFF_FFC0;
const S1_D1_BASE: u64 = 0b10 | (0b01 << 2) | (0b01 << 4) | (SH0_ISH << 6) | (1 << 59);

/// 64-byte ARM SMMUv3 Stream Table Entry (STE).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuSte {
    pub dwords: [u64; 8],
}
const _: () = assert!(core::mem::size_of::<SmmuSte>() == 64);

impl SmmuSte {
    pub const fn fault_abort() -> Self {
        Self { dwords: [STE_VALID | STE_CFG_ABORT, 1 << 59, 0, 0, 0, 0, 0, 0] }
    }
    pub const fn bypass() -> Self {
        Self { dwords: [STE_VALID | STE_CFG_BYPASS, 0, 0, 0, 0, 0, 0, 0] }
    }
    pub const fn stage1(cd_pa: u64) -> Self {
        Self { dwords: [STE_VALID | STE_CFG_S1 | (cd_pa & PHYS_51_6), S1_D1_BASE, 0, 0, 0, 0, 0, 0] }
    }
    pub const fn stage2(vmid: u16, s2_ttb_pa: u64, t0sz: u8) -> Self {
        Self { dwords: [STE_VALID | STE_CFG_S2, 0, s2_cfg_dw(vmid, t0sz), s2_ttb_pa & PHYS_51_4, 0, 0, 0, 0] }
    }
    pub const fn nested(cd_pa: u64, vmid: u16, s2_ttb_pa: u64, s2_t0sz: u8) -> Self {
        Self {
            dwords: [
                STE_VALID | STE_CFG_S1_S2 | (cd_pa & PHYS_51_6), S1_D1_BASE,
                s2_cfg_dw(vmid, s2_t0sz), s2_ttb_pa & PHYS_51_4, 0, 0, 0, 0,
            ],
        }
    }
    pub const fn is_valid(&self) -> bool { (self.dwords[0] & STE_VALID) != 0 }
    pub const fn config(&self) -> u8 { ((self.dwords[0] >> 1) & 0x7) as u8 }
    pub const fn s1_context_ptr(&self) -> u64 { self.dwords[0] & PHYS_51_6 }
    pub const fn s2_vmid(&self) -> u16 { (self.dwords[2] & 0xFFFF) as u16 }
    pub const fn s2_ttb(&self) -> u64 { self.dwords[3] & PHYS_51_4 }
}

const fn s2_cfg_dw(vmid: u16, t0sz: u8) -> u64 {
    let sz = (t0sz as u64) & 0x3F;
    let sl0 = if sz <= 24 { 0b10u64 } else { 0b01u64 };
    (vmid as u64) | (sz << 32) | (sl0 << 38) | (0b01 << 40) | (0b01 << 42)
        | (SH0_ISH << 44) | (TG0_4K << 46) | (0b101 << 48) | (1 << 51) | (1 << 53) | (1 << 54) | (1 << 58)
}

/// 64-byte ARM SMMUv3 Context Descriptor (CD).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuCd {
    pub dwords: [u64; 8],
}
const _: () = assert!(core::mem::size_of::<SmmuCd>() == 64);

impl SmmuCd {
    pub const fn fault_abort() -> Self {
        Self { dwords: [(1 << 14) | (1 << 30) | CD_AA64 | CD_R | CD_A, 0, 0, 0, 0, 0, 0, 0] }
    }
    pub const fn new_stage1(ttbr0_pa: u64, asid: u16, t0sz: u8) -> Self {
        let d0 = ((t0sz as u64) & 0x3F) | (TG0_4K << 6) | (0b01 << 8) | (0b01 << 10)
            | (SH0_ISH << 12) | (1 << 30) | CD_VALID | (0b101 << 32) | (1 << 35) | (1 << 36)
            | CD_AA64 | CD_R | CD_A | (1 << 47) | ((asid as u64) << 48);
        Self { dwords: [d0, ttbr0_pa & PHYS_51_4, 0, 0x00FF, 0, 0, 0, 0] }
    }
    pub const fn is_valid(&self) -> bool { (self.dwords[0] & CD_VALID) != 0 }
    pub const fn t0sz(&self) -> u8 { (self.dwords[0] & 0x3F) as u8 }
    pub const fn tg0(&self) -> u8 { ((self.dwords[0] >> 6) & 0x3) as u8 }
    pub const fn sh0(&self) -> u8 { ((self.dwords[0] >> 12) & 0x3) as u8 }
    pub const fn asid(&self) -> u16 { (self.dwords[0] >> 48) as u16 }
    pub const fn ttb0(&self) -> u64 { self.dwords[1] & PHYS_51_4 }
}

/// 16-byte ARM SMMUv3 Command Queue entry.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuCmd {
    pub dwords: [u64; 2],
}
const _: () = assert!(core::mem::size_of::<SmmuCmd>() == 16);

impl SmmuCmd {
    pub const fn cfgi_ste(stream_id: u32, leaf: bool) -> Self {
        Self { dwords: [(CMD_CFGI_STE as u64) | ((stream_id as u64) << 32), leaf as u64] }
    }
    pub const fn cfgi_all() -> Self {
        Self { dwords: [CMD_CFGI_ALL as u64, 31] }
    }
    pub const fn tlbi_nh_all(vmid: u16) -> Self {
        Self { dwords: [(CMD_TLBI_NH_ALL as u64) | ((vmid as u64) << 32), 0] }
    }
    pub const fn sync(cs: u8) -> Self {
        Self { dwords: [(CMD_SYNC as u64) | (((cs as u64) & 0x3) << 12), 0] }
    }
    pub const fn opcode(&self) -> u8 { (self.dwords[0] & 0xFF) as u8 }
}

/// Decoded 32-byte ARM SMMUv3 Event Queue fault record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuEvent {
    pub stream_id: u32,
    pub ssec: bool,
    pub input_addr: u64,
    pub event_code: u8,
}

impl SmmuEvent {
    pub const fn decode(raw: [u64; 4]) -> Self {
        Self {
            stream_id: (raw[0] >> 32) as u32,
            ssec: ((raw[0] >> 10) & 1) != 0,
            input_addr: raw[2],
            event_code: (raw[0] & 0xFF) as u8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuV3Caps {
    pub idr0: u32,
    pub idr1: u32,
    pub idr5: u32,
}

/// Probes an SMMUv3 MMIO register frame after validating non-zero 4 KiB alignment and IDs.
pub fn probe_smmu_v3(base_pa: u64) -> Option<SmmuV3Caps> {
    if base_pa == 0 || (base_pa & 0xFFF) != 0 {
        return None;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        // SAFETY: `base_pa` is non-zero and 4 KiB-aligned; IDR0/IDR1/IDR5 are read-only SMMUv3 ID regs.
        let (idr0, idr1, idr5) = unsafe {
            (
                core::ptr::read_volatile((base_pa + IDR0) as *const u32),
                core::ptr::read_volatile((base_pa + IDR1) as *const u32),
                core::ptr::read_volatile((base_pa + IDR5) as *const u32),
            )
        };
        if idr0 == 0 || idr0 == 0xFFFF_FFFF {
            return None;
        }
        Some(SmmuV3Caps { idr0, idr1, idr5 })
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}

fn le16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le64(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Scans an ACPI `IORT` table for a type-4 SMMUv3 node and returns its non-zero 4 KiB-aligned base.
pub fn parse_iort_smmu_base(iort: &[u8]) -> Option<u64> {
    if iort.len() < 48 || iort.get(0..4) != Some(b"IORT".as_slice()) {
        return None;
    }
    let total = le32(iort, 4)? as usize;
    if total < 48 || total > iort.len() {
        return None;
    }
    let node_count = le32(iort, 36)?.min(256);
    let mut off = le32(iort, 40)? as usize;
    if off < 48 || off > total {
        return None;
    }
    for _ in 0..node_count {
        if off.checked_add(16).is_none_or(|e| e > total) {
            return None;
        }
        let ntype = *iort.get(off)?;
        let nlen = le16(iort, off + 1)? as usize;
        let next = off.checked_add(nlen)?;
        if nlen < 16 || next > total {
            return None;
        }
        if ntype == 4 {
            if nlen < 24 {
                return None;
            }
            let base = le64(iort, off + 16)?;
            if base != 0 && (base & 0xFFF) == 0 {
                return Some(base);
            }
        }
        off = next;
    }
    None
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn acpi_sum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn phys_slice(pa: u64, len: usize) -> Option<&'static [u8]> {
    if pa < 0x1000 || pa >= (1u64 << 48) || len == 0 || len > 65536 {
        return None;
    }
    pa.checked_add(len as u64).filter(|&end| end <= (1u64 << 48))?;
    // SAFETY: `pa..pa+len` is a bounded, non-null firmware ACPI region identity-mapped by UEFI.
    Some(unsafe { core::slice::from_raw_parts(pa as *const u8, len) })
}

/// Scans ACPI RSDP -> XSDT/RSDT -> `IORT` -> SMMUv3 node and probes MMIO hardware registers.
pub fn discover_iommu_hw(rsdp_phys: u64) -> &'static [u8] {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let Some(r20) = phys_slice(rsdp_phys, 20) else { return b"none"; };
        if r20.get(0..8) != Some(b"RSD PTR ".as_slice()) || !acpi_sum_ok(r20) {
            return b"none";
        }
        let (use_xsdt, sdt_phys) = if r20[15] >= 2 {
            let Some(r36) = phys_slice(rsdp_phys, 36) else { return b"none"; };
            let rlen = le32(r36, 20).map_or(0, |v| v as usize);
            if !(36..=4096).contains(&rlen) { return b"none"; }
            let Some(full) = phys_slice(rsdp_phys, rlen) else { return b"none"; };
            if !acpi_sum_ok(full) { return b"none"; }
            match le64(r36, 24) {
                Some(x) if x != 0 => (true, x),
                _ => (false, le32(r20, 16).map_or(0, |v| v as u64)),
            }
        } else {
            (false, le32(r20, 16).map_or(0, |v| v as u64))
        };
        let Some(sdt_hdr) = phys_slice(sdt_phys, 36) else { return b"none"; };
        let exp = if use_xsdt { b"XSDT" } else { b"RSDT" };
        if sdt_hdr.get(0..4) != Some(exp.as_slice()) { return b"none"; }
        let sdt_len = le32(sdt_hdr, 4).map_or(0, |v| v as usize);
        if !(36..=65536).contains(&sdt_len) { return b"none"; }
        let Some(sdt) = phys_slice(sdt_phys, sdt_len) else { return b"none"; };
        if !acpi_sum_ok(sdt) { return b"none"; }
        let stride = if use_xsdt { 8usize } else { 4usize };
        let count = ((sdt_len - 36) / stride).min(64);
        for i in 0..count {
            let off = 36 + i * stride;
            let tbl_pa = if use_xsdt { le64(sdt, off) } else { le32(sdt, off).map(|v| v as u64) };
            let Some(pa) = tbl_pa else { continue; };
            let Some(hdr) = phys_slice(pa, 36) else { continue; };
            if hdr.get(0..4) != Some(b"IORT".as_slice()) { continue; }
            let tlen = le32(hdr, 4).map_or(0, |v| v as usize);
            if !(48..=65536).contains(&tlen) { continue; }
            let Some(iort) = phys_slice(pa, tlen) else { continue; };
            if !acpi_sum_ok(iort) { continue; }
            if let Some(base) = parse_iort_smmu_base(iort) {
                if probe_smmu_v3(base).is_some() { return b"smmuv3"; }
            }
        }
        b"none"
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = rsdp_phys;
        b"none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ste_stage1_stage2_nested_and_fault_abort_layouts() {
        assert_eq!(core::mem::size_of::<SmmuSte>(), 64);
        assert_eq!(core::mem::align_of::<SmmuSte>(), 64);

        let abort = SmmuSte::fault_abort();
        assert!(abort.is_valid());
        assert_eq!(abort.config(), 0b000);

        let bypass = SmmuSte::bypass();
        assert!(bypass.is_valid());
        assert_eq!(bypass.config(), 0b100);

        let s1 = SmmuSte::stage1(0x4123_4580);
        assert!(s1.is_valid());
        assert_eq!(s1.config(), 0b101);
        assert_eq!(s1.s1_context_ptr(), 0x4123_4580);
        assert_eq!((s1.dwords[1] >> 6) & 0x3, SH0_ISH);
        assert_ne!(s1.dwords[1] & (1 << 59), 0); // S1STALLD fault-abort

        let s2 = SmmuSte::stage2(0x1234, 0x8000_2000, 16);
        assert!(s2.is_valid());
        assert_eq!(s2.config(), 0b110);
        assert_eq!(s2.s2_vmid(), 0x1234);
        assert_eq!(s2.s2_ttb(), 0x8000_2000);
        assert_eq!((s2.dwords[2] >> 32) & 0x3F, 16);
        assert_eq!((s2.dwords[2] >> 44) & 0x3, SH0_ISH);
        assert_eq!((s2.dwords[2] >> 46) & 0x3, TG0_4K);
        assert_ne!(s2.dwords[2] & (1 << 51), 0); // S2AA64
        assert_eq!(s2.dwords[2] & (1 << 57), 0); // no stall
        assert_ne!(s2.dwords[2] & (1 << 58), 0); // record fault

        let nested = SmmuSte::nested(0x4100_0040, 7, 0x4200_1000, 25);
        assert_eq!(nested.config(), 0b111);
        assert_eq!(nested.s1_context_ptr(), 0x4100_0040);
        assert_eq!(nested.s2_vmid(), 7);
        assert_eq!(nested.s2_ttb(), 0x4200_1000);
        assert_eq!((nested.dwords[2] >> 38) & 0x3, 0b01); // SL0=1 for T0SZ=25
    }

    #[test]
    fn cd_stage1_and_fault_abort_layouts() {
        assert_eq!(core::mem::size_of::<SmmuCd>(), 64);
        assert_eq!(core::mem::align_of::<SmmuCd>(), 64);

        let abort = SmmuCd::fault_abort();
        assert!(!abort.is_valid());
        assert_ne!(abort.dwords[0] & CD_R, 0);
        assert_ne!(abort.dwords[0] & CD_A, 0);

        let cd = SmmuCd::new_stage1(0x4400_5000, 42, 16);
        assert!(cd.is_valid());
        assert_eq!(cd.t0sz(), 16);
        assert_eq!(cd.tg0(), TG0_4K as u8);
        assert_eq!(cd.sh0(), SH0_ISH as u8);
        assert_eq!(cd.asid(), 42);
        assert_eq!(cd.ttb0(), 0x4400_5000);
        assert_ne!(cd.dwords[0] & CD_AA64, 0);
        assert_ne!(cd.dwords[0] & CD_A, 0);
    }

    #[test]
    fn cmd_encoders_and_event_decoder() {
        assert_eq!(core::mem::size_of::<SmmuCmd>(), 16);

        let c1 = SmmuCmd::cfgi_ste(0x0108, true);
        assert_eq!(c1.opcode(), CMD_CFGI_STE);
        assert_eq!(c1.dwords[0] >> 32, 0x0108);
        assert_eq!(c1.dwords[1], 1);

        let c2 = SmmuCmd::cfgi_all();
        assert_eq!(c2.opcode(), CMD_CFGI_ALL);
        assert_eq!(c2.dwords[1], 31);

        let c3 = SmmuCmd::tlbi_nh_all(9);
        assert_eq!(c3.opcode(), CMD_TLBI_NH_ALL);
        assert_eq!((c3.dwords[0] >> 32) & 0xFFFF, 9);

        let c4 = SmmuCmd::sync(2);
        assert_eq!(c4.opcode(), CMD_SYNC);
        assert_eq!((c4.dwords[0] >> 12) & 0x3, 2);

        let raw_evt = [
            (0x0200u64 << 32) | (1u64 << 10) | 0x10u64, // F_TRANSLATION, SSec=1, SID=0x200
            0,
            0xDEAD_BEEF_1000,
            0,
        ];
        let evt = SmmuEvent::decode(raw_evt);
        assert_eq!(evt.event_code, 0x10);
        assert!(evt.ssec);
        assert_eq!(evt.stream_id, 0x0200);
        assert_eq!(evt.input_addr, 0xDEAD_BEEF_1000);
    }

    #[test]
    fn probe_smmu_v3_rejects_null_and_misaligned() {
        assert_eq!(probe_smmu_v3(0), None);
        assert_eq!(probe_smmu_v3(0x0905_0004), None);
        assert_eq!(probe_smmu_v3(0x0905_0000), None);
    }

    #[test]
    fn register_offsets_match_arm_smmuv3_spec() {
        assert_eq!(IDR0, 0x0000);
        assert_eq!(IDR1, 0x0004);
        assert_eq!(IDR5, 0x0014);
        assert_eq!(CR0, 0x0020);
        assert_eq!(CR0ACK, 0x0024);
        assert_eq!(GERROR, 0x0060);
        assert_eq!(STRTAB_BASE, 0x0080);
        assert_eq!(STRTAB_BASE_CFG, 0x0088);
        assert_eq!(CMDQ_BASE, 0x0090);
        assert_eq!(CMDQ_PROD, 0x0098);
        assert_eq!(CMDQ_CONS, 0x009C);
        assert_eq!(EVENTQ_BASE, 0x00A0);
        assert_eq!(EVENTQ_PROD, 0x00A8);
        assert_eq!(EVENTQ_CONS, 0x00AC);
    }

    #[test]
    fn parse_iort_smmu_base_valid_and_malformed() {
        // Valid IORT with a non-SMMU node (type 2 PCI RC, 32 bytes) followed by SMMUv3 (type 4, 68 bytes).
        let mut buf = [0u8; 48 + 32 + 68];
        let blen = buf.len() as u32;
        buf[0..4].copy_from_slice(b"IORT");
        buf[4..8].copy_from_slice(&blen.to_le_bytes());
        buf[36..40].copy_from_slice(&2u32.to_le_bytes());
        buf[40..44].copy_from_slice(&48u32.to_le_bytes());
        // Node 0: type 2, len 32
        buf[48] = 2;
        buf[49..51].copy_from_slice(&32u16.to_le_bytes());
        // Node 1: type 4 (SMMUv3), len 68, base 0x0905_0000
        let n1 = 48 + 32;
        buf[n1] = 4;
        buf[n1 + 1..n1 + 3].copy_from_slice(&68u16.to_le_bytes());
        buf[n1 + 16..n1 + 24].copy_from_slice(&0x0905_0000u64.to_le_bytes());
        assert_eq!(parse_iort_smmu_base(&buf), Some(0x0905_0000));

        // Truncated buffer rejected.
        assert_eq!(parse_iort_smmu_base(&buf[..47]), None);
        assert_eq!(parse_iort_smmu_base(&buf[..buf.len() - 1]), None);

        // Wrong signature rejected.
        let mut bad_sig = buf;
        bad_sig[0..4].copy_from_slice(b"DMAR");
        assert_eq!(parse_iort_smmu_base(&bad_sig), None);

        // Misaligned or zero base rejected.
        let mut mis = buf;
        mis[n1 + 16..n1 + 24].copy_from_slice(&0x0905_0004u64.to_le_bytes());
        assert_eq!(parse_iort_smmu_base(&mis), None);
        mis[n1 + 16..n1 + 24].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_iort_smmu_base(&mis), None);

        // Malformed zero-length node rejected (no infinite loop).
        let mut bad_len = buf;
        bad_len[49..51].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_iort_smmu_base(&bad_len), None);

        // Truncated SMMUv3 node (<24 bytes) rejected.
        let mut short_smmu = [0u8; 48 + 16];
        let slen = short_smmu.len() as u32;
        short_smmu[0..4].copy_from_slice(b"IORT");
        short_smmu[4..8].copy_from_slice(&slen.to_le_bytes());
        short_smmu[36..40].copy_from_slice(&1u32.to_le_bytes());
        short_smmu[40..44].copy_from_slice(&48u32.to_le_bytes());
        short_smmu[48] = 4;
        short_smmu[49..51].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(parse_iort_smmu_base(&short_smmu), None);

        assert_eq!(discover_iommu_hw(0), b"none");
    }
}
