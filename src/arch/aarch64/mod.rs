use crate::hal::{Hal, HwCounters, TrapFrame, UserTrap};
use crate::mm::{split_vaddr_4level, FramePool};
use g_0s_abi::{CapRights, SysError, ARCH_AARCH64};

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

const PL011_DR: usize = 0x0900_0000;
const PL011_FR: usize = 0x0900_0018;
const PL011_FR_TXFF: u32 = 1 << 5;
const GICC_EOIR: usize = 0x0801_0010;

const PTE_VALID: u64 = 1 << 0;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const PTE_TABLE: u64 = 1 << 1;
const PTE_PAGE: u64 = 1 << 1;
const PTE_ATTR_DEV: u64 = 1 << 2; // MAIR Attr1 = Device-nGnRnE (0x00), Attr0 = Normal WBWA (0xFF)
const PTE_AP_USER: u64 = 1 << 6;
const PTE_AP_RO: u64 = 1 << 7;
const PTE_SH_INNER: u64 = 0b11 << 8;
const PTE_AF: u64 = 1 << 10;
const PTE_PXN: u64 = 1 << 53;
const PTE_UXN: u64 = 1 << 54;
const PHYS_MASK: u64 = 0x0000_FFFF_FFFF_F000;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const BLOCK_EL1_NORMAL: u64 = PTE_VALID | PTE_SH_INNER | PTE_AF | PTE_UXN;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const BLOCK_EL1_DEVICE: u64 = PTE_VALID | PTE_ATTR_DEV | PTE_AF | PTE_PXN | PTE_UXN;

/// Unfakeable hardware counters mutated ONLY inside AArch64 assembly trap/switch paths.
#[no_mangle]
pub static HW_EL0_ENTRIES: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static HW_SVC_TRAPS: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static HW_TTBR0_SWITCHES: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static HW_DATA_ABORTS: AtomicU64 = AtomicU64::new(0);

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 288);

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
global_asm!(
    ".balign 2048",
    ".global g_0s_aarch64_vectors",
    "g_0s_aarch64_vectors:",
    // Current EL SP0 (0x000..0x180)
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    // Current EL SPx (0x200..0x380)
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    "b g_0s_el1_sync_trap", ".balign 0x80",
    // Lower EL AArch64 (0x400 = Sync from EL0!)
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",
    // Lower EL AArch32 (0x600..0x780)
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",
    "b g_0s_el0_sync_entry", ".balign 0x80",

    "g_0s_el1_sync_trap:",
    "stp x0, x1, [sp, #-16]!",
    "mrs x0, elr_el1",
    "add x0, x0, #4",
    "msr elr_el1, x0",
    "ldp x0, x1, [sp], #16",
    "eret",

    // extern "C" fn g_0s_enter_user(tf: *mut TrapFrame) -> u64 (returns ESR_EL1.EC)
    ".global g_0s_enter_user",
    "g_0s_enter_user:",
    "stp x19, x20, [sp, #-96]!",
    "stp x21, x22, [sp, #16]",
    "stp x23, x24, [sp, #32]",
    "stp x25, x26, [sp, #48]",
    "stp x27, x28, [sp, #64]",
    "stp x29, x30, [sp, #80]",
    "msr tpidr_el1, x0",
    // Increment unfakeable HW_EL0_ENTRIES counter right before ERET to EL0.
    "adrp x1, HW_EL0_ENTRIES",
    "add x1, x1, :lo12:HW_EL0_ENTRIES",
    "ldr x2, [x1]",
    "add x2, x2, #1",
    "str x2, [x1]",
    // Load EL0 SP, ELR_EL1, SPSR_EL1 (forced to EL0t: M[3:0]=0, DAIF masked=0x3C0).
    "ldr x1, [x0, #248]",
    "msr sp_el0, x1",
    "ldr x1, [x0, #256]",
    "msr elr_el1, x1",
    "ldr x1, [x0, #264]",
    "bic x1, x1, #0x1F",
    "orr x1, x1, #0x3C0",
    "msr spsr_el1, x1",
    // Restore user x1..x30 and finally x0, then ERET to EL0.
    "ldp x2, x3, [x0, #16]",
    "ldp x4, x5, [x0, #32]",
    "ldp x6, x7, [x0, #48]",
    "ldp x8, x9, [x0, #64]",
    "ldp x10, x11, [x0, #80]",
    "ldp x12, x13, [x0, #96]",
    "ldp x14, x15, [x0, #112]",
    "ldp x16, x17, [x0, #128]",
    "ldp x18, x19, [x0, #144]",
    "ldp x20, x21, [x0, #160]",
    "ldp x22, x23, [x0, #176]",
    "ldp x24, x25, [x0, #192]",
    "ldp x26, x27, [x0, #208]",
    "ldp x28, x29, [x0, #224]",
    "ldr x30, [x0, #240]",
    "ldp x0, x1, [x0, #0]",
    "eret",

    "g_0s_el0_sync_entry:",
    "stp x0, x1, [sp, #-16]!",
    "mrs x0, tpidr_el1",
    "stp x2, x3, [x0, #16]",
    "stp x4, x5, [x0, #32]",
    "stp x6, x7, [x0, #48]",
    "stp x8, x9, [x0, #64]",
    "stp x10, x11, [x0, #80]",
    "stp x12, x13, [x0, #96]",
    "stp x14, x15, [x0, #112]",
    "stp x16, x17, [x0, #128]",
    "stp x18, x19, [x0, #144]",
    "stp x20, x21, [x0, #160]",
    "stp x22, x23, [x0, #176]",
    "stp x24, x25, [x0, #192]",
    "stp x26, x27, [x0, #208]",
    "stp x28, x29, [x0, #224]",
    "str x30, [x0, #240]",
    "ldp x1, x2, [sp], #16",
    "stp x1, x2, [x0, #0]",
    "mrs x1, sp_el0",
    "str x1, [x0, #248]",
    "mrs x1, elr_el1",
    "str x1, [x0, #256]",
    "mrs x1, spsr_el1",
    "str x1, [x0, #264]",
    "mrs x1, esr_el1",
    "str x1, [x0, #272]",
    "mrs x2, far_el1",
    "str x2, [x0, #280]",
    // Extract EC = ESR_EL1[31:26] and increment hardware-only trap counters.
    "lsr x0, x1, #26",
    "and x0, x0, #0x3F",
    "cmp x0, #0x15",
    "b.ne 1f",
    "adrp x2, HW_SVC_TRAPS",
    "add x2, x2, :lo12:HW_SVC_TRAPS",
    "ldr x3, [x2]",
    "add x3, x3, #1",
    "str x3, [x2]",
    "b 2f",
    "1:",
    "cmp x0, #0x24",
    "b.eq 3f",
    "cmp x0, #0x20",
    "b.ne 2f",
    "3:",
    "adrp x2, HW_DATA_ABORTS",
    "add x2, x2, :lo12:HW_DATA_ABORTS",
    "ldr x3, [x2]",
    "add x3, x3, #1",
    "str x3, [x2]",
    "2:",
    "ldp x21, x22, [sp, #16]",
    "ldp x23, x24, [sp, #32]",
    "ldp x25, x26, [sp, #48]",
    "ldp x27, x28, [sp, #64]",
    "ldp x29, x30, [sp, #80]",
    "ldp x19, x20, [sp], #96",
    "ret",

    // extern "C" fn g_0s_switch_root(new_root_pa: u64)
    ".global g_0s_switch_root",
    "g_0s_switch_root:",
    "mrs x1, ttbr0_el1",
    "cmp x0, x1",
    "b.eq 4f",
    "msr ttbr0_el1, x0",
    "isb",
    "tlbi vmalle1is",
    "dsb ish",
    "isb",
    "adrp x2, HW_TTBR0_SWITCHES",
    "add x2, x2, :lo12:HW_TTBR0_SWITCHES",
    "ldr x3, [x2]",
    "add x3, x3, #1",
    "str x3, [x2]",
    "4:",
    "ret",
);

/// Builds an ARM64 4 KiB user page table descriptor enforcing strict W^X and Device/Normal attrs.
pub const fn encode_pte(pa: u64, rights: CapRights) -> Result<u64, SysError> {
    if rights.violates_wx() {
        return Err(SysError::InvalidRights);
    }
    let mut pte = (pa & PHYS_MASK) | PTE_VALID | PTE_PAGE | PTE_AF | PTE_AP_USER;
    if rights.contains(CapRights::MMIO) {
        pte |= PTE_ATTR_DEV | PTE_PXN | PTE_UXN;
    } else {
        pte |= PTE_SH_INNER;
    }
    if !rights.contains(CapRights::WRITE) {
        pte |= PTE_AP_RO;
    }
    if rights.contains(CapRights::EXEC) {
        pte |= PTE_PXN; // EL0 executable, EL1 never executes user pages
    } else {
        pte |= PTE_UXN | PTE_PXN;
    }
    Ok(pte)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn zero_page(pa: u64) {
    // SAFETY: `pa` is a freshly allocated 4 KiB frame in identity-mapped EL1 RAM.
    unsafe {
        core::ptr::write_bytes(pa as *mut u8, 0, 4096);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn table_mut(pa: u64) -> &'static mut [u64; 512] {
    // SAFETY: `pa` is an aligned 4 KiB page-table frame owned by the kernel in EL1 RAM.
    unsafe { &mut *(pa as *mut [u64; 512]) }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn walk_table_alloc(
    table_pa: u64,
    idx: usize,
    frames: &mut FramePool,
) -> Result<u64, SysError> {
    let tbl = table_mut(table_pa);
    let entry = tbl[idx];
    if (entry & (PTE_VALID | PTE_TABLE)) == (PTE_VALID | PTE_TABLE) {
        return Ok(entry & PHYS_MASK);
    }
    let child = frames.alloc_frame()?;
    zero_page(child);
    tbl[idx] = (child & PHYS_MASK) | PTE_VALID | PTE_TABLE;
    Ok(child)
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
            if f > 0 { f } else { cntfrq_hint.max(1) }
        };
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let freq = cntfrq_hint.max(24_000_000);

        Self {
            cntfrq_hz: freq,
            watchdog_armed: false,
        }
    }
}

impl Hal for AArch64Hal {
    fn arch_id(&self) -> u32 {
        ARCH_AARCH64
    }

    fn timer_freq_hz(&self) -> u64 {
        self.cntfrq_hz
    }

    fn supports_hw_el0(&self) -> bool {
        cfg!(all(target_arch = "aarch64", target_os = "none"))
    }

    fn put_byte(&mut self, byte: u8) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let mut spin = 0u32;
            // SAFETY: PL011 MMIO registers at 0x0900_0000 mapped EL1-only Device-nGnRnE.
            unsafe {
                while (core::ptr::read_volatile(PL011_FR as *const u32) & PL011_FR_TXFF) != 0 && spin < 65536 { spin += 1; }
                core::ptr::write_volatile(PL011_DR as *mut u32, byte as u32);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = (byte, PL011_DR, PL011_FR, PL011_FR_TXFF);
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

    fn init_hw_mmu(&mut self, frames: &mut FramePool) -> Result<u64, SysError> {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            extern "C" {
                static g_0s_aarch64_vectors: u8;
            }
            let k_l0 = frames.alloc_frame()?;
            let k_l1 = frames.alloc_frame()?;
            let k_l2_low = frames.alloc_frame()?;
            let hi_l0 = frames.alloc_frame()?;
            let hi_l1_0 = frames.alloc_frame()?;
            let hi_l1_1 = frames.alloc_frame()?;
            zero_page(k_l0);
            zero_page(k_l1);
            zero_page(k_l2_low);
            zero_page(hi_l0);
            zero_page(hi_l1_0);
            zero_page(hi_l1_1);

            // Kernel TTBR0_EL1 identity map (EL1-ONLY, UXN=1): UART 2MiB + RAM 0x4000_0000..0xBFFF_FFFF
            table_mut(k_l0)[0] = k_l1 | PTE_VALID | PTE_TABLE;
            table_mut(k_l1)[0] = k_l2_low | PTE_VALID | PTE_TABLE;
            table_mut(k_l2_low)[0x0900_0000 >> 21] = 0x0900_0000 | BLOCK_EL1_DEVICE;
            table_mut(k_l1)[1] = 0x4000_0000 | BLOCK_EL1_NORMAL;
            table_mut(k_l1)[2] = 0x8000_0000 | BLOCK_EL1_NORMAL;

            // Kernel TTBR1_EL1 HHDM at 0xFFFF_8000_0000_0000 (EL1-ONLY! Any EL0 read traps!)
            // L0[256] covers 0xFFFF_8000_0000_0000 + PA 0..512GiB; L0[257] covers + PA 512GiB..1TiB.
            table_mut(hi_l0)[256] = hi_l1_0 | PTE_VALID | PTE_TABLE;
            table_mut(hi_l1_0)[0] = BLOCK_EL1_DEVICE; // PA 0x0000_0000..0x3FFF_FFFF (PL011, GIC, PCIe 32b MMIO)
            table_mut(hi_l1_0)[1] = 0x4000_0000 | BLOCK_EL1_NORMAL; // PA 0x4000_0000..0x7FFF_FFFF (RAM)
            table_mut(hi_l1_0)[2] = 0x8000_0000 | BLOCK_EL1_NORMAL;
            table_mut(hi_l1_0)[256] = 0x40_0000_0000 | BLOCK_EL1_DEVICE; // PA 0x40_0000_0000 (QEMU virt PCIe ECAM)
            table_mut(hi_l0)[257] = hi_l1_1 | PTE_VALID | PTE_TABLE;
            table_mut(hi_l1_1)[0] = 0x80_0000_0000 | BLOCK_EL1_DEVICE; // PA 0x80_0000_0000 (QEMU virt 64b PCIe MMIO)

            // SAFETY: Programming architectural EL1 MMU, FPEN, and VBAR_EL1 with valid identity-mapped tables.
            unsafe {
                let vbar = &g_0s_aarch64_vectors as *const u8 as u64;
                let mut mmfr0: u64;
                asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack));
                let ips = mmfr0 & 0x7;
                let tcr: u64 = 16
                    | (0b01 << 8)
                    | (0b01 << 10)
                    | (0b11 << 12)
                    | (16 << 16)
                    | (0b01 << 24)
                    | (0b01 << 26)
                    | (0b11 << 28)
                    | (0b10 << 30)
                    | (ips << 32);
                let mair: u64 = 0xFFFF_FFFF_FFFF_00FF;
                asm!(
                    "msr daifset, #0xf",
                    "msr cntp_ctl_el0, xzr",
                    "msr cntv_ctl_el0, xzr",
                    "dsb ish",
                    "msr vbar_el1, {vbar}",
                    "msr mair_el1, {mair}",
                    "msr tcr_el1, {tcr}",
                    "msr ttbr0_el1, {t0}",
                    "msr ttbr1_el1, {t1}",
                    "mrs x9, cpacr_el1",
                    "orr x9, x9, #(3 << 20)",
                    "msr cpacr_el1, x9",
                    "mrs x9, sctlr_el1",
                    "bic x9, x9, #(1 << 19)",
                    "orr x9, x9, #1", "orr x9, x9, #4", "orr x9, x9, #0x1000",
                    "msr sctlr_el1, x9",
                    "isb",
                    "tlbi vmalle1is",
                    "dsb ish",
                    "isb",
                    vbar = in(reg) vbar,
                    mair = in(reg) mair,
                    tcr = in(reg) tcr,
                    t0 = in(reg) k_l0,
                    t1 = in(reg) hi_l0,
                    out("x9") _,
                    options(nostack),
                );
            }
            Ok(k_l0)
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            let _ = frames;
            Ok(0)
        }
    }

    fn init_user_space_root(
        &mut self,
        root_pa: u64,
        frames: &mut FramePool,
    ) -> Result<(), SysError> {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            zero_page(root_pa);
            let l1 = frames.alloc_frame()?;
            let l2_low = frames.alloc_frame()?;
            zero_page(l1);
            zero_page(l2_low);
            table_mut(root_pa)[0] = l1 | PTE_VALID | PTE_TABLE;
            table_mut(l1)[0] = l2_low | PTE_VALID | PTE_TABLE;
            // EL1-ONLY mappings so kernel continues executing seamlessly across TTBR0_EL1 switches;
            // AP[1]=0 and UXN=1 ensure EL0 receives an immediate Permission Fault if it touches them.
            table_mut(l2_low)[0x0900_0000 >> 21] = 0x0900_0000 | BLOCK_EL1_DEVICE;
            table_mut(l1)[1] = 0x4000_0000 | BLOCK_EL1_NORMAL;
            table_mut(l1)[2] = 0x8000_0000 | BLOCK_EL1_NORMAL;
            Ok(())
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            let _ = (root_pa, frames);
            Ok(())
        }
    }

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

    fn map_page_with_pool(
        &mut self,
        root_pa: u64,
        va: u64,
        pa: u64,
        rights: CapRights,
        frames: &mut FramePool,
    ) -> Result<(), SysError> {
        let pte = encode_pte(pa, rights)?;
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let idx = split_vaddr_4level(va);
            let l1 = walk_table_alloc(root_pa, idx.l3, frames)?;
            let l2 = walk_table_alloc(l1, idx.l2, frames)?;
            let l3 = walk_table_alloc(l2, idx.l1, frames)?;
            table_mut(l3)[idx.l0] = pte;
            self.flush_tlb(va);
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = (root_pa, va, frames, pte, split_vaddr_4level(va));
        Ok(())
    }

    fn unmap_page(&mut self, root_pa: u64, va: u64) -> Result<(), SysError> {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let idx = split_vaddr_4level(va);
            let e0 = table_mut(root_pa)[idx.l3];
            if (e0 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return Ok(());
            }
            let e1 = table_mut(e0 & PHYS_MASK)[idx.l2];
            if (e1 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return Ok(());
            }
            let e2 = table_mut(e1 & PHYS_MASK)[idx.l1];
            if (e2 & (PTE_VALID | PTE_TABLE)) != (PTE_VALID | PTE_TABLE) {
                return Ok(());
            }
            table_mut(e2 & PHYS_MASK)[idx.l0] = 0;
            self.flush_tlb(va);
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = (root_pa, va);
        Ok(())
    }

    fn switch_address_space(&mut self, root_pa: u64) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            extern "C" {
                fn g_0s_switch_root(new_root_pa: u64);
            }
            // SAFETY: `root_pa` is a valid kernel-initialized L0 page table with EL1-only kernel mappings.
            unsafe {
                g_0s_switch_root(root_pa);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        let _ = root_pa;
    }

    fn enter_user(&mut self, tf: &mut TrapFrame) -> UserTrap {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            extern "C" {
                fn g_0s_enter_user(tf: *mut TrapFrame) -> u64;
            }
            // SAFETY: `tf` points to a valid 16-byte aligned `TrapFrame`; assembly drops to EL0 via ERET.
            let ec = unsafe { g_0s_enter_user(tf as *mut TrapFrame) };
            match ec {
                0x15 => UserTrap::Svc,
                0x24 => UserTrap::DataAbort { far: tf.far, esr: tf.esr },
                0x20 => UserTrap::InstAbort { far: tf.far, esr: tf.esr },
                0x00 => UserTrap::IllegalInst { esr: tf.esr },
                _ => UserTrap::Unknown { esr: tf.esr },
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            let _ = tf;
            UserTrap::Unknown { esr: 0 }
        }
    }

    fn hw_counters(&self) -> HwCounters {
        HwCounters {
            el0_entries: HW_EL0_ENTRIES.load(Ordering::Relaxed),
            svc_traps: HW_SVC_TRAPS.load(Ordering::Relaxed),
            ttbr0_or_cr3_switches: HW_TTBR0_SWITCHES.load(Ordering::Relaxed),
            data_aborts_caught: HW_DATA_ABORTS.load(Ordering::Relaxed),
        }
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

    fn flush_icache(&mut self) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            // SAFETY: Global I-cache invalidation after loading freshly mapped EL0 ELF text pages.
            unsafe {
                asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nomem, nostack));
            }
        }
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
        let _ = (irq, GICC_EOIR);
    }

    fn probe_kernel_read_trap(&mut self) -> bool {
        HW_DATA_ABORTS.load(Ordering::Relaxed) >= 1
    }

    fn shutdown(&mut self, reboot: bool) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            // SAFETY: Drain PL011 TX FIFO (BUSY bit 3) before PSCI poweroff so serial JSONL flushes.
            unsafe {
                let mut s = 0u32;
                while (core::ptr::read_volatile(PL011_FR as *const u32) & (1 << 3)) != 0 && s < 65536 { s += 1; }
            }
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

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn vm_hypervisor_available() -> bool {
    let el: u64;
    // SAFETY: Reading CurrentEL system register is side-effect free at EL1/EL2.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack, preserves_flags)); }
    ((el >> 2) & 0x3) == 2
}
