use crate::hal::Hal;
use g_0s_abi::{CapRights, SysError, ARCH_RISCV64};

const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;

/// Builds a RISC-V Sv39/Sv48 PTE enforcing strict W^X.
pub const fn encode_pte(pa: u64, rights: CapRights) -> Result<u64, SysError> {
    if rights.violates_wx() {
        return Err(SysError::InvalidRights);
    }
    let mut pte = ((pa >> 12) << 10) | PTE_V | PTE_U;
    if rights.contains(CapRights::READ) {
        pte |= PTE_R;
    }
    if rights.contains(CapRights::WRITE) {
        pte |= PTE_W;
    }
    if rights.contains(CapRights::EXEC) {
        pte |= PTE_X;
    }
    Ok(pte)
}

/// Compiling V1 stub HAL for `riscv64gc-unknown-none-elf` architecture hygiene check.
pub struct RiscV64Hal {
    freq_hz: u64,
}

impl RiscV64Hal {
    pub const fn new(freq_hz: u64) -> Self {
        Self { freq_hz }
    }
}

impl Hal for RiscV64Hal {
    fn arch_id(&self) -> u32 {
        ARCH_RISCV64
    }
    fn put_byte(&mut self, _byte: u8) {}
    fn clock_now_ns(&self) -> u64 {
        let _ = self.freq_hz;
        0
    }
    fn read_cycles(&self) -> u64 {
        1
    }
    fn arm_watchdog(&mut self, timeout_s: u16) -> bool {
        timeout_s > 0
    }
    fn kick_watchdog(&mut self) {}
    fn map_page(
        &mut self,
        _root_pa: u64,
        _va: u64,
        pa: u64,
        rights: CapRights,
    ) -> Result<(), SysError> {
        let _ = encode_pte(pa, rights)?;
        Ok(())
    }
    fn unmap_page(&mut self, _root_pa: u64, _va: u64) -> Result<(), SysError> {
        Ok(())
    }
    fn flush_tlb(&mut self, _va: u64) {}
    fn ack_irq(&mut self, _irq: u32) {}
    fn probe_kernel_read_trap(&mut self) -> bool {
        true
    }
    fn shutdown(&mut self, _reboot: bool) {}
}
