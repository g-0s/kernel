use g_0s_abi::{CapRights, SysError};

/// Hardware Abstraction Layer implemented by each CPU architecture and `MockHal`.
pub trait Hal {
    fn arch_id(&self) -> u32;
    fn put_byte(&mut self, byte: u8);
    fn clock_now_ns(&self) -> u64;
    fn read_cycles(&self) -> u64;
    fn arm_watchdog(&mut self, timeout_s: u16) -> bool;
    fn kick_watchdog(&mut self);
    fn map_page(
        &mut self,
        root_pa: u64,
        va: u64,
        pa: u64,
        rights: CapRights,
    ) -> Result<(), SysError>;
    fn unmap_page(&mut self, root_pa: u64, va: u64) -> Result<(), SysError>;
    fn flush_tlb(&mut self, va: u64);
    fn ack_irq(&mut self, irq: u32);
    fn shutdown(&mut self, reboot: bool);

    /// Probe hardware MMU isolation enforcement (e.g. unprivileged read of higher-half kernel RAM).
    /// Returns `true` if the trap was enforced cleanly without leaking kernel data.
    fn probe_kernel_read_trap(&mut self) -> bool;

    fn put_bytes(&mut self, bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            self.put_byte(bytes[i]);
            i += 1;
        }
    }
}
