use crate::mm::FramePool;
use g_0s_abi::{CapRights, SysError};

/// Unfakeable hardware counters incremented exclusively inside CPU assembly trap/switch paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwCounters {
    pub el0_entries: u64,
    pub svc_traps: u64,
    pub ttbr0_or_cr3_switches: u64,
    pub data_aborts_caught: u64,
}

/// Full saved user-mode CPU register frame (EL0 on AArch64, Ring-3 on x86_64).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct TrapFrame {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub esr: u64,
    pub far: u64,
}

impl TrapFrame {
    pub const fn zero() -> Self {
        Self {
            regs: [0u64; 31],
            sp: 0,
            pc: 0,
            pstate: 0,
            esr: 0,
            far: 0,
        }
    }
}

/// Reason an EL0 / Ring-3 thread trapped back into the microkernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserTrap {
    Svc,
    DataAbort { far: u64, esr: u64 },
    InstAbort { far: u64, esr: u64 },
    IllegalInst { esr: u64 },
    Unknown { esr: u64 },
}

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

    /// Probe hardware MMU isolation enforcement.
    fn probe_kernel_read_trap(&mut self) -> bool;

    fn timer_freq_hz(&self) -> u64 {
        24_000_000
    }

    fn supports_hw_el0(&self) -> bool {
        false
    }

    fn init_hw_mmu(&mut self, _frames: &mut FramePool) -> Result<u64, SysError> {
        Ok(0)
    }

    fn init_user_space_root(
        &mut self,
        _root_pa: u64,
        _frames: &mut FramePool,
    ) -> Result<(), SysError> {
        Ok(())
    }

    fn map_page_with_pool(
        &mut self,
        root_pa: u64,
        va: u64,
        pa: u64,
        rights: CapRights,
        _frames: &mut FramePool,
    ) -> Result<(), SysError> {
        self.map_page(root_pa, va, pa, rights)
    }

    fn switch_address_space(&mut self, _root_pa: u64) {}

    fn enter_user(&mut self, _tf: &mut TrapFrame) -> UserTrap {
        UserTrap::Unknown { esr: 0 }
    }

    fn hw_counters(&self) -> HwCounters {
        HwCounters::default()
    }

    fn flush_icache(&mut self) {}

    fn read_user_tls(&self) -> u64 {
        0
    }

    fn write_user_tls(&mut self, _tls: u64) {}

    fn put_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.put_byte(b);
        }
    }
}
