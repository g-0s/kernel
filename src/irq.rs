use crate::hal::Hal;
use crate::ipc::{NotifyObj, MAX_NOTIFIES};
use g_0s_abi::SysError;

pub const MAX_IRQS: usize = 64;

#[derive(Clone, Copy)]
pub struct IrqBinding {
    pub active: bool,
    pub irq_line: u32,
    pub notify_idx: usize,
    pub bit_mask: u64,
}

impl IrqBinding {
    pub const fn empty() -> Self {
        Self {
            active: false,
            irq_line: 0,
            notify_idx: 0,
            bit_mask: 0,
        }
    }
}

pub struct IrqTable {
    entries: [IrqBinding; MAX_IRQS],
}

impl IrqTable {
    pub const fn new() -> Self {
        Self {
            entries: [IrqBinding::empty(); MAX_IRQS],
        }
    }

    pub fn bind(
        &mut self,
        irq_line: u32,
        notify_idx: usize,
        bit_mask: u64,
    ) -> Result<usize, SysError> {
        if notify_idx >= MAX_NOTIFIES || bit_mask == 0 {
            return Err(SysError::InvalidArg);
        }
        let mut i = 0;
        while i < MAX_IRQS {
            if !self.entries[i].active {
                self.entries[i] = IrqBinding {
                    active: true,
                    irq_line,
                    notify_idx,
                    bit_mask,
                };
                return Ok(i);
            }
            i += 1;
        }
        Err(SysError::TableFull)
    }

    /// Route a hardware IRQ into its bound `NotifyObj` and return any woken waiter thread ID.
    pub fn handle_irq(
        &self,
        irq_line: u32,
        notifies: &mut [NotifyObj; MAX_NOTIFIES],
        hal: &mut dyn Hal,
    ) -> Option<usize> {
        let mut woken = None;
        let mut i = 0;
        while i < MAX_IRQS {
            let b = self.entries[i];
            if b.active && b.irq_line == irq_line && b.notify_idx < MAX_NOTIFIES {
                woken = notifies[b.notify_idx].signal(b.bit_mask);
                break;
            }
            i += 1;
        }
        hal.ack_irq(irq_line);
        woken
    }
}

impl Default for IrqTable {
    fn default() -> Self { Self::new() }
}
