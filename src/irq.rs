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
        let i = self
            .entries
            .iter()
            .position(|e| !e.active)
            .ok_or(SysError::TableFull)?;
        self.entries[i] = IrqBinding {
            active: true,
            irq_line,
            notify_idx,
            bit_mask,
        };
        Ok(i)
    }

    /// Route a hardware IRQ into its bound `NotifyObj` and return any woken waiter thread ID.
    pub fn handle_irq(
        &self,
        irq_line: u32,
        notifies: &mut [NotifyObj; MAX_NOTIFIES],
        hal: &mut dyn Hal,
    ) -> Option<usize> {
        let woken = self
            .entries
            .iter()
            .find(|b| b.active && b.irq_line == irq_line && b.notify_idx < MAX_NOTIFIES)
            .and_then(|b| notifies[b.notify_idx].signal(b.bit_mask));
        hal.ack_irq(irq_line);
        woken
    }
}

impl Default for IrqTable {
    fn default() -> Self { Self::new() }
}
