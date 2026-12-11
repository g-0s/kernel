use g_0s_abi::{CapId, IpcMsg, SysError};

pub const MAX_ENDPOINTS: usize = 64;
pub const MAX_NOTIFIES: usize = 64;
pub const MAX_EP_WAITERS: usize = 16;

#[derive(Clone, Copy)]
pub struct PendingCall {
    pub caller_tid: usize,
    pub msg: IpcMsg,
    pub active: bool,
}

impl PendingCall {
    pub const fn empty() -> Self {
        Self {
            caller_tid: 0,
            msg: IpcMsg { regs: [0; 6], caps: [CapId(0), CapId(0)] },
            active: false,
        }
    }
}

/// Synchronous register-IPC endpoint with strictly non-blocking replies (anti-DoS).
pub struct Endpoint {
    pub allocated: bool,
    pub server_tid: Option<usize>,
    pub active_caller_tid: Option<usize>,
    pub queue: [PendingCall; MAX_EP_WAITERS],
    pub head: usize,
    pub tail: usize,
    pub count: usize,
}

impl Endpoint {
    pub const fn empty() -> Self {
        Self {
            allocated: false,
            server_tid: None,
            active_caller_tid: None,
            queue: [PendingCall::empty(); MAX_EP_WAITERS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    pub fn enqueue(&mut self, caller_tid: usize, msg: IpcMsg) -> Result<(), SysError> {
        if self.count >= MAX_EP_WAITERS {
            return Err(SysError::WouldBlock);
        }
        self.queue[self.head] = PendingCall {
            caller_tid,
            msg,
            active: true,
        };
        self.head = (self.head + 1) % MAX_EP_WAITERS;
        self.count += 1;
        Ok(())
    }

    pub fn dequeue(&mut self) -> Option<PendingCall> {
        let mut tries = 0;
        while self.count > 0 && tries < MAX_EP_WAITERS {
            let item = self.queue[self.tail];
            self.queue[self.tail] = PendingCall::empty();
            self.tail = (self.tail + 1) % MAX_EP_WAITERS;
            self.count -= 1;
            tries += 1;
            if item.active {
                return Some(item);
            }
        }
        None
    }

    /// Cancel any queued/active call from `caller_tid` (e.g. caller timed out or died).
    pub fn cancel_caller(&mut self, caller_tid: usize) {
        if self.active_caller_tid == Some(caller_tid) {
            self.active_caller_tid = None;
        }
        let mut i = 0;
        while i < MAX_EP_WAITERS {
            if self.queue[i].active && self.queue[i].caller_tid == caller_tid {
                self.queue[i].active = false;
            }
            i += 1;
        }
    }
}

/// Asynchronous 64-bit signal word for shared-memory SPSC rings & hardware IRQs.
pub struct NotifyObj {
    pub allocated: bool,
    pub bits: u64,
    pub waiter_tid: Option<usize>,
    pub bound_irq: Option<u32>,
}

impl NotifyObj {
    pub const fn empty() -> Self {
        Self {
            allocated: false,
            bits: 0,
            waiter_tid: None,
            bound_irq: None,
        }
    }

    pub fn signal(&mut self, mask: u64) -> Option<usize> {
        self.bits |= mask;
        self.waiter_tid.take()
    }

    pub fn consume(&mut self) -> u64 {
        let v = self.bits;
        self.bits = 0;
        v
    }
}
