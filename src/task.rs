use crate::cap::CapTable;
use crate::hal::TrapFrame;
use g_0s_abi::{CapId, IpcMsg};

pub const MAX_SPACES: usize = 32;
pub const MAX_THREADS: usize = 64;

pub struct Space {
    pub allocated: bool,
    pub root_pa: u64,
    pub fault_ep: CapId,
    pub mapped_pages: u32,
    pub caps: CapTable,
}

impl Space {
    pub const fn empty() -> Self {
        Self {
            allocated: false,
            root_pa: 0,
            fault_ep: CapId(0),
            mapped_pages: 0,
            caps: CapTable::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Empty,
    Suspended,
    Ready,
    Running,
    BlockedIpcSend,
    BlockedIpcRecv,
    BlockedWait,
    Faulted,
    Dead,
}

#[derive(Clone, Copy, Debug)]
pub struct FaultInfo {
    pub pc: u64,
    pub fault_addr: u64,
    pub cause: u32,
}

impl FaultInfo {
    pub const fn zero() -> Self {
        Self {
            pc: 0,
            fault_addr: 0,
            cause: 0,
        }
    }
}

pub struct Thread {
    pub state: ThreadState,
    pub space_id: usize,
    pub prio: u8,
    pub entry: u64,
    pub sp: u64,
    pub arg: u64,
    pub reply_msg: Option<IpcMsg>,
    pub reply_ep: Option<usize>,
    pub serving_ep: Option<usize>,
    pub fault: FaultInfo,
    pub tf: TrapFrame,
}

impl Thread {
    pub const fn empty() -> Self {
        Self {
            state: ThreadState::Empty,
            space_id: 0,
            prio: 0,
            entry: 0,
            sp: 0,
            arg: 0,
            reply_msg: None,
            reply_ep: None,
            serving_ep: None,
            fault: FaultInfo::zero(),
            tf: TrapFrame::zero(),
        }
    }
}
