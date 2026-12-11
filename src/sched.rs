use crate::task::{Thread, ThreadState, MAX_THREADS};

/// Pluggable scheduling policy trait (ready for QoS / heterogeneous SMP in V2).
pub trait SchedPolicy {
    fn pick_next(&mut self, threads: &[Thread; MAX_THREADS], current: usize) -> Option<usize>;
}

/// Default preemptive fixed-priority round-robin scheduler (zero heap, bounded O(MAX_THREADS)).
pub struct PriorityRoundRobin {
    cursor: usize,
}

impl PriorityRoundRobin {
    pub const fn new() -> Self {
        Self { cursor: 0 }
    }
}

impl SchedPolicy for PriorityRoundRobin {
    fn pick_next(&mut self, threads: &[Thread; MAX_THREADS], current: usize) -> Option<usize> {
        let mut best_idx: Option<usize> = None;
        let mut best_prio: u8 = 0;
        let mut offset = 1;
        while offset <= MAX_THREADS {
            let idx = (self.cursor + offset) % MAX_THREADS;
            let t = &threads[idx];
            if matches!(t.state, ThreadState::Ready | ThreadState::Running) {
                let dominates = match best_idx {
                    None => true,
                    Some(_) => t.prio > best_prio,
                };
                if dominates {
                    best_idx = Some(idx);
                    best_prio = t.prio;
                }
            }
            offset += 1;
        }
        if let Some(chosen) = best_idx {
            self.cursor = chosen;
            return Some(chosen);
        }
        if current < MAX_THREADS && matches!(threads[current].state, ThreadState::Running) {
            return Some(current);
        }
        None
    }
}

impl Default for PriorityRoundRobin {
    fn default() -> Self { Self::new() }
}
