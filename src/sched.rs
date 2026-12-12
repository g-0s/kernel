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
        let (mut best_idx, mut best_prio) = (None, 0u8);
        for offset in 1..=MAX_THREADS {
            let idx = (self.cursor + offset) % MAX_THREADS;
            let t = &threads[idx];
            if matches!(t.state, ThreadState::Ready | ThreadState::Running)
                && (best_idx.is_none() || t.prio > best_prio)
            {
                best_idx = Some(idx);
                best_prio = t.prio;
            }
        }
        if let Some(chosen) = best_idx {
            self.cursor = chosen;
            return Some(chosen);
        }
        (current < MAX_THREADS && threads[current].state == ThreadState::Running).then_some(current)
    }
}

impl Default for PriorityRoundRobin {
    fn default() -> Self { Self::new() }
}
