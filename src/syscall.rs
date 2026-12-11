use crate::hal::Hal;
use crate::ipc::{MAX_ENDPOINTS, MAX_NOTIFIES};
use crate::mm::{validate_user_mapping, PAGE_SIZE};
use crate::sched::SchedPolicy;
use crate::task::{ThreadState, MAX_SPACES, MAX_THREADS};
use crate::Kernel;
use g_0s_abi::{CapId, CapRights, CapType, IpcMsg, SysError, ThreadCtrlOp, CAP_NONE};

impl Kernel {
    pub fn sys_yield(&mut self) -> Result<usize, SysError> {
        let cur = self.current_tid;
        if cur < MAX_THREADS && self.threads[cur].state == ThreadState::Running {
            self.threads[cur].state = ThreadState::Ready;
        }
        let next = self
            .scheduler
            .pick_next(&self.threads, cur)
            .ok_or(SysError::WouldBlock)?;
        self.threads[next].state = ThreadState::Running;
        self.current_tid = next;
        Ok(next)
    }

    pub fn sys_clock_now(&self, hal: &dyn Hal) -> u64 {
        hal.clock_now_ns()
    }

    pub fn sys_cap_derive(
        &mut self,
        tid: usize,
        src: CapId,
        dst_slot: u32,
        rights_mask: CapRights,
    ) -> Result<CapId, SysError> {
        let sid = self.thread_space(tid)?;
        self.spaces[sid].caps.derive(src, dst_slot, rights_mask)
    }

    pub fn sys_cap_revoke(&mut self, tid: usize, cap: CapId) -> Result<usize, SysError> {
        let sid = self.thread_space(tid)?;
        self.spaces[sid].caps.revoke(cap)
    }

    pub fn sys_mem_map(
        &mut self,
        tid: usize,
        space_cap: CapId,
        mem_cap: CapId,
        vaddr: u64,
        flags: CapRights,
        hal: &mut dyn Hal,
    ) -> Result<(), SysError> {
        let sid = self.thread_space(tid)?;
        let sp_slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(space_cap, CapType::Space, CapRights::CTRL)?;
        let mem_slot = *self.spaces[sid]
            .caps
            .lookup_typed(mem_cap, CapType::Memory, flags)?;

        validate_user_mapping(vaddr, mem_slot.object_id, flags)?;
        let target_sid = sp_slot.object_id as usize;
        if target_sid >= MAX_SPACES || !self.spaces[target_sid].allocated {
            return Err(SysError::InvalidCap);
        }
        let root_pa = self.spaces[target_sid].root_pa;
        hal.map_page(root_pa, vaddr, mem_slot.object_id, flags)?;
        self.spaces[target_sid].mapped_pages =
            self.spaces[target_sid].mapped_pages.saturating_add(1);
        Ok(())
    }

    pub fn sys_mem_unmap(
        &mut self,
        tid: usize,
        space_cap: CapId,
        vaddr: u64,
        pages: u32,
        hal: &mut dyn Hal,
    ) -> Result<(), SysError> {
        if pages == 0 || pages > 1024 {
            return Err(SysError::InvalidArg);
        }
        let sid = self.thread_space(tid)?;
        let sp_slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(space_cap, CapType::Space, CapRights::CTRL)?;
        let target_sid = sp_slot.object_id as usize;
        if target_sid >= MAX_SPACES || !self.spaces[target_sid].allocated {
            return Err(SysError::InvalidCap);
        }
        let root_pa = self.spaces[target_sid].root_pa;
        let mut p = 0u32;
        while p < pages {
            let va = vaddr.saturating_add((p as u64) * PAGE_SIZE);
            hal.unmap_page(root_pa, va)?;
            hal.flush_tlb(va);
            p += 1;
        }
        self.spaces[target_sid].mapped_pages =
            self.spaces[target_sid].mapped_pages.saturating_sub(pages);
        Ok(())
    }

    pub fn sys_mem_dma_addr(&self, tid: usize, mem_cap: CapId) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let mem_slot =
            self.spaces[sid]
                .caps
                .lookup_typed(mem_cap, CapType::Memory, CapRights::DMA)?;
        Ok(mem_slot.object_id)
    }

    pub fn sys_space_create(
        &mut self,
        tid: usize,
        budget_mem: CapId,
        fault_ep: CapId,
    ) -> Result<CapId, SysError> {
        let sid = self.thread_space(tid)?;
        let budget =
            *self.spaces[sid]
                .caps
                .lookup_typed(budget_mem, CapType::Memory, CapRights::WRITE)?;
        if budget.object_len < PAGE_SIZE {
            return Err(SysError::OutOfMemory);
        }
        if fault_ep != CAP_NONE {
            let _ =
                self.spaces[sid]
                    .caps
                    .lookup_typed(fault_ep, CapType::Endpoint, CapRights::SEND)?;
        }
        let mut new_sid = None;
        let mut i = 0;
        while i < MAX_SPACES {
            if !self.spaces[i].allocated {
                new_sid = Some(i);
                break;
            }
            i += 1;
        }
        let new_sid = new_sid.ok_or(SysError::OutOfMemory)?;
        self.spaces[new_sid].allocated = true;
        self.spaces[new_sid].root_pa = budget.object_id;
        self.spaces[new_sid].fault_ep = fault_ep;
        self.spaces[new_sid].mapped_pages = 0;
        self.spaces[sid].caps.alloc_root(
            CapType::Space,
            CapRights::CTRL.union(CapRights::GRANT),
            new_sid as u64,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sys_thread_create(
        &mut self,
        tid: usize,
        space_cap: CapId,
        budget_mem: CapId,
        entry: u64,
        sp: u64,
        arg: u64,
        prio: u8,
    ) -> Result<CapId, SysError> {
        let sid = self.thread_space(tid)?;
        let target_space =
            *self.spaces[sid]
                .caps
                .lookup_typed(space_cap, CapType::Space, CapRights::CTRL)?;
        let budget =
            *self.spaces[sid]
                .caps
                .lookup_typed(budget_mem, CapType::Memory, CapRights::WRITE)?;
        if budget.object_len < PAGE_SIZE {
            return Err(SysError::OutOfMemory);
        }
        let mut new_tid = None;
        let mut i = 0;
        while i < MAX_THREADS {
            if self.threads[i].state == ThreadState::Empty {
                new_tid = Some(i);
                break;
            }
            i += 1;
        }
        let new_tid = new_tid.ok_or(SysError::OutOfMemory)?;
        self.threads[new_tid].state = ThreadState::Suspended;
        self.threads[new_tid].space_id = target_space.object_id as usize;
        self.threads[new_tid].entry = entry;
        self.threads[new_tid].sp = sp;
        self.threads[new_tid].arg = arg;
        self.threads[new_tid].prio = prio;
        self.spaces[sid]
            .caps
            .alloc_root(CapType::Thread, CapRights::CTRL, new_tid as u64, 0)
    }

    pub fn sys_thread_ctrl(
        &mut self,
        tid: usize,
        thread_cap: CapId,
        op: ThreadCtrlOp,
        arg: u64,
        hal: &mut dyn Hal,
    ) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        if op == ThreadCtrlOp::SysReset {
            let _ = self.spaces[sid].caps.lookup_typed(
                thread_cap,
                CapType::Thread,
                CapRights::RESET,
            )?;
            hal.shutdown(arg != 0);
            return Ok(0);
        }
        let slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(thread_cap, CapType::Thread, CapRights::CTRL)?;
        let target = slot.object_id as usize;
        if target >= MAX_THREADS {
            return Err(SysError::InvalidCap);
        }
        match op {
            ThreadCtrlOp::Start => {
                self.threads[target].state = ThreadState::Ready;
                Ok(0)
            }
            ThreadCtrlOp::Suspend => {
                self.threads[target].state = ThreadState::Suspended;
                Ok(0)
            }
            ThreadCtrlOp::SetPrio => {
                self.threads[target].prio = (arg & 0xFF) as u8;
                Ok(0)
            }
            ThreadCtrlOp::Kill => {
                self.kill_thread(target);
                Ok(0)
            }
            ThreadCtrlOp::ReadFaultRegs => Ok(self.threads[target].fault.pc),
            ThreadCtrlOp::SysReset => Ok(0),
        }
    }

    /// Synchronous register-IPC call (caller blocks or completes if server already waiting).
    pub fn sys_ipc_call(
        &mut self,
        caller_tid: usize,
        ep_cap: CapId,
        msg: IpcMsg,
        timeout_ns: u64,
    ) -> Result<Option<IpcMsg>, SysError> {
        let sid = self.thread_space(caller_tid)?;
        let ep_slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(ep_cap, CapType::Endpoint, CapRights::SEND)?;
        let ep_idx = ep_slot.object_id as usize;
        if ep_idx >= MAX_ENDPOINTS || !self.endpoints[ep_idx].allocated {
            return Err(SysError::InvalidCap);
        }
        // Validate any transferred capabilities require GRANT right.
        let mut c = 0;
        while c < 2 {
            if msg.caps[c] != CAP_NONE {
                let s = self.spaces[sid].caps.lookup(msg.caps[c])?;
                if !s.rights.contains(CapRights::GRANT) {
                    return Err(SysError::InvalidRights);
                }
            }
            c += 1;
        }
        if timeout_ns == 0 && self.endpoints[ep_idx].server_tid.is_none() {
            return Err(SysError::Timeout);
        }
        self.endpoints[ep_idx].enqueue(caller_tid, msg)?;
        self.threads[caller_tid].state = ThreadState::BlockedIpcSend;
        self.threads[caller_tid].reply_ep = Some(ep_idx);
        if let Some(srv) = self.endpoints[ep_idx].server_tid.take() {
            if srv < MAX_THREADS && self.threads[srv].state == ThreadState::BlockedIpcRecv {
                self.threads[srv].state = ThreadState::Ready;
            }
        }
        Ok(self.threads[caller_tid].reply_msg.take())
    }

    /// Strictly non-blocking reply to previous caller + receive next pending request (anti-DoS).
    pub fn sys_ipc_reply_recv(
        &mut self,
        server_tid: usize,
        ep_cap: CapId,
        reply: Option<IpcMsg>,
    ) -> Result<Option<IpcMsg>, SysError> {
        let sid = self.thread_space(server_tid)?;
        let ep_slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(ep_cap, CapType::Endpoint, CapRights::RECV)?;
        let ep_idx = ep_slot.object_id as usize;
        if ep_idx >= MAX_ENDPOINTS || !self.endpoints[ep_idx].allocated {
            return Err(SysError::InvalidCap);
        }

        // Non-blocking reply: if previous caller died or timed out, drop cleanly and NEVER block.
        if let (Some(rep), Some(caller)) = (reply, self.endpoints[ep_idx].active_caller_tid.take())
        {
            if caller < MAX_THREADS && self.threads[caller].state == ThreadState::BlockedIpcSend {
                self.threads[caller].reply_msg = Some(rep);
                self.threads[caller].state = ThreadState::Ready;
            }
        }

        if let Some(next_call) = self.endpoints[ep_idx].dequeue() {
            if next_call.caller_tid < MAX_THREADS
                && self.threads[next_call.caller_tid].state == ThreadState::BlockedIpcSend
            {
                self.endpoints[ep_idx].active_caller_tid = Some(next_call.caller_tid);
                return Ok(Some(next_call.msg));
            }
        }
        self.endpoints[ep_idx].server_tid = Some(server_tid);
        self.threads[server_tid].state = ThreadState::BlockedIpcRecv;
        Ok(None)
    }

    pub fn sys_notify(
        &mut self,
        tid: usize,
        notify_cap: CapId,
        bits: u64,
        hal: &mut dyn Hal,
    ) -> Result<(), SysError> {
        let sid = self.thread_space(tid)?;
        let slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(notify_cap, CapType::Notify, CapRights::SIGNAL)?;
        let nidx = slot.object_id as usize;
        if nidx >= MAX_NOTIFIES || !self.notifies[nidx].allocated {
            return Err(SysError::InvalidCap);
        }
        if let Some(irq) = self.notifies[nidx].bound_irq {
            hal.ack_irq(irq);
        }
        if let Some(waiter) = self.notifies[nidx].signal(bits) {
            if waiter < MAX_THREADS && self.threads[waiter].state == ThreadState::BlockedWait {
                self.threads[waiter].state = ThreadState::Ready;
            }
        }
        Ok(())
    }

    pub fn sys_wait(
        &mut self,
        tid: usize,
        notify_cap: CapId,
        timeout_ns: u64,
    ) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let slot =
            *self.spaces[sid]
                .caps
                .lookup_typed(notify_cap, CapType::Notify, CapRights::WAIT)?;
        let nidx = slot.object_id as usize;
        if nidx >= MAX_NOTIFIES || !self.notifies[nidx].allocated {
            return Err(SysError::InvalidCap);
        }
        let bits = self.notifies[nidx].consume();
        if bits != 0 {
            return Ok(bits);
        }
        if timeout_ns == 0 {
            return Err(SysError::Timeout);
        }
        self.notifies[nidx].waiter_tid = Some(tid);
        self.threads[tid].state = ThreadState::BlockedWait;
        Err(SysError::WouldBlock)
    }
}
