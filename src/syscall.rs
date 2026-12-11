use crate::hal::{Hal, TrapFrame};
use crate::ipc::{MAX_ENDPOINTS, MAX_NOTIFIES};
use crate::mm::{align_up, validate_user_mapping, PAGE_SIZE};
use crate::sched::SchedPolicy;
use crate::task::{ThreadState, MAX_SPACES, MAX_THREADS};
use crate::Kernel;
use g_0s_abi::{CapId, CapRights, CapType, IpcMsg, SysError, ThreadCtrlOp, CAP_NONE};

pub fn write_ipc_to_tf(tf: &mut TrapFrame, msg: &IpcMsg) {
    tf.regs[0] = 0;
    tf.regs[1] = msg.regs[0];
    tf.regs[2] = msg.regs[1];
    tf.regs[3] = msg.regs[2];
    tf.regs[4] = msg.regs[3];
    tf.regs[5] = msg.regs[4];
    tf.regs[6] = msg.regs[5];
    tf.regs[7] = (msg.caps[0].0 as u64) | ((msg.caps[1].0 as u64) << 32);
}

impl Kernel {
    pub fn transfer_msg_caps(
        &mut self,
        src_sid: usize,
        dst_sid: usize,
        mut msg: IpcMsg,
    ) -> Result<IpcMsg, SysError> {
        if src_sid == dst_sid {
            return Ok(msg);
        }
        let mut c = 0;
        while c < 2 {
            if msg.caps[c] != CAP_NONE {
                let slot = *self.spaces[src_sid].caps.lookup(msg.caps[c])?;
                if !slot.rights.contains(CapRights::GRANT) {
                    return Err(SysError::InvalidRights);
                }
                let new_cap = self.spaces[dst_sid].caps.alloc_root(
                    slot.cap_type,
                    slot.rights,
                    slot.object_id,
                    slot.object_len,
                )?;
                msg.caps[c] = new_cap;
            }
            c += 1;
        }
        Ok(msg)
    }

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
        let sp_slot = *self.spaces[sid]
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
        let pages = (align_up(mem_slot.object_len.max(PAGE_SIZE), PAGE_SIZE) / PAGE_SIZE).min(2048);
        let mut p = 0u64;
        while p < pages {
            let va = vaddr.saturating_add(p * PAGE_SIZE);
            let pa = mem_slot.object_id.saturating_add(p * PAGE_SIZE);
            hal.map_page_with_pool(root_pa, va, pa, flags, &mut self.frames)?;
            p += 1;
        }
        if flags.contains(CapRights::EXEC) {
            hal.flush_icache();
        }
        self.spaces[target_sid].mapped_pages = self.spaces[target_sid]
            .mapped_pages
            .saturating_add(pages as u32);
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
        if pages == 0 || pages > 2048 {
            return Err(SysError::InvalidArg);
        }
        let sid = self.thread_space(tid)?;
        let sp_slot = *self.spaces[sid]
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
        let mem_slot = self.spaces[sid]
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
        let budget = *self.spaces[sid]
            .caps
            .lookup_typed(budget_mem, CapType::Memory, CapRights::WRITE)?;
        if budget.object_len < PAGE_SIZE {
            return Err(SysError::OutOfMemory);
        }
        let mut ep_copy = None;
        if fault_ep != CAP_NONE {
            let ep_slot = *self.spaces[sid]
                .caps
                .lookup_typed(fault_ep, CapType::Endpoint, CapRights::SEND)?;
            if ep_slot.rights.contains(CapRights::GRANT) {
                ep_copy = Some(ep_slot);
            }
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
        if let Some(ep_slot) = ep_copy {
            let _ = self.spaces[new_sid].caps.alloc_root(
                CapType::Endpoint,
                CapRights::SEND.union(CapRights::RECV),
                ep_slot.object_id,
                0,
            );
        }
        self.spaces[sid].caps.alloc_root(
            CapType::Space,
            CapRights::CTRL.union(CapRights::GRANT),
            new_sid as u64,
            0,
        )
    }

    pub fn sys_space_create_hw(
        &mut self,
        tid: usize,
        budget_mem: CapId,
        fault_ep: CapId,
        hal: &mut dyn Hal,
    ) -> Result<(CapId, CapId), SysError> {
        let cap = self.sys_space_create(tid, budget_mem, fault_ep)?;
        let sid = self.thread_space(tid)?;
        let new_sid = self.spaces[sid].caps.lookup(cap)?.object_id as usize;
        let root_pa = self.spaces[new_sid].root_pa;
        hal.init_user_space_root(root_pa, &mut self.frames)?;
        let child_ep = crate::cap::encode_cap_id(0, 1);
        let child_ep_cap = if self.spaces[new_sid].caps.lookup(child_ep).is_ok() {
            child_ep
        } else {
            CAP_NONE
        };
        Ok((cap, child_ep_cap))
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
        let target_space = *self.spaces[sid]
            .caps
            .lookup_typed(space_cap, CapType::Space, CapRights::CTRL)?;
        let budget = *self.spaces[sid]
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
        self.threads[new_tid].serving_ep = None;
        self.threads[new_tid].reply_ep = None;
        self.threads[new_tid].reply_msg = None;
        self.threads[new_tid].tf = TrapFrame::zero();
        self.threads[new_tid].tf.pc = entry;
        self.threads[new_tid].tf.sp = sp;
        self.threads[new_tid].tf.regs[0] = arg;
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
            if !hal.supports_hw_el0() {
                hal.shutdown(arg != 0);
            }
            return Ok(arg);
        }
        let slot = *self.spaces[sid]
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

    /// Synchronous register-IPC call (blocks caller; direct rendezvous if server is waiting).
    pub fn sys_ipc_call(
        &mut self,
        caller_tid: usize,
        ep_cap: CapId,
        msg: IpcMsg,
        timeout_ns: u64,
    ) -> Result<Option<IpcMsg>, SysError> {
        let sid = self.thread_space(caller_tid)?;
        let ep_slot = *self.spaces[sid]
            .caps
            .lookup_typed(ep_cap, CapType::Endpoint, CapRights::SEND)?;
        let ep_idx = ep_slot.object_id as usize;
        if ep_idx >= MAX_ENDPOINTS || !self.endpoints[ep_idx].allocated {
            return Err(SysError::InvalidCap);
        }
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
        self.threads[caller_tid].state = ThreadState::BlockedIpcSend;
        self.threads[caller_tid].reply_ep = Some(ep_idx);
        self.threads[caller_tid].reply_msg = None;

        if let Some(srv) = self.endpoints[ep_idx].server_tid.take() {
            if srv < MAX_THREADS && self.threads[srv].state == ThreadState::BlockedIpcRecv {
                let srv_sid = self.threads[srv].space_id;
                let delivered = self.transfer_msg_caps(sid, srv_sid, msg)?;
                self.endpoints[ep_idx].active_caller_tid = Some(caller_tid);
                self.threads[srv].serving_ep = Some(ep_idx);
                write_ipc_to_tf(&mut self.threads[srv].tf, &delivered);
                self.threads[srv].state = ThreadState::Ready;
                return Ok(self.threads[caller_tid].reply_msg.take());
            }
        }
        self.endpoints[ep_idx].enqueue(caller_tid, msg)?;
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
        let ep_slot = *self.spaces[sid]
            .caps
            .lookup_typed(ep_cap, CapType::Endpoint, CapRights::RECV)?;
        let ep_idx = ep_slot.object_id as usize;
        if ep_idx >= MAX_ENDPOINTS || !self.endpoints[ep_idx].allocated {
            return Err(SysError::InvalidCap);
        }

        if let (Some(rep), Some(caller)) = (reply, self.endpoints[ep_idx].active_caller_tid.take())
        {
            if caller < MAX_THREADS && self.threads[caller].state == ThreadState::BlockedIpcSend {
                let caller_sid = self.threads[caller].space_id;
                let delivered = self.transfer_msg_caps(sid, caller_sid, rep)?;
                self.threads[caller].reply_msg = Some(delivered);
                self.threads[caller].reply_ep = None;
                write_ipc_to_tf(&mut self.threads[caller].tf, &delivered);
                self.threads[caller].state = ThreadState::Ready;
            }
        }
        self.threads[server_tid].serving_ep = None;

        while let Some(next_call) = self.endpoints[ep_idx].dequeue() {
            if next_call.caller_tid < MAX_THREADS
                && self.threads[next_call.caller_tid].state == ThreadState::BlockedIpcSend
            {
                let caller_sid = self.threads[next_call.caller_tid].space_id;
                let delivered = self.transfer_msg_caps(caller_sid, sid, next_call.msg)?;
                self.endpoints[ep_idx].active_caller_tid = Some(next_call.caller_tid);
                self.threads[server_tid].serving_ep = Some(ep_idx);
                return Ok(Some(delivered));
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
        let slot = *self.spaces[sid]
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
                let delivered = self.notifies[nidx].consume();
                self.threads[waiter].tf.regs[0] = delivered;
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
        let slot = *self.spaces[sid]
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
