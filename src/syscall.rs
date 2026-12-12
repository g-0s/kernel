use crate::cap::CapSlot;
use crate::hal::{Hal, TrapFrame};
use crate::ipc::{MAX_ENDPOINTS, MAX_NOTIFIES};
use crate::mm::{align_up, validate_user_mapping, PAGE_SIZE};
use crate::sched::SchedPolicy;
use crate::task::{ThreadState, MAX_SPACES, MAX_THREADS};
use crate::Kernel;
use g_0s_abi::{CapId, CapRights, CapType, IpcMsg, SysError, ThreadCtrlOp, CAP_NONE};

pub fn write_ipc_to_tf(tf: &mut TrapFrame, msg: &IpcMsg) {
    tf.regs[0] = 0;
    tf.regs[1..7].copy_from_slice(&msg.regs);
    tf.regs[7] = (msg.caps[0].0 as u64) | ((msg.caps[1].0 as u64) << 32);
}

impl Kernel {
    pub(crate) fn cap_slot(
        &self,
        sid: usize,
        cap: CapId,
        ty: CapType,
        r: CapRights,
    ) -> Result<CapSlot, SysError> {
        Ok(*self.spaces[sid].caps.lookup_typed(cap, ty, r)?)
    }

    pub(crate) fn space_root(&self, sid: usize, cap: CapId) -> Result<(usize, u64), SysError> {
        let t = self
            .cap_slot(sid, cap, CapType::Space, CapRights::CTRL)?
            .object_id as usize;
        self.check_space(t)?;
        Ok((t, self.spaces[t].root_pa))
    }

    fn ep_idx(&self, sid: usize, cap: CapId, r: CapRights) -> Result<usize, SysError> {
        let i = self.cap_slot(sid, cap, CapType::Endpoint, r)?.object_id as usize;
        if i >= MAX_ENDPOINTS || !self.endpoints[i].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(i)
    }

    pub(crate) fn notify_idx(&self, sid: usize, cap: CapId, r: CapRights) -> Result<usize, SysError> {
        let i = self.cap_slot(sid, cap, CapType::Notify, r)?.object_id as usize;
        if i >= MAX_NOTIFIES || !self.notifies[i].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(i)
    }

    pub fn transfer_msg_caps(
        &mut self,
        src_sid: usize,
        dst_sid: usize,
        mut msg: IpcMsg,
    ) -> Result<IpcMsg, SysError> {
        if src_sid == dst_sid {
            return Ok(msg);
        }
        for c in &mut msg.caps {
            if *c != CAP_NONE {
                let s = *self.spaces[src_sid].caps.lookup(*c)?;
                if !s.rights.contains(CapRights::GRANT) {
                    return Err(SysError::InvalidRights);
                }
                *c = self.spaces[dst_sid].caps.alloc_root(
                    s.cap_type,
                    s.rights,
                    s.object_id,
                    s.object_len,
                )?;
            }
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
        let slot = *self.spaces[sid].caps.lookup(cap)?;
        let n = self.spaces[sid].caps.revoke(cap)?;
        let id = slot.object_id;
        if slot.cap_type == CapType::Iommu && !self.has_cap_ref(CapType::Iommu, id) {
            self.v2.iommu.revoke_domain(id as usize);
        } else if slot.cap_type == CapType::Vm && !self.has_cap_ref(CapType::Vm, id) {
            self.v2.vms.revoke_vm(id as usize);
        }
        Ok(n)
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
        let (target_sid, root_pa) = self.space_root(sid, space_cap)?;
        let mem = self.cap_slot(sid, mem_cap, CapType::Memory, flags)?;
        validate_user_mapping(vaddr, mem.object_id, flags)?;
        let pages = (align_up(mem.object_len.max(PAGE_SIZE), PAGE_SIZE) / PAGE_SIZE).min(2048);
        for p in 0..pages {
            hal.map_page_with_pool(
                root_pa,
                vaddr.saturating_add(p * PAGE_SIZE),
                mem.object_id.saturating_add(p * PAGE_SIZE),
                flags,
                &mut self.frames,
            )?;
        }
        if flags.contains(CapRights::EXEC) {
            hal.flush_icache();
        }
        let sp = &mut self.spaces[target_sid];
        sp.mapped_pages = sp.mapped_pages.saturating_add(pages as u32);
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
        let (target_sid, root_pa) = self.space_root(sid, space_cap)?;
        for p in 0..pages {
            let va = vaddr.saturating_add((p as u64) * PAGE_SIZE);
            hal.unmap_page(root_pa, va)?;
            hal.flush_tlb(va);
        }
        let sp = &mut self.spaces[target_sid];
        sp.mapped_pages = sp.mapped_pages.saturating_sub(pages);
        Ok(())
    }

    pub fn sys_mem_dma_addr(&self, tid: usize, mem_cap: CapId) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        Ok(self
            .cap_slot(sid, mem_cap, CapType::Memory, CapRights::DMA)?
            .object_id)
    }

    pub fn sys_space_create(
        &mut self,
        tid: usize,
        budget_mem: CapId,
        fault_ep: CapId,
    ) -> Result<CapId, SysError> {
        let sid = self.thread_space(tid)?;
        let budget = self.cap_slot(sid, budget_mem, CapType::Memory, CapRights::WRITE)?;
        if budget.object_len < PAGE_SIZE {
            return Err(SysError::OutOfMemory);
        }
        let ep_copy = (fault_ep != CAP_NONE)
            .then(|| self.cap_slot(sid, fault_ep, CapType::Endpoint, CapRights::SEND))
            .transpose()?
            .filter(|s| s.rights.contains(CapRights::GRANT));
        let new_sid = (0..MAX_SPACES)
            .find(|&i| !self.spaces[i].allocated)
            .ok_or(SysError::OutOfMemory)?;
        let sp = &mut self.spaces[new_sid];
        sp.allocated = true;
        sp.root_pa = budget.object_id;
        sp.fault_ep = fault_ep;
        sp.mapped_pages = 0;
        let sr = CapRights::SEND.union(CapRights::RECV);
        if let Some(ep) = ep_copy {
            let _ = sp.caps.alloc_root(CapType::Endpoint, sr, ep.object_id, 0);
        }
        let cg = CapRights::CTRL.union(CapRights::GRANT);
        self.spaces[sid]
            .caps
            .alloc_root(CapType::Space, cg, new_sid as u64, 0)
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
        hal.init_user_space_root(self.spaces[new_sid].root_pa, &mut self.frames)?;
        let cep = crate::cap::encode_cap_id(0, 1);
        let has = self.spaces[new_sid].caps.lookup(cep).is_ok();
        Ok((cap, if has { cep } else { CAP_NONE }))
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
        let target_space = self.cap_slot(sid, space_cap, CapType::Space, CapRights::CTRL)?;
        if self
            .cap_slot(sid, budget_mem, CapType::Memory, CapRights::WRITE)?
            .object_len
            < PAGE_SIZE
        {
            return Err(SysError::OutOfMemory);
        }
        let new_tid = (0..MAX_THREADS)
            .find(|&i| self.threads[i].state == ThreadState::Empty)
            .ok_or(SysError::OutOfMemory)?;
        let t = &mut self.threads[new_tid];
        t.state = ThreadState::Suspended;
        t.space_id = target_space.object_id as usize;
        t.entry = entry;
        t.sp = sp;
        t.arg = arg;
        t.prio = prio;
        t.serving_ep = None;
        t.reply_ep = None;
        t.reply_msg = None;
        t.tf = TrapFrame::zero();
        t.tf.pc = entry;
        t.tf.sp = sp;
        t.tf.regs[0] = arg;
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
            let _ = self.cap_slot(sid, thread_cap, CapType::Thread, CapRights::RESET)?;
            if !hal.supports_hw_el0() {
                hal.shutdown(arg != 0);
            }
            return Ok(arg);
        }
        let target = self
            .cap_slot(sid, thread_cap, CapType::Thread, CapRights::CTRL)?
            .object_id as usize;
        if target >= MAX_THREADS {
            return Err(SysError::InvalidCap);
        }
        let t = &mut self.threads[target];
        match op {
            ThreadCtrlOp::Start => t.state = ThreadState::Ready,
            ThreadCtrlOp::Suspend => t.state = ThreadState::Suspended,
            ThreadCtrlOp::SetPrio => t.prio = (arg & 0xFF) as u8,
            ThreadCtrlOp::Kill => self.kill_thread(target),
            ThreadCtrlOp::ReadFaultRegs => return Ok(t.fault.pc),
            ThreadCtrlOp::SysReset => {}
        }
        Ok(0)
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
        let ep_idx = self.ep_idx(sid, ep_cap, CapRights::SEND)?;
        for c in msg.caps {
            if c != CAP_NONE
                && !self.spaces[sid]
                    .caps
                    .lookup(c)?
                    .rights
                    .contains(CapRights::GRANT)
            {
                return Err(SysError::InvalidRights);
            }
        }
        if timeout_ns == 0 && self.endpoints[ep_idx].server_tid.is_none() {
            return Err(SysError::Timeout);
        }
        self.threads[caller_tid].state = ThreadState::BlockedIpcSend;
        self.threads[caller_tid].reply_ep = Some(ep_idx);
        self.threads[caller_tid].reply_msg = None;

        if let Some(srv) = self.endpoints[ep_idx].server_tid.take() {
            if srv < MAX_THREADS && self.threads[srv].state == ThreadState::BlockedIpcRecv {
                let delivered = self.transfer_msg_caps(sid, self.threads[srv].space_id, msg)?;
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
        let ep_idx = self.ep_idx(sid, ep_cap, CapRights::RECV)?;
        if let (Some(rep), Some(caller)) = (reply, self.endpoints[ep_idx].active_caller_tid.take())
        {
            if caller < MAX_THREADS && self.threads[caller].state == ThreadState::BlockedIpcSend {
                let delivered = self.transfer_msg_caps(sid, self.threads[caller].space_id, rep)?;
                self.threads[caller].reply_msg = Some(delivered);
                self.threads[caller].reply_ep = None;
                write_ipc_to_tf(&mut self.threads[caller].tf, &delivered);
                self.threads[caller].state = ThreadState::Ready;
            }
        }
        self.threads[server_tid].serving_ep = None;
        while let Some(next) = self.endpoints[ep_idx].dequeue() {
            let ct = next.caller_tid;
            if ct < MAX_THREADS && self.threads[ct].state == ThreadState::BlockedIpcSend {
                let delivered = self.transfer_msg_caps(self.threads[ct].space_id, sid, next.msg)?;
                self.endpoints[ep_idx].active_caller_tid = Some(ct);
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
        let nidx = self.notify_idx(sid, notify_cap, CapRights::SIGNAL)?;
        if let Some(irq) = self.notifies[nidx].bound_irq {
            hal.ack_irq(irq);
        }
        if let Some(w) = self.notifies[nidx].signal(bits) {
            if w < MAX_THREADS && self.threads[w].state == ThreadState::BlockedWait {
                self.threads[w].tf.regs[0] = self.notifies[nidx].consume();
                self.threads[w].state = ThreadState::Ready;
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
        let nidx = self.notify_idx(sid, notify_cap, CapRights::WAIT)?;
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
