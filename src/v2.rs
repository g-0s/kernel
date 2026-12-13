use crate::hal::{Hal, TrapFrame, UserTrap};
use crate::mm::{is_page_aligned, USER_VA_LIMIT};
use crate::task::MAX_THREADS;
use crate::Kernel;
use core::mem::{align_of, size_of};
use g_0s_abi::{
    CapId, CapRights, CapType, IommuMapReq, RestrictedReason, RestrictedState, SysError,
    VmCtrlOp, VmExitInfo, VmExitReason, VmMemRegion, WaitItem,
};

pub const MAX_IOMMU_DOMAINS: usize = 32;
pub const MAX_MAPPINGS_PER_DOMAIN: usize = 64;
pub const MAX_VMS: usize = 16;
pub const MAX_VM_REGIONS: usize = 16;
pub const MAX_WAIT_MANY: usize = 32;

const EMPTY_MAP: IommuMapping = IommuMapping { valid: false, iova: 0, pa: 0, len: 0, rights: CapRights::NONE };
const EMPTY_DOM: IommuDomain = IommuDomain { allocated: false, bdf_or_stream: 0, faults: 0, mappings: [EMPTY_MAP; MAX_MAPPINGS_PER_DOMAIN] };
const EMPTY_VM_REGION: VmRegionSlot = VmRegionSlot { valid: false, gpa: 0, pa: 0, len: 0, rights: CapRights::NONE };
const EMPTY_VM: VmSlot = VmSlot { allocated: false, entries: 0, kicks: 0, last_exit: VmExitInfo { reason: 0, _pad: 0, gpa: 0, info0: 0, info1: 0 }, regions: [EMPTY_VM_REGION; MAX_VM_REGIONS] };
const EMPTY_RS: RestrictedSlot = RestrictedSlot { active: false, space_id: 0, state_ptr: 0, state: RestrictedState { pc: 0, sp: 0, flags: 0, regs: [0; 16], trap_code: 0, trap_addr: 0, tls: 0 }, sup_space_id: 0, sup_tf: TrapFrame::zero() };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuMapping {
    pub valid: bool,
    pub iova: u64,
    pub pa: u64,
    pub len: u64,
    pub rights: CapRights,
}

pub struct IommuDomain {
    pub allocated: bool,
    pub bdf_or_stream: u32,
    pub faults: u64,
    pub mappings: [IommuMapping; MAX_MAPPINGS_PER_DOMAIN],
}

pub struct IommuTable {
    pub domains: [IommuDomain; MAX_IOMMU_DOMAINS],
}

impl IommuTable {
    pub const fn new() -> Self {
        Self {
            domains: [EMPTY_DOM; MAX_IOMMU_DOMAINS],
        }
    }

    fn dom_mut(&mut self, id: usize) -> Result<&mut IommuDomain, SysError> {
        if id >= MAX_IOMMU_DOMAINS || !self.domains[id].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(&mut self.domains[id])
    }

    pub fn alloc_domain(&mut self, bdf_or_stream: u32) -> Result<usize, SysError> {
        let i = (0..MAX_IOMMU_DOMAINS)
            .find(|&i| !self.domains[i].allocated)
            .ok_or(SysError::OutOfMemory)?;
        self.domains[i] = EMPTY_DOM;
        self.domains[i].allocated = true;
        self.domains[i].bdf_or_stream = bdf_or_stream;
        Ok(i)
    }

    pub fn map(
        &mut self,
        id: usize,
        iova: u64,
        pa: u64,
        len: u64,
        rights: CapRights,
    ) -> Result<(), SysError> {
        if rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        if len == 0 || iova.checked_add(len).is_none() {
            return Err(SysError::InvalidArg);
        }
        if !is_page_aligned(iova | pa | len) {
            return Err(SysError::NotAligned);
        }
        let dom = self.dom_mut(id)?;
        let (end, mut free_idx) = (iova + len, None);
        for (i, m) in dom.mappings.iter().enumerate() {
            if m.valid {
                if iova < m.iova + m.len && m.iova < end {
                    return Err(SysError::InvalidArg);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.ok_or(SysError::TableFull)?;
        dom.mappings[idx] = IommuMapping {
            valid: true,
            iova,
            pa,
            len,
            rights,
        };
        Ok(())
    }

    pub fn unmap(&mut self, id: usize, iova: u64) -> Result<(), SysError> {
        if !is_page_aligned(iova) {
            return Err(SysError::NotAligned);
        }
        for m in self.dom_mut(id)?.mappings.iter_mut() {
            if m.valid && m.iova == iova {
                *m = EMPTY_MAP;
            }
        }
        Ok(())
    }

    pub fn check_dma(
        &mut self,
        id: usize,
        iova: u64,
        len: u64,
        is_write: bool,
    ) -> Result<u64, SysError> {
        let dom = self.dom_mut(id)?;
        let req = if is_write {
            CapRights::WRITE
        } else {
            CapRights::READ
        };
        if let Some(end) = iova.checked_add(len).filter(|_| len > 0) {
            if let Some(m) = dom
                .mappings
                .iter()
                .find(|m| m.valid && iova >= m.iova && end <= m.iova + m.len)
            {
                if m.rights.contains(req) {
                    return Ok(m.pa + (iova - m.iova));
                }
            }
        }
        dom.faults += 1;
        Err(SysError::Fault)
    }

    pub fn revoke_domain(&mut self, domain_id: usize) {
        if domain_id < MAX_IOMMU_DOMAINS {
            self.domains[domain_id] = EMPTY_DOM;
        }
    }
}

impl Default for IommuTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmRegionSlot {
    pub valid: bool,
    pub gpa: u64,
    pub pa: u64,
    pub len: u64,
    pub rights: CapRights,
}

#[derive(Clone, Copy, Debug)]
pub struct VmSlot {
    pub allocated: bool,
    pub entries: u64,
    pub kicks: u64,
    pub last_exit: VmExitInfo,
    pub regions: [VmRegionSlot; MAX_VM_REGIONS],
}

pub struct VmTable {
    pub vms: [VmSlot; MAX_VMS],
}

impl VmTable {
    pub const fn new() -> Self {
        Self {
            vms: [EMPTY_VM; MAX_VMS],
        }
    }

    fn vm_mut(&mut self, id: usize) -> Result<&mut VmSlot, SysError> {
        if id >= MAX_VMS || !self.vms[id].allocated {
            return Err(SysError::InvalidCap);
        }
        Ok(&mut self.vms[id])
    }

    pub fn alloc_vm(&mut self) -> Result<usize, SysError> {
        let i = (0..MAX_VMS)
            .find(|&i| !self.vms[i].allocated)
            .ok_or(SysError::OutOfMemory)?;
        self.vms[i] = EMPTY_VM;
        self.vms[i].allocated = true;
        Ok(i)
    }

    pub fn map_stage2(&mut self, id: usize, gpa: u64, pa: u64, len: u64, rights: CapRights) -> Result<(), SysError> {
        if rights.violates_wx() { return Err(SysError::InvalidRights); }
        if len == 0 || gpa.checked_add(len).is_none() || pa.checked_add(len).is_none() { return Err(SysError::InvalidArg); }
        if !is_page_aligned(gpa | pa | len) { return Err(SysError::NotAligned); }
        let vm = self.vm_mut(id)?;
        let (end, mut free_idx) = (gpa + len, None);
        for (i, r) in vm.regions.iter().enumerate() {
            if r.valid {
                if gpa < r.gpa + r.len && r.gpa < end { return Err(SysError::InvalidArg); }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.ok_or(SysError::TableFull)?;
        vm.regions[idx] = VmRegionSlot { valid: true, gpa, pa, len, rights };
        Ok(())
    }

    pub fn unmap_stage2(&mut self, id: usize, gpa: u64) -> Result<(), SysError> {
        if !is_page_aligned(gpa) { return Err(SysError::NotAligned); }
        for r in self.vm_mut(id)?.regions.iter_mut() {
            if r.valid && r.gpa == gpa { *r = EMPTY_VM_REGION; }
        }
        Ok(())
    }

    pub fn revoke_vm(&mut self, vm_id: usize) {
        if vm_id < MAX_VMS {
            self.vms[vm_id] = EMPTY_VM;
        }
    }
}

impl Default for VmTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RestrictedSlot {
    pub active: bool,
    pub space_id: usize,
    pub state_ptr: u64,
    pub state: RestrictedState,
    pub sup_space_id: usize,
    pub sup_tf: TrapFrame,
}

impl RestrictedSlot {
    pub const fn empty() -> Self {
        EMPTY_RS
    }
}

pub struct V2State {
    pub iommu: IommuTable,
    pub vms: VmTable,
    pub restricted: [RestrictedSlot; MAX_THREADS],
}

impl V2State {
    pub const fn new() -> Self {
        Self {
            iommu: IommuTable::new(),
            vms: VmTable::new(),
            restricted: [EMPTY_RS; MAX_THREADS],
        }
    }
}

impl Default for V2State {
    fn default() -> Self {
        Self::new()
    }
}

fn check_user_ptr<T>(ptr: u64, count: usize) -> Result<(), SysError> {
    if ptr == 0 {
        return Err(SysError::InvalidArg);
    }
    if !(ptr as usize).is_multiple_of(align_of::<T>()) {
        return Err(SysError::NotAligned);
    }
    let bytes = (count as u64)
        .checked_mul(size_of::<T>() as u64)
        .ok_or(SysError::InvalidArg)?;
    if ptr.checked_add(bytes).is_none_or(|end| end > USER_VA_LIMIT) {
        return Err(SysError::InvalidArg);
    }
    Ok(())
}

fn read_user_struct<T: Copy>(ptr: u64) -> Result<T, SysError> {
    check_user_ptr::<T>(ptr, 1)?;
    // SAFETY: `ptr` is non-null, aligned to `T`, and bounds-checked within `0..USER_VA_LIMIT`.
    Ok(unsafe { core::ptr::read_volatile(ptr as *const T) })
}

fn write_user_struct<T>(ptr: u64, val: T) -> Result<(), SysError> {
    check_user_ptr::<T>(ptr, 1)?;
    // SAFETY: `ptr` is non-null, aligned to `T`, and bounds-checked within `0..USER_VA_LIMIT`.
    unsafe { core::ptr::write_volatile(ptr as *mut T, val) };
    Ok(())
}

impl Kernel {
    fn iommu_dom(&self, sid: usize, cap: CapId, r: CapRights) -> Result<usize, SysError> {
        Ok(self.cap_slot(sid, cap, CapType::Iommu, r)?.object_id as usize)
    }

    pub fn alloc_vm(&mut self, owner_sid: usize, rights: CapRights) -> Result<CapId, SysError> {
        self.check_space(owner_sid)?;
        let vm_id = self.v2.vms.alloc_vm()?;
        self.spaces[owner_sid]
            .caps
            .alloc_root(CapType::Vm, rights, vm_id as u64, 0)
            .inspect_err(|_| self.v2.vms.revoke_vm(vm_id))
    }

    pub fn sys_iommu_map(&mut self, tid: usize, req: &IommuMapReq) -> Result<(), SysError> {
        let sid = self.thread_space(tid)?;
        let dom_id = self.iommu_dom(sid, req.domain_cap, CapRights::CTRL)?;
        let mem = self.cap_slot(sid, req.mem_cap, CapType::Memory, req.rights.union(CapRights::DMA))?;
        if req.len > mem.object_len { return Err(SysError::InvalidArg); }
        self.v2.iommu.map(dom_id, req.iova, mem.object_id, req.len, req.rights)
    }

    pub fn sys_iommu_check_dma(&mut self, tid: usize, domain_cap: CapId, iova: u64, len: u64, is_write: bool) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let dom_id = self.iommu_dom(sid, domain_cap, CapRights::DMA)?;
        self.v2.iommu.check_dma(dom_id, iova, len, is_write)
    }

    pub fn sys_iommu_ctrl(&mut self, tid: usize, op: u32, a0: u64, a1: u64, a2: u64) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let cap = CapId(a0 as u32);
        match op {
            0 => {
                let d = self.v2.iommu.alloc_domain(a0 as u32)?;
                let r = CapRights::CTRL.union(CapRights::DMA);
                self.spaces[sid].caps.alloc_root(CapType::Iommu, r, d as u64, 0)
                    .map(|c| c.0 as u64).inspect_err(|_| self.v2.iommu.revoke_domain(d))
            }
            1 => self.sys_iommu_map(tid, &read_user_struct(a0)?).map(|()| 0),
            2 => { let d = self.iommu_dom(sid, cap, CapRights::CTRL)?; self.v2.iommu.unmap(d, a1).map(|()| 0) }
            3 => { let d = self.iommu_dom(sid, cap, CapRights::CTRL)?; Ok(self.v2.iommu.dom_mut(d)?.faults) }
            4 => self.sys_iommu_check_dma(tid, cap, a1, a2 & !(1u64 << 63), (a2 >> 63) != 0),
            _ => Err(SysError::InvalidArg),
        }
    }

    pub fn sys_vm_enter(&mut self, tid: usize, vm_cap: CapId, exit_info_user_ptr: u64, kick_flags: u64) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let vm_id = self.cap_slot(sid, vm_cap, CapType::Vm, CapRights::CTRL)?.object_id as usize;
        if vm_id >= MAX_VMS || !self.v2.vms.vms[vm_id].allocated { return Err(SysError::InvalidCap); }
        check_user_ptr::<VmExitInfo>(exit_info_user_ptr, 1)?;
        let vm = &mut self.v2.vms.vms[vm_id];
        vm.entries = vm.entries.saturating_add(1);
        vm.kicks = vm.kicks.saturating_add((kick_flags != 0) as u64);
        let reason = if crate::arch::vm_hypervisor_available() { VmExitReason::Hlt } else { VmExitReason::Unknown } as u32;
        let exit = VmExitInfo { reason, info0: kick_flags, ..EMPTY_VM.last_exit };
        vm.last_exit = exit;
        write_user_struct(exit_info_user_ptr, exit)?;
        Ok(reason as u64)
    }

    pub fn sys_vm_ctrl(&mut self, tid: usize, op: u32, a0: u64, a1: u64, a2: u64) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        match VmCtrlOp::from_u32(op) {
            Some(VmCtrlOp::Create) => self.alloc_vm(sid, CapRights::CTRL.union(CapRights::READ)).map(|c| c.0 as u64),
            Some(VmCtrlOp::MapStage2) => {
                let req: VmMemRegion = read_user_struct(a0)?;
                let vm_id = self.cap_slot(sid, req.vm_cap, CapType::Vm, CapRights::CTRL)?.object_id as usize;
                let mem = self.cap_slot(sid, req.mem_cap, CapType::Memory, req.rights)?;
                if req.len > mem.object_len { return Err(SysError::InvalidArg); }
                self.v2.vms.map_stage2(vm_id, req.gpa, mem.object_id, req.len, req.rights).map(|()| 0)
            }
            Some(VmCtrlOp::UnmapStage2) => {
                let vm_id = self.cap_slot(sid, CapId(a0 as u32), CapType::Vm, CapRights::CTRL)?.object_id as usize;
                self.v2.vms.unmap_stage2(vm_id, a1).map(|()| 0)
            }
            Some(VmCtrlOp::Enter) => self.sys_vm_enter(tid, CapId(a0 as u32), a1, a2),
            None => Err(SysError::InvalidArg),
        }
    }

    fn prep_restricted(&self, tid: usize, space_cap: CapId, ptr: u64) -> Result<(usize, usize, u64, RestrictedState), SysError> {
        let sid = self.thread_space(tid)?;
        let (target_sid, target_root_pa) = self.space_root(sid, space_cap)?;
        let st: RestrictedState = read_user_struct(ptr)?;
        if st.pc == 0 || st.pc >= USER_VA_LIMIT || st.sp == 0 || st.sp >= USER_VA_LIMIT {
            return Err(SysError::InvalidArg);
        }
        Ok((sid, target_sid, target_root_pa, st))
    }

    pub fn sys_restricted_enter(&mut self, tid: usize, space_cap: CapId, state_user_ptr: u64) -> Result<u64, SysError> {
        let (sid, target_sid, _, mut st) = self.prep_restricted(tid, space_cap, state_user_ptr)?;
        let reason = crate::arch::restricted_enter(&mut st);
        self.v2.restricted[tid] = RestrictedSlot {
            active: true, space_id: target_sid, state_ptr: state_user_ptr, state: st,
            sup_space_id: sid, sup_tf: self.threads[tid].tf,
        };
        write_user_struct(state_user_ptr, st)?;
        Ok(reason as u64)
    }

    pub fn sys_restricted_enter_hw(&mut self, tid: usize, space_cap: CapId, state_user_ptr: u64, hal: &mut dyn Hal) -> Result<u64, SysError> {
        let (sid, target_sid, target_root_pa, mut st) = self.prep_restricted(tid, space_cap, state_user_ptr)?;
        let (sup_tf, sup_root_pa) = (self.threads[tid].tf, self.spaces[sid].root_pa);
        self.v2.restricted[tid] = RestrictedSlot {
            active: true, space_id: target_sid, state_ptr: state_user_ptr, state: st,
            sup_space_id: sid, sup_tf,
        };
        let reason = if hal.supports_hw_el0() {
            let mut gtf = TrapFrame::zero();
            (gtf.pc, gtf.sp, gtf.pstate) = (st.pc, st.sp, st.flags);
            gtf.regs[..16].copy_from_slice(&st.regs);
            let sup_tls = hal.read_user_tls();
            hal.write_user_tls(st.tls);
            hal.switch_address_space(target_root_pa);
            let trap = hal.enter_user(&mut gtf);
            st.tls = hal.read_user_tls();
            hal.write_user_tls(sup_tls);
            hal.switch_address_space(sup_root_pa);
            self.hw_restricted_exits = self.hw_restricted_exits.saturating_add(1);
            (st.pc, st.sp, st.flags) = (gtf.pc, gtf.sp, gtf.pstate);
            st.regs.copy_from_slice(&gtf.regs[..16]);
            let (r, code, addr) = match trap {
                UserTrap::Svc => (RestrictedReason::Syscall, gtf.regs[8], 0),
                UserTrap::DataAbort { far, esr } | UserTrap::InstAbort { far, esr } => (RestrictedReason::Exception, esr, far),
                UserTrap::IllegalInst { esr } | UserTrap::Unknown { esr } => (RestrictedReason::Exception, esr, 0),
            };
            (st.trap_code, st.trap_addr) = (code, addr);
            r
        } else {
            crate::arch::restricted_enter(&mut st)
        };
        self.v2.restricted[tid].state = st;
        self.threads[tid].tf = sup_tf;
        write_user_struct(state_user_ptr, st)?;
        Ok(reason as u64)
    }

    pub fn sys_wait_many(&mut self, tid: usize, items_ptr: u64, count: u32, _timeout_ns: u64) -> Result<u64, SysError> {
        let sid = self.thread_space(tid)?;
        let n = count as usize;
        if n == 0 || n > MAX_WAIT_MANY { return Err(SysError::InvalidArg); }
        check_user_ptr::<WaitItem>(items_ptr, n)?;
        let stride = size_of::<WaitItem>() as u64;
        let mut items = [WaitItem { cap: CapId(0), mask: 0, observed: 0 }; MAX_WAIT_MANY];
        let mut nidxs = [0usize; MAX_WAIT_MANY];
        for i in 0..n {
            items[i] = read_user_struct(items_ptr + (i as u64) * stride)?;
            nidxs[i] = self.notify_idx(sid, items[i].cap, CapRights::WAIT)?;
        }
        let mut ready = 0u64;
        for j in 0..n {
            let obj = &mut self.notifies[nidxs[j]];
            let matched = obj.bits & (items[j].mask as u64);
            items[j].observed = matched;
            if matched != 0 { obj.bits &= !matched; ready += 1; }
            write_user_struct(items_ptr + (j as u64) * stride, items[j])?;
        }
        Ok(ready)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use super::*;
    use crate::hal::Hal;
    use crate::mm::PAGE_SIZE;
    use g_0s_abi::{MemKind, MemRegion, RestrictedReason, ARCH_AARCH64, CAP_NONE};

    struct TestHal;
    impl Hal for TestHal {
        fn arch_id(&self) -> u32 { ARCH_AARCH64 }
        fn put_byte(&mut self, _b: u8) {}
        fn clock_now_ns(&self) -> u64 { 0 }
        fn read_cycles(&self) -> u64 { 1 }
        fn arm_watchdog(&mut self, _s: u16) -> bool { false }
        fn kick_watchdog(&mut self) {}
        fn map_page(&mut self, _r: u64, _va: u64, _pa: u64, _rt: CapRights) -> Result<(), SysError> { Ok(()) }
        fn unmap_page(&mut self, _r: u64, _va: u64) -> Result<(), SysError> { Ok(()) }
        fn flush_tlb(&mut self, _va: u64) {}
        fn ack_irq(&mut self, _irq: u32) {}
        fn shutdown(&mut self, _r: bool) {}
        fn probe_kernel_read_trap(&mut self) -> bool { true }
    }

    fn setup_kernel() -> Box<Kernel> {
        let mut k = Box::new(Kernel::new());
        let r = [MemRegion { base: 0x4100_0000, len: 16 << 20, kind: MemKind::Usable as u32, _pad: 0 }];
        assert_eq!(k.init(&r, 1), Ok(0));
        k
    }

    fn map_req(dom: CapId, mem: CapId, iova: u64, rights: CapRights) -> IommuMapReq {
        IommuMapReq { domain_cap: dom, mem_cap: mem, iova, len: PAGE_SIZE, rights, _pad: 0 }
    }

    fn wi(cap: CapId, mask: u32) -> WaitItem {
        WaitItem { cap, mask, observed: 0 }
    }

    #[test]
    fn iommu_create_map_unmap_fault_and_revoke() {
        let mut k = setup_kernel();
        let dom = CapId(k.sys_iommu_ctrl(0, 0, 0x0100, 0, 0).expect("create") as u32);
        let dma_rw = CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA);
        let mem = k.grant_frame_cap(0, dma_rw).expect("mem");
        let pa = k.sys_mem_dma_addr(0, mem).expect("dma addr");

        let wx = map_req(dom, mem, 0x1000_0000, CapRights::WRITE.union(CapRights::EXEC));
        assert_eq!(k.sys_iommu_ctrl(0, 1, &wx as *const _ as u64, 0, 0), Err(SysError::InvalidRights));

        let bad_align = map_req(dom, mem, 0x1000_0100, CapRights::READ);
        assert_eq!(k.sys_iommu_map(0, &bad_align), Err(SysError::NotAligned));

        let req = map_req(dom, mem, 0x1000_0000, CapRights::READ.union(CapRights::WRITE));
        assert_eq!(k.sys_iommu_ctrl(0, 1, &req as *const _ as u64, 0, 0), Ok(0));
        assert_eq!(k.sys_iommu_map(0, &req), Err(SysError::InvalidArg));

        assert_eq!(k.sys_iommu_ctrl(0, 4, dom.0 as u64, 0x1000_0000, (1u64 << 63) | 64), Ok(pa));
        assert_eq!(k.sys_iommu_check_dma(0, dom, 0x2000_0000, 64, false), Err(SysError::Fault));
        assert_eq!(k.sys_iommu_ctrl(0, 3, dom.0 as u64, 0, 0), Ok(1));

        assert_eq!(k.sys_iommu_ctrl(0, 2, dom.0 as u64, 0x1000_0000, 0), Ok(0));
        assert_eq!(k.sys_iommu_check_dma(0, dom, 0x1000_0000, 64, false), Err(SysError::Fault));

        assert_eq!(k.sys_iommu_map(0, &req), Ok(()));
        assert_eq!(k.sys_cap_revoke(0, dom), Ok(1));
        assert_eq!(k.sys_iommu_check_dma(0, dom, 0x1000_0000, 64, false), Err(SysError::InvalidCap));
        assert!(k.spaces[0].caps.lookup(dom).is_err());
        assert!(!k.v2.iommu.domains[0].allocated && !k.v2.iommu.domains[0].mappings[0].valid);
    }

    #[test]
    fn vm_enter_cap_rights_and_exit_info() {
        let mut k = setup_kernel();
        let vm_ctrl = k.alloc_vm(0, CapRights::CTRL.union(CapRights::READ)).expect("vm");
        let vm_ro = k.sys_cap_derive(0, vm_ctrl, 50, CapRights::READ).expect("derive ro");
        let mut exit = VmExitInfo::default();
        let ptr = &mut exit as *mut _ as u64;

        assert_eq!(k.sys_vm_enter(0, vm_ro, ptr, 0), Err(SysError::InvalidRights));
        let notify = k.alloc_notify(0, CapRights::CTRL).expect("notify");
        assert_eq!(k.sys_vm_enter(0, notify, ptr, 0), Err(SysError::InvalidCap));
        assert_eq!(k.sys_vm_enter(0, vm_ctrl, 0, 0), Err(SysError::InvalidArg));
        assert_eq!(k.sys_vm_enter(0, vm_ctrl, 0x1002, 0), Err(SysError::NotAligned));

        assert_eq!(k.sys_vm_enter(0, vm_ctrl, ptr, 1), Ok(VmExitReason::Unknown as u64));
        assert_eq!((exit.reason, exit.info0), (VmExitReason::Unknown as u32, 1));
        assert_eq!(k.sys_cap_revoke(0, vm_ctrl), Ok(2));
        assert!(!k.v2.vms.vms[0].allocated);
    }

    #[test]
    fn restricted_enter_cap_and_bounds_validation() {
        let mut k = setup_kernel();
        let budget = k.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)).expect("b");
        let sp = k.sys_space_create(0, budget, CAP_NONE).expect("space");
        let notify = k.alloc_notify(0, CapRights::CTRL).expect("notify");

        let mut st = RestrictedState { pc: 0x0040_1000, sp: 0x00A0_FF00, ..EMPTY_RS.state };
        let ptr = &mut st as *mut _ as u64;
        assert_eq!(k.sys_restricted_enter(0, notify, ptr), Err(SysError::InvalidCap));
        assert_eq!(k.sys_restricted_enter(0, sp, 0), Err(SysError::InvalidArg));
        assert_eq!(k.sys_restricted_enter(0, sp, 0x1004), Err(SysError::NotAligned));

        let mut bad_st = RestrictedState { pc: 0xFFFF_8000_0000_1000, ..st };
        assert_eq!(k.sys_restricted_enter(0, sp, &mut bad_st as *mut _ as u64), Err(SysError::InvalidArg));

        assert_eq!(k.sys_restricted_enter(0, sp, ptr), Ok(RestrictedReason::Syscall as u64));
        assert!(k.v2.restricted[0].active);
    }

    #[test]
    fn wait_many_atomic_bitmask_and_cap_rejection() {
        let mut k = setup_kernel();
        let mut hal = TestHal;
        let sw = CapRights::SIGNAL.union(CapRights::WAIT);
        let n1 = k.alloc_notify(0, sw).expect("n1");
        let n2 = k.alloc_notify(0, sw).expect("n2");
        let n_no_wait = k.alloc_notify(0, CapRights::SIGNAL).expect("n_no_wait");

        k.sys_notify(0, n1, 0b1010, &mut hal).expect("sig1");
        k.sys_notify(0, n2, 0b0100, &mut hal).expect("sig2");

        let mut bad = [wi(n1, 0b1000), wi(n_no_wait, 0b0001)];
        assert_eq!(k.sys_wait_many(0, bad.as_mut_ptr() as u64, 2, 0), Err(SysError::InvalidRights));

        let mut items = [wi(n1, 0b1000), wi(n2, 0b0001)];
        assert_eq!(k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0), Ok(1));
        assert_eq!((items[0].observed, items[1].observed), (0b1000, 0));

        items[0].mask = 0b0010;
        items[1].mask = 0b0100;
        assert_eq!(k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0), Ok(2));
        assert_eq!((items[0].observed, items[1].observed), (0b0010, 0b0100));
        assert_eq!(k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0), Ok(0));
    }

    #[test]
    fn restricted_enter_hw_trap_loop_svc_and_data_abort_preserves_supervisor() {
        use crate::task::ThreadState;

        struct HwEl0MockHal {
            switches: Vec<u64>,
            step: usize,
        }
        impl Hal for HwEl0MockHal {
            fn arch_id(&self) -> u32 { ARCH_AARCH64 }
            fn put_byte(&mut self, _b: u8) {}
            fn clock_now_ns(&self) -> u64 { 0 }
            fn read_cycles(&self) -> u64 { 1 }
            fn arm_watchdog(&mut self, _s: u16) -> bool { false }
            fn kick_watchdog(&mut self) {}
            fn map_page(&mut self, _r: u64, _va: u64, _pa: u64, _rt: CapRights) -> Result<(), SysError> { Ok(()) }
            fn unmap_page(&mut self, _r: u64, _va: u64) -> Result<(), SysError> { Ok(()) }
            fn flush_tlb(&mut self, _va: u64) {}
            fn ack_irq(&mut self, _irq: u32) {}
            fn shutdown(&mut self, _r: bool) {}
            fn probe_kernel_read_trap(&mut self) -> bool { true }
            fn supports_hw_el0(&self) -> bool { true }
            fn switch_address_space(&mut self, root_pa: u64) { self.switches.push(root_pa); }
            fn enter_user(&mut self, tf: &mut TrapFrame) -> UserTrap {
                self.step += 1;
                match self.step {
                    1 => {
                        // Guest executes Linux SYS_write(fd=1, buf=0x5000, len=5) -> x8 = 64
                        tf.pc += 4;
                        tf.regs[0] = 1;
                        tf.regs[1] = 0x5000;
                        tf.regs[2] = 5;
                        tf.regs[8] = 64;
                        UserTrap::Svc
                    }
                    2 => {
                        // Guest executes Linux SYS_exit_group(status=0) -> x8 = 94
                        tf.pc += 4;
                        tf.regs[0] = 0;
                        tf.regs[8] = 94;
                        UserTrap::Svc
                    }
                    3 => {
                        // Guest faults on unmapped address
                        UserTrap::DataAbort { far: 0xDEAD_BEEF_0000, esr: 0x9200_0004 }
                    }
                    _ => UserTrap::IllegalInst { esr: 0x0200_0000 },
                }
            }
        }

        let mut k = setup_kernel();
        let sup_root = k.spaces[0].root_pa;
        let budget = k.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)).expect("b");
        let guest_root = k.spaces[0].caps.lookup(budget).expect("slot").object_id;
        let sp = k.sys_space_create(0, budget, CAP_NONE).expect("space");

        let mut sup_tf = TrapFrame::zero();
        sup_tf.pc = 0x0040_9999;
        sup_tf.sp = 0x00A0_8888;
        sup_tf.regs[19] = 0xCAFE_BABE;
        k.threads[0].tf = sup_tf;

        let mut st = RestrictedState { pc: 0x0040_1000, sp: 0x00A0_FF00, ..RestrictedState::default() };
        let ptr = &mut st as *mut _ as u64;
        let mut hal = HwEl0MockHal { switches: Vec::new(), step: 0 };

        // 1. Guest SVC SYS_write
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Syscall as u64));
        assert_eq!(k.hw_restricted_exits, 1);
        assert_eq!((st.pc, st.trap_code, st.trap_addr, st.regs[0], st.regs[1], st.regs[2]), (0x0040_1004, 64, 0, 1, 0x5000, 5));
        assert_eq!(hal.switches.as_slice(), &[guest_root, sup_root]);
        assert_eq!(k.threads[0].state, ThreadState::Running);
        assert_eq!((k.threads[0].tf.pc, k.threads[0].tf.sp, k.threads[0].tf.regs[19]), (0x0040_9999, 0x00A0_8888, 0xCAFE_BABE));
        assert_eq!(k.v2.restricted[0].sup_space_id, 0);
        assert_eq!(k.v2.restricted[0].sup_tf.pc, 0x0040_9999);

        // 2. Guest SVC SYS_exit_group
        st.regs[0] = 5; // supervisor returns write count to guest
        hal.switches.clear();
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Syscall as u64));
        assert_eq!(k.hw_restricted_exits, 2);
        assert_eq!((st.pc, st.trap_code, st.trap_addr, st.regs[0]), (0x0040_1008, 94, 0, 0));
        assert_eq!(hal.switches.as_slice(), &[guest_root, sup_root]);

        // 3. Guest DataAbort -> Exception with trap_addr == far; supervisor NOT killed/faulted
        hal.switches.clear();
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Exception as u64));
        assert_eq!(k.hw_restricted_exits, 3);
        assert_eq!((st.trap_code, st.trap_addr), (0x9200_0004, 0xDEAD_BEEF_0000));
        assert_eq!(hal.switches.as_slice(), &[guest_root, sup_root]);
        assert_eq!(k.threads[0].state, ThreadState::Running);
        assert_eq!(k.threads[0].fault.pc, 0);

        // 4. Guest IllegalInst -> Exception with trap_addr == 0
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Exception as u64));
        assert_eq!(k.hw_restricted_exits, 4);
        assert_eq!((st.trap_code, st.trap_addr), (0x0200_0000, 0));

        // 5. Fallback path (!supports_hw_el0) must NOT increment hw_restricted_exits
        let mut mock_hal = TestHal;
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut mock_hal), Ok(RestrictedReason::Syscall as u64));
        assert_eq!(k.hw_restricted_exits, 4);
    }

    #[test]
    fn restricted_enter_hw_swaps_and_restores_user_tls() {
        struct TlsMockHal {
            user_tls: u64,
            guest_seen_tls: u64,
            next_guest_tls: u64,
            fault_next: bool,
        }
        impl Hal for TlsMockHal {
            fn arch_id(&self) -> u32 { ARCH_AARCH64 }
            fn put_byte(&mut self, _b: u8) {}
            fn clock_now_ns(&self) -> u64 { 0 }
            fn read_cycles(&self) -> u64 { 1 }
            fn arm_watchdog(&mut self, _s: u16) -> bool { false }
            fn kick_watchdog(&mut self) {}
            fn map_page(&mut self, _r: u64, _va: u64, _pa: u64, _rt: CapRights) -> Result<(), SysError> { Ok(()) }
            fn unmap_page(&mut self, _r: u64, _va: u64) -> Result<(), SysError> { Ok(()) }
            fn flush_tlb(&mut self, _va: u64) {}
            fn ack_irq(&mut self, _irq: u32) {}
            fn shutdown(&mut self, _r: bool) {}
            fn probe_kernel_read_trap(&mut self) -> bool { true }
            fn supports_hw_el0(&self) -> bool { true }
            fn read_user_tls(&self) -> u64 { self.user_tls }
            fn write_user_tls(&mut self, tls: u64) { self.user_tls = tls; }
            fn enter_user(&mut self, tf: &mut TrapFrame) -> UserTrap {
                self.guest_seen_tls = self.user_tls;
                self.user_tls = self.next_guest_tls;
                tf.pc += 4;
                if self.fault_next {
                    UserTrap::DataAbort { far: 0x1000, esr: 0x9200_0004 }
                } else {
                    UserTrap::Svc
                }
            }
        }

        let mut k = setup_kernel();
        let budget = k.grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE)).expect("b");
        let sp = k.sys_space_create(0, budget, CAP_NONE).expect("space");

        let sup_tls = 0x1111_2222_3333_4444u64;
        let guest_in = 0xCAFE_BABE_1234_5678u64;
        let guest_out = 0xDEAD_BEEF_0000_0001u64;
        let mut hal = TlsMockHal {
            user_tls: sup_tls,
            guest_seen_tls: 0,
            next_guest_tls: guest_out,
            fault_next: false,
        };
        let mut st = RestrictedState { pc: 0x0040_1000, sp: 0x00A0_FF00, tls: guest_in, ..RestrictedState::default() };
        let ptr = &mut st as *mut _ as u64;

        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Syscall as u64));
        assert_eq!(hal.guest_seen_tls, guest_in);
        assert_eq!(st.tls, guest_out);
        assert_eq!(hal.user_tls, sup_tls);

        // Verify supervisor TLS is also restored when guest exits with a hardware exception.
        hal.fault_next = true;
        hal.next_guest_tls = 0x5555_6666_7777_8888;
        assert_eq!(k.sys_restricted_enter_hw(0, sp, ptr, &mut hal), Ok(RestrictedReason::Exception as u64));
        assert_eq!(hal.guest_seen_tls, guest_out);
        assert_eq!(st.tls, 0x5555_6666_7777_8888);
        assert_eq!(hal.user_tls, sup_tls);
    }

    #[test]
    fn vm_ctrl_create_stage2_map_unmap_enter_and_revoke() {
        let mut k = setup_kernel();
        let vm = CapId(k.sys_vm_ctrl(0, VmCtrlOp::Create as u32, 0, 0, 0).expect("create") as u32);
        let rw = CapRights::READ.union(CapRights::WRITE);
        let mem = k.grant_frame_cap(0, rw).expect("mem");
        let pa = k.spaces[0].caps.lookup(mem).expect("slot").object_id;

        // Invalid op rejected
        assert_eq!(k.sys_vm_ctrl(0, 99, 0, 0, 0), Err(SysError::InvalidArg));

        // W^X rejected
        let wx_req = VmMemRegion { vm_cap: vm, mem_cap: mem, gpa: 0x4000_0000, len: PAGE_SIZE, rights: CapRights::WRITE.union(CapRights::EXEC), _pad: 0 };
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::MapStage2 as u32, &wx_req as *const _ as u64, 0, 0), Err(SysError::InvalidRights));

        // Unaligned GPA rejected
        let bad_align = VmMemRegion { vm_cap: vm, mem_cap: mem, gpa: 0x4000_0100, len: PAGE_SIZE, rights: rw, _pad: 0 };
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::MapStage2 as u32, &bad_align as *const _ as u64, 0, 0), Err(SysError::NotAligned));

        // Valid MapStage2 succeeds
        let req = VmMemRegion { vm_cap: vm, mem_cap: mem, gpa: 0x4000_0000, len: PAGE_SIZE, rights: rw, _pad: 0 };
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::MapStage2 as u32, &req as *const _ as u64, 0, 0), Ok(0));
        assert!(k.v2.vms.vms[0].regions[0].valid);
        assert_eq!((k.v2.vms.vms[0].regions[0].gpa, k.v2.vms.vms[0].regions[0].pa), (0x4000_0000, pa));

        // Overlapping GPA rejected
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::MapStage2 as u32, &req as *const _ as u64, 0, 0), Err(SysError::InvalidArg));

        // UnmapStage2 (unaligned rejected, valid clears region)
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::UnmapStage2 as u32, vm.0 as u64, 0x4000_0004, 0), Err(SysError::NotAligned));
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::UnmapStage2 as u32, vm.0 as u64, 0x4000_0000, 0), Ok(0));
        assert!(!k.v2.vms.vms[0].regions[0].valid);

        // Re-map then Enter via VmCtrlOp::Enter
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::MapStage2 as u32, &req as *const _ as u64, 0, 0), Ok(0));
        let mut exit = VmExitInfo::default();
        assert_eq!(
            k.sys_vm_ctrl(0, VmCtrlOp::Enter as u32, vm.0 as u64, &mut exit as *mut _ as u64, 7),
            Ok(VmExitReason::Unknown as u64)
        );
        assert_eq!((exit.reason, exit.info0), (VmExitReason::Unknown as u32, 7));

        // CapRevoke tears down VmSlot and all Stage-2 regions
        assert_eq!(k.sys_cap_revoke(0, vm), Ok(1));
        assert!(!k.v2.vms.vms[0].allocated);
        assert!(k.v2.vms.vms[0].regions.iter().all(|r| !r.valid));
        assert_eq!(k.sys_vm_ctrl(0, VmCtrlOp::UnmapStage2 as u32, vm.0 as u64, 0x4000_0000, 0), Err(SysError::InvalidCap));
    }
}
