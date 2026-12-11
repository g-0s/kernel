use g_0s_abi::{CapId, CapRights, CapType, SysError};

pub const MAX_CAPS: usize = 256;
pub const CDT_NULL: u32 = 0; // 1-based slot indices; 0 means null so CapTable lives in .bss

pub const fn encode_cap_id(slot: u32, gen: u32) -> CapId {
    CapId(((gen & 0x000F_FFFF) << 12) | (slot & 0x0FFF))
}

pub const fn decode_cap_slot(id: CapId) -> usize {
    (id.0 & 0x0FFF) as usize
}

pub const fn decode_cap_gen(id: CapId) -> u32 {
    (id.0 >> 12) & 0x000F_FFFF
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapSlot {
    pub cap_type: CapType,
    pub rights: CapRights,
    pub object_id: u64,
    pub object_len: u64,
    pub generation: u32,
    pub cdt_parent: u32,
    pub cdt_first_child: u32,
    pub cdt_next_sibling: u32,
    pub cdt_prev_sibling: u32,
}

impl CapSlot {
    pub const fn empty() -> Self {
        Self {
            cap_type: CapType::Empty,
            rights: CapRights::NONE,
            object_id: 0,
            object_len: 0,
            generation: 0,
            cdt_parent: CDT_NULL,
            cdt_first_child: CDT_NULL,
            cdt_next_sibling: CDT_NULL,
            cdt_prev_sibling: CDT_NULL,
        }
    }

    pub const fn is_empty(&self) -> bool {
        matches!(self.cap_type, CapType::Empty)
    }
}

/// Fixed-size per-Space capability table with inline CDT links (zero dynamic heap, lives in .bss).
pub struct CapTable {
    slots: [CapSlot; MAX_CAPS],
}

impl CapTable {
    pub const fn new() -> Self {
        Self {
            slots: [CapSlot::empty(); MAX_CAPS],
        }
    }

    fn next_gen(prev: u32) -> u32 {
        let g = prev.wrapping_add(1) & 0x000F_FFFF;
        if g == 0 { 1 } else { g }
    }

    pub fn insert_root(
        &mut self,
        slot_idx: usize,
        cap_type: CapType,
        rights: CapRights,
        object_id: u64,
        object_len: u64,
    ) -> Result<CapId, SysError> {
        if slot_idx >= MAX_CAPS {
            return Err(SysError::InvalidArg);
        }
        if matches!(cap_type, CapType::Memory) && rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        if !self.slots[slot_idx].is_empty() {
            return Err(SysError::TableFull);
        }
        let gen = Self::next_gen(self.slots[slot_idx].generation);
        self.slots[slot_idx] = CapSlot {
            cap_type,
            rights,
            object_id,
            object_len,
            generation: gen,
            cdt_parent: CDT_NULL,
            cdt_first_child: CDT_NULL,
            cdt_next_sibling: CDT_NULL,
            cdt_prev_sibling: CDT_NULL,
        };
        Ok(encode_cap_id(slot_idx as u32, gen))
    }

    pub fn alloc_root(
        &mut self,
        cap_type: CapType,
        rights: CapRights,
        object_id: u64,
        object_len: u64,
    ) -> Result<CapId, SysError> {
        let mut i = 0;
        while i < MAX_CAPS {
            if self.slots[i].is_empty() {
                return self.insert_root(i, cap_type, rights, object_id, object_len);
            }
            i += 1;
        }
        Err(SysError::TableFull)
    }

    pub fn lookup(&self, id: CapId) -> Result<&CapSlot, SysError> {
        let idx = decode_cap_slot(id);
        let gen = decode_cap_gen(id);
        if idx >= MAX_CAPS || gen == 0 {
            return Err(SysError::InvalidCap);
        }
        let slot = &self.slots[idx];
        if slot.is_empty() || slot.generation != gen {
            return Err(SysError::InvalidCap);
        }
        Ok(slot)
    }

    pub fn lookup_typed(&self, id: CapId, expected: CapType, required: CapRights) -> Result<&CapSlot, SysError> {
        let slot = self.lookup(id)?;
        if slot.cap_type != expected {
            return Err(SysError::InvalidCap);
        }
        if !slot.rights.contains(required) {
            return Err(SysError::InvalidRights);
        }
        Ok(slot)
    }

    pub fn derive(&mut self, src: CapId, dst_slot: u32, rights_mask: CapRights) -> Result<CapId, SysError> {
        let src_idx = decode_cap_slot(src);
        let src_slot = *self.lookup(src)?;
        let dst_idx = dst_slot as usize;
        if dst_idx >= MAX_CAPS || dst_idx == src_idx {
            return Err(SysError::InvalidArg);
        }
        if !self.slots[dst_idx].is_empty() {
            return Err(SysError::TableFull);
        }
        if !rights_mask.is_subset_of(src_slot.rights) {
            return Err(SysError::InvalidRights);
        }
        let new_rights = src_slot.rights.intersect(rights_mask);
        if matches!(src_slot.cap_type, CapType::Memory) && new_rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }

        let old_first = self.slots[src_idx].cdt_first_child;
        let gen = Self::next_gen(self.slots[dst_idx].generation);
        let dst_link = (dst_idx + 1) as u32;
        self.slots[dst_idx] = CapSlot {
            cap_type: src_slot.cap_type,
            rights: new_rights,
            object_id: src_slot.object_id,
            object_len: src_slot.object_len,
            generation: gen,
            cdt_parent: (src_idx + 1) as u32,
            cdt_first_child: CDT_NULL,
            cdt_next_sibling: old_first,
            cdt_prev_sibling: CDT_NULL,
        };
        if old_first != CDT_NULL && (old_first as usize) <= MAX_CAPS {
            self.slots[(old_first - 1) as usize].cdt_prev_sibling = dst_link;
        }
        self.slots[src_idx].cdt_first_child = dst_link;
        Ok(encode_cap_id(dst_idx as u32, gen))
    }

    pub fn revoke(&mut self, cap: CapId) -> Result<usize, SysError> {
        let root_idx = decode_cap_slot(cap);
        let _ = self.lookup(cap)?;

        let parent = self.slots[root_idx].cdt_parent;
        let prev = self.slots[root_idx].cdt_prev_sibling;
        let next = self.slots[root_idx].cdt_next_sibling;
        if prev != CDT_NULL && (prev as usize) <= MAX_CAPS {
            self.slots[(prev - 1) as usize].cdt_next_sibling = next;
        } else if parent != CDT_NULL && (parent as usize) <= MAX_CAPS {
            self.slots[(parent - 1) as usize].cdt_first_child = next;
        }
        if next != CDT_NULL && (next as usize) <= MAX_CAPS {
            self.slots[(next - 1) as usize].cdt_prev_sibling = prev;
        }

        let mut stack = [0u16; MAX_CAPS];
        let mut sp = 0usize;
        stack[sp] = root_idx as u16;
        sp += 1;

        let mut revoked = 0usize;
        let mut guard = 0usize;
        while sp > 0 && guard < MAX_CAPS {
            sp -= 1;
            guard += 1;
            let idx = stack[sp] as usize;
            if idx >= MAX_CAPS || self.slots[idx].is_empty() {
                continue;
            }
            let mut child = self.slots[idx].cdt_first_child;
            let mut child_guard = 0usize;
            while child != CDT_NULL && (child as usize) <= MAX_CAPS && child_guard < MAX_CAPS {
                let cidx = (child - 1) as usize;
                let next_sib = self.slots[cidx].cdt_next_sibling;
                if sp < MAX_CAPS {
                    stack[sp] = cidx as u16;
                    sp += 1;
                }
                child = next_sib;
                child_guard += 1;
            }
            let old_gen = self.slots[idx].generation;
            self.slots[idx] = CapSlot::empty();
            self.slots[idx].generation = old_gen;
            revoked += 1;
        }
        Ok(revoked)
    }

    pub fn active_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_CAPS {
            if !self.slots[i].is_empty() {
                n += 1;
            }
            i += 1;
        }
        n
    }
}

impl Default for CapTable {
    fn default() -> Self { Self::new() }
}
