use g_0s_abi::{CapRights, MemKind, MemRegion, SysError};

pub const PAGE_SIZE: u64 = 4096;
pub const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
/// Kernel higher-half direct map (HHDM) base in TTBR1_EL1 (AArch64) / upper canonical half (x86_64).
pub const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
/// 16,384 x 4 KiB = 64 MiB of managed physical frames (2 KiB bitmap in .bss).
pub const MAX_MANAGED_FRAMES: usize = 16384;
const BITMAP_WORDS: usize = MAX_MANAGED_FRAMES / 64;

/// Fixed-pool physical frame allocator carved at boot init; zero runtime heap.
pub struct FramePool {
    base_pa: u64,
    total_frames: usize,
    used_frames: usize,
    bitmap: [u64; BITMAP_WORDS],
}

impl FramePool {
    pub const fn empty() -> Self {
        Self {
            base_pa: 0,
            total_frames: 0,
            used_frames: 0,
            bitmap: [0u64; BITMAP_WORDS],
        }
    }

    /// Initialize pool from the largest usable region in `regions` (bounded loop).
    pub fn init_from_regions(&mut self, regions: &[MemRegion]) {
        let mut best_base = 0u64;
        let mut best_len = 0u64;
        let mut i = 0;
        while i < regions.len() {
            let r = regions[i];
            if r.kind == MemKind::Usable as u32 && r.len > best_len {
                best_base = align_up(r.base, PAGE_SIZE);
                let delta = best_base.saturating_sub(r.base);
                best_len = r.len.saturating_sub(delta) & !(PAGE_SIZE - 1);
            }
            i += 1;
        }
        let frames = ((best_len / PAGE_SIZE) as usize).min(MAX_MANAGED_FRAMES);
        self.base_pa = best_base;
        self.total_frames = frames;
        self.used_frames = 0;
        let mut w = 0;
        while w < BITMAP_WORDS {
            self.bitmap[w] = u64::MAX;
            w += 1;
        }
        let mut f = 0;
        while f < frames {
            self.bitmap[f / 64] &= !(1u64 << (f % 64));
            f += 1;
        }
    }

    pub fn alloc_frame(&mut self) -> Result<u64, SysError> {
        let mut w = 0;
        while w < BITMAP_WORDS {
            let word = self.bitmap[w];
            if word != u64::MAX {
                let bit = (!word).trailing_zeros() as usize;
                let idx = w * 64 + bit;
                if idx < self.total_frames {
                    self.bitmap[w] |= 1u64 << bit;
                    self.used_frames += 1;
                    return Ok(self.base_pa + (idx as u64) * PAGE_SIZE);
                }
            }
            w += 1;
        }
        Err(SysError::OutOfMemory)
    }

    /// Allocates `count` physically contiguous 4 KiB frames (for DMA pools / shared framebuffers).
    pub fn alloc_contiguous(&mut self, count: usize) -> Result<u64, SysError> {
        if count == 0 || count > self.total_frames {
            return Err(SysError::OutOfMemory);
        }
        let mut run = 0usize;
        let mut start = 0usize;
        let mut idx = 0usize;
        while idx < self.total_frames {
            let used = (self.bitmap[idx / 64] & (1u64 << (idx % 64))) != 0;
            if !used {
                if run == 0 {
                    start = idx;
                }
                run += 1;
                if run == count {
                    let mut k = 0;
                    while k < count {
                        let f = start + k;
                        self.bitmap[f / 64] |= 1u64 << (f % 64);
                        k += 1;
                    }
                    self.used_frames += count;
                    return Ok(self.base_pa + (start as u64) * PAGE_SIZE);
                }
            } else {
                run = 0;
            }
            idx += 1;
        }
        Err(SysError::OutOfMemory)
    }

    pub fn free_frame(&mut self, pa: u64) -> Result<(), SysError> {
        if pa < self.base_pa || !is_page_aligned(pa) {
            return Err(SysError::NotAligned);
        }
        let idx = ((pa - self.base_pa) / PAGE_SIZE) as usize;
        if idx >= self.total_frames {
            return Err(SysError::InvalidArg);
        }
        let mask = 1u64 << (idx % 64);
        if (self.bitmap[idx / 64] & mask) == 0 {
            return Err(SysError::InvalidArg);
        }
        self.bitmap[idx / 64] &= !mask;
        self.used_frames = self.used_frames.saturating_sub(1);
        Ok(())
    }

    pub const fn used_frames(&self) -> usize {
        self.used_frames
    }

    pub const fn total_frames(&self) -> usize {
        self.total_frames
    }
}

pub const fn is_page_aligned(addr: u64) -> bool {
    (addr & (PAGE_SIZE - 1)) == 0
}

pub const fn align_up(addr: u64, align: u64) -> u64 {
    let mask = align.wrapping_sub(1);
    addr.saturating_add(mask) & !mask
}

/// Validates user virtual address bounds, alignment, and strict W^X enforcement.
pub const fn validate_user_mapping(
    vaddr: u64,
    paddr: u64,
    rights: CapRights,
) -> Result<(), SysError> {
    if !is_page_aligned(vaddr) || !is_page_aligned(paddr) {
        return Err(SysError::NotAligned);
    }
    if vaddr == 0 || vaddr >= USER_VA_LIMIT {
        return Err(SysError::InvalidArg);
    }
    if rights.violates_wx() {
        return Err(SysError::InvalidRights);
    }
    Ok(())
}

/// Architecture-independent 4-level 4 KiB page table indices (L3..L0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageIndices {
    pub l3: usize,
    pub l2: usize,
    pub l1: usize,
    pub l0: usize,
}

pub const fn split_vaddr_4level(va: u64) -> PageIndices {
    PageIndices {
        l3: ((va >> 39) & 0x1FF) as usize,
        l2: ((va >> 30) & 0x1FF) as usize,
        l1: ((va >> 21) & 0x1FF) as usize,
        l0: ((va >> 12) & 0x1FF) as usize,
    }
}
