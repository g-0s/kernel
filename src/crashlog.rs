use crate::hal::{Hal, HwCounters};
use g_0s_abi::{
    CrashLogHeader, CRASH_FLAG_CLEAN_EXIT, CRASH_FLAG_FAULT_CAPTURED, CRASH_FLAG_TRUNCATED,
};

pub const CRASH_BUF_CAP: usize = 65536;
pub const CRASH_PAYLOAD_CAP: usize = CRASH_BUF_CAP - CrashLogHeader::SIZE;

/// Zero-`core::fmt` warm-reset JSONL telemetry ring writer.
pub struct CrashLogRing {
    pub header: CrashLogHeader,
    pub payload: [u8; CRASH_PAYLOAD_CAP],
    pub len: usize,
}

impl CrashLogRing {
    pub const fn new(boot_id: u64) -> Self {
        Self {
            header: CrashLogHeader {
                magic: [0u8; 8],
                boot_id,
                write_offset: 0,
                flags: 0,
                payload_crc32: 0,
                header_crc32: 0,
            },
            payload: [0u8; CRASH_PAYLOAD_CAP],
            len: 0,
        }
    }

    pub fn reset(&mut self, boot_id: u64) {
        self.header = CrashLogHeader::new(boot_id);
        self.len = 0;
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if self.len.saturating_add(bytes.len()) > CRASH_PAYLOAD_CAP {
            self.header.flags |= CRASH_FLAG_TRUNCATED;
            return;
        }
        self.payload[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    pub fn push_u64_dec(&mut self, mut val: u64) {
        let (mut tmp, mut n) = ([0u8; 20], 0usize);
        if val == 0 {
            self.push_bytes(b"0");
            return;
        }
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            self.push_bytes(&[tmp[n]]);
        }
    }

    pub fn push_u64_hex(&mut self, val: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push_bytes(b"0x");
        let (mut started, mut shift) = (false, 60i32);
        while shift >= 0 {
            let nib = ((val >> (shift as u32)) & 0xF) as usize;
            if nib != 0 || started || shift == 0 {
                started = true;
                self.push_bytes(&[HEX[nib]]);
            }
            shift -= 4;
        }
    }

    fn kv_dec(&mut self, k: &[u8], v: u64) {
        self.push_bytes(k);
        self.push_u64_dec(v);
    }

    fn kv_hex(&mut self, k: &[u8], v: u64) {
        self.push_bytes(k);
        self.push_u64_hex(v);
    }

    fn kv_str(&mut self, k: &[u8], v: &[u8]) {
        self.push_bytes(k);
        self.push_bytes(v);
    }

    fn flush_line(&mut self, hal: &mut dyn Hal, start: usize) {
        if self.len > start {
            hal.put_bytes(&self.payload[start..self.len]);
        }
    }

    pub fn seal(&mut self, clean_exit: bool, fault_captured: bool) {
        if clean_exit {
            self.header.flags |= CRASH_FLAG_CLEAN_EXIT;
        }
        if fault_captured {
            self.header.flags |= CRASH_FLAG_FAULT_CAPTURED;
        }
        self.header.seal(&self.payload[..self.len]);
    }

    pub fn emit_line(&mut self, hal: &mut dyn Hal, line: &[u8]) {
        hal.put_bytes(line);
        hal.put_byte(b'\n');
        self.push_bytes(line);
        self.push_bytes(b"\n");
    }

    pub fn emit_boot_phase(
        &mut self,
        hal: &mut dyn Hal,
        phase: &[u8],
        arch: &[u8],
        mode: &[u8],
        us: u64,
        ram_kb: u64,
    ) {
        let start = self.len;
        self.kv_str(b"{\"event\":\"boot_phase\",\"phase\":\"", phase);
        self.kv_str(b"\",\"arch\":\"", arch);
        self.kv_str(b"\",\"mode\":\"", mode);
        self.kv_dec(b"\",\"us\":", us);
        self.kv_dec(b",\"ram_used_kb\":", ram_kb);
        self.push_bytes(b"}\n");
        self.flush_line(hal, start);
    }

    pub fn emit_oracle(
        &mut self,
        hal: &mut dyn Hal,
        name: &[u8],
        pass: bool,
        timer_ticks: u64,
        ns: u64,
    ) {
        let start = self.len;
        self.kv_str(b"{\"event\":\"oracle\",\"name\":\"", name);
        let st = if pass {
            b"\",\"status\":\"pass\",\"timer_ticks\":"
        } else {
            b"\",\"status\":\"fail\",\"timer_ticks\":"
        };
        self.kv_dec(st, timer_ticks);
        self.kv_dec(b",\"ns\":", ns);
        self.push_bytes(b"}\n");
        self.flush_line(hal, start);
    }

    pub fn emit_fault(
        &mut self,
        hal: &mut dyn Hal,
        task: &[u8],
        cause: &[u8],
        pc: u64,
        fault_addr: u64,
        restarted_us: u64,
    ) {
        let start = self.len;
        self.kv_str(b"{\"event\":\"fault\",\"task\":\"", task);
        self.kv_str(b"\",\"cause\":\"", cause);
        self.kv_hex(b"\",\"pc\":\"", pc);
        self.kv_hex(b"\",\"fault_addr\":\"", fault_addr);
        self.kv_dec(b"\",\"restarted_us\":", restarted_us);
        self.push_bytes(b"}\n");
        self.flush_line(hal, start);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_summary_hw(
        &mut self, hal: &mut dyn Hal, pass: bool, boot_to_ui_us: u64, ipc_rt_ticks: u64,
        ipc_rt_ns: u64, timer_freq_hz: u64, img_bytes: u64, hw: HwCounters, nvme_bar_phys: u64,
        nvme_crc32c: u64, nvme_crc32c_respawn: u64, nvme_serial: &[u8], ui_fb_crc32c: u64,
        hw_v2_syscalls: u64, hw_restricted_exits: u64, linux_el0_guest_verified: bool,
        iommu_hw: &[u8],
    ) {
        let start = self.len;
        let head = if pass {
            b"{\"event\":\"summary\",\"status\":\"pass\",\"boot_to_ui_us\":"
        } else {
            b"{\"event\":\"summary\",\"status\":\"fail\",\"boot_to_ui_us\":"
        };
        self.kv_dec(head, boot_to_ui_us);
        self.kv_dec(b",\"ipc_rt_timer_ticks\":", ipc_rt_ticks);
        self.kv_dec(b",\"ipc_rt_ns\":", ipc_rt_ns);
        self.kv_dec(b",\"timer_freq_hz\":", timer_freq_hz);
        self.kv_dec(b",\"img_bytes\":", img_bytes);
        self.kv_dec(b",\"hw_el0_entries\":", hw.el0_entries);
        self.kv_dec(b",\"hw_svc_traps\":", hw.svc_traps);
        self.kv_dec(b",\"hw_ttbr0_or_cr3_switches\":", hw.ttbr0_or_cr3_switches);
        self.kv_dec(b",\"hw_data_aborts_caught\":", hw.data_aborts_caught);
        self.kv_hex(b",\"nvme_bar0_phys\":\"", nvme_bar_phys);
        let mut s_len = 0;
        while s_len < nvme_serial.len() && nvme_serial[s_len] >= 0x20 && nvme_serial[s_len] <= 0x7E { s_len += 1; }
        while s_len > 0 && nvme_serial[s_len - 1] == b' ' { s_len -= 1; }
        self.kv_str(b"\",\"nvme_serial\":\"", &nvme_serial[..s_len]);
        self.kv_hex(b"\",\"nvme_sector0_crc32c\":\"", nvme_crc32c);
        self.kv_hex(b"\",\"nvme_respawn_crc32c\":\"", nvme_crc32c_respawn);
        self.kv_hex(b"\",\"ui_fb_crc32c\":\"", ui_fb_crc32c);
        self.kv_dec(b"\",\"hw_v2_syscalls\":", hw_v2_syscalls);
        self.kv_str(b",\"v2_syscalls_verified\":", if hw_v2_syscalls >= 4 { b"true" } else { b"false" });
        self.kv_dec(b",\"hw_restricted_exits\":", hw_restricted_exits);
        self.kv_str(b",\"linux_el0_guest_verified\":", if linux_el0_guest_verified { b"true" } else { b"false" });
        self.kv_str(b",\"iommu_hw\":\"", iommu_hw);
        self.push_bytes(b"\"}\n");
        self.flush_line(hal, start);
    }

    /// Flush sealed header + payload to a physical warm-reset RAM region when configured.
    pub fn flush_to_phys(
        &mut self,
        phys_addr: u64,
        region_len: u32,
        clean_exit: bool,
        fault: bool,
    ) {
        self.seal(clean_exit, fault);
        if phys_addr == 0 || (region_len as usize) < CrashLogHeader::SIZE {
            return;
        }
        let max_payload = (region_len as usize - CrashLogHeader::SIZE).min(self.len);
        // SAFETY: `phys_addr` is identity-mapped reserved warm-reset RAM provided by validated `BootInfo`.
        unsafe {
            core::ptr::write_volatile(phys_addr as *mut CrashLogHeader, self.header);
            let dst = (phys_addr as usize + CrashLogHeader::SIZE) as *mut u8;
            for (i, &b) in self.payload[..max_payload].iter().enumerate() {
                core::ptr::write_volatile(dst.add(i), b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use g_0s_abi::{CapRights, SysError, ARCH_AARCH64};

    extern crate alloc;
    use alloc::vec::Vec;

    struct BufHal(Vec<u8>);
    impl Hal for BufHal {
        fn arch_id(&self) -> u32 { ARCH_AARCH64 }
        fn put_byte(&mut self, byte: u8) { self.0.push(byte); }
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

    #[test]
    fn summary_hw_preserves_v1_fields_and_emits_v2_telemetry() {
        let mut ring = CrashLogRing::new(7);
        let mut hal = BufHal(Vec::new());
        let hw = HwCounters { el0_entries: 4, svc_traps: 100, ttbr0_or_cr3_switches: 20, data_aborts_caught: 1 };
        ring.emit_summary_hw(&mut hal, true, 12000, 10, 416, 24_000_000, 65536, hw, 0x1000_0000, 0xABCD, 0xABCD, b"G0SNVME", 0x1234, 3, 0, false, b"none");
        let s3 = core::str::from_utf8(&hal.0).expect("utf8");
        assert!(s3.contains("\"event\":\"summary\",\"status\":\"pass\""));
        assert!(s3.contains("\"hw_el0_entries\":4"));
        assert!(s3.contains("\"ui_fb_crc32c\":\"0x1234\""));
        assert!(s3.ends_with(",\"hw_v2_syscalls\":3,\"v2_syscalls_verified\":false,\"hw_restricted_exits\":0,\"linux_el0_guest_verified\":false,\"iommu_hw\":\"none\"}\n"));

        hal.0.clear();
        ring.emit_summary_hw(&mut hal, true, 12000, 10, 416, 24_000_000, 65536, hw, 0x1000_0000, 0xABCD, 0xABCD, b"G0SNVME", 0x1234, 4, 2, true, b"smmuv3");
        let s4 = core::str::from_utf8(&hal.0).expect("utf8");
        assert!(s4.ends_with(",\"hw_v2_syscalls\":4,\"v2_syscalls_verified\":true,\"hw_restricted_exits\":2,\"linux_el0_guest_verified\":true,\"iommu_hw\":\"smmuv3\"}\n"));

        hal.0.clear();
        ring.emit_summary_hw(&mut hal, true, 12000, 10, 416, 24_000_000, 65536, hw, 0x1000_0000, 0xABCD, 0xABCD, b"G0SNVME", 0x1234, 6, 3, true, b"vtd");
        let sv = core::str::from_utf8(&hal.0).expect("utf8");
        assert!(sv.ends_with(",\"hw_v2_syscalls\":6,\"v2_syscalls_verified\":true,\"hw_restricted_exits\":3,\"linux_el0_guest_verified\":true,\"iommu_hw\":\"vtd\"}\n"));
    }
}
