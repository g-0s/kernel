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
        let mut i = 0;
        while i < bytes.len() {
            self.payload[self.len + i] = bytes[i];
            i += 1;
        }
        self.len += bytes.len();
    }

    pub fn push_u64_dec(&mut self, mut val: u64) {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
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
            let b = [tmp[n]];
            self.push_bytes(&b);
        }
    }

    pub fn push_u64_hex(&mut self, val: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push_bytes(b"0x");
        let mut started = false;
        let mut shift = 60i32;
        while shift >= 0 {
            let nib = ((val >> (shift as u32)) & 0xF) as usize;
            if nib != 0 || started || shift == 0 {
                started = true;
                let b = [HEX[nib]];
                self.push_bytes(&b);
            }
            shift -= 4;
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
        self.push_bytes(b"{\"event\":\"boot_phase\",\"phase\":\"");
        self.push_bytes(phase);
        self.push_bytes(b"\",\"arch\":\"");
        self.push_bytes(arch);
        self.push_bytes(b"\",\"mode\":\"");
        self.push_bytes(mode);
        self.push_bytes(b"\",\"us\":");
        self.push_u64_dec(us);
        self.push_bytes(b",\"ram_used_kb\":");
        self.push_u64_dec(ram_kb);
        self.push_bytes(b"}\n");
        if self.len > start {
            hal.put_bytes(&self.payload[start..self.len]);
        }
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
        self.push_bytes(b"{\"event\":\"oracle\",\"name\":\"");
        self.push_bytes(name);
        self.push_bytes(if pass {
            b"\",\"status\":\"pass\",\"timer_ticks\":"
        } else {
            b"\",\"status\":\"fail\",\"timer_ticks\":"
        });
        self.push_u64_dec(timer_ticks);
        self.push_bytes(b",\"ns\":");
        self.push_u64_dec(ns);
        self.push_bytes(b"}\n");
        if self.len > start {
            hal.put_bytes(&self.payload[start..self.len]);
        }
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
        self.push_bytes(b"{\"event\":\"fault\",\"task\":\"");
        self.push_bytes(task);
        self.push_bytes(b"\",\"cause\":\"");
        self.push_bytes(cause);
        self.push_bytes(b"\",\"pc\":\"");
        self.push_u64_hex(pc);
        self.push_bytes(b"\",\"fault_addr\":\"");
        self.push_u64_hex(fault_addr);
        self.push_bytes(b"\",\"restarted_us\":");
        self.push_u64_dec(restarted_us);
        self.push_bytes(b"}\n");
        if self.len > start {
            hal.put_bytes(&self.payload[start..self.len]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_summary_hw(
        &mut self,
        hal: &mut dyn Hal,
        pass: bool,
        boot_to_ui_us: u64,
        ipc_rt_ticks: u64,
        ipc_rt_ns: u64,
        timer_freq_hz: u64,
        img_bytes: u64,
        hw: HwCounters,
        nvme_bar_phys: u64,
        nvme_crc32c: u64,
        nvme_crc32c_respawn: u64,
        nvme_serial: &[u8],
        ui_fb_crc32c: u64,
    ) {
        let start = self.len;
        self.push_bytes(if pass {
            b"{\"event\":\"summary\",\"status\":\"pass\",\"boot_to_ui_us\":"
        } else {
            b"{\"event\":\"summary\",\"status\":\"fail\",\"boot_to_ui_us\":"
        });
        self.push_u64_dec(boot_to_ui_us);
        self.push_bytes(b",\"ipc_rt_timer_ticks\":");
        self.push_u64_dec(ipc_rt_ticks);
        self.push_bytes(b",\"ipc_rt_ns\":");
        self.push_u64_dec(ipc_rt_ns);
        self.push_bytes(b",\"timer_freq_hz\":");
        self.push_u64_dec(timer_freq_hz);
        self.push_bytes(b",\"img_bytes\":");
        self.push_u64_dec(img_bytes);
        self.push_bytes(b",\"hw_el0_entries\":");
        self.push_u64_dec(hw.el0_entries);
        self.push_bytes(b",\"hw_svc_traps\":");
        self.push_u64_dec(hw.svc_traps);
        self.push_bytes(b",\"hw_ttbr0_or_cr3_switches\":");
        self.push_u64_dec(hw.ttbr0_or_cr3_switches);
        self.push_bytes(b",\"hw_data_aborts_caught\":");
        self.push_u64_dec(hw.data_aborts_caught);
        self.push_bytes(b",\"nvme_bar0_phys\":\"");
        self.push_u64_hex(nvme_bar_phys);
        self.push_bytes(b"\",\"nvme_serial\":\"");
        let mut s_len = 0;
        while s_len < nvme_serial.len() && nvme_serial[s_len] >= 0x20 && nvme_serial[s_len] <= 0x7E
        {
            s_len += 1;
        }
        while s_len > 0 && nvme_serial[s_len - 1] == b' ' {
            s_len -= 1;
        }
        self.push_bytes(&nvme_serial[..s_len]);
        self.push_bytes(b"\",\"nvme_sector0_crc32c\":\"");
        self.push_u64_hex(nvme_crc32c);
        self.push_bytes(b"\",\"nvme_respawn_crc32c\":\"");
        self.push_u64_hex(nvme_crc32c_respawn);
        self.push_bytes(b"\",\"ui_fb_crc32c\":\"");
        self.push_u64_hex(ui_fb_crc32c);
        self.push_bytes(b"\"}\n");
        if self.len > start {
            hal.put_bytes(&self.payload[start..self.len]);
        }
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
            let hdr_ptr = phys_addr as *mut CrashLogHeader;
            core::ptr::write_volatile(hdr_ptr, self.header);
            let dst = (phys_addr as usize + CrashLogHeader::SIZE) as *mut u8;
            let mut i = 0;
            while i < max_payload {
                core::ptr::write_volatile(dst.add(i), self.payload[i]);
                i += 1;
            }
        }
    }
}
