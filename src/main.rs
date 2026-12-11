#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::panic::PanicInfo;
use g_0s_abi::BootInfo;
use g_0s_kernel::hal::Hal;
use g_0s_kernel::{boot_kernel, Kernel};

static mut KERNEL_STATE: Kernel = Kernel::new();

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> ! {
    if boot_info_ptr.is_null() {
        halt_forever();
    }
    // SAFETY: Bootloader passes a valid, identity-mapped `BootInfo` pointer per frozen ABI.
    let boot_info = unsafe { core::ptr::read_volatile(boot_info_ptr) };

    // SAFETY: Single-core boot entry has exclusive access to static `KERNEL_STATE`.
    let kernel = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_STATE) };

    #[cfg(target_arch = "aarch64")]
    {
        let mut hal = g_0s_kernel::arch::aarch64::AArch64Hal::new(boot_info.tsc_or_cntfrq_hz);
        let _ = boot_kernel(kernel, &boot_info, &mut hal);
        hal.shutdown(false);
    }

    #[cfg(target_arch = "x86_64")]
    {
        let mut hal = g_0s_kernel::arch::x86_64::X86_64Hal::new(
            boot_info.tsc_or_cntfrq_hz,
            boot_info.hw_table_phys,
        );
        let _ = boot_kernel(kernel, &boot_info, &mut hal);
        hal.shutdown(false);
    }

    #[cfg(target_arch = "riscv64")]
    {
        let mut hal = g_0s_kernel::arch::riscv64::RiscV64Hal::new(boot_info.tsc_or_cntfrq_hz);
        let _ = boot_kernel(kernel, &boot_info, &mut hal);
        hal.shutdown(false);
    }

    halt_forever()
}

fn halt_forever() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    halt_forever()
}
