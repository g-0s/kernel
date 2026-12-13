#[cfg(any(target_arch = "aarch64", test))]
pub mod aarch64;

#[cfg(any(target_arch = "x86_64", test))]
pub mod x86_64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

/// Returns true only when hardware virtualization (EL2 / VMX / SVM) is active for VmCap entry.
pub fn vm_hypervisor_available() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        aarch64::vm_hypervisor_available()
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        x86_64::vm_hypervisor_available()
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_os = "none"),
        all(target_arch = "x86_64", target_os = "none")
    )))]
    {
        false
    }
}

/// Clean architecture transition seam for restricted-mode guest execution.
pub fn restricted_enter(state: &mut g_0s_abi::RestrictedState) -> g_0s_abi::RestrictedReason {
    state.trap_code = 0;
    state.trap_addr = 0;
    g_0s_abi::RestrictedReason::Syscall
}
