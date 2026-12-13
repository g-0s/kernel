#[cfg(any(target_arch = "aarch64", test))]
pub mod aarch64;

#[cfg(any(target_arch = "x86_64", test))]
pub mod x86_64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

/// Returns true only when hardware virtualization (EL2 / VMX / SVM) is active for VmCap entry.
pub fn vm_hypervisor_available() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))] { aarch64::vm_hypervisor_available() }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))] { x86_64::vm_hypervisor_available() }
    #[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))] { false }
}

/// Discovers and probes a hardware IOMMU (SMMUv3 / VT-d / AMD-Vi) from ACPI RSDP when present.
pub fn discover_iommu_hw(hw_table_kind: u32, hw_table_phys: u64) -> &'static [u8] {
    if hw_table_kind != g_0s_abi::HW_TABLE_ACPI_RSDP || hw_table_phys == 0 { return b"none"; }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))] { aarch64::iommu::discover_iommu_hw(hw_table_phys) }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))] { x86_64::iommu::discover_iommu_hw(hw_table_phys) }
    #[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))] { b"none" }
}

/// Clean architecture transition seam for restricted-mode guest execution.
pub fn restricted_enter(state: &mut g_0s_abi::RestrictedState) -> g_0s_abi::RestrictedReason {
    state.trap_code = 0;
    state.trap_addr = 0;
    g_0s_abi::RestrictedReason::Syscall
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_iommu_hw_rejects_non_acpi_and_null_rsdp() {
        assert_eq!(discover_iommu_hw(0, 0x4000_0000), b"none");
        assert_eq!(discover_iommu_hw(g_0s_abi::HW_TABLE_DTB, 0x4000_0000), b"none");
        assert_eq!(discover_iommu_hw(g_0s_abi::HW_TABLE_ACPI_RSDP, 0), b"none");
        assert_eq!(discover_iommu_hw(g_0s_abi::HW_TABLE_ACPI_RSDP, 0x4000_0000), b"none");
    }
}
