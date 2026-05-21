// page_table.rs — SVRN-OS Page Table Abstraction
// Architecture-agnostic virtual memory manager interface.
//
// This trait decouples the capability system from the specific
// page table format (x86_64 4-level/5-level paging, aarch64,
// RISC-V, etc.). The bridge implementation handles all hardware-
// specific details: walking page tables, invalidating TLBs,
// allocating page table pages, etc.
//
// #![no_std] must be set in the crate root (lib.rs/main.rs), not here.
// This file is meant to be included as `mod page_table;` from a no_std crate.

// ─────────────────────────────────────────────────────────────
// Hardware Page Flags
// ─────────────────────────────────────────────────────────────

/// Bitfield for hardware page table entry flags.
///
/// These are architecture-neutral — each bridge implementation
/// maps them to the actual PTE bits (e.g., x86_64: Present=bit 0,
/// Writable=bit 1, User=bit 2, etc.).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HardwareFlags(u64);

impl HardwareFlags {
    /// Page is present in memory.
    pub const PRESENT: HardwareFlags = HardwareFlags(1 << 0);
    /// Page is writable (clear = read-only).
    pub const WRITABLE: HardwareFlags = HardwareFlags(1 << 1);
    /// Page is executable (clear = NX/no-execute).
    pub const EXECUTABLE: HardwareFlags = HardwareFlags(1 << 2);
    /// Page is accessible from user-space (clear = supervisor-only).
    pub const USER_ACCESSIBLE: HardwareFlags = HardwareFlags(1 << 3);
    /// Page is mapped as write-combining (useful for GPU framebuffers).
    pub const WRITE_COMBINE: HardwareFlags = HardwareFlags(1 << 4);
    /// Page is cache-disabled (useful for MMIO).
    pub const CACHE_DISABLE: HardwareFlags = HardwareFlags(1 << 5);

    pub const fn empty() -> Self {
        HardwareFlags(0)
    }

    pub fn contains(self, other: HardwareFlags) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn insert(&mut self, other: HardwareFlags) {
        self.0 |= other.0;
    }

    pub const fn from_bits_truncate(bits: u64) -> Self {
        HardwareFlags(bits & 0x3F)
    }
}

impl core::ops::BitOr for HardwareFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HardwareFlags(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for HardwareFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

// ─────────────────────────────────────────────────────────────
// Page Table Error
// ─────────────────────────────────────────────────────────────

/// Errors that can occur during page table manipulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageTableError {
    /// The address space (space_id) does not exist.
    InvalidAddressSpace,
    /// Ran out of memory for page table pages or intermediate structures.
    OutOfPageTableMemory,
    /// The requested mapping is not page-aligned.
    MisalignedAddress,
    /// The requested mapping crosses a valid boundary.
    MappingTooLarge,
    /// The underlying physical frame(s) could not be resolved.
    PhysicalFrameNotResolved,
    /// Hardware-specific error (e.g., IOMMU fault, TLB shootdown failure).
    HardwareFault,
    /// The requested virtual address range overlaps with an existing mapping
    /// that cannot be overridden.
    MappingConflict,
}

// ─────────────────────────────────────────────────────────────
// Page Table Bridge Trait
// ─────────────────────────────────────────────────────────────

/// Abstract interface for architecture-specific page table manipulation.
///
/// Implementations handle:
/// - Walking and modifying page tables (4-level, 5-level, etc.)
/// - TLB flushing (local and remote via IPI)
/// - Page table page allocation (from a kernel slab)
/// - Converting between SVRN's `HardwareFlags` and native PTE bits
///
/// Each `space_id` corresponds one-to-one with a `CapabilityTable::space_id`
/// and represents an isolated address space (a process/kernel task).
pub trait PageTableBridge {
    /// Unmap a virtual memory region from an address space and flush TLBs.
    ///
    /// After this call returns `Ok`, the address space `space_id` will
    /// fault on any access to `[start_vaddr, start_vaddr + size)`.
    /// The underlying physical frames are NOT freed — ownership moves
    /// to the caller (the capability system tracks which address spaces
    /// hold mappings).
    fn unmap_region(
        &mut self,
        space_id: u32,
        start_vaddr: usize,
        size: usize,
    ) -> Result<(), PageTableError>;

    /// Map a virtual memory region into a target address space.
    ///
    /// The implementation must resolve the physical frames backing
    /// `vaddr` in the **source** address space and map them into the
    /// **target** address space with the specified flags.
    ///
    /// For `handover_capability`: source == sender's space_id,
    /// target == receiver's space_id.
    /// For `borrow_capability`: source == borrower's space_id,
    /// target == receiver's space_id.
    fn map_region(
        &mut self,
        source_space_id: u32,
        vaddr: usize,
        size: usize,
        target_space_id: u32,
        flags: HardwareFlags,
    ) -> Result<(), PageTableError>;

    /// Batch-unmap multiple regions. The default implementation calls
    /// `unmap_region` for each region, but architectures that support
    /// batched TLB invalidations (e.g., x86 INVPCID or arm64 TLBI ASID)
    /// should override this.
    fn unmap_regions(
        &mut self,
        space_id: u32,
        regions: &[(usize, usize)],
    ) -> Result<(), PageTableError> {
        for &(vaddr, size) in regions {
            self.unmap_region(space_id, vaddr, size)?;
        }
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────
// Test: Mock Bridge Implementations
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
pub mod test_bridges {
    use super::*;

    /// A bridge that accepts all operations without performing any
    /// hardware actions. Used for testing capability logic in isolation.
    #[derive(Default)]
    pub struct NullBridge;

    impl NullBridge {
        pub fn new() -> Self {
            NullBridge
        }
    }

    impl PageTableBridge for NullBridge {
        fn unmap_region(
            &mut self,
            _space_id: u32,
            _start_vaddr: usize,
            _size: usize,
        ) -> Result<(), PageTableError> {
            Ok(())
        }

        fn map_region(
            &mut self,
            _source_space_id: u32,
            _vaddr: usize,
            _size: usize,
            _target_space_id: u32,
            _flags: HardwareFlags,
        ) -> Result<(), PageTableError> {
            Ok(())
        }
    }

    /// A bridge that fails on `map_region` to test atomic rollback.
    #[derive(Default)]
    pub struct FailOnMapBridge;

    impl FailOnMapBridge {
        pub fn new() -> Self {
            FailOnMapBridge
        }
    }

    impl PageTableBridge for FailOnMapBridge {
        fn unmap_region(
            &mut self,
            _space_id: u32,
            _start_vaddr: usize,
            _size: usize,
        ) -> Result<(), PageTableError> {
            Ok(())
        }

        fn map_region(
            &mut self,
            _source_space_id: u32,
            _vaddr: usize,
            _size: usize,
            _target_space_id: u32,
            _flags: HardwareFlags,
        ) -> Result<(), PageTableError> {
            Err(PageTableError::OutOfPageTableMemory)
        }
    }

    /// A bridge that fails on `unmap_region` to test error propagation.
    #[derive(Default)]
    pub struct FailOnUnmapBridge;

    impl FailOnUnmapBridge {
        pub fn new() -> Self {
            FailOnUnmapBridge
        }
    }

    impl PageTableBridge for FailOnUnmapBridge {
        fn unmap_region(
            &mut self,
            _space_id: u32,
            _start_vaddr: usize,
            _size: usize,
        ) -> Result<(), PageTableError> {
            Err(PageTableError::HardwareFault)
        }

        fn map_region(
            &mut self,
            _source_space_id: u32,
            _vaddr: usize,
            _size: usize,
            _target_space_id: u32,
            _flags: HardwareFlags,
        ) -> Result<(), PageTableError> {
            Ok(())
        }
    }

    /// A bridge that tracks mappings for verification in tests.
    #[derive(Default)]
    pub struct TrackingBridge {
        pub maps: core::cell::RefCell<Vec<(u32, u32, usize, usize, HardwareFlags)>>,
        pub unmaps: core::cell::RefCell<Vec<(u32, usize, usize)>>,
        pub fail_map: bool,
        pub fail_unmap: bool,
    }

    impl TrackingBridge {
        pub fn new() -> Self {
            TrackingBridge {
                maps: core::cell::RefCell::new(Vec::new()),
                unmaps: core::cell::RefCell::new(Vec::new()),
                fail_map: false,
                fail_unmap: false,
            }
        }
    }

    impl PageTableBridge for TrackingBridge {
        fn unmap_region(
            &mut self,
            space_id: u32,
            start_vaddr: usize,
            size: usize,
        ) -> Result<(), PageTableError> {
            if self.fail_unmap {
                return Err(PageTableError::HardwareFault);
            }
            self.unmaps.borrow_mut().push((space_id, start_vaddr, size));
            Ok(())
        }

        fn map_region(
            &mut self,
            source_space_id: u32,
            vaddr: usize,
            size: usize,
            target_space_id: u32,
            flags: HardwareFlags,
        ) -> Result<(), PageTableError> {
            if self.fail_map {
                return Err(PageTableError::OutOfPageTableMemory);
            }
            self.maps.borrow_mut().push((source_space_id, target_space_id, vaddr, size, flags));
            Ok(())
        }
    }
}
