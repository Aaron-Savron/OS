// smp.rs — SVRN-OS Cross-Core TLB Shootdown & SMP Coordination
// Defensive multicore coordination for safe page table manipulation.
//
// When a capability operation (handover, borrow, end_transaction) modifies
// page tables on one core, any other cores actively running threads in the
// affected address spaces may have stale TLB entries. This module provides:
//
//   - InterProcessorInterrupt trait — abstract IPI delivery mechanism
//   - NullIPI — no-op implementation for single-core testing
//   - tlb_shootdown helper — orchestrates the full cross-core protocol
//
// Protocol for cross-core TLB shootdown:
//   1. Perform local page table modification (map/unmap via bridge)
//   2. Query the affected address spaces' active_cores_mask
//   3. Broadcast IPIs to all remote cores in the mask
//   4. Spin-wait until all remote cores acknowledge (must allow interrupt
//      delivery during the wait so IPI handlers can set acknowledgment)
//   5. Return — hardware state is now globally consistent
//
// Module hierarchy: included as `pub mod smp;` from capability.rs
// (the crate root), so `crate::` paths refer to capability.rs items.

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Maximum number of CPU cores supported by the microkernel.
pub const MAX_CORES: usize = 64;

// ─────────────────────────────────────────────────────────────
// Inter-Processor Interrupt Trait
// ─────────────────────────────────────────────────────────────

/// Abstract interface for sending Inter-Processor Interrupts (IPIs)
/// to force remote CPU cores to flush their TLBs.
///
/// In real implementations, the IPI handler on the target core would:
///   1. Read the space_id, vaddr, size from a per-core message mailbox
///   2. Execute a local TLB flush for the specified range
///   3. Set an acknowledgment flag
///
/// The initiating core calls `broadcast_tlb_shootdown` then `wait_for_acks`.
/// While spinning in `wait_for_acks`, interrupts must be enabled so that
/// IPI handlers on the initiating core can also service incoming requests
/// (avoiding deadlocks when two cores simultaneously shootdown each other).
pub trait InterProcessorInterrupt {
    /// Broadcast a TLB shootdown IPI to all cores in the given mask.
    ///
    /// Each target core will flush its TLB for the given address range
    /// in the given address space. The call is fire-and-forget — the
    /// actual hardware flush happens asynchronously on the remote cores.
    ///
    /// # Parameters
    /// * `core_mask` — Bitmask of target cores (bit N = core N).
    /// * `space_id` — The address space whose mappings must be flushed.
    /// * `vaddr` — Start of the virtual address range to invalidate.
    /// * `size` — Size of the range (0 = entire address space).
    fn broadcast_tlb_shootdown(
        &mut self,
        core_mask: u64,
        space_id: u32,
        vaddr: usize,
        size: usize,
    );

    /// Wait until all previously broadcasted TLB shootdowns have been
    /// acknowledged by their target cores.
    ///
    /// This function must allow interrupt delivery so that IPI handlers
    /// on the local core can service incoming shootdown requests and set
    /// acknowledgment flags — preventing cross-core deadlock.
    fn wait_for_acks(&self);
}

// ─────────────────────────────────────────────────────────────
// TLB Shootdown Orchestrator
// ─────────────────────────────────────────────────────────────

/// Execute a full TLB shootdown protocol for a page table modification.
///
/// This is the higher-level helper that ZCHP operations call after
/// performing local page table modifications via the bridge. It:
///   1. Sends TLB shootdown IPIs to all cores in the mask
///   2. Waits for all acknowledgments
///
/// If the core mask is zero (no remote cores), this is a no-op.
#[inline]
pub fn tlb_shootdown(
    ipi: &mut impl InterProcessorInterrupt,
    core_mask: u64,
    space_id: u32,
    vaddr: usize,
    size: usize,
) {
    if core_mask == 0 {
        return;
    }
    ipi.broadcast_tlb_shootdown(core_mask, space_id, vaddr, size);
    ipi.wait_for_acks();
}

// ─────────────────────────────────────────────────────────────
// Mock Implementations for Testing
// ─────────────────────────────────────────────────────────────

/// A no-op IPI implementation that immediately acknowledges
/// all requests. Used for single-core testing and as the default
/// bridge for capability logic tests.
#[derive(Default)]
pub struct NullIPI;

impl NullIPI {
    pub fn new() -> Self {
        NullIPI
    }
}

impl InterProcessorInterrupt for NullIPI {
    fn broadcast_tlb_shootdown(
        &mut self,
        _core_mask: u64,
        _space_id: u32,
        _vaddr: usize,
        _size: usize,
    ) {
        // No-op: no remote cores in single-core testing.
    }

    fn wait_for_acks(&self) {
        // No-op: nothing to wait for.
    }
}

/// Maximum number of TLB shootdown records that can be tracked.
const MAX_SHOOTDOWN_RECORDS: usize = 64;

/// A bridge that tracks all TLB shootdown calls for verification in tests.
///
/// Records: (core_mask, space_id, vaddr, size) for each broadcast.
/// Uses a fixed-size array — no heap allocation.
#[derive(Default)]
#[cfg(test)]
pub struct TrackingIPI {
    /// Recorded shootdown broadcasts (fixed-size ring buffer).
    pub shootdowns: core::cell::RefCell<[(u64, u32, usize, usize); MAX_SHOOTDOWN_RECORDS]>,
    /// Number of valid records in shootdowns.
    pub count: core::cell::Cell<usize>,
    /// If true, wait_for_acks is a no-op. If false, spins forever
    /// (used to test timeout/deadlock scenarios).
    pub auto_ack: bool,
    /// If true, broadcast is a no-op (simulates IPI delivery failure).
    pub silent_fail: bool,
}

#[cfg(test)]
impl TrackingIPI {
    pub fn new() -> Self {
        TrackingIPI {
            shootdowns: core::cell::RefCell::new([(0, 0, 0, 0); MAX_SHOOTDOWN_RECORDS]),
            count: core::cell::Cell::new(0),
            auto_ack: true,
            silent_fail: false,
        }
    }

    /// Get the recorded shootdowns as a slice.
    pub fn records(&self) -> &[(u64, u32, usize, usize)] {
        // Create a slice from the fixed array up to count.
        // This is safe because nothing else can access the RefCell concurrently
        // in the single-threaded test environment.
        let borrow = self.shootdowns.borrow();
        // We can't return a reference from borrow scope. Instead provide a method
        // that takes a closure or returns a copy.
        // For simplicity, the test code accesses shootdowns directly.
        // Create a safe accessor method
        let count = self.count.get();
        unsafe {
            core::slice::from_raw_parts(self.shootdowns.as_ptr() as *const (u64, u32, usize, usize), count)
        }
    }

    /// Return the number of records.
    pub fn len(&self) -> usize {
        self.count.get()
    }
}

#[cfg(test)]
impl InterProcessorInterrupt for TrackingIPI {
    fn broadcast_tlb_shootdown(
        &mut self,
        core_mask: u64,
        space_id: u32,
        vaddr: usize,
        size: usize,
    ) {
        if !self.silent_fail {
            let idx = self.count.get();
            if idx < MAX_SHOOTDOWN_RECORDS {
                self.shootdowns.borrow_mut()[idx] = (core_mask, space_id, vaddr, size);
                self.count.set(idx + 1);
            }
        }
    }

    fn wait_for_acks(&self) {
        if !self.auto_ack {
            loop {
                core::hint::spin_loop();
            }
        }
    }
}

/// A failing IPI implementation — broadcast always succeeds but
/// wait_for_acks hangs.
#[derive(Default)]
#[cfg(test)]
pub struct HangIPI;

#[cfg(test)]
impl HangIPI {
    pub fn new() -> Self {
        HangIPI
    }
}

#[cfg(test)]
impl InterProcessorInterrupt for HangIPI {
    fn broadcast_tlb_shootdown(
        &mut self,
        _core_mask: u64,
        _space_id: u32,
        _vaddr: usize,
        _size: usize,
    ) {
    }

    fn wait_for_acks(&self) {
        loop {
            core::hint::spin_loop();
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_null_ipi_is_noop() {
        let mut ipi = NullIPI::new();
        // Should not panic or block
        ipi.broadcast_tlb_shootdown(0xFF, 1, 0x1000, 0x1000);
        ipi.wait_for_acks();
    }

    #[test]
    fn test_tlb_shootdown_zero_mask_is_noop() {
        let mut ipi = TrackingIPI::new();
        tlb_shootdown(&mut ipi, 0, 1, 0x1000, 0x1000);
        // No shootdowns recorded (mask was 0)
        assert_eq!(ipi.shootdowns.borrow().len(), 0);
    }

    #[test]
    fn test_tlb_shootdown_records_broadcast() {
        let mut ipi = TrackingIPI::new();
        tlb_shootdown(&mut ipi, 0b0101, 42, 0x1000, 0x2000);
        let records = ipi.shootdowns.borrow();
        assert_eq!(records.len(), 1);
        let (mask, sid, vaddr, size) = records[0];
        assert_eq!(mask, 0b0101);
        assert_eq!(sid, 42);
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x2000);
    }

    #[test]
    fn test_tlb_shootdown_called_after_each_operation() {
        let mut ipi = TrackingIPI::new();

        // Two separate shootdowns
        tlb_shootdown(&mut ipi, 0b0010, 1, 0x1000, 0x1000);
        tlb_shootdown(&mut ipi, 0b0100, 2, 0x2000, 0x2000);

        let records = ipi.shootdowns.borrow();
        assert_eq!(records.len(), 2);

        // First: core 1 active, space 1, range 0x1000..0x2000
        assert_eq!(records[0], (0b0010, 1, 0x1000, 0x1000));
        // Second: core 2 active, space 2, range 0x2000..0x4000
        assert_eq!(records[1], (0b0100, 2, 0x2000, 0x2000));
    }

    #[test]
    fn test_tracking_ipi_auto_ack() {
        let ipi = TrackingIPI::new();
        // With auto_ack = true (default), wait_for_acks returns immediately
        ipi.wait_for_acks();
        // Should not hang
    }
}
