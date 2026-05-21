// telemetry.rs — SVRN-OS Lock-Free Microkernel Telemetry Engine
// Allocation-free, lock-free performance observability layer for
// the SVRN-OS microkernel. Provides per-core atomic counters,
// a lock-free diagnostic snapshot collector, and a non-blocking
// syscall interface for user-space monitoring.
//
// Design:
//   - Per-core atomic counters with cache-line padding to prevent
//     false sharing under concurrent access
//   - Single static KernelTelemetry instance — no allocations
//   - collect_snapshot() performs atomic reads of all counters
//     with Acquire ordering for consistency
//   - SysGetTelemetry (vector 0x8A) exports raw snapshot to
//     user space via a fixed-size buffer
//
// Counter Integration Points:
//   - Scheduler: total_pushes, total_pops, successful_steals,
//     failed_theft_attempts
//   - Fault Handler: total_page_faults, cow_splits, fault_queue_overruns
//   - Cross-Core Router: descriptors_enqueued, descriptors_drained,
//     acks_processed
//
// Module hierarchy: included as `pub mod telemetry;` from capability.rs

use core::sync::atomic::{AtomicU64, Ordering};

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Syscall vector for telemetry retrieval (0x8A).
pub const VEC_TELEMETRY: u8 = 0x8A;

/// Maximum number of cores supported by the telemetry system.
pub const MAX_TELEMETRY_CORES: usize = 64;

// ─────────────────────────────────────────────────────────────
// Per-Core Atomic Counter Structure (cache-line-aligned)
// ─────────────────────────────────────────────────────────────

/// Per-core atomic performance counters.
///
/// Cache-line-aligned (64 bytes) to prevent false sharing when
/// multiple cores write to nearby indices simultaneously.
///
/// Each counter is AtomicU64 for lock-free access:
///   - Incremented by the owning core (relaxed ordering)
///   - Read atomically by the telemetry collector (acquire ordering)
///
/// Counters wrap on overflow (wrapping_add) — in practice, at 64-bit,
/// wrapping is effectively never observed.
#[repr(C, align(64))]
pub struct CoreTelemetryCounters {
    // ── Scheduler Counters ─────────────────────────────
    /// Total number of successful task pushes across all queues.
    pub total_pushes: AtomicU64,
    /// Total number of successful task pops from local queues.
    pub total_pops: AtomicU64,
    /// Total number of successful steals from remote queues.
    pub successful_steals: AtomicU64,
    /// Total number of failed steal attempts (queue was empty or race).
    pub failed_theft_attempts: AtomicU64,

    // ── Fault Handler Counters ─────────────────────────
    /// Total number of page faults handled.
    pub total_page_faults: AtomicU64,
    /// Total number of Copy-on-Write splits performed.
    pub cow_splits: AtomicU64,
    /// Total number of fault queue overruns (queue full).
    pub fault_queue_overruns: AtomicU64,

    // ── Cross-Core Ring Counters ───────────────────────
    /// Total number of capability descriptors enqueued into rings.
    pub descriptors_enqueued: AtomicU64,
    /// Total number of capability descriptors drained from rings.
    pub descriptors_drained: AtomicU64,
    /// Total number of cross-core acknowledgments processed.
    pub acks_processed: AtomicU64,
}

impl CoreTelemetryCounters {
    /// Create a new zeroed set of per-core counters.
    pub const fn new() -> Self {
        CoreTelemetryCounters {
            total_pushes: AtomicU64::new(0),
            total_pops: AtomicU64::new(0),
            successful_steals: AtomicU64::new(0),
            failed_theft_attempts: AtomicU64::new(0),
            total_page_faults: AtomicU64::new(0),
            cow_splits: AtomicU64::new(0),
            fault_queue_overruns: AtomicU64::new(0),
            descriptors_enqueued: AtomicU64::new(0),
            descriptors_drained: AtomicU64::new(0),
            acks_processed: AtomicU64::new(0),
        }
    }

    /// Reset all counters to zero.
    ///
    /// Used by test code to avoid cross-test contamination on the
    /// global `KERNEL_TELEMETRY` static. Safe to call from any context.
    pub fn reset(&self) {
        self.total_pushes.store(0, Ordering::Relaxed);
        self.total_pops.store(0, Ordering::Relaxed);
        self.successful_steals.store(0, Ordering::Relaxed);
        self.failed_theft_attempts.store(0, Ordering::Relaxed);
        self.total_page_faults.store(0, Ordering::Relaxed);
        self.cow_splits.store(0, Ordering::Relaxed);
        self.fault_queue_overruns.store(0, Ordering::Relaxed);
        self.descriptors_enqueued.store(0, Ordering::Relaxed);
        self.descriptors_drained.store(0, Ordering::Relaxed);
        self.acks_processed.store(0, Ordering::Relaxed);
    }
}

// ─────────────────────────────────────────────────────────────
// Snapshot Structure (for syscall export)
// ─────────────────────────────────────────────────────────────

/// A point-in-time snapshot of all per-core counter values.
///
/// This is the export format for the SysGetTelemetry syscall.
/// User space receives a contiguous array of these structs
/// indexed by core ID (0..64).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CoreTelemetrySnapshot {
    pub total_pushes: u64,
    pub total_pops: u64,
    pub successful_steals: u64,
    pub failed_theft_attempts: u64,
    pub total_page_faults: u64,
    pub cow_splits: u64,
    pub fault_queue_overruns: u64,
    pub descriptors_enqueued: u64,
    pub descriptors_drained: u64,
    pub acks_processed: u64,
}

impl CoreTelemetrySnapshot {
    /// Create a zeroed snapshot.
    pub const fn zeroed() -> Self {
        CoreTelemetrySnapshot {
            total_pushes: 0,
            total_pops: 0,
            successful_steals: 0,
            failed_theft_attempts: 0,
            total_page_faults: 0,
            cow_splits: 0,
            fault_queue_overruns: 0,
            descriptors_enqueued: 0,
            descriptors_drained: 0,
            acks_processed: 0,
        }
    }
}

/// Full telemetry snapshot across all cores.
///
/// Layout (10 * 8 * 64 = 5120 bytes):
///   [0..5120) per_core — array of 64 CoreTelemetrySnapshot structs
///   [5120..5128) timestamp — monotonically increasing snapshot ID
///
/// MUST be exactly 5128 bytes — user-space libsys depends on this size.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct TelemetrySnapshot {
    pub per_core: [CoreTelemetrySnapshot; MAX_TELEMETRY_CORES],
    pub timestamp: u64,
}

// Compile-time assertion: TelemetrySnapshot must be exactly 5128 bytes.
// User-space libsys and init crates depend on this exact layout.
// If this assertion fails, update ALL copies (kernel, libsys, init).
const _: () = assert!(core::mem::size_of::<TelemetrySnapshot>() == 5128);
const _: () = assert!(core::mem::size_of::<CoreTelemetrySnapshot>() == 80);

// ─────────────────────────────────────────────────────────────
// Global Telemetry Instance
// ─────────────────────────────────────────────────────────────

/// Global lock-free telemetry instance.
///
/// All kernel modules reference this static to increment their
/// performance counters. The collector reads all counters atomically
/// without any locks or allocation.
///
/// # Safety
///
/// Each `CoreTelemetryCounters` is properly aligned to a 64-byte
/// cache line boundary. Multiple cores may write to different
/// indices concurrently without false sharing. Each counter is
/// `AtomicU64` — safe for concurrent increment and read.
pub static KERNEL_TELEMETRY: KernelTelemetry = KernelTelemetry {
    per_core: [const { CoreTelemetryCounters::new() }; MAX_TELEMETRY_CORES],
    next_snapshot_id: AtomicU64::new(1),
};

/// The kernel telemetry singleton.
pub struct KernelTelemetry {
    /// Per-core atomic counter arrays (cache-line-padded).
    per_core: [CoreTelemetryCounters; MAX_TELEMETRY_CORES],
    /// Monotonically increasing snapshot ID for ordering diagnostics.
    next_snapshot_id: AtomicU64,
}

impl KernelTelemetry {
    /// Reset all per-core counters and the snapshot ID to their initial state.
    ///
    /// Used by test code to prevent cross-test contamination on the
    /// global `KERNEL_TELEMETRY` static. Safe to call from any context.
    pub fn reset_all(&self) {
        for i in 0..MAX_TELEMETRY_CORES {
            self.per_core[i].reset();
        }
        self.next_snapshot_id.store(1, Ordering::Relaxed);
    }

    /// Get a reference to a specific core's counters.
    #[inline]
    pub fn core(&self, core_id: u32) -> &CoreTelemetryCounters {
        &self.per_core[core_id as usize % MAX_TELEMETRY_CORES]
    }

    /// Collect a point-in-time snapshot of all counters.
    ///
    /// Reads each per-core counter with Acquire ordering to ensure
    /// visibility of all preceding increments. The snapshot includes
    /// a monotonically increasing timestamp for ordering diagnostics.
    ///
    /// This is lock-free and allocation-free — safe to call from
    /// interrupt context or diagnostic threads.
    pub fn collect_snapshot(&self) -> TelemetrySnapshot {
        let mut snapshot = TelemetrySnapshot {
            per_core: [CoreTelemetrySnapshot::zeroed(); MAX_TELEMETRY_CORES],
            timestamp: self.next_snapshot_id.fetch_add(1, Ordering::Relaxed),
        };

        for i in 0..MAX_TELEMETRY_CORES {
            let counters = &self.per_core[i];
            snapshot.per_core[i] = CoreTelemetrySnapshot {
                total_pushes: counters.total_pushes.load(Ordering::Acquire),
                total_pops: counters.total_pops.load(Ordering::Acquire),
                successful_steals: counters.successful_steals.load(Ordering::Acquire),
                failed_theft_attempts: counters.failed_theft_attempts.load(Ordering::Acquire),
                total_page_faults: counters.total_page_faults.load(Ordering::Acquire),
                cow_splits: counters.cow_splits.load(Ordering::Acquire),
                fault_queue_overruns: counters.fault_queue_overruns.load(Ordering::Acquire),
                descriptors_enqueued: counters.descriptors_enqueued.load(Ordering::Acquire),
                descriptors_drained: counters.descriptors_drained.load(Ordering::Acquire),
                acks_processed: counters.acks_processed.load(Ordering::Acquire),
            };
        }

        snapshot
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── CoreTelemetryCounters Tests ────────────────────

    #[test]
    fn test_counters_start_at_zero() {
        let c = CoreTelemetryCounters::new();
        assert_eq!(c.total_pushes.load(Ordering::Acquire), 0);
        assert_eq!(c.total_pops.load(Ordering::Acquire), 0);
        assert_eq!(c.successful_steals.load(Ordering::Acquire), 0);
        assert_eq!(c.failed_theft_attempts.load(Ordering::Acquire), 0);
        assert_eq!(c.total_page_faults.load(Ordering::Acquire), 0);
        assert_eq!(c.cow_splits.load(Ordering::Acquire), 0);
        assert_eq!(c.fault_queue_overruns.load(Ordering::Acquire), 0);
        assert_eq!(c.descriptors_enqueued.load(Ordering::Acquire), 0);
        assert_eq!(c.descriptors_drained.load(Ordering::Acquire), 0);
        assert_eq!(c.acks_processed.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_counter_increment() {
        let c = CoreTelemetryCounters::new();
        c.total_pushes.fetch_add(1, Ordering::Relaxed);
        assert_eq!(c.total_pushes.load(Ordering::Acquire), 1);

        c.total_pushes.fetch_add(5, Ordering::Relaxed);
        assert_eq!(c.total_pushes.load(Ordering::Acquire), 6);
    }

    #[test]
    fn test_cache_line_alignment() {
        let c = CoreTelemetryCounters::new();
        let ptr = &c as *const CoreTelemetryCounters as usize;
        assert_eq!(ptr % 64, 0, "CoreTelemetryCounters must be 64-byte aligned");
    }

    // ── Snapshot Tests ─────────────────────────────────

    #[test]
    fn test_snapshot_starts_zeroed() {
        let s = CoreTelemetrySnapshot::zeroed();
        assert_eq!(s.total_pushes, 0);
        assert_eq!(s.total_pops, 0);
        assert_eq!(s.successful_steals, 0);
        assert_eq!(s.failed_theft_attempts, 0);
        assert_eq!(s.total_page_faults, 0);
        assert_eq!(s.cow_splits, 0);
        assert_eq!(s.fault_queue_overruns, 0);
        assert_eq!(s.descriptors_enqueued, 0);
        assert_eq!(s.descriptors_drained, 0);
        assert_eq!(s.acks_processed, 0);
    }

    #[test]
    fn test_telemetry_snapshot_size() {
        let snap = TelemetrySnapshot {
            per_core: [CoreTelemetrySnapshot::zeroed(); MAX_TELEMETRY_CORES],
            timestamp: 0,
        };
        // Each core snapshot: 10 × u64 = 80 bytes
        // 80 * 64 = 5120 bytes + 8 bytes timestamp = 5128 bytes
        assert_eq!(core::mem::size_of_val(&snap), 5128);
        assert_eq!(core::mem::size_of::<TelemetrySnapshot>(), 5128);
    }

    // ── KernelTelemetry Tests ──────────────────────────

    #[test]
    fn test_collect_snapshot_empty() {
        KERNEL_TELEMETRY.reset_all();
        let snapshot = KERNEL_TELEMETRY.collect_snapshot();
        assert!(snapshot.timestamp >= 1, "timestamp should start at 1");

        // All counters should be zero (no operations recorded yet)
        for core_id in 0..MAX_TELEMETRY_CORES {
            let cs = &snapshot.per_core[core_id];
            assert_eq!(cs.total_pushes, 0, "core {} pushes should be 0", core_id);
            assert_eq!(cs.total_pops, 0, "core {} pops should be 0", core_id);
            assert_eq!(cs.successful_steals, 0, "core {} steals should be 0", core_id);
            assert_eq!(cs.failed_theft_attempts, 0, "core {} theft attempts should be 0", core_id);
            assert_eq!(cs.total_page_faults, 0, "core {} page faults should be 0", core_id);
            assert_eq!(cs.cow_splits, 0, "core {} cow splits should be 0", core_id);
            assert_eq!(cs.fault_queue_overruns, 0, "core {} overruns should be 0", core_id);
            assert_eq!(cs.descriptors_enqueued, 0, "core {} enqueued should be 0", core_id);
            assert_eq!(cs.descriptors_drained, 0, "core {} drained should be 0", core_id);
            assert_eq!(cs.acks_processed, 0, "core {} acks should be 0", core_id);
        }
    }

    #[test]
    fn test_collect_snapshot_reflects_increments() {
        KERNEL_TELEMETRY.reset_all();
        // Increment some counters and verify they appear in the snapshot
        KERNEL_TELEMETRY.core(0).total_pushes.fetch_add(7, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).total_pops.fetch_add(3, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).successful_steals.fetch_add(2, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(1).total_page_faults.fetch_add(5, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(1).descriptors_enqueued.fetch_add(10, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(2).cow_splits.fetch_add(1, Ordering::Relaxed);

        let snapshot = KERNEL_TELEMETRY.collect_snapshot();

        // Core 0 should reflect the increments
        assert_eq!(snapshot.per_core[0].total_pushes, 7);
        assert_eq!(snapshot.per_core[0].total_pops, 3);
        assert_eq!(snapshot.per_core[0].successful_steals, 2);

        // Core 1 should reflect the increments
        assert_eq!(snapshot.per_core[1].total_page_faults, 5);
        assert_eq!(snapshot.per_core[1].descriptors_enqueued, 10);

        // Core 2 should reflect the increments
        assert_eq!(snapshot.per_core[2].cow_splits, 1);

        // Timestamp should increase
        let snapshot2 = KERNEL_TELEMETRY.collect_snapshot();
        assert!(snapshot2.timestamp > snapshot.timestamp);
    }

    #[test]
    fn test_monotonic_timestamp() {
        let t1 = KERNEL_TELEMETRY.collect_snapshot();
        let t2 = KERNEL_TELEMETRY.collect_snapshot();
        let t3 = KERNEL_TELEMETRY.collect_snapshot();

        assert!(t1.timestamp < t2.timestamp);
        assert!(t2.timestamp < t3.timestamp);
    }

    #[test]
    fn test_telemetry_core_count() {
        let snapshot = KERNEL_TELEMETRY.collect_snapshot();
        assert_eq!(snapshot.per_core.len(), MAX_TELEMETRY_CORES);
    }

    // ── Concurrent Access Safety ───────────────────────

    #[test]
    fn test_telemetry_core_isolated_writes() {
        KERNEL_TELEMETRY.reset_all();
        // Simulate two cores writing to different indices
        KERNEL_TELEMETRY.core(0).total_pushes.fetch_add(100, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(1).total_pushes.fetch_add(200, Ordering::Relaxed);

        let snapshot = KERNEL_TELEMETRY.collect_snapshot();
        assert_eq!(snapshot.per_core[0].total_pushes, 100);
        assert_eq!(snapshot.per_core[1].total_pushes, 200);
        assert_ne!(snapshot.per_core[0].total_pushes, snapshot.per_core[1].total_pushes);
    }

    #[test]
    fn test_counter_wrapping() {
        // Verify wrapping behavior (at 64-bit, practically never happens,
        // but the implementation should handle it)
        let c = CoreTelemetryCounters::new();
        c.total_pushes.store(u64::MAX - 1, Ordering::Relaxed);
        c.total_pushes.fetch_add(3, Ordering::Relaxed);
        assert_eq!(c.total_pushes.load(Ordering::Acquire), 1); // wrapped
    }

    // ── Snapshot Contains All 10 Counter Types ─────────

    #[test]
    fn test_snapshot_contains_all_ten_counters() {
        KERNEL_TELEMETRY.reset_all();
        // Verify all 10 counter fields are populated in a snapshot
        KERNEL_TELEMETRY.core(0).total_pushes.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).total_pops.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).successful_steals.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).failed_theft_attempts.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).total_page_faults.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).cow_splits.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).fault_queue_overruns.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).descriptors_enqueued.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).descriptors_drained.fetch_add(1, Ordering::Relaxed);
        KERNEL_TELEMETRY.core(0).acks_processed.fetch_add(1, Ordering::Relaxed);

        let snapshot = KERNEL_TELEMETRY.collect_snapshot();
        let cs = &snapshot.per_core[0];
        assert_eq!(cs.total_pushes, 1);
        assert_eq!(cs.total_pops, 1);
        assert_eq!(cs.successful_steals, 1);
        assert_eq!(cs.failed_theft_attempts, 1);
        assert_eq!(cs.total_page_faults, 1);
        assert_eq!(cs.cow_splits, 1);
        assert_eq!(cs.fault_queue_overruns, 1);
        assert_eq!(cs.descriptors_enqueued, 1);
        assert_eq!(cs.descriptors_drained, 1);
        assert_eq!(cs.acks_processed, 1);
    }

    #[test]
    fn test_struct_repr_c() {
        // Verify that the snapshot struct layout matches expectations
        // for safe syscall export to user space
        assert_eq!(core::mem::size_of::<CoreTelemetrySnapshot>(), 80);
        assert_eq!(core::mem::size_of::<TelemetrySnapshot>(), 5128);
    }
}
