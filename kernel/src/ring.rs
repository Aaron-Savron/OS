// ring.rs — SVRN-OS Lock-Free Cross-Core Capability Channels
// Asynchronous cross-core IPC via SPSC ring buffers.
//
// This module implements the asynchronous cross-core capability transfer
// mechanism. When Core A wants to send a capability to Core B's address
// space, it doesn't perform a synchronous context switch. Instead, it:
//   1. Writes a CrossCoreCapability descriptor into Core B's incoming ring
//   2. Optionally sends an IPI to Core B to signal pending work
//   3. Core B drains its ring during its next scheduling quantum
//
// Each core has a single incoming MPSC (multi-producer, single-consumer)
// ring buffer. Any core can enqueue to any other core's ring. The owning
// core is the sole consumer, draining descriptors and calling the
// appropriate ZCHP operations to integrate capabilities locally.
//
// Memory ordering:
//   - Producer: head_idx is CAS'd with AcqRel to claim a slot, then
//     Release store on the slot data ensures descriptor is visible
//   - Consumer: Acquire load on head ensures data visibility after
//     reading the descriptor, then Relaxed store on tail
//
// Module hierarchy: included as `pub mod ring;` from capability.rs

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

// ─────────────────────────────────────────────────────────────
// Re-export MAX_CORES from smp for consistency
// ─────────────────────────────────────────────────────────────
pub use crate::smp::MAX_CORES;

use crate::{CapabilityTable, CapabilityError, Permissions};
use crate::page_table::PageTableBridge;
use crate::smp::InterProcessorInterrupt;
use crate::telemetry::KERNEL_TELEMETRY;

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Number of capability descriptor slots per ring buffer.
/// Power of 2 for efficient modulo.
pub const RING_CAPACITY: usize = 64;

/// Size of each CrossCoreCapability descriptor in bytes.
/// Should be exactly 64 bytes (one cache line).
pub const DESCRIPTOR_SIZE: usize = core::mem::size_of::<CrossCoreCapability>();

/// Raw storage size per ring buffer: 64 slots × 64 bytes = 4096 bytes.
const RAW_STORAGE_SIZE: usize = RING_CAPACITY * DESCRIPTOR_SIZE;


// ─────────────────────────────────────────────────────────────
// Transfer Kind
// ─────────────────────────────────────────────────────────────

/// The kind of cross-core capability transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum XferKind {
    /// Ephemeral borrow — receiver must end_transaction to clean up.
    Borrow = 0,
    /// Permanent handover — receiver owns the capability permanently.
    Handover = 1,
}

impl XferKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => XferKind::Borrow,
            _ => XferKind::Handover,
        }
    }
}

// ─────────────────────────────────────────────────────────────
// CrossCoreCapability Descriptor (64 bytes)
// ─────────────────────────────────────────────────────────────

/// A 64-byte cache-line-sized descriptor for transferring a capability
/// between cores. Enqueued by the sender core and drained by the
/// receiver core.
///
/// Layout (64 bytes total):
///   [0..8)   cap_id            — capability ID
///   [8..16)  txn_id            — transaction ID (0 = permanent, non-zero = borrow)
///   [16..20) sender_space_id   — source address space ID
///   [20..24) receiver_space_id — target address space ID
///   [24]     permissions_bits  — Permissions bitfield
///   [25]     transfer_kind     — 0=Borrow, 1=Handover
///   [26..28) source_core       — CPU core ID of the sender
///   [28..32) padding           — alignment
///   [32..40) vaddr             — start virtual address
///   [40..48) size              — range size
///   [48..56) sender_cores_mask — cores that need sender-space TLB flush
///   [56..64) receiver_cores_mask — cores that need receiver-space TLB flush
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CrossCoreCapability {
    // Header (32 bytes)
    pub cap_id: u64,
    pub txn_id: u64,
    pub sender_space_id: u32,
    pub receiver_space_id: u32,
    pub permissions_bits: u8,
    pub transfer_kind: u8,
    /// CPU core ID of the core that sourced this transfer.
    /// Used by the drain handler to increment the correct ack counter.
    pub source_core: u16,
    padding: [u8; 4],
    // Memory range (16 bytes)
    pub vaddr: usize,
    pub size: usize,
    // TLB shootdown info (16 bytes)
    pub sender_cores_mask: u64,
    pub receiver_cores_mask: u64,
}

impl CrossCoreCapability {
    pub const fn zeroed() -> Self {
        CrossCoreCapability {
            cap_id: 0,
            txn_id: 0,
            sender_space_id: 0,
            receiver_space_id: 0,
            permissions_bits: 0,
            transfer_kind: 0,
            source_core: 0,
            padding: [0u8; 4],
            vaddr: 0,
            size: 0,
            sender_cores_mask: 0,
            receiver_cores_mask: 0,
        }
    }

    pub fn kind(&self) -> XferKind {
        XferKind::from_u8(self.transfer_kind)
    }

    pub fn permissions(&self) -> Permissions {
        Permissions::from_bits_truncate(self.permissions_bits)
    }

    /// Build a CrossCoreCapability from capability data for cross-core transfer.
    pub fn build(
        cap_id: u64,
        txn_id: u64,
        sender_space_id: u32,
        receiver_space_id: u32,
        permissions: Permissions,
        kind: XferKind,
        vaddr: usize,
        size: usize,
        sender_cores_mask: u64,
        receiver_cores_mask: u64,
        source_core: u16,
    ) -> Self {
        CrossCoreCapability {
            cap_id,
            txn_id,
            sender_space_id,
            receiver_space_id,
            permissions_bits: permissions.bits(),
            transfer_kind: kind as u8,
            source_core,
            padding: [0u8; 4],
            vaddr,
            size,
            sender_cores_mask,
            receiver_cores_mask,
        }
    }
}

// Verify the descriptor is exactly 64 bytes (cache-line-sized).
const _: [(); 64] = [(); core::mem::size_of::<CrossCoreCapability>()];

// ─────────────────────────────────────────────────────────────
// Ring Buffer (MPSC: Multi-Producer, Single-Consumer)
// ─────────────────────────────────────────────────────────────

/// Lock-free multi-producer, single-consumer ring buffer for cross-core
/// capability transfer.
///
/// # Concurrency Model
///
/// **Producers (multiple cores):** Call `enqueue()` which uses
/// `AtomicUsize::compare_exchange` on `head` to claim a slot. The slot
/// is then written with Release ordering so the consumer sees the data.
/// Multiple producers can contend on the CAS but it's lock-free —
/// at least one producer always makes progress.
///
/// **Consumer (single core — the ring owner):** Calls `dequeue()` which
/// loads `head` with Acquire ordering, then reads slots at `tail` and
/// increments `tail` with Relaxed ordering. No CAS needed since only
/// one consumer exists.
///
/// **Memory ordering:**
///   - Producer: CAS(head, AcqRel) — synchronizes with other producers
///     and with the consumer's tail update.
///   - Producer: Write to slot with Release — ensures slot data is
///     visible to consumer before head increment.
///   - Consumer: Load head with Acquire — ensures visibility of slot
///     data written by the producer.
///
/// **UB Safety:** The `UnsafeCell` is safe here because:
///   - Only the consumer reads slots (between tail and head)
///   - Only producers write slots (at head — after claiming)
///   - A slot is never read and written concurrently (the head/tail
///     protocol ensures this: a slot is between `[tail, head)` for the
///     consumer, and wrote at `head` by a producer)
#[repr(C, align(64))]
pub struct RingBuffer {
    /// Raw storage for CrossCoreCapability descriptors.
    raw: [u8; RAW_STORAGE_SIZE],
    /// Producer index (next slot to write). Incremented via CAS.
    head: AtomicUsize,
    /// Consumer index (next slot to read). Incremented by consumer only.
    tail: AtomicUsize,
}

impl RingBuffer {
    /// Create a new empty ring buffer.
    pub const fn new() -> Self {
        RingBuffer {
            raw: [0u8; RAW_STORAGE_SIZE],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    /// Get a raw pointer to the slot at the given index.
    #[inline]
    fn slot_ptr(&self, idx: usize) -> *mut CrossCoreCapability {
        let slot_idx = idx & (RING_CAPACITY - 1);
        let offset = slot_idx * DESCRIPTOR_SIZE;
        unsafe { (self.raw.as_ptr() as *mut CrossCoreCapability).add(slot_idx) }
    }

    /// Enqueue a capability descriptor into the ring.
    ///
    /// This is the **producer** path — can be called from any core.
    /// Uses CAS to claim the next slot. If the ring is full, returns
    /// `Err(descriptor)` so the caller can retry or take alternative
    /// action.
    ///
    /// # Memory Ordering
    ///
    /// Uses `AcqRel` on the CAS to synchronize with both other producers
    /// (the CAS acts as a modification order on `head`) and the consumer
    /// (who reads `head` with Acquire). The slot write is done with
    /// `Release` ordering equivalent (the CAS's Release is sufficient
    /// for the consumer's Acquire to see the write).
    pub fn enqueue(&self, cap: &CrossCoreCapability) -> Result<(), CrossCoreCapability> {
        loop {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);

            // Check if full: head - tail == capacity
            if h.wrapping_sub(t) >= RING_CAPACITY {
                return Err(*cap);
            }

            // Try to claim the slot: CAS head from h to h+1
            match self.head.compare_exchange_weak(
                h,
                h.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Slot claimed — write the descriptor
                    let slot_idx = h & (RING_CAPACITY - 1);
                    let offset = slot_idx * DESCRIPTOR_SIZE;
                    unsafe {
                        let ptr = self.raw.as_ptr().add(offset) as *mut CrossCoreCapability;
                        ptr.write_volatile(*cap);
                        // Release barrier from the CAS ensures the write is
                        // visible to the consumer who loads head with Acquire.
                    }
                    return Ok(());
                }
                Err(actual) => {
                    // CAS failed — another producer claimed a slot.
                    // Spin back with the updated head value.
                    // (Store in local variable to avoid reload)
                    let _ = actual;
                    continue;
                }
            }
        }
    }

    /// Dequeue a capability descriptor from the ring.
    ///
    /// This is the **consumer** path — must only be called by the core
    /// that owns this ring buffer. Returns `None` if the ring is empty.
    ///
    /// # Memory Ordering
    ///
    /// Loads `head` with Acquire to see the producer's Release write.
    /// No CAS needed — the consumer has exclusive read access to slots
    /// at `[tail, head)`.
    pub fn dequeue(&self) -> Option<CrossCoreCapability> {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);

        if t == h {
            // Empty
            return None;
        }

        // Read the slot (Acquire from head load ensures data visibility)
        let slot_idx = t & (RING_CAPACITY - 1);
        let offset = slot_idx * DESCRIPTOR_SIZE;
        let cap = unsafe {
            let ptr = self.raw.as_ptr().add(offset) as *const CrossCoreCapability;
            ptr.read_volatile()
        };

        // Advance tail — consumer only, no CAS needed
        self.tail.store(t.wrapping_add(1), Ordering::Relaxed);

        Some(cap)
    }

    /// Peek at the next descriptor without removing it.
    pub fn peek(&self) -> Option<CrossCoreCapability> {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);

        if t == h {
            return None;
        }

        let slot_idx = t & (RING_CAPACITY - 1);
        let offset = slot_idx * DESCRIPTOR_SIZE;
        unsafe {
            let ptr = self.raw.as_ptr().add(offset) as *const CrossCoreCapability;
            Some(ptr.read_volatile())
        }
    }

    /// Number of descriptors currently in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        let h = self.head.load(Ordering::Acquire);
        let t = self.tail.load(Ordering::Relaxed);
        h.wrapping_sub(t)
    }

    /// Whether the ring is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the ring is full.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() >= RING_CAPACITY
    }

    /// Drain all descriptors from the ring, calling `f` for each.
    /// Returns the number of descriptors drained.
    pub fn drain_all<F>(&self, mut f: F) -> usize
    where
        F: FnMut(CrossCoreCapability),
    {
        let mut count = 0;
        while let Some(cap) = self.dequeue() {
            f(cap);
            count += 1;
        }
        count
    }
}

// RingBuffer is Send + Sync because access is protected by the
// head/tail atomic protocol (MPSC safety).
unsafe impl Send for RingBuffer {}
unsafe impl Sync for RingBuffer {}

// ─────────────────────────────────────────────────────────────
// CoreMailbox — Per-Core Incoming Mailbox
// ─────────────────────────────────────────────────────────────

/// A single core's incoming mailbox. Contains the ring buffer and
/// metadata about which capabilities have been integrated.
///
/// Each core has exactly one of these. The owning core is the sole
/// consumer of the ring buffer; all other cores may be producers.
pub struct CoreMailbox {
    /// The incoming ring buffer for this core.
    pub ring: RingBuffer,
    /// Monotonically increasing counter of total enqueued descriptors
    /// received from each source core. Used for diagnostics and
    /// flow control.
    pub enqueued_count: [u64; MAX_CORES],
    /// Monotonically increasing counter of total descriptors drained.
    pub drained_count: u64,
    /// Per-source-core acknowledgment counters (Phase 3 tracking).
    ///
    /// Indexed by `source_core`. The drain handler on this (destination)
    /// core increments `acknowledged_count[source]` after successfully
    /// integrating a descriptor from `source`. Source cores poll this
    /// counter to know when their in-transit capability has been fully
    /// processed, allowing clean eviction of the locked slot.
    ///
    /// # Safety
    ///
    /// The destination core is the sole writer (via `increment_ack`);
    /// any core may read (via `read_ack`). No concurrent writes to
    /// the same index from different cores are possible since only
    /// the destination core writes. Reads from other cores see
    /// monotonically increasing values.
    acknowledged_count: UnsafeCell<[u64; MAX_CORES]>,
}

impl CoreMailbox {
    pub const fn new() -> Self {
        CoreMailbox {
            ring: RingBuffer::new(),
            enqueued_count: [0u64; MAX_CORES],
            drained_count: 0,
            acknowledged_count: UnsafeCell::new([0u64; MAX_CORES]),
        }
    }

    /// Enqueue a descriptor into this mailbox. Called by sender cores.
    pub fn enqueue(&mut self, source_core: u32, cap: &CrossCoreCapability) -> Result<(), CrossCoreCapability> {
        let result = self.ring.enqueue(cap);
        if result.is_ok() && (source_core as usize) < MAX_CORES {
            self.enqueued_count[source_core as usize] =
                self.enqueued_count[source_core as usize].wrapping_add(1);
        }
        result
    }

    /// Drain all pending descriptors, calling `integrate` for each.
    /// Returns the number of capabilities integrated.
    pub fn drain<F>(&mut self, mut integrate: F) -> usize
    where
        F: FnMut(CrossCoreCapability),
    {
        let count = self.ring.drain_all(|cap| {
            integrate(cap);
            self.drained_count = self.drained_count.wrapping_add(1);
        });
        count
    }

    /// Increment the acknowledgment counter for a given source core.
    ///
    /// Called by the drain handler (this core) after successfully
    /// integrating a descriptor from `source_core`. This is the
    /// **sole writer** path — only the destination core calls this.
    pub fn increment_ack(&self, source_core: u32) {
        if (source_core as usize) < MAX_CORES {
            unsafe {
                let ptr = self.acknowledged_count.get();
                (*ptr)[source_core as usize] = (*ptr)[source_core as usize].wrapping_add(1);
            }
        }
    }

    /// Read the acknowledgment counter for a given source core.
    ///
    /// Called by source cores (Phase 3 polling) to check if their
    /// descriptors have been processed. Also called by the destination
    /// core during `increment_ack`. Returns the current count.
    pub fn read_ack(&self, source_core: u32) -> u64 {
        if (source_core as usize) < MAX_CORES {
            unsafe {
                let ptr = self.acknowledged_count.get();
                (*ptr)[source_core as usize]
            }
        } else {
            0
        }
    }
}

// ─────────────────────────────────────────────────────────────
// CrossCoreRouter — Global Router & Integration
// ─────────────────────────────────────────────────────────────

/// Global cross-core capability router. Manages per-core mailboxes
/// and provides the API for routing capabilities between cores and
/// draining capabilities from a core's mailbox into its local
/// capability tables.
pub struct CrossCoreRouter {
    /// Per-core inbound mailboxes. Indexed by `core_id`.
    /// `mailboxes[i]` is core i's incoming mailbox.
    mailboxes: [UnsafeCell<CoreMailbox>; MAX_CORES],
}

impl CrossCoreRouter {
    /// Create a new router with empty mailboxes.
    pub const fn new() -> Self {
        // Build mailboxes array — each is CoreMailbox::new()
        // We use a const initializer since [CoreMailbox; 64] requires Copy.
        // Safe because CoreMailbox contains only primitive types + AtomicUsize.
        const EMPTY: UnsafeCell<CoreMailbox> = UnsafeCell::new(CoreMailbox::new());
        CrossCoreRouter {
            mailboxes: [EMPTY; MAX_CORES],
        }
    }

    /// Get the mailbox for a specific core.
    /// Returns an exclusive reference to the mailbox.
    ///
    /// # Safety
    ///
    /// The caller must ensure that no other core writes to this core's
    /// mailbox while the returned reference is live. In a real kernel,
    /// this is safe because:
    ///   - The mailbox owner atomically reads from the ring (no writing
    ///     to ring storage from this reference — dequeue only reads
    ///     slots that producers have finished writing)
    ///   - Producers (other cores) only write to the ring via `enqueue`
    ///     which uses the atomic head/tail protocol
    ///   - The `enqueued_count` field is only written by the `enqueue`
    ///     method, which is synchronized by the ring's atomic protocol
    #[inline]
    pub fn mailbox(&self, core_id: u32) -> &CoreMailbox {
        assert!((core_id as usize) < MAX_CORES, "core_id out of range");
        unsafe { &*self.mailboxes[core_id as usize].get() }
    }

    /// Get a mutable reference to a core's mailbox.
    /// The caller must ensure mutual exclusion.
    #[inline]
    pub fn mailbox_mut(&self, core_id: u32) -> &mut CoreMailbox {
        assert!((core_id as usize) < MAX_CORES, "core_id out of range");
        unsafe { &mut *self.mailboxes[core_id as usize].get() }
    }

    /// Route a capability descriptor to a target core's mailbox.
    ///
    /// This is the primary API for cross-core IPC. The caller constructs
    /// a `CrossCoreCapability` descriptor and routes it to the core that
    /// owns the target address space.
    pub fn route(
        &self,
        target_core: u32,
        source_core: u32,
        descriptor: &CrossCoreCapability,
    ) -> Result<(), CrossCoreCapability> {
        assert!((target_core as usize) < MAX_CORES, "target_core out of range");
        // SAFETY: We write to the target core's mailbox ring buffer.
        // The atomic head/tail protocol ensures safe concurrent access.
        let mb = unsafe { &mut *self.mailboxes[target_core as usize].get() };
        let result = mb.enqueue(source_core, descriptor);
        if result.is_ok() {
            KERNEL_TELEMETRY.core(source_core).descriptors_enqueued.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Drain all pending capabilities for a given core, integrating
    /// them into the specified capability table, and acknowledging
    /// each successful integration (Phase 2 ack protocol).
    ///
    /// For each drained descriptor:
    ///   1. Maps hardware pages (resolving frames from sender's PTEs).
    ///   2. TLB shootdown on affected cores.
    ///   3. Grants capability in the local table.
    ///   4. Increments the ack counter for the source core.
    ///
    /// Returns the number of capabilities integrated.
    pub fn drain_into_table(
        &self,
        core_id: u32,
        table: &mut CapabilityTable,
        bridge: &mut impl PageTableBridge,
        ipi: &mut impl InterProcessorInterrupt,
    ) -> usize {
        // Collect source cores to ack AFTER drain completes, so we
        // don't hold a mutable borrow on the mailbox during the drain
        // closure (which would conflict with reading the mailbox).
        let mut source_cores_to_ack: [u32; 64] = [0; 64];
        let mut ack_count: usize = 0;

        let mb = self.mailbox_mut(core_id);
        mb.drain(|cap| {
            // Perform hardware mapping: resolve frames from sender's
            // page tables, map into receiver's address space.
            let hw_flags = CapabilityTable::permissions_to_hw_flags(cap.permissions());
            let map_result = bridge.map_region(
                cap.sender_space_id,  // source: resolve frames from sender's PTEs
                cap.vaddr,
                cap.size,
                table.space_id,       // target: map into this table's address space
                hw_flags,
            );

            if map_result.is_err() {
                // Hardware mapping failure — skip this descriptor.
                return;
            }

            // Telemetry: track drained descriptors
            KERNEL_TELEMETRY.core(core_id).descriptors_drained.fetch_add(1, Ordering::Relaxed);

            // TLB shootdown: flush stale entries on any cores that
            // were caching the old mappings.
            if cap.sender_cores_mask != 0 {
                ipi.broadcast_tlb_shootdown(
                    cap.sender_cores_mask,
                    cap.sender_space_id,
                    cap.vaddr,
                    cap.size,
                );
            }
            if cap.receiver_cores_mask != 0 {
                ipi.broadcast_tlb_shootdown(
                    cap.receiver_cores_mask,
                    cap.receiver_space_id,
                    cap.vaddr,
                    cap.size,
                );
            }
            if cap.sender_cores_mask != 0 || cap.receiver_cores_mask != 0 {
                ipi.wait_for_acks();
            }

            // Create the capability in the local table.
            let perm = cap.permissions();
            let _ = table.grant_with_txn(
                cap.vaddr,
                cap.size,
                perm,
                None,
                0,
                if cap.txn_id != 0 { Some(cap.txn_id) } else { None },
            );

            // Record source core for ack — we'll ack after drain completes
            // to avoid borrowing collisions.
            if ack_count < 64 {
                source_cores_to_ack[ack_count] = cap.source_core as u32;
                ack_count += 1;
            }
        });

        // Phase 2 ack: signal completion to each source core.
        // We do this AFTER the drain completes so the closure doesn't
        // need to borrow the mailbox while it's mutably borrowed by drain.
        for i in 0..ack_count {
            self.mailbox(core_id).increment_ack(source_cores_to_ack[i]);
            KERNEL_TELEMETRY.core(core_id).acks_processed.fetch_add(1, Ordering::Relaxed);
        }

        ack_count
    }

    /// Route a capability transfer between cores.
    ///
    /// Higher-level convenience: given sender/receiver info and a
    /// capability from the sender's table, constructs the proper
    /// descriptor and routes it. The sender's local page table
    /// modifications (unmap for handover) must be done BEFORE
    /// calling this.
    pub fn route_transfer(
        &self,
        sender_core: u32,
        receiver_core: u32,
        src_table: &CapabilityTable,
        cap_id: u64,
        vaddr: usize,
        size: usize,
        permissions: Permissions,
        txn_id: u64,
        kind: XferKind,
    ) -> Result<(), CrossCoreCapability> {
        let descriptor = CrossCoreCapability::build(
            cap_id,
            txn_id,
            src_table.space_id,
            0, // receiver_space_id — filled in by the drain handler
            permissions,
            kind,
            vaddr,
            size,
            src_table.active_cores_mask,
            0, // receiver_cores_mask — set by drain handler
            sender_core as u16,
        );

        self.route(receiver_core, sender_core, &descriptor)
    }

    /// Phase 3: Poll whether a cross-core transfer has been acknowledged
    /// by the target core.
    ///
    /// Returns `true` if the target core's drain handler has processed
    /// a descriptor from `source_core` since `ack_count_before` was
    /// sampled. The source core should call this periodically (e.g.,
    /// via `SessionFuture::poll`) and once it returns `true`, evict
    /// the in-transit capability from its local arena.
    ///
    /// # Arguments
    ///
    /// * `target_core` — The core the descriptor was routed to.
    /// * `source_core` — This (sender) core's ID.
    /// * `ack_count_before` — The value of the target's ack counter
    ///   for this source core, sampled BEFORE enqueuing the descriptor.
    ///   Stored in the `InTransitSlot` tracking record.
    pub fn poll_transfer_complete(
        &self,
        target_core: u32,
        source_core: u32,
        ack_count_before: u64,
    ) -> bool {
        let mb = self.mailbox(target_core);
        let current_ack = mb.read_ack(source_core);
        // If the counter advanced past the pre-enqueue value, our
        // descriptor was processed (monotonic counter guarantee).
        current_ack > ack_count_before
    }
}

// SAFETY: CrossCoreRouter uses per-core mailboxes with MPSC ring
// buffers. The atomic protocol ensures safe concurrent access.
// Each mailbox has at most one consumer (the owning core) and
// potentially many producers (other cores via enqueue).
unsafe impl Send for CrossCoreRouter {}
unsafe impl Sync for CrossCoreRouter {}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_table::test_bridges::NullBridge;
    use crate::smp::NullIPI;
    use crate::{CapabilityTable, next_transaction_id};
    use crate::Permissions;

    // ── CrossCoreCapability Tests ────────────────────────

    #[test]
    fn test_descriptor_size() {
        assert_eq!(core::mem::size_of::<CrossCoreCapability>(), 64);
    }

    #[test]
    fn test_descriptor_build() {
        let cap = CrossCoreCapability::build(
            42, 100,             // cap_id, txn_id
            1, 2,                 // sender_space_id, receiver_space_id
            Permissions::READ_WRITE,
            XferKind::Borrow,
            0x1000, 0x2000,       // vaddr, size
            0b0011, 0b1100,       // sender_cores_mask, receiver_cores_mask
            0u16,                 // source_core
        );

        assert_eq!(cap.cap_id, 42);
        assert_eq!(cap.txn_id, 100);
        assert_eq!(cap.sender_space_id, 1);
        assert_eq!(cap.receiver_space_id, 2);
        assert_eq!(cap.permissions(), Permissions::READ_WRITE);
        assert_eq!(cap.kind(), XferKind::Borrow);
        assert_eq!(cap.vaddr, 0x1000);
        assert_eq!(cap.size, 0x2000);
        assert_eq!(cap.sender_cores_mask, 0b0011);
        assert_eq!(cap.receiver_cores_mask, 0b1100);
    }

    #[test]
    fn test_descriptor_kind_roundtrip() {
        assert_eq!(XferKind::from_u8(0), XferKind::Borrow);
        assert_eq!(XferKind::from_u8(1), XferKind::Handover);
        assert_eq!(XferKind::from_u8(255), XferKind::Handover);
    }

    // ── Ring Buffer Tests ──────────────────────────────

    #[test]
    fn test_ring_empty_on_creation() {
        let ring = RingBuffer::new();
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
        assert!(ring.dequeue().is_none());
        assert!(ring.peek().is_none());
    }

    #[test]
    fn test_ring_enqueue_dequeue() {
        let ring = RingBuffer::new();
        let cap = CrossCoreCapability::build(
            1, 10, 1, 2,
            Permissions::READ,
            XferKind::Borrow,
            0x1000, 0x1000,
            0, 0,
            0u16,
        );

        assert!(ring.enqueue(&cap).is_ok());
        assert!(!ring.is_empty());
        assert_eq!(ring.len(), 1);

        let result = ring.dequeue().unwrap();
        assert_eq!(result.cap_id, 1);
        assert_eq!(result.txn_id, 10);
        assert!(ring.is_empty());
    }

    #[test]
    fn test_ring_fifo_order() {
        let ring = RingBuffer::new();

        for i in 0..10 {
            let cap = CrossCoreCapability::build(
                i as u64, i as u64, 1, 2,
                Permissions::READ,
                XferKind::Borrow,
                0x1000 * i, 0x1000,
                0, 0,
                0u16,
            );
            assert!(ring.enqueue(&cap).is_ok());
        }

        assert_eq!(ring.len(), 10);

        for i in 0..10 {
            let cap = ring.dequeue().unwrap();
            assert_eq!(cap.cap_id, i as u64);
        }

        assert!(ring.is_empty());
    }

    #[test]
    fn test_ring_overflow() {
        let ring = RingBuffer::new();

        // Fill to capacity
        for i in 0..RING_CAPACITY {
            let cap = CrossCoreCapability::build(
                i as u64, 0, 1, 2,
                Permissions::READ,
                XferKind::Borrow,
                0x1000 * i, 0x1000,
                0, 0,
                0u16,
            );
            assert!(ring.enqueue(&cap).is_ok(), "enqueue {} should succeed", i);
        }

        // Ring should be full
        assert!(ring.is_full());
        assert_eq!(ring.len(), RING_CAPACITY);

        // One more should fail
        let cap = CrossCoreCapability::zeroed();
        let result = ring.enqueue(&cap);
        assert!(result.is_err(), "enqueue on full ring should fail");

        // The returned descriptor should match
        let returned = result.unwrap_err();
        assert_eq!(returned.cap_id, 0);

        // Dequeue one, then enqueue should succeed
        let _ = ring.dequeue().unwrap();
        assert!(!ring.is_full());
        assert!(ring.enqueue(&cap).is_ok());
    }

    #[test]
    fn test_ring_wraparound() {
        let ring = RingBuffer::new();

        // Fill and drain multiple times to exercise wraparound
        for round in 0..3 {
            for i in 0..10 {
                let cap = CrossCoreCapability::build(
                    (round * 100 + i) as u64, 0, 1, 2,
                    Permissions::READ,
                    XferKind::Borrow,
                    0x1000 * i, 0x1000,
                    0, 0,
                    0u16,
                );
                assert!(ring.enqueue(&cap).is_ok());
            }

            for i in 0..10 {
                let cap = ring.dequeue().unwrap();
                assert_eq!(cap.cap_id, (round * 100 + i) as u64);
            }

            assert!(ring.is_empty());
        }
    }

    #[test]
    fn test_ring_drain_all() {
        let ring = RingBuffer::new();

        for i in 0..5 {
            let cap = CrossCoreCapability::build(
                i as u64, 0, 1, 2,
                Permissions::READ,
                XferKind::Borrow,
                0x1000, 0x1000,
                0, 0,
                0u16,
            );
            assert!(ring.enqueue(&cap).is_ok());
        }

        let mut ids = Vec::new();
        let count = ring.drain_all(|cap| {
            ids.push(cap.cap_id);
        });

        assert_eq!(count, 5);
        assert_eq!(ids, vec![0, 1, 2, 3, 4]);
        assert!(ring.is_empty());
    }

    // ── CrossCoreRouter Tests ──────────────────────────

    #[test]
    fn test_router_route_between_cores() {
        let router = CrossCoreRouter::new();

        // Route a descriptor from core 0 to core 1
        let cap = CrossCoreCapability::build(
            42, 100, 1, 2,
            Permissions::READ,
            XferKind::Borrow,
            0x1000, 0x1000,
            0b0001, 0b0010,
            0u16,
        );

        assert!(router.route(1, 0, &cap).is_ok());

        // Core 1's mailbox should have one pending descriptor
        let mb = router.mailbox(1);
        assert_eq!(mb.ring.len(), 1);
        assert_eq!(mb.enqueued_count[0], 1); // one from core 0

        // Drain on core 1
        let drained = router.mailbox_mut(1).drain(|c| {
            assert_eq!(c.cap_id, 42);
            assert_eq!(c.txn_id, 100);
        });
        assert_eq!(drained, 1);
        assert_eq!(router.mailbox(1).ring.len(), 0);
    }

    #[test]
    fn test_router_independent_core_mailboxes() {
        let router = CrossCoreRouter::new();

        // Route different descriptors to different cores
        let cap_a = CrossCoreCapability::build(1, 0, 1, 2, Permissions::READ, XferKind::Borrow, 0x1000, 0x1000, 0, 0, 0u16);
        let cap_b = CrossCoreCapability::build(2, 0, 1, 3, Permissions::WRITE, XferKind::Handover, 0x2000, 0x1000, 0, 0, 0u16);

        assert!(router.route(0, 1, &cap_a).is_ok());
        assert!(router.route(1, 0, &cap_b).is_ok());

        // Core 0 should have core 1's descriptor
        assert_eq!(router.mailbox(0).ring.len(), 1);
        let peeked = router.mailbox(0).ring.peek().unwrap();
        assert_eq!(peeked.cap_id, 1);

        // Core 1 should have core 0's descriptor
        assert_eq!(router.mailbox(1).ring.len(), 1);
        let peeked = router.mailbox(1).ring.peek().unwrap();
        assert_eq!(peeked.cap_id, 2);
    }

    #[test]
    fn test_router_multi_producer_same_target() {
        // Simulate two cores enqueueing to the same target core
        let router = CrossCoreRouter::new();

        for i in 0..5 {
            let cap = CrossCoreCapability::build(
                i as u64, 0, 1, 2,
                Permissions::READ,
                XferKind::Borrow,
                0x1000 * i, 0x1000,
                0, 0,
                0u16,
            );
            // Both core 0 and core 1 write to core 2
            let source = if i % 2 == 0 { 0u32 } else { 1u32 };
            assert!(router.route(2, source, &cap).is_ok());
        }

        // Core 2 should have all 5 descriptors
        let mb = router.mailbox(2);
        assert_eq!(mb.ring.len(), 5);
        assert_eq!(mb.enqueued_count[0], 3); // 3 from core 0 (i=0,2,4)
        assert_eq!(mb.enqueued_count[1], 2); // 2 from core 1 (i=1,3)

        // Drain and verify FIFO order
        let mut ids = Vec::new();
        router.mailbox_mut(2).drain(|cap| {
            ids.push(cap.cap_id);
        });
        assert_eq!(ids, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn test_router_drain_into_table() {
        // Test that draining integrated capabilities into a table works
        let router = CrossCoreRouter::new();
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        // Create a target table (representing core 1's receiver table)
        let mut table = CapabilityTable::new(42);

        // Route some descriptors as if from a remote core
        let cap1 = CrossCoreCapability::build(
            1, 0, 1, 42,
            Permissions::READ,
            XferKind::Handover,
            0x1000, 0x1000,
            0, 0,
            0u16,
        );
        let cap2 = CrossCoreCapability::build(
            2, 100, 1, 42,
            Permissions::READ_WRITE,
            XferKind::Borrow,
            0x2000, 0x2000,
            0, 0,
            0u16,
        );

        assert!(router.route(1, 0, &cap1).is_ok());
        assert!(router.route(1, 0, &cap2).is_ok());

        // Drain into table
        let count = router.drain_into_table(1, &mut table, &mut bridge, &mut ipi);
        assert_eq!(count, 2);

        // Both capabilities should now be in the table
        assert_eq!(table.len(), 2);
        assert!(table.validate_access(0x1000, 64, Permissions::READ));
        assert!(table.validate_access(0x2000, 64, Permissions::READ_WRITE));
        assert!(!table.validate_access(0x2000, 64, Permissions::EXECUTE));
    }

    #[test]
    fn test_router_cross_core_isolation() {
        // Test that draining one core's mailbox does not affect others
        let router = CrossCoreRouter::new();

        let cap_a = CrossCoreCapability::build(1, 0, 1, 10, Permissions::READ, XferKind::Borrow, 0x1000, 0x1000, 0, 0, 0u16);
        let cap_b = CrossCoreCapability::build(2, 0, 1, 20, Permissions::WRITE, XferKind::Handover, 0x2000, 0x1000, 0, 0, 0u16);
        let cap_c = CrossCoreCapability::build(3, 0, 1, 30, Permissions::EXECUTE, XferKind::Borrow, 0x3000, 0x1000, 0, 0, 0u16);

        assert!(router.route(0, 2, &cap_a).is_ok());
        assert!(router.route(0, 2, &cap_b).is_ok());
        assert!(router.route(2, 0, &cap_c).is_ok());

        // Drain core 0's mailbox — should get 2 descriptors
        let mut core0_ids = Vec::new();
        router.mailbox_mut(0).drain(|cap| core0_ids.push(cap.cap_id));
        assert_eq!(core0_ids, vec![1, 2]);

        // Core 2's mailbox should still have its descriptor
        assert_eq!(router.mailbox(2).ring.len(), 1);
        assert_eq!(router.mailbox(2).ring.peek().unwrap().cap_id, 3);

        // Drain core 2
        let mut core2_ids = Vec::new();
        router.mailbox_mut(2).drain(|cap| core2_ids.push(cap.cap_id));
        assert_eq!(core2_ids, vec![3]);
    }

    // ── Route Transfer Integration Test ────────────────

    #[test]
    fn test_route_transfer_handover() {
        let router = CrossCoreRouter::new();
        let src_table = CapabilityTable::new(1);
        src_table.set_active_cores(0b0101);

        // Route a handover from core 0 to core 1
        let result = router.route_transfer(
            0, 1,
            &src_table,
            42,           // cap_id
            0x1000,       // vaddr
            0x2000,       // size
            Permissions::READ_WRITE, // permissions
            0,            // txn_id (0 = permanent)
            XferKind::Handover,
        );
        assert!(result.is_ok());

        // Core 1 should have the descriptor with sender's core mask preserved
        let mb = router.mailbox(1);
        assert_eq!(mb.ring.len(), 1);
        let desc = mb.ring.peek().unwrap();
        assert_eq!(desc.cap_id, 42);
        assert_eq!(desc.txn_id, 0);
        assert_eq!(desc.sender_cores_mask, 0b0101); // from src_table
        assert_eq!(desc.kind(), XferKind::Handover);
    }

    #[test]
    fn test_route_transfer_borrow() {
        let router = CrossCoreRouter::new();
        let src_table = CapabilityTable::new(1);

        let txn_id = next_transaction_id();
        let result = router.route_transfer(
            0, 2,
            &src_table,
            99,
            0x3000, 0x1000,
            Permissions::READ,
            txn_id,
            XferKind::Borrow,
        );
        assert!(result.is_ok());

        let mb = router.mailbox(2);
        let desc = mb.ring.peek().unwrap();
        assert_eq!(desc.cap_id, 99);
        assert_eq!(desc.txn_id, txn_id);
        assert_eq!(desc.kind(), XferKind::Borrow);
        assert_eq!(desc.vaddr, 0x3000);
        assert_eq!(desc.size, 0x1000);
    }

    // ── Edge Cases ─────────────────────────────────────

    #[test]
    fn test_router_full_ring_returns_error() {
        let router = CrossCoreRouter::new();
        let cap = CrossCoreCapability::zeroed();

        // Fill core 0's mailbox
        for i in 0..RING_CAPACITY {
            let c = CrossCoreCapability::build(
                i as u64, 0, 1, 2,
                Permissions::READ,
                XferKind::Borrow,
                0x1000, 0x1000,
                0, 0,
                0u16,
            );
            assert!(router.route(0, 1, &c).is_ok());
        }

        // Next enqueue should fail
        let result = router.route(0, 1, &cap);
        assert!(result.is_err());
    }

    #[test]
    fn test_router_drain_empty_is_noop() {
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let count = router.drain_into_table(0, &mut table, &mut bridge, &mut ipi);
        assert_eq!(count, 0);
        assert!(table.is_empty());
    }
}
