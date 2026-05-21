// fault.rs — SVRN-OS Non-Blocking Asynchronous Page Fault Handler
// Demand paging, Copy-on-Write mechanics, and async pager service.
//
// When a thread triggers a #PF (Page Fault), the non-blocking handler:
//   1. Captures the fault info (vaddr, access type, space_id, thread_id)
//   2. Sets the faulting task to `Faulted` state
//   3. Pushes the descriptor into a lock-free async paging queue
//   4. Calls schedule_cycle() on the local core to immediately run
//      another task while the fault is serviced
//
// A background pager service (PagerService::drain_faults) processes
// the queue during scheduler idle cycles:
//   - Regular faults: allocate a frame, zero it, map it via bridge
//   - CoW write faults: break CoW (new frame, copy data, remap writable)
//   - Mark the task as Ready and push it back onto the scheduler queue
//
// Module hierarchy: included as `pub mod fault;` from capability.rs

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::page_table::{PageTableBridge, HardwareFlags, PageTableError};
use crate::smp::MAX_CORES;
use crate::telemetry::KERNEL_TELEMETRY;
use crate::task::{TaskControlBlock, TaskState};

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Maximum number of pending page faults in the async queue.
pub const MAX_PENDING_FAULTS: usize = 64;

/// Maximum number of tracked CoW frames.
pub const MAX_COW_FRAMES: usize = 64;

/// Size of a simulated physical frame in bytes.
pub const FRAME_SIZE: usize = 4096;

// ─────────────────────────────────────────────────────────────
// Access Type
// ─────────────────────────────────────────────────────────────

/// The type of memory access that triggered the page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AccessType {
    Read = 0,
    Write = 1,
    Execute = 2,
}

impl AccessType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => AccessType::Read,
            1 => AccessType::Write,
            _ => AccessType::Execute,
        }
    }

    pub fn is_write(&self) -> bool {
        matches!(self, AccessType::Write)
    }

    pub fn to_hw_flags(self) -> HardwareFlags {
        match self {
            AccessType::Read => HardwareFlags::PRESENT,
            AccessType::Write => HardwareFlags::PRESENT | HardwareFlags::WRITABLE,
            AccessType::Execute => HardwareFlags::PRESENT | HardwareFlags::EXECUTABLE,
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Page Fault Descriptor (64 bytes, cache-line-aligned)
// ─────────────────────────────────────────────────────────────

/// A descriptor for a page fault event, enqueued by the non-blocking
/// fault handler and drained by the async pager service.
///
/// Layout (64 bytes total):
///   [0..8)   vaddr         — faulting virtual address
///   [8..16)  ip            — instruction pointer at fault time
///   [16..24) thread_id     — faulting thread
///   [24..28) space_id      — faulting address space
///   [28]     access_type   — 0=Read, 1=Write, 2=Execute
///   [29..32) padding       — alignment
///   [32..40) cow_frame_ptr — if CoW, pointer to the shared frame info
///   [40..64) reserved      — future use (24 bytes)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct PageFaultDescriptor {
    pub vaddr: usize,
    pub ip: usize,
    pub thread_id: u64,
    pub space_id: u32,
    pub access_type: u8,
    padding: [u8; 3],
    pub cow_frame_ptr: usize, // 0 = not a CoW fault
    reserved: [u8; 24],
}

impl PageFaultDescriptor {
    pub const fn zeroed() -> Self {
        PageFaultDescriptor {
            vaddr: 0,
            ip: 0,
            thread_id: 0,
            space_id: 0,
            access_type: 0,
            padding: [0u8; 3],
            cow_frame_ptr: 0,
            reserved: [0u8; 24],
        }
    }

    pub fn build(
        vaddr: usize,
        ip: usize,
        thread_id: u64,
        space_id: u32,
        access: AccessType,
        cow_frame_ptr: usize,
    ) -> Self {
        PageFaultDescriptor {
            vaddr,
            ip,
            thread_id,
            space_id,
            access_type: access as u8,
            padding: [0u8; 3],
            cow_frame_ptr,
            reserved: [0u8; 24],
        }
    }

    pub fn access(&self) -> AccessType {
        AccessType::from_u8(self.access_type)
    }

    pub fn is_cow(&self) -> bool {
        self.cow_frame_ptr != 0
    }

    pub fn is_write_fault(&self) -> bool {
        self.access().is_write()
    }
}

// Verify the descriptor is at most 64 bytes
const _: [(); 64] = [(); core::mem::size_of::<PageFaultDescriptor>()];

// ─────────────────────────────────────────────────────────────
// Copy-on-Write Frame Tracking
// ─────────────────────────────────────────────────────────────

/// Represents a tracked CoW frame: an anonymous physical page that
/// is shared read-only across one or more address spaces.
///
/// When a write fault occurs on this frame, the pager allocates a
/// new frame, copies the data, decrements this refcount, and maps
/// the new frame writable for the faulting address space.
#[derive(Debug, Clone, Copy)]
pub struct CowFrameEntry {
    /// Unique ID of this frame (in a real system: physical frame number).
    pub frame_id: u64,
    /// The address space that originally owned this frame.
    pub owner_space_id: u32,
    /// Virtual address in the owner's space.
    pub owner_vaddr: usize,
    /// Current reference count (number of address spaces with read-only
    /// mappings pointing to this frame).
    pub refcount: u32,
    /// Whether this frame is currently in CoW state.
    /// When false, the frame is either fully private or freed.
    pub is_cow: bool,
}

impl CowFrameEntry {
    pub const fn empty() -> Self {
        CowFrameEntry {
            frame_id: 0,
            owner_space_id: 0,
            owner_vaddr: 0,
            refcount: 0,
            is_cow: false,
        }
    }

    pub fn is_used(&self) -> bool {
        self.is_cow && self.refcount > 0
    }
}

/// Fixed-size table of tracked CoW frames.
pub struct CowTracker {
    frames: [CowFrameEntry; MAX_COW_FRAMES],
    count: usize,
}

impl CowTracker {
    pub const fn new() -> Self {
        CowTracker {
            frames: [CowFrameEntry::empty(); MAX_COW_FRAMES],
            count: 0,
        }
    }

    /// Register a new CoW frame with a starting refcount of 1.
    /// Returns the slot index on success, Err if table is full.
    pub fn register(&mut self, frame_id: u64, owner_space_id: u32, owner_vaddr: usize) -> Result<usize, ()> {
        if self.count >= MAX_COW_FRAMES {
            return Err(());
        }
        let idx = self.count;
        self.frames[idx] = CowFrameEntry {
            frame_id,
            owner_space_id,
            owner_vaddr,
            refcount: 1,
            is_cow: true,
        };
        self.count += 1;
        Ok(idx)
    }

    /// Increment the refcount of a CoW frame — called when another
    /// address space borrows a page that is already in CoW state.
    pub fn increment_ref(&mut self, frame_id: u64) -> bool {
        if let Some(entry) = self.frames.iter_mut().find(|e| e.is_cow && e.frame_id == frame_id) {
            entry.refcount = entry.refcount.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Decrement the refcount of a CoW frame. If refcount reaches 0,
    /// the frame is freed (is_cow set to false).
    /// Returns true if the frame was freed (refcount hit 0).
    pub fn decrement_ref(&mut self, frame_id: u64) -> bool {
        if let Some(entry) = self.frames.iter_mut().find(|e| e.is_cow && e.frame_id == frame_id) {
            if entry.refcount > 0 {
                entry.refcount -= 1;
            }
            if entry.refcount == 0 {
                entry.is_cow = false;
                return true;
            }
        }
        false
    }

    /// Look up a CoW frame by (space_id, vaddr).
    pub fn lookup(&self, space_id: u32, vaddr: usize) -> Option<&CowFrameEntry> {
        // Round down to page boundary
        let page_base = vaddr & !(FRAME_SIZE - 1);
        // Check owner first
        for entry in self.frames.iter() {
            if entry.is_cow && entry.owner_space_id == space_id && entry.owner_vaddr == page_base {
                return Some(entry);
            }
        }
        None
    }

    /// Look up a CoW frame by frame_id.
    pub fn lookup_by_id(&self, frame_id: u64) -> Option<&CowFrameEntry> {
        self.frames.iter().find(|e| e.is_cow && e.frame_id == frame_id)
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

// ─────────────────────────────────────────────────────────────
// Async Fault Queue (Lock-Free MPSC Ring Buffer)
// ─────────────────────────────────────────────────────────────

/// Lock-free multi-producer, single-consumer ring buffer for page
/// fault descriptors. Any core can enqueue a fault; only the pager
/// core drains.
///
/// Same protocol as the cross-core ring in `ring.rs`, simplified
/// for fixed-size descriptors.
#[repr(C, align(64))]
pub struct AsyncFaultQueue {
    /// Raw storage for descriptors.
    raw: [u8; MAX_PENDING_FAULTS * core::mem::size_of::<PageFaultDescriptor>()],
    /// Producer index (next slot to write). CAS by any core.
    head: AtomicUsize,
    /// Consumer index (next slot to read). Written by pager only.
    tail: AtomicUsize,
}

impl AsyncFaultQueue {
    pub const fn new() -> Self {
        AsyncFaultQueue {
            raw: [0u8; MAX_PENDING_FAULTS * core::mem::size_of::<PageFaultDescriptor>()],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    /// Get a raw pointer to the slot at the given index.
    #[inline]
    fn slot_ptr(&self, idx: usize) -> *mut PageFaultDescriptor {
        let slot_idx = idx & (MAX_PENDING_FAULTS - 1);
        unsafe { (self.raw.as_ptr() as *mut PageFaultDescriptor).add(slot_idx) }
    }

    /// Enqueue a page fault descriptor. Called by the non-blocking
    /// fault handler from any core. Uses CAS with AcqRel on head.
    pub fn enqueue(&self, desc: &PageFaultDescriptor) -> Result<(), PageFaultDescriptor> {
        loop {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);

            if h.wrapping_sub(t) >= MAX_PENDING_FAULTS {
                // Telemetry: track fault queue overruns
                // We increment the overrun counter for all cores since
                // we don't know the caller's core_id here. The increment
                // happens on whichever core executes this path.
                KERNEL_TELEMETRY.core(0).fault_queue_overruns.fetch_add(1, Ordering::Relaxed);
                return Err(*desc);
            }

            match self.head.compare_exchange_weak(
                h,
                h.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let slot_idx = h & (MAX_PENDING_FAULTS - 1);
                    unsafe {
                        let ptr = self.slot_ptr(slot_idx);
                        ptr.write_volatile(*desc);
                    }
                    return Ok(());
                }
                Err(_) => continue,
            }
        }
    }

    /// Dequeue the next pending fault. Pager only (single consumer).
    pub fn dequeue(&self) -> Option<PageFaultDescriptor> {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);

        if t == h {
            return None;
        }

        let slot_idx = t & (MAX_PENDING_FAULTS - 1);
        let desc = unsafe { self.slot_ptr(slot_idx).read_volatile() };
        self.tail.store(t.wrapping_add(1), Ordering::Relaxed);
        Some(desc)
    }

    /// Peek at the next descriptor without removing it.
    pub fn peek(&self) -> Option<PageFaultDescriptor> {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);
        if t == h {
            return None;
        }
        let slot_idx = t & (MAX_PENDING_FAULTS - 1);
        unsafe { Some(self.slot_ptr(slot_idx).read_volatile()) }
    }

    /// Number of pending faults.
    #[inline]
    pub fn len(&self) -> usize {
        let h = self.head.load(Ordering::Acquire);
        let t = self.tail.load(Ordering::Relaxed);
        h.wrapping_sub(t)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() >= MAX_PENDING_FAULTS
    }

    /// Drain all pending faults, calling `f` for each.
    pub fn drain_all<F>(&self, mut f: F) -> usize
    where
        F: FnMut(PageFaultDescriptor),
    {
        let mut count = 0;
        while let Some(desc) = self.dequeue() {
            f(desc);
            count += 1;
        }
        count
    }
}

unsafe impl Send for AsyncFaultQueue {}
unsafe impl Sync for AsyncFaultQueue {}

// ─────────────────────────────────────────────────────────────
// Pager Service — Asynchronous Page Fault Processor
// ─────────────────────────────────────────────────────────────

/// The async pager service that processes pending page faults and
/// handles CoW breakage.
///
/// This is designed to be called during scheduler idle cycles:
///   scheduler.schedule_cycle() returns None → call pager.drain_faults()
///   → process as many faults as possible → return to scheduler loop
///
/// The pager is allocation-free: all storage is fixed-size arrays
/// and the fault queue is a lock-free ring buffer.
pub struct PagerService<'a> {
    /// The async fault queue to drain.
    pub fault_queue: &'a AsyncFaultQueue,
    /// CoW frame tracker.
    pub cow_tracker: &'a mut CowTracker,
}

impl<'a> PagerService<'a> {
    pub fn new(
        fault_queue: &'a AsyncFaultQueue,
        cow_tracker: &'a mut CowTracker,
    ) -> Self {
        PagerService {
            fault_queue,
            cow_tracker,
        }
    }

    /// Drain pending page faults and resolve them.
    ///
    /// For each fault descriptor:
    ///   1. If CoW write fault: call `break_cow()` to allocate a new
    ///      frame, copy data, remap writable.
    ///   2. If regular fault (or non-write CoW): call `resolve_fault()`
    ///      to allocate a zeroed frame and map it.
    ///   3. Mark the faulting task as Ready via the `resume_task` closure
    ///      (which pushes it back onto the scheduler queue).
    ///
    /// Returns the number of faults successfully resolved.
    pub fn drain_faults<FResume>(
        &mut self,
        bridge: &mut impl PageTableBridge,
        ipi: &mut impl crate::smp::InterProcessorInterrupt,
        mut resume_task: FResume,
    ) -> usize
    where
        FResume: FnMut(u64),
    {
        let mut resolved = 0;
        self.fault_queue.drain_all(|desc| {
            let success = if desc.is_cow() && desc.is_write_fault() {
                // CoW write fault — break CoW
                self.handle_cow_fault(&desc, bridge, ipi)
            } else {
                // Regular fault — allocate and map a new frame
                self.handle_regular_fault(&desc, bridge)
            };

            if success {
                resume_task(desc.thread_id);
                resolved += 1;
            }
            // On failure, the descriptor is dropped (re-enqueued by the
            // fault handler on the next #PF retry from the CPU)
        });
        resolved
    }

    /// Handle a regular (non-CoW) page fault: allocate a zeroed frame
    /// and map it into the faulting address space.
    fn handle_regular_fault(
        &mut self,
        desc: &PageFaultDescriptor,
        bridge: &mut impl PageTableBridge,
    ) -> bool {
        let page_base = desc.vaddr & !(FRAME_SIZE - 1);
        let hw_flags = desc.access().to_hw_flags();

        // In a real kernel, this would allocate a physical frame and
        // zero it. Here we ask the bridge to map a zeroed or anonymous
        // frame into the faulting address space.
        let result = bridge.map_region(
            desc.space_id,  // source: same as target for new anonymous mapping
            page_base,
            FRAME_SIZE,
            desc.space_id,  // target
            hw_flags,
        );

        result.is_ok()
    }

    /// Handle a CoW write fault: allocate a new frame, copy data from
    /// the shared CoW frame, map it writable, and update CoW tracking.
    fn handle_cow_fault(
        &mut self,
        desc: &PageFaultDescriptor,
        bridge: &mut impl PageTableBridge,
        ipi: &mut impl crate::smp::InterProcessorInterrupt,
    ) -> bool {
        // Look up the CoW frame entry
        let frame_id = desc.cow_frame_ptr as u64;
        let entry = match self.cow_tracker.lookup_by_id(frame_id) {
            Some(e) => *e,
            None => return false, // CoW entry no longer exists
        };

        let page_base = desc.vaddr & !(FRAME_SIZE - 1);

        // Phase 1: Unmap the shared CoW mapping from the faulting space.
        // This removes the read-only mapping pointing to the shared frame.
        let _ = bridge.unmap_region(desc.space_id, page_base, FRAME_SIZE);

        // Phase 2: The bridge allocates a new anonymous frame.
        // In a real kernel, this allocates a new physical frame and
        // copies the data from the shared frame.
        let hw_flags = HardwareFlags::PRESENT | HardwareFlags::WRITABLE;
        let result = bridge.map_region(
            entry.owner_space_id, // source: resolve from owner's frame
            entry.owner_vaddr,    // source vaddr (the original shared data)
            FRAME_SIZE,
            desc.space_id,        // target: faulting space
            hw_flags,             // writable mapping (CoW broken)
        );

        if result.is_err() {
            return false;
        }

        // Phase 3: Update CoW tracking — decrement the refcount.
        self.cow_tracker.decrement_ref(frame_id);

        // Telemetry: track CoW splits
        KERNEL_TELEMETRY.core(0).cow_splits.fetch_add(1, Ordering::Relaxed);

        // Phase 4: TLB shootdown — target only the faulting address space's cores.
        // In a mock/test environment, we broadcast to a single core (core 0).
        // In a production kernel, this would query the active_cores_mask for
        // the address space to avoid unnecessary IPIs to idle cores.
        ipi.broadcast_tlb_shootdown(1, desc.space_id, page_base, FRAME_SIZE);
        ipi.wait_for_acks();

        true
    }
}

// ─────────────────────────────────────────────────────────────
// Non-Blocking Fault Handler
// ─────────────────────────────────────────────────────────────

/// The non-blocking page fault handler that integrates with the
/// scheduler. Called when a hardware #PF occurs.
///
/// Returns immediately after enqueuing the fault descriptor —
/// the pager processes the fault asynchronously.
pub struct FaultHandler<'a> {
    pub fault_queue: &'a AsyncFaultQueue,
    pub cow_tracker: &'a CowTracker,
}

impl<'a> FaultHandler<'a> {
    pub fn new(
        fault_queue: &'a AsyncFaultQueue,
        cow_tracker: &'a CowTracker,
    ) -> Self {
        FaultHandler {
            fault_queue,
            cow_tracker,
        }
    }

    /// Handle a page fault non-blockingly.
    ///
    /// Steps:
    ///   1. Construct a PageFaultDescriptor
    ///   2. If the faulting address is a CoW page, set cow_frame_ptr
    ///   3. Mark the faulting task as Faulted
    ///   4. Enqueue the descriptor into the async fault queue
    ///   5. Return — the caller (scheduler) should call schedule_cycle()
    ///
    /// Returns Ok(()) on successful enqueue, or the descriptor back
    /// if the queue was full.
    /// Handle a page fault with telemetry tracking.
    ///
    /// `core_id` is the ID of the core servicing this fault,
    /// used to increment the per-core page fault counter.
    pub fn handle_fault(
        &self,
        vaddr: usize,
        ip: usize,
        thread_id: u64,
        space_id: u32,
        access: AccessType,
        task: &TaskControlBlock,
        core_id: u32,
    ) -> Result<(), PageFaultDescriptor> {
        // Check if this is a CoW page
        let cow_frame_ptr = if access.is_write() {
            if let Some(entry) = self.cow_tracker.lookup(space_id, vaddr) {
                entry.frame_id as usize
            } else {
                0
            }
        } else {
            0
        };

        let desc = PageFaultDescriptor::build(
            vaddr,
            ip,
            thread_id,
            space_id,
            access,
            cow_frame_ptr,
        );

        // Telemetry: track total page faults
        KERNEL_TELEMETRY.core(core_id).total_page_faults.fetch_add(1, Ordering::Relaxed);

        // Mark the task as Faulted (the scheduler will skip it)
        task.set_state(TaskState::Faulted);

        // Enqueue into the async fault queue
        self.fault_queue.enqueue(&desc)
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_table::test_bridges::{NullBridge, TrackingBridge};
    use crate::smp::NullIPI;
    use crate::task::TaskControlBlock;

    // ── Descriptor Tests ───────────────────────────────

    #[test]
    fn test_descriptor_size() {
        // Must be ≤ 64 bytes for efficient cache-line packing
        assert!(core::mem::size_of::<PageFaultDescriptor>() <= 64);
    }

    #[test]
    fn test_descriptor_build() {
        let desc = PageFaultDescriptor::build(
            0xdead_beef,
            0x4000_0100,
            42,
            7,
            AccessType::Write,
            99,
        );
        assert_eq!(desc.vaddr, 0xdead_beef);
        assert_eq!(desc.ip, 0x4000_0100);
        assert_eq!(desc.thread_id, 42);
        assert_eq!(desc.space_id, 7);
        assert_eq!(desc.access(), AccessType::Write);
        assert!(desc.is_cow());
        assert!(desc.is_write_fault());
    }

    #[test]
    fn test_descriptor_read_fault_no_cow() {
        let desc = PageFaultDescriptor::build(
            0x1000, 0x4000_0000, 1, 1, AccessType::Read, 0,
        );
        assert_eq!(desc.access(), AccessType::Read);
        assert!(!desc.is_cow());
        assert!(!desc.is_write_fault());
    }

    // ── AsyncFaultQueue Tests ──────────────────────────

    #[test]
    fn test_fault_queue_empty_on_creation() {
        let q = AsyncFaultQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert!(q.dequeue().is_none());
    }

    #[test]
    fn test_fault_queue_enqueue_dequeue() {
        let q = AsyncFaultQueue::new();
        let desc = PageFaultDescriptor::build(
            0x1000, 0x4000_0000, 1, 1, AccessType::Write, 0,
        );

        assert!(q.enqueue(&desc).is_ok());
        assert_eq!(q.len(), 1);

        let popped = q.dequeue().unwrap();
        assert_eq!(popped.vaddr, 0x1000);
        assert_eq!(popped.thread_id, 1);
        assert!(q.is_empty());
    }

    #[test]
    fn test_fault_queue_fifo_order() {
        let q = AsyncFaultQueue::new();

        for i in 0..10 {
            let desc = PageFaultDescriptor::build(
                0x1000 * i, 0x4000_0000, i as u64, 1, AccessType::Read, 0,
            );
            assert!(q.enqueue(&desc).is_ok());
        }

        assert_eq!(q.len(), 10);

        for i in 0..10 {
            let desc = q.dequeue().unwrap();
            assert_eq!(desc.vaddr, 0x1000 * i);
            assert_eq!(desc.thread_id, i as u64);
        }

        assert!(q.is_empty());
    }

    #[test]
    fn test_fault_queue_full_returns_err() {
        let q = AsyncFaultQueue::new();
        let desc = PageFaultDescriptor::zeroed();

        for i in 0..MAX_PENDING_FAULTS {
            let d = PageFaultDescriptor::build(
                0x1000 * i, 0, i as u64, 1, AccessType::Read, 0,
            );
            assert!(q.enqueue(&d).is_ok());
        }

        assert!(q.is_full());
        let result = q.enqueue(&desc);
        assert!(result.is_err());

        // Dequeue one, then enqueue should succeed
        let _ = q.dequeue().unwrap();
        assert!(q.enqueue(&desc).is_ok());
    }

    #[test]
    fn test_fault_queue_drain_all() {
        let q = AsyncFaultQueue::new();

        for i in 0..5 {
            let desc = PageFaultDescriptor::build(
                0x1000, 0x4000_0000, i as u64, 1, AccessType::Read, 0,
            );
            assert!(q.enqueue(&desc).is_ok());
        }

        let mut ids = Vec::new();
        let count = q.drain_all(|desc| {
            ids.push(desc.thread_id);
        });

        assert_eq!(count, 5);
        assert_eq!(ids, vec![0, 1, 2, 3, 4]);
        assert!(q.is_empty());
    }

    // ── CowTracker Tests ───────────────────────────────

    #[test]
    fn test_cow_tracker_empty_on_creation() {
        let tracker = CowTracker::new();
        assert!(tracker.is_empty());
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn test_cow_tracker_register_and_lookup() {
        let mut tracker = CowTracker::new();
        let idx = tracker.register(100, 1, 0x1000).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(tracker.len(), 1);

        let entry = tracker.lookup_by_id(100).unwrap();
        assert_eq!(entry.frame_id, 100);
        assert_eq!(entry.owner_space_id, 1);
        assert_eq!(entry.owner_vaddr, 0x1000);
        assert_eq!(entry.refcount, 1);
        assert!(entry.is_cow);
    }

    #[test]
    fn test_cow_tracker_increment_and_decrement() {
        let mut tracker = CowTracker::new();
        tracker.register(100, 1, 0x1000).unwrap();

        assert!(tracker.increment_ref(100));
        assert_eq!(tracker.lookup_by_id(100).unwrap().refcount, 2);

        assert!(!tracker.decrement_ref(100));
        assert_eq!(tracker.lookup_by_id(100).unwrap().refcount, 1);

        assert!(tracker.decrement_ref(100)); // refcount hit 0 → freed
        assert!(!tracker.lookup_by_id(100).unwrap().is_cow);
    }

    #[test]
    fn test_cow_tracker_lookup_by_vaddr() {
        let mut tracker = CowTracker::new();
        tracker.register(100, 1, 0x1000).unwrap();

        // Lookup by same space and vaddr (page-aligned)
        let entry = tracker.lookup(1, 0x1F00).unwrap();
        assert_eq!(entry.frame_id, 100);

        // Lookup different space
        assert!(tracker.lookup(2, 0x1000).is_none());
    }

    #[test]
    fn test_cow_tracker_full_returns_err() {
        let mut tracker = CowTracker::new();
        for i in 0..MAX_COW_FRAMES {
            assert!(tracker.register(i as u64, 1, 0x1000 * i).is_ok());
        }
        assert!(tracker.register(999, 1, 0x10000).is_err());
    }

    // ── Non-Blocking Fault Handler Tests ───────────────

    #[test]
    fn test_fault_handler_marks_task_faulted() {
        let q = AsyncFaultQueue::new();
        let tracker = CowTracker::new();
        let handler = FaultHandler::new(&q, &tracker);

        let task = TaskControlBlock::new(1, 1);

        let result = handler.handle_fault(
            0x1000, 0x4000_0000, 1, 1, AccessType::Read, &task, 0,
        );
        assert!(result.is_ok());

        // Task should be marked as Faulted
        assert_eq!(task.get_state(), TaskState::Faulted);

        // Queue should have one entry
        assert_eq!(q.len(), 1);
        let desc = q.peek().unwrap();
        assert_eq!(desc.vaddr, 0x1000);
        assert_eq!(desc.thread_id, 1);
        assert_eq!(desc.space_id, 1);
        assert_eq!(desc.access(), AccessType::Read);
    }

    #[test]
    fn test_fault_handler_cow_write_fault_detection() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        tracker.register(42, 1, 0x1000).unwrap();
        let handler = FaultHandler::new(&q, &tracker);

        // Write fault to a CoW page
        let task = TaskControlBlock::new(1, 1);
        let result = handler.handle_fault(
            0x1F00, 0x4000_0100, 1, 1, AccessType::Write, &task, 0,
        );
        assert!(result.is_ok());

        let desc = q.peek().unwrap();
        assert!(desc.is_cow());
        assert!(desc.is_write_fault());
        assert_eq!(desc.cow_frame_ptr, 42); // frame_id
    }

    #[test]
    fn test_fault_handler_read_fault_no_cow() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        tracker.register(42, 1, 0x1000).unwrap();
        let handler = FaultHandler::new(&q, &tracker);

        // Read fault to a CoW page — should NOT set cow_frame_ptr
        // (CoW is only broken on write faults)
        let task = TaskControlBlock::new(1, 1);
        let result = handler.handle_fault(
            0x1F00, 0x4000_0100, 1, 1, AccessType::Read, &task, 0,
        );
        assert!(result.is_ok());

        let desc = q.peek().unwrap();
        assert!(!desc.is_cow()); // read faults don't trigger CoW
    }

    #[test]
    fn test_fault_handler_queue_full_returns_err() {
        let q = AsyncFaultQueue::new();
        let tracker = CowTracker::new();
        let handler = FaultHandler::new(&q, &tracker);

        // Fill the queue
        for i in 0..MAX_PENDING_FAULTS {
            let task = TaskControlBlock::new(i as u64, 1);
            let r = handler.handle_fault(
                0x1000 * i, 0x4000_0000, i as u64, 1, AccessType::Read, &task, 0,
            );
            assert!(r.is_ok());
        }

        // One more should fail — queue full
        let task = TaskControlBlock::new(99, 1);
        let result = handler.handle_fault(
            0x10000, 0x4000_0000, 99, 1, AccessType::Read, &task, 0,
        );
        assert!(result.is_err()); // descriptor returned back
    }

    // ── Pager Service Tests ────────────────────────────

    #[test]
    fn test_pager_empty_drain_is_noop() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        let mut pager = PagerService::new(&q, &mut tracker);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let mut resumed = Vec::new();
        let count = pager.drain_faults(
            &mut bridge,
            &mut ipi,
            |tid| { resumed.push(tid); },
        );
        assert_eq!(count, 0);
        assert!(resumed.is_empty());
    }

    #[test]
    fn test_pager_resolves_regular_fault() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        let handler = FaultHandler::new(&q, &tracker);

        // Enqueue a fault
        let task = TaskControlBlock::new(1, 42);
        handler.handle_fault(0x1000, 0x4000_0000, 1, 42, AccessType::Read, &task, 0).unwrap();

        let mut pager = PagerService::new(&q, &mut tracker);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let mut resumed = Vec::new();
        let count = pager.drain_faults(
            &mut bridge,
            &mut ipi,
            |tid| { resumed.push(tid); },
        );
        assert_eq!(count, 1);
        assert_eq!(resumed, vec![1]);
        assert!(q.is_empty());
    }

    #[test]
    fn test_pager_resolves_cow_write_fault() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        tracker.register(42, 1, 0x1000).unwrap();

        let handler = FaultHandler::new(&q, &tracker);

        // Simulate a CoW write fault
        let task = TaskControlBlock::new(1, 1);
        handler.handle_fault(0x1F00, 0x4000_0100, 1, 1, AccessType::Write, &task, 0).unwrap();

        assert_eq!(q.len(), 1);
        let desc = q.peek().unwrap();
        assert!(desc.is_cow());
        assert!(desc.is_write_fault());

        let mut pager = PagerService::new(&q, &mut tracker);
        let mut bridge = TrackingBridge::new();
        let mut ipi = NullIPI;

        let mut resumed = Vec::new();
        let count = pager.drain_faults(
            &mut bridge,
            &mut ipi,
            |tid| { resumed.push(tid); },
        );
        assert_eq!(count, 1);
        assert_eq!(resumed, vec![1]);

        // After CoW break, the frame should be freed (refcount 0)
        assert!(!tracker.lookup_by_id(42).unwrap().is_cow);

        // Bridge should have seen unmap + map operations
        assert_eq!(bridge.unmaps.borrow().len(), 1);
        assert_eq!(bridge.maps.borrow().len(), 1);
    }

    #[test]
    fn test_pager_batch_processes_multiple_faults() {
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        let handler = FaultHandler::new(&q, &tracker);

        // Enqueue faults from multiple threads
        for i in 0..5 {
            let task = TaskControlBlock::new(i as u64, 1);
            handler.handle_fault(
                0x1000 * i, 0x4000_0000, i as u64, 1,
                if i % 2 == 0 { AccessType::Read } else { AccessType::Write },
                &task, 0,
            ).unwrap();
        }

        assert_eq!(q.len(), 5);

        let mut pager = PagerService::new(&q, &mut tracker);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let mut resumed = Vec::new();
        let count = pager.drain_faults(
            &mut bridge,
            &mut ipi,
            |tid| { resumed.push(tid); },
        );
        assert_eq!(count, 5);
        assert_eq!(resumed, vec![0, 1, 2, 3, 4]);
        assert!(q.is_empty());
    }

    // ── Scheduler Integration Test ─────────────────────

    #[test]
    fn test_fault_queue_handles_wraparound() {
        let q = AsyncFaultQueue::new();

        for round in 0..3 {
            for i in 0..10 {
                let desc = PageFaultDescriptor::build(
                    0x1000 * i, 0x4000_0000, (round * 100 + i) as u64, 1,
                    AccessType::Read, 0,
                );
                assert!(q.enqueue(&desc).is_ok());
            }

            for i in 0..10 {
                let desc = q.dequeue().unwrap();
                assert_eq!(desc.thread_id, (round * 100 + i) as u64);
            }
            assert!(q.is_empty());
        }
    }

    #[test]
    fn test_cow_tracker_multiple_refs() {
        let mut tracker = CowTracker::new();
        tracker.register(100, 1, 0x1000).unwrap();

        // Simulate multiple borrows incrementing the refcount
        for _ in 0..5 {
            assert!(tracker.increment_ref(100));
        }
        assert_eq!(tracker.lookup_by_id(100).unwrap().refcount, 6);

        // Decrement 5 times — should still be CoW
        for _ in 0..5 {
            tracker.decrement_ref(100);
        }
        assert!(tracker.lookup_by_id(100).unwrap().is_cow);

        // Last decrement frees
        assert!(tracker.decrement_ref(100)); // refcount became 0
        assert!(!tracker.lookup_by_id(100).unwrap().is_cow);
    }

    #[test]
    fn test_pager_with_no_cow_fault() {
        // Non-CoW write fault should be handled as a regular fault
        let q = AsyncFaultQueue::new();
        let mut tracker = CowTracker::new();
        let handler = FaultHandler::new(&q, &tracker);

        let task = TaskControlBlock::new(1, 1);
        handler.handle_fault(0x1000, 0x4000_0000, 1, 1, AccessType::Write, &task, 0).unwrap();

        let desc = q.peek().unwrap();
        assert!(desc.is_write_fault());
        assert!(!desc.is_cow()); // not a CoW fault — no entry registered

        let mut pager = PagerService::new(&q, &mut tracker);
        let mut bridge = TrackingBridge::new();
        let mut ipi = NullIPI;

        let mut resumed = Vec::new();
        let count = pager.drain_faults(
            &mut bridge,
            &mut ipi,
            |tid| { resumed.push(tid); },
        );
        assert_eq!(count, 1);

        // Should have only map (no unmap since no CoW break)
        assert_eq!(bridge.maps.borrow().len(), 1);
        assert_eq!(bridge.unmaps.borrow().len(), 0);
    }
}
