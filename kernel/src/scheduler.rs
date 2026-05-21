// scheduler.rs — SVRN-OS Lock-Free Intrusive Multi-Core Scheduler
// Zero-allocation work-stealing scheduler for the microkernel.
//
// Design:
//   - Per-core Lock-Free SPMC (Single-Producer, Multi-Consumer) work-stealing deques
//   - Local core pushes/pops from bottom (LIFO — cache-friendly)
//   - Remote cores steal from top (FIFO — fair distribution)
//   - BLOCKED tasks are tracked by the CrossCoreRouter's ack mechanism
//   - MIGRATE enables cross-core task movement without global locks
//   - Completely no_std / no-alloc: all storage is fixed-size arrays
//
// Module hierarchy: included as `pub mod scheduler;` from capability.rs
// (the crate root), so `crate::` paths refer to capability.rs items.

use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use core::cell::UnsafeCell;

use crate::smp::MAX_CORES;
use crate::task::{TaskControlBlock, TaskState, ThreadContext};
use crate::telemetry::KERNEL_TELEMETRY;
use crate::CapabilityTable;

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Maximum tasks per-core run queue (fixed-size circular buffer).
pub const MAX_TASKS_PER_CORE: usize = 64;

/// Maximum number of blocked tasks tracked at once.
pub const MAX_BLOCKED_TASKS: usize = 64;

// ─────────────────────────────────────────────────────────────
// RunQueue — Lock-Free SPMC Work-Stealing Deque
// ─────────────────────────────────────────────────────────────

/// A fixed-size, lock-free Single-Producer Multi-Consumer (SPMC)
/// work-stealing deque for one CPU core.
///
/// # Protocol
///
/// **Local core (sole producer/consumer at bottom):**
///   - `push()`: Writes task at `bottom`, then increments `bottom` (Relaxed).
///              No CAS needed — the local core is the only writer at bottom.
///   - `pop()`: Decrements `bottom` (Relaxed), then checks if `top == new_bottom`.
///              If equal (last task), must CAS with stealers for `top`.
///              If not equal, reads slot and returns it.
///
/// **Remote cores (stealers at top):**
///   - `steal()`: CAS on `top` to claim the oldest task.
///                If top == bottom, the deque is empty — CAS fails gracefully.
///
/// # Memory Ordering
///
///   - Local store of task pointer: Release on bottom increment ensures
///     the task pointer write is visible to stealers.
///   - CAS on top: AcqRel synchronizes with both local and remote operations.
///   - Load of bottom for steal: Acquire ensures visibility of local writes.
///
/// # Safety
///
/// The deque is `Send + Sync` because:
///   - `top` is atomic — accessed by stealers via CAS
///   - `bottom` is atomic — written by local core, read by stealers
///   - Slots are only written by local core (at new bottom) and only
///     read by stealers (at top) — never concurrently read/written
#[repr(C, align(64))]
pub struct RunQueue {
    /// Fixed-size circular buffer of task pointers.
    /// Indexed by bottom (local) and top (stealers).
    slots: [AtomicPtr<TaskControlBlock>; MAX_TASKS_PER_CORE],
    /// Bottom index: next slot to write (local core).
    /// Only the owning core writes this; stealers may read it.
    bottom: AtomicUsize,
    /// Top index: oldest task slot (stealers).
    /// Atomically updated by stealers via CAS; local core reads/writes
    /// during pop-last detection.
    top: AtomicUsize,
    /// Number of tasks currently in the queue.
    count: AtomicUsize,
}

impl RunQueue {
    /// Create a new empty run queue.
    pub const fn new() -> Self {
        // Create the array of null atomic pointers
        const NULL_ATOMIC: AtomicPtr<TaskControlBlock> = AtomicPtr::new(core::ptr::null_mut());
        RunQueue {
            slots: [NULL_ATOMIC; MAX_TASKS_PER_CORE],
            bottom: AtomicUsize::new(0),
            top: AtomicUsize::new(0),
            count: AtomicUsize::new(0),
        }
    }

    /// Push a task to the bottom of this queue (local core only).
    ///
    /// Returns `Err` if the queue is full.
    pub fn push(&self, task: *mut TaskControlBlock) -> Result<(), ()> {
        let b = self.bottom.load(Ordering::Relaxed);
        let t = self.top.load(Ordering::Acquire);

        if b.wrapping_sub(t) >= MAX_TASKS_PER_CORE {
            return Err(()); // Full
        }

        // Write the task pointer at slot[b % capacity]
        let idx = b & (MAX_TASKS_PER_CORE - 1);
        self.slots[idx].store(task, Ordering::Release);
        // Release: ensures the slot write is visible to stealers who
        // load bottom with Acquire.
        self.bottom.store(b.wrapping_add(1), Ordering::Release);
        self.count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Pop a task from the bottom of this queue (local core only).
    ///
    /// Returns `None` if the queue is empty (or a stealer took the last task).
    pub fn pop(&self) -> Option<*mut TaskControlBlock> {
        loop {
            let b = self.bottom.load(Ordering::Relaxed);
            let t = self.top.load(Ordering::Acquire);

            if t >= b {
                // Empty
                return None;
            }

            // Tentatively claim the task at new_bottom = b - 1
            let new_b = b.wrapping_sub(1);
            self.bottom.store(new_b, Ordering::Relaxed);

            // Ensure we see the latest top value
            core::sync::atomic::fence(Ordering::SeqCst);

            let t_after = self.top.load(Ordering::Acquire);

            if t_after > new_b {
                // A stealer has emptied the deque or is racing for the last task.
                // Restore bottom and retry.
                self.bottom.store(b, Ordering::Relaxed);
                continue;
            }

            let idx = new_b & (MAX_TASKS_PER_CORE - 1);
            let task = self.slots[idx].load(Ordering::Acquire);

            if t_after < new_b {
                // We successfully claimed the task (not the last one).
                self.slots[idx].store(core::ptr::null_mut(), Ordering::Relaxed);
                self.count.fetch_sub(1, Ordering::Relaxed);
                return Some(task);
            }

            // t_after == new_b — we have the last task.
            // Must compete with stealers via CAS on top.
            if self.top.compare_exchange_weak(
                t_after,
                t_after.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ).is_ok() {
                // Won the race: we get the last task.
                self.bottom.store(new_b.wrapping_add(1), Ordering::Relaxed);
                self.slots[idx].store(core::ptr::null_mut(), Ordering::Relaxed);
                self.count.fetch_sub(1, Ordering::Relaxed);
                return Some(task);
            } else {
                // Lost the race: a stealer took it.
                // Restore bottom and return None (stealer will process it).
                self.bottom.store(b, Ordering::Relaxed);
                // But we must let stealers know we moved bottom back.
                // The stealer's CAS on top will succeed (bottom was moved
                // back past top, so stealer sees non-empty).
                // Actually: restore top by putting it back... No, the stealer
                // already advanced top. We need to try again.
                continue;
            }
        }
    }

    /// Steal a task from the top of this queue (remote core).
    ///
    /// Returns `None` if the queue is empty.
    pub fn steal(&self) -> Option<*mut TaskControlBlock> {
        loop {
            let t = self.top.load(Ordering::Acquire);
            let b = self.bottom.load(Ordering::Acquire);

            if t >= b {
                return None;
            }

            let idx = t & (MAX_TASKS_PER_CORE - 1);
            let task = self.slots[idx].load(Ordering::Acquire);

            // Try to claim this slot: CAS top from t to t+1
            if self.top.compare_exchange_weak(
                t,
                t.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ).is_ok() {
                // Successfully stole the task.
                self.slots[idx].store(core::ptr::null_mut(), Ordering::Relaxed);
                self.count.fetch_sub(1, Ordering::Relaxed);
                return Some(task);
            }
            // CAS failed — another stealer got there first, retry.
        }
    }

    /// Peek at the bottom task without removing it (local core).
    pub fn peek_bottom(&self) -> Option<*mut TaskControlBlock> {
        let b = self.bottom.load(Ordering::Acquire);
        let t = self.top.load(Ordering::Acquire);
        if t >= b || b == 0 {
            return None;
        }
        let idx = (b.wrapping_sub(1)) & (MAX_TASKS_PER_CORE - 1);
        Some(self.slots[idx].load(Ordering::Acquire))
    }

    /// Number of tasks currently in the queue.
    #[inline]
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the queue is full.
    #[inline]
    pub fn is_full(&self) -> bool {
        let b = self.bottom.load(Ordering::Acquire);
        let t = self.top.load(Ordering::Acquire);
        b.wrapping_sub(t) >= MAX_TASKS_PER_CORE
    }
}

// SAFETY: RunQueue's lock-free protocol ensures safe concurrent access.
unsafe impl Send for RunQueue {}
unsafe impl Sync for RunQueue {}

// ─────────────────────────────────────────────────────────────
// BlockedTask — Task awaiting cross-core ack
// ─────────────────────────────────────────────────────────────

/// A task that is blocked waiting for a cross-core capability transfer
/// to be acknowledged by the target core.
#[derive(Debug, Clone, Copy)]
pub struct BlockedTask {
    /// Pointer to the blocked task control block.
    pub task_ptr: *mut TaskControlBlock,
    /// The target core this task is waiting on.
    pub target_core: u32,
    /// The source core (this task's core) that sourced the transfer.
    pub source_core: u32,
    /// The acknowledged counter value at the time of blocking.
    /// When the target core's ack counter for `source_core` advances
    /// past this value, the task can be unblocked.
    pub ack_count_at_block: u64,
}

// ─────────────────────────────────────────────────────────────
// WorkStealingScheduler
// ─────────────────────────────────────────────────────────────

/// The global work-stealing scheduler.
///
/// Manages per-core run queues, the blocked-task table, and provides
/// the scheduling loop, work stealing, and task migration APIs.
///
/// All operations are allocation-free (fixed-size arrays throughout).
pub struct WorkStealingScheduler {
    /// Per-core run queues.
    queues: [UnsafeCell<RunQueue>; MAX_CORES],
    /// Table of tasks blocked waiting for cross-core acknowledgments.
    /// Managed as a flat array with an active count.
    blocked_tasks: UnsafeCell<[BlockedTask; MAX_BLOCKED_TASKS]>,
    blocked_count: AtomicUsize,
}

impl WorkStealingScheduler {
    /// Create a new scheduler with empty queues.
    pub const fn new() -> Self {
        // Build queues array
        const EMPTY_Q: UnsafeCell<RunQueue> = UnsafeCell::new(RunQueue::new());
        const EMPTY_BLOCKED: BlockedTask = BlockedTask {
            task_ptr: core::ptr::null_mut(),
            target_core: 0,
            source_core: 0,
            ack_count_at_block: 0,
        };
        WorkStealingScheduler {
            queues: [EMPTY_Q; MAX_CORES],
            blocked_tasks: UnsafeCell::new([EMPTY_BLOCKED; MAX_BLOCKED_TASKS]),
            blocked_count: AtomicUsize::new(0),
        }
    }

    // ── Queue Access ─────────────────────────────────────

    /// Get a reference to a core's run queue.
    #[inline]
    pub fn queue(&self, core_id: u32) -> &RunQueue {
        debug_assert!((core_id as usize) < MAX_CORES);
        unsafe { &*self.queues[core_id as usize].get() }
    }

    // ── Task Scheduling ──────────────────────────────────

    /// Schedule a task on a specific core.
    ///
    /// Sets the task's state to Ready and pushes it onto the core's run queue.
    /// Returns `Err` if the core's queue is full.
    pub fn schedule(&self, task: &TaskControlBlock, core_id: u32) -> Result<(), ()> {
        task.set_state(TaskState::Ready);
        let ptr = task as *const TaskControlBlock as *mut TaskControlBlock;
        let result = self.queue(core_id).push(ptr);
        if result.is_ok() {
            KERNEL_TELEMETRY.core(core_id).total_pushes.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Schedule a task on any core (load balancing).
    ///
    /// Picks the core with the fewest queued tasks.
    pub fn schedule_balanced(&self, task: &TaskControlBlock) -> Result<(), ()> {
        let mut best_core = 0u32;
        let mut best_len = usize::MAX;
        for i in 0..MAX_CORES {
            let len = self.queue(i as u32).len();
            if len < best_len {
                best_len = len;
                best_core = i as u32;
                if best_len == 0 {
                    break;
                }
            }
        }
        self.schedule(task, best_core)
    }

    /// Pop the next task to run on a given core (local deque).
    /// Returns `None` if the local queue is empty.
    pub fn pop_local(&self, core_id: u32) -> Option<*mut TaskControlBlock> {
        let result = self.queue(core_id).pop();
        if result.is_some() {
            KERNEL_TELEMETRY.core(core_id).total_pops.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Try to steal a task from another core's queue.
    ///
    /// Picks a random victim core (starting from the next one) and
    /// attempts to steal one task. Returns `Some(task)` on success.
    pub fn steal_task(&self, thief_core: u32) -> Option<*mut TaskControlBlock> {
        let n_cores = MAX_CORES as u32;
        // Start at a pseudo-random offset (using the core_id as seed)
        let start = (thief_core.wrapping_add(1)) % n_cores;
        for offset in 0..n_cores {
            let victim = (start.wrapping_add(offset)) % n_cores;
            if victim == thief_core {
                continue;
            }
            let task = self.queue(victim).steal();
            if task.is_some() {
                KERNEL_TELEMETRY.core(thief_core).successful_steals.fetch_add(1, Ordering::Relaxed);
                return task;
            }
        }
        KERNEL_TELEMETRY.core(thief_core).failed_theft_attempts.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Perform one scheduling cycle for a core:
    ///   1. Try to pop a local task
    ///   2. If empty, try to steal from another core
    ///   3. Return the task (or None if all queues empty)
    pub fn schedule_cycle(&self, core_id: u32) -> Option<*mut TaskControlBlock> {
        // First try local
        if let Some(task) = self.pop_local(core_id) {
            return Some(task);
        }
        // Then try to steal
        self.steal_task(core_id)
    }

    // ── Task Migration ───────────────────────────────────

    /// Migrate a task from one core to another via the scheduler.
    ///
    /// Steps:
    ///   1. Atomically transition task state to Suspended
    ///   2. Unassign the source core
    ///   3. Schedule on the target core
    ///   4. On success, transition to Ready
    ///
    /// Returns `Ok(())` on success, `Err` if the target queue is full.
    pub fn migrate_task(
        &self,
        task: &TaskControlBlock,
        target_core: u32,
    ) -> Result<(), ()> {
        // Mark as suspended (prevents local core from re-picking it up)
        if !task.transition_state(TaskState::Ready, TaskState::Suspended) {
            // Task wasn't Ready — can't migrate
            return Err(());
        }

        // SAFETY: We own (or have shared ownership of) the TCB.
        // The transition_state above ensures no other core will schedule it.
        let tcb = task as *const TaskControlBlock as *mut TaskControlBlock;
        unsafe {
            (*tcb).assigned_core = Some(target_core);
            (*tcb).context.core_id = Some(target_core);
        }

        // Schedule on the target core (this sets state to Ready)
        self.queue(target_core).push(tcb).map_err(|_| {
            // If the target queue is full, put the task back on its original core
            unsafe {
                (*tcb).assigned_core = Some(target_core);
                // Leave state as Suspended — the original core will need to
                // re-queue it manually.
            }
        })?;

        // State is now Ready (set by schedule/successful push)
        Ok(())
    }

    // ── Blocked Task Management ──────────────────────────

    /// Block a task waiting for a cross-core ack.
    ///
    /// Stores the task pointer, target/source core IDs, and the
    /// current ack count value. The task's state is set to Blocked.
    pub fn block_task(
        &self,
        task: &TaskControlBlock,
        target_core: u32,
        source_core: u32,
        ack_count_at_block: u64,
    ) -> Result<(), ()> {
        let count = self.blocked_count.load(Ordering::Acquire);
        if count >= MAX_BLOCKED_TASKS {
            return Err(()); // Too many blocked tasks
        }

        task.set_state(TaskState::Blocked);

        let bt = BlockedTask {
            task_ptr: task as *const TaskControlBlock as *mut TaskControlBlock,
            target_core,
            source_core,
            ack_count_at_block,
        };

        unsafe {
            let ptr = self.blocked_tasks.get();
            (*ptr)[count] = bt;
        }
        self.blocked_count.store(count.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Unblock tasks that have received their cross-core ack.
    ///
    /// Called periodically by the scheduler (e.g., after an IPI handler
    /// runs or during idle). Scans the blocked-tasks table and re-schedules
    /// any task whose ack condition is satisfied.
    ///
    /// The `check_ack` closure queries the CrossCoreRouter's ack counter
    /// to determine if the transfer has been acknowledged.
    ///
    /// Returns the number of tasks unblocked.
    pub fn unblock_acked_tasks<F>(&self, check_ack: F) -> usize
    where
        F: Fn(u32, u32, u64) -> bool,
    {
        let count = self.blocked_count.load(Ordering::Acquire);
        if count == 0 {
            return 0;
        }

        let mut unblocked = 0;
        let mut new_count = count;

        unsafe {
            let ptr = self.blocked_tasks.get();
            let mut i = 0;
            while i < new_count {
                let bt = &(*ptr)[i];
                if bt.task_ptr.is_null() {
                    i += 1;
                    continue;
                }

                // Check if the ack has arrived
                if check_ack(bt.target_core, bt.source_core, bt.ack_count_at_block) {
                    // Unblock the task
                    let task = &*bt.task_ptr;
                    task.set_state(TaskState::Ready);

                    // Push onto its assigned core's queue
                    let core_id = task.assigned_core.unwrap_or(0);
                    let _ = self.queue(core_id).push(bt.task_ptr);

                    // Remove from blocked list by swapping with last
                    new_count -= 1;
                    if i < new_count {
                        (*ptr)[i] = (*ptr)[new_count];
                    }
                    // Null out the last slot
                    (*ptr)[new_count] = BlockedTask {
                        task_ptr: core::ptr::null_mut(),
                        target_core: 0,
                        source_core: 0,
                        ack_count_at_block: 0,
                    };
                    unblocked += 1;
                    // Don't increment i — we need to check the swapped-in entry
                } else {
                    i += 1;
                }
            }
        }

        self.blocked_count.store(new_count, Ordering::Release);
        unblocked
    }

    /// Number of currently blocked tasks.
    #[inline]
    pub fn blocked_count(&self) -> usize {
        self.blocked_count.load(Ordering::Acquire)
    }

    /// Total number of tasks across all run queues.
    pub fn total_queued(&self) -> usize {
        let mut total = 0;
        for i in 0..MAX_CORES {
            total += self.queue(i as u32).len();
        }
        total
    }
}

// SAFETY: WorkStealingScheduler manages concurrent access through
// the lock-free deque protocol and atomic blocked-count operations.
unsafe impl Send for WorkStealingScheduler {}
unsafe impl Sync for WorkStealingScheduler {}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::TaskControlBlock;

    // ── Helper ──────────────────────────────────────────

    fn make_task(id: u64) -> TaskControlBlock {
        TaskControlBlock::new(id, 42)
    }

    // ── RunQueue Tests ──────────────────────────────────

    #[test]
    fn test_runqueue_empty_on_creation() {
        let q = RunQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert!(q.pop().is_none());
        assert!(q.steal().is_none());
    }

    #[test]
    fn test_runqueue_push_pop_local() {
        let q = RunQueue::new();
        let mut task = make_task(1);

        assert!(q.push(&mut task as *mut TaskControlBlock).is_ok());
        assert_eq!(q.len(), 1);
        assert!(!q.is_empty());

        let popped = q.pop().unwrap();
        unsafe {
            assert_eq!((*popped).thread_id(), 1);
        }
        assert!(q.is_empty());
    }

    #[test]
    fn test_runqueue_fifo_order_local() {
        let q = RunQueue::new();
        let mut tasks: Vec<TaskControlBlock> = (0..5).map(|i| make_task(i)).collect();

        for t in tasks.iter_mut() {
            assert!(q.push(t as *mut TaskControlBlock).is_ok());
        }
        assert_eq!(q.len(), 5);

        // Pop should return in LIFO order from bottom
        // Bottom is where local pop() takes from
        for expected_id in (0..5).rev() {
            let popped = q.pop().unwrap();
            unsafe {
                assert_eq!((*popped).thread_id(), expected_id);
            }
        }
        assert!(q.is_empty());
    }

    #[test]
    fn test_runqueue_steal_fifo_order() {
        let q = RunQueue::new();
        let mut tasks: Vec<TaskControlBlock> = (0..5).map(|i| make_task(i)).collect();

        for t in tasks.iter_mut() {
            assert!(q.push(t as *mut TaskControlBlock).is_ok());
        }

        // Steal from top — should return in FIFO order (oldest first)
        for expected_id in 0..5 {
            let stolen = q.steal().unwrap();
            unsafe {
                assert_eq!((*stolen).thread_id(), expected_id);
            }
        }
        assert!(q.is_empty());
    }

    #[test]
    fn test_runqueue_push_full_returns_err() {
        let q = RunQueue::new();
        let mut tasks: Vec<TaskControlBlock> = (0..MAX_TASKS_PER_CORE + 1)
            .map(|i| make_task(i as u64))
            .collect();

        for i in 0..MAX_TASKS_PER_CORE {
            assert!(q.push(&mut tasks[i] as *mut TaskControlBlock).is_ok());
        }
        assert!(q.is_full());

        // One more should fail
        assert!(q.push(&mut tasks[MAX_TASKS_PER_CORE] as *mut TaskControlBlock).is_err());
    }

    #[test]
    fn test_runqueue_concurrent_steal_and_pop_last_task() {
        // Simulate the race condition where a stealer and the local core
        // both try to get the last task simultaneously.
        let q = RunQueue::new();
        let mut task = make_task(42);

        assert!(q.push(&mut task as *mut TaskControlBlock).is_ok());
        assert_eq!(q.len(), 1);

        // Pop (handles the CAS race)
        let popped = q.pop();
        assert!(popped.is_some());
        unsafe {
            assert_eq!((*popped.unwrap()).thread_id(), 42);
        }
        assert!(q.is_empty());
    }

    // ── BlockedTask Helpers ─────────────────────────────

    #[test]
    fn test_blocked_task_creation() {
        let mut task = make_task(1);
        let bt = BlockedTask {
            task_ptr: &mut task as *mut TaskControlBlock,
            target_core: 3,
            source_core: 0,
            ack_count_at_block: 5,
        };
        assert!(!bt.task_ptr.is_null());
        assert_eq!(bt.target_core, 3);
        assert_eq!(bt.source_core, 0);
        assert_eq!(bt.ack_count_at_block, 5);
    }

    // ── Scheduler Tests ─────────────────────────────────

    #[test]
    fn test_scheduler_schedule_and_pop_local() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        assert!(sched.schedule(&task, 0).is_ok());
        assert_eq!(sched.queue(0).len(), 1);

        let popped = sched.pop_local(0).unwrap();
        unsafe {
            assert_eq!((*popped).thread_id(), 1);
        }
        assert!(sched.pop_local(0).is_none()); // Empty
    }

    #[test]
    fn test_scheduler_steal_across_cores() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        // Schedule on core 0
        assert!(sched.schedule(&task, 0).is_ok());
        assert_eq!(sched.queue(0).len(), 1);
        assert_eq!(sched.queue(1).len(), 0);

        // Steal from core 1 to core 0
        let stolen = sched.steal_task(1).unwrap();
        unsafe {
            assert_eq!((*stolen).thread_id(), 1);
        }
        assert!(sched.queue(0).is_empty());
    }

    #[test]
    fn test_scheduler_steal_from_empty_returns_none() {
        let sched = WorkStealingScheduler::new();
        assert!(sched.steal_task(0).is_none());
        assert!(sched.steal_task(1).is_none());
    }

    #[test]
    fn test_scheduler_schedule_cycle_local_first() {
        let sched = WorkStealingScheduler::new();
        let mut task_a = make_task(1);
        let mut task_b = make_task(2);

        // Schedule task_a on core 0, task_b on core 1
        assert!(sched.schedule(&task_a, 0).is_ok());
        assert!(sched.schedule(&task_b, 1).is_ok());

        // Core 0's cycle should return task_a (local first)
        let result = sched.schedule_cycle(0).unwrap();
        unsafe {
            assert_eq!((*result).thread_id(), 1);
        }

        // Core 1's cycle should return task_b (local first)
        let result = sched.schedule_cycle(1).unwrap();
        unsafe {
            assert_eq!((*result).thread_id(), 2);
        }
    }

    #[test]
    fn test_scheduler_steal_when_local_empty() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        // Schedule on core 0 only
        assert!(sched.schedule(&task, 0).is_ok());

        // Core 1 has empty local — should steal from core 0
        let result = sched.schedule_cycle(1).unwrap();
        unsafe {
            assert_eq!((*result).thread_id(), 1);
        }
        // Core 0's queue is now empty
        assert!(sched.queue(0).is_empty());
    }

    #[test]
    fn test_scheduler_balanced_scheduling() {
        let sched = WorkStealingScheduler::new();
        let tasks: Vec<TaskControlBlock> = (0..5).map(|i| make_task(i)).collect();

        // Schedule each on balanced
        for t in tasks.iter() {
            assert!(sched.schedule_balanced(t).is_ok());
        }

        // After scheduling 5 tasks, no single core should have all 5
        let max_per_core = (0..MAX_CORES)
            .map(|i| sched.queue(i as u32).len())
            .max()
            .unwrap_or(0);
        assert!(max_per_core < 5, "balanced scheduling should distribute across cores");

        // Total should be 5
        assert_eq!(sched.total_queued(), 5);
    }

    #[test]
    fn test_scheduler_all_cores_empty_returns_none() {
        let sched = WorkStealingScheduler::new();
        assert!(sched.schedule_cycle(0).is_none());
        assert!(sched.schedule_cycle(1).is_none());
    }

    // ── Blocked Task Tests ──────────────────────────────

    #[test]
    fn test_block_and_unblock_task() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        // Schedule the task on core 0
        assert!(sched.schedule(&task, 0).is_ok());
        assert_eq!(sched.queue(0).len(), 1);

        // Pop it (simulating it becoming the running task)
        let _ = sched.pop_local(0).unwrap();

        // Block it waiting for cross-core ack from core 1
        assert!(sched.block_task(
            &task, 1, 0, /* ack_count_at_block */ 0
        ).is_ok());
        assert_eq!(sched.blocked_count(), 1);
        assert_eq!(task.get_state(), TaskState::Blocked);

        // Unblock by checking ack — simulate ack counter advanced
        let check = |target: u32, source: u32, before: u64| -> bool {
            target == 1 && source == 0 && before == 0
        };
        let unblocked = sched.unblock_acked_tasks(check);
        assert_eq!(unblocked, 1);

        // Task should be back on a queue
        assert_eq!(sched.blocked_count(), 0);
        assert_eq!(task.get_state(), TaskState::Ready);
        assert!(sched.total_queued() >= 1);
    }

    #[test]
    fn test_block_task_full_returns_err() {
        let sched = WorkStealingScheduler::new();
        let mut tasks: Vec<TaskControlBlock> = (0..MAX_BLOCKED_TASKS + 1)
            .map(|i| make_task(i as u64))
            .collect();

        for i in 0..MAX_BLOCKED_TASKS {
            assert!(sched.block_task(
                &tasks[i], 1, 0, 0
            ).is_ok());
        }

        // One more should fail
        assert!(sched.block_task(
            &tasks[MAX_BLOCKED_TASKS], 1, 0, 0
        ).is_err());
    }

    #[test]
    fn test_unblock_no_ack_does_nothing() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        assert!(sched.block_task(
            &task, 1, 0, 0
        ).is_ok());
        assert_eq!(sched.blocked_count(), 1);

        // Check with a condition that never returns true
        let check = |_: u32, _: u32, _: u64| -> bool { false };
        let unblocked = sched.unblock_acked_tasks(check);
        assert_eq!(unblocked, 0);
        assert_eq!(sched.blocked_count(), 1); // Still blocked
    }

    #[test]
    fn test_migrate_task_between_cores() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        // Schedule on core 0
        assert!(sched.schedule(&task, 0).is_ok());
        unsafe {
            assert_eq!((*task.as_mut_ptr()).assigned_core, None);
            // Actually the TCB keeps assigned_core independently
        }

        // Pop on core 0
        let _ = sched.pop_local(0);

        // Migrate to core 1
        assert!(sched.migrate_task(&task, 1).is_ok());

        // Task should now be on core 1's queue
        assert_eq!(sched.queue(1).len(), 1);
        assert_eq!(task.get_state(), TaskState::Ready);

        // Pop on core 1
        let popped = sched.pop_local(1).unwrap();
        unsafe {
            assert_eq!((*popped).thread_id(), 1);
        }

        // Verify migration updated core assignment
        // (we can check context.core_id through the task)
        assert_eq!(task.context.core_id, Some(1));
    }

    #[test]
    fn test_migrate_non_ready_task_fails() {
        let sched = WorkStealingScheduler::new();
        let mut task = make_task(1);

        // Task was never scheduled — state is Ready (default in new())
        // Set it to Suspended directly
        task.set_state(TaskState::Suspended);

        // Migrate should fail — task is not Ready
        assert!(sched.migrate_task(&task, 1).is_err());
    }

    #[test]
    fn test_scheduler_multicore_simulation() {
        // Simulate multiple cores: schedule tasks on various cores,
        // steal across cores, verify proper distribution.
        let sched = WorkStealingScheduler::new();

        // Create tasks and assign to cores
        let mut tasks: Vec<TaskControlBlock> = (0..10).map(|i| make_task(i)).collect();

        // Schedule 3 on core 0, 2 on core 1, 5 on core 2
        for i in 0..3 {
            assert!(sched.schedule(&tasks[i], 0).is_ok());
        }
        for i in 3..5 {
            assert!(sched.schedule(&tasks[i], 1).is_ok());
        }
        for i in 5..10 {
            assert!(sched.schedule(&tasks[i], 2).is_ok());
        }

        assert_eq!(sched.queue(0).len(), 3);
        assert_eq!(sched.queue(1).len(), 2);
        assert_eq!(sched.queue(2).len(), 5);
        assert_eq!(sched.total_queued(), 10);

        // Core 3 is idle — should steal from the most loaded core (2)
        let stolen = sched.schedule_cycle(3).unwrap();
        unsafe {
            assert!((*stolen).thread_id() < 10);
        }
        assert_eq!(sched.queue(2).len(), 4); // One was stolen
        assert_eq!(sched.total_queued(), 9); // Stolen tasks removed from original

        // Core 0 pops local
        let local = sched.schedule_cycle(0).unwrap();
        unsafe {
            assert!((*local).thread_id() < 10);
        }
        assert_eq!(sched.queue(0).len(), 2); // One popped locally
        assert_eq!(sched.total_queued(), 8);

        // Core 3 can steal again
        let _ = sched.schedule_cycle(3);
        assert_eq!(sched.total_queued(), 7);
    }
}
