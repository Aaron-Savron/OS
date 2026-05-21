// task.rs — SVRN-OS Guarded Context Switch Interface
// Synchronous fast-path IPC with zero-copy capability transfer.
//
// This module implements the Guarded Context Switch — a mechanism that
// bypasses the scheduler completely during synchronous capability transfers.
// When a thread triggers an IPC call passing an ephemeral borrow or a
// capability handover, the kernel immediately:
//   1. Performs the page table synchronization via the PageTableBridge
//      (map pages into receiver, resolve frames from sender's PTEs)
//   2. Saves the caller's CPU register state to an activation frame
//   3. Pushes the activation onto a fixed-size stack for nested calls
//   4. Swaps to the callee's register context — resuming execution
//      directly at the callee's entry point in the same time slice
//
// When the callee returns via sys_ipc_fast_return, the kernel:
//   1. Pops the top activation frame from the caller's stack
//   2. Calls end_transaction to revoke ephemeral caps + unmap pages
//   3. Restores the caller's registers and resumes the caller
//
// Module hierarchy: included as `pub mod task;` from capability.rs
// (the crate root), so `crate::` paths refer to capability.rs items.
//
// Standalone compilation: rustc --edition 2021 --crate-type lib \
//     kernel/src/capability.rs
// (capability.rs includes mod page_table; and pub mod task;)

use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::page_table::PageTableBridge;
use crate::smp::InterProcessorInterrupt;
use crate::{
    CapabilityTable, CapabilityError, CapId, Permissions, next_transaction_id,
};

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Maximum depth of nested fast-path IPC calls.
pub const MAX_ACTIVATION_DEPTH: usize = 8;

// ─────────────────────────────────────────────────────────────
// CPU Register State
// ─────────────────────────────────────────────────────────────

/// Saved CPU general-purpose register state for a thread.
///
/// The exact register layout is architecture-dependent:
/// - x86_64: RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8–R15
/// - aarch64: X0–X30
/// - RISC-V: x1–x31
#[derive(Copy, Clone, Debug, Default)]
pub struct Registers {
    /// General-purpose registers. Layout is ABI-defined.
    /// For convenience on x86_64: r[0]=RAX, r[1]=RBX, r[2]=RCX,
    /// r[3]=RDX, r[4]=RSI, r[5]=RDI, r[6]=RBP, r[7]=RSP, r[8..15]=R8–R15.
    pub r: [usize; 16],
}

impl Registers {
    pub const fn new() -> Self {
        Registers { r: [0; 16] }
    }

    pub fn from_array(arr: [usize; 16]) -> Self {
        Registers { r: arr }
    }
}

// ─────────────────────────────────────────────────────────────
// Activation Frame
// ─────────────────────────────────────────────────────────────

/// Records a single fast-path IPC invocation that has not yet returned.
///
/// Stored in the **caller's** activation stack so that when the
/// kernel dispatches `sys_ipc_fast_return`, it can:
///   1. Look up the caller's context by `caller_thread_id`
///   2. End the transaction (pass `txn_id` to `end_transaction`)
///   3. Restore the caller's saved register state
#[derive(Copy, Clone, Debug)]
pub struct ActivationFrame {
    /// Thread ID of the thread that made this call (the caller).
    pub caller_thread_id: u64,
    /// Thread ID of the thread that was called (the callee).
    pub callee_thread_id: u64,
    /// Unique transaction ID for the borrow — passed to `end_transaction`.
    pub txn_id: u64,
    /// Saved registers of the caller at the time of the call.
    pub saved_registers: Registers,
}

// ─────────────────────────────────────────────────────────────
// Task States
// ─────────────────────────────────────────────────────────────

/// Task scheduling states encoded as AtomicU8 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskState {
    Ready = 0,
    Running = 1,
    Suspended = 2,
    Blocked = 3,
    /// Task is blocked on a page fault — waiting for the pager to
    /// allocate and map the faulting page. Transitions to Ready
    /// once the pager resolves the fault.
    Faulted = 4,
}

impl TaskState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => TaskState::Ready,
            1 => TaskState::Running,
            2 => TaskState::Suspended,
            3 => TaskState::Blocked,
            4 => TaskState::Faulted,
            _ => TaskState::Blocked, // fallback
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Task Control Block
// ─────────────────────────────────────────────────────────────

/// Intrusive task control block with embedded ThreadContext.
///
/// Designed for zero-allocation scheduling: the TCB is embedded
/// directly in the task structure, and the intrusive `next_task`
/// pointer forms the linked list of the run queue without any
/// external heap allocation.
#[derive(Debug)]
pub struct TaskControlBlock {
    /// The embedded thread execution context.
    pub context: ThreadContext,
    /// Intrusive pointer to the next task in a lock-free queue.
    /// Modified atomically via CAS during enqueue/dequeue operations.
    pub next_task: AtomicPtr<TaskControlBlock>,
    /// Current scheduling state of this task.
    pub state: AtomicU8,
    /// The core this task is currently assigned to.
    /// `None` means not yet assigned (e.g., freshly created).
    pub assigned_core: Option<u32>,
}

impl TaskControlBlock {
    /// Create a new task control block.
    pub fn new(thread_id: u64, space_id: u32) -> Self {
        TaskControlBlock {
            context: ThreadContext::new(thread_id, space_id),
            next_task: AtomicPtr::new(core::ptr::null_mut()),
            state: AtomicU8::new(TaskState::Ready as u8),
            assigned_core: None,
        }
    }

    /// Get the current task state.
    pub fn get_state(&self) -> TaskState {
        TaskState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Set the current task state.
    pub fn set_state(&self, new_state: TaskState) {
        self.state.store(new_state as u8, Ordering::Release);
    }

    /// Atomically transition from `expected` to `new`. Returns true on success.
    pub fn transition_state(&self, expected: TaskState, new: TaskState) -> bool {
        self.state.compare_exchange(
            expected as u8,
            new as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        ).is_ok()
    }

    /// Link this task's next pointer to another task (for queue operations).
    pub fn set_next(&self, next: *mut TaskControlBlock) {
        self.next_task.store(next, Ordering::Release);
    }

    /// Atomically swap the next pointer (for CAS-based queue dequeue).
    pub fn compare_exchange_next(
        &self,
        expected: *mut TaskControlBlock,
        new: *mut TaskControlBlock,
    ) -> Result<(), *mut TaskControlBlock> {
        self.next_task.compare_exchange(
            expected,
            new,
            Ordering::AcqRel,
            Ordering::Acquire,
        ).map(|_| ()).map_err(|e| e)
    }

    /// Get the next pointer.
    pub fn next(&self) -> *mut TaskControlBlock {
        self.next_task.load(Ordering::Acquire)
    }

    /// Check if this task's next pointer is null (end of list).
    pub fn is_last(&self) -> bool {
        self.next_task.load(Ordering::Acquire).is_null()
    }

    /// Thread ID convenience accessor.
    pub fn thread_id(&self) -> u64 {
        self.context.thread_id
    }

    /// Assign this task to a core.
    pub fn assign_to_core(&mut self, core_id: u32) {
        self.assigned_core = Some(core_id);
        self.context.core_id = Some(core_id);
    }

    /// Unassign this task from its core.
    pub fn unassign_core(&mut self) {
        self.assigned_core = None;
        self.context.core_id = None;
    }

    /// Get a raw pointer to this TCB (for intrusive queues).
    pub fn as_ptr(&self) -> *const TaskControlBlock {
        self as *const TaskControlBlock
    }

    /// Get a mutable raw pointer to this TCB.
    pub fn as_mut_ptr(&mut self) -> *mut TaskControlBlock {
        self as *mut TaskControlBlock
    }
}

// SAFETY: TaskControlBlock fields use atomic operations for concurrent access.
unsafe impl Send for TaskControlBlock {}
unsafe impl Sync for TaskControlBlock {}

// ─────────────────────────────────────────────────────────────
// Thread Execution Context
// ─────────────────────────────────────────────────────────────

/// Full execution context of a kernel-managed thread.
#[derive(Debug, Clone, Copy)]
pub struct ThreadContext {
    pub thread_id: u64,
    pub space_id: u32,
    pub registers: Registers,
    /// The CPU core this thread is currently running on, if any.
    /// `None` means the thread is not currently scheduled on any core
    /// (e.g., it's in a suspended/waiting state or has been migrated).
    pub core_id: Option<u32>,

    /// Stack pointer — the bridge between saved registers and actual
    /// execution on the real CPU.
    pub stack_pointer: usize,
    /// Instruction pointer — where execution will resume when this
    /// context is loaded onto the CPU.
    pub instruction_pointer: usize,

    /// If this thread is currently executing a fast-path IPC call on
    /// behalf of another thread, this field holds the caller's thread ID.
    /// The kernel uses this to find the caller's `ThreadContext` when
    /// the callee returns via `sys_ipc_fast_return`.
    pub last_caller_id: Option<u64>,

    // ── Activation Stack ────────────────────────────────
    /// Fixed-size stack of pending fast-path IPC invocations.
    /// Max depth 8 guards against runaway recursion while allowing
    /// practical nesting (e.g., client → server → filesystem driver).
    pub activation_stack: [Option<ActivationFrame>; MAX_ACTIVATION_DEPTH],
    /// Current depth of the activation stack (0 = no pending activations).
    pub activation_depth: usize,
}

impl ThreadContext {
    /// Create a new thread context with no pending activations.
    pub const fn new(thread_id: u64, space_id: u32) -> Self {
        ThreadContext {
            thread_id,
            space_id,
            registers: Registers::new(),
            core_id: None,
            stack_pointer: 0,
            instruction_pointer: 0,
            last_caller_id: None,
            activation_stack: [None; MAX_ACTIVATION_DEPTH],
            activation_depth: 0,
        }
    }

    /// Push an activation frame onto this thread's activation stack.
    ///
    /// Returns `Err(CapabilityError::ActivationStackOverflow)` if
    /// the stack is full (depth >= MAX_ACTIVATION_DEPTH).
    pub fn push_activation(&mut self, frame: ActivationFrame) -> Result<(), CapabilityError> {
        if self.activation_depth >= MAX_ACTIVATION_DEPTH {
            return Err(CapabilityError::ActivationStackOverflow);
        }
        self.activation_stack[self.activation_depth] = Some(frame);
        self.activation_depth += 1;
        Ok(())
    }

    /// Pop the most recent activation frame from this thread's stack.
    ///
    /// Returns `Err(CapabilityError::NoActiveTransaction)` if empty.
    pub fn pop_activation(&mut self) -> Result<ActivationFrame, CapabilityError> {
        if self.activation_depth == 0 {
            return Err(CapabilityError::NoActiveTransaction);
        }
        self.activation_depth -= 1;
        Ok(self.activation_stack[self.activation_depth]
            .take()
            .expect("activation_depth out of sync"))
    }

    /// Peek at the top activation frame without removing it.
    pub fn peek_activation(&self) -> Option<&ActivationFrame> {
        if self.activation_depth == 0 {
            return None;
        }
        self.activation_stack[self.activation_depth - 1].as_ref()
    }
}

// ─────────────────────────────────────────────────────────────
// IPC Transfer Kind
// ─────────────────────────────────────────────────────────────

/// The type of capability transfer for a fast-path IPC call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcTransferKind {
    /// Create an ephemeral borrow in the receiver's table.
    /// The receiver gets a transaction-scoped capability that is
    /// automatically revoked when the callee returns via
    /// `sys_ipc_fast_return`.
    Borrow,

    /// Atomically move ownership from sender to receiver.
    /// The capability is removed from the sender and inserted into
    /// the receiver permanently. No transaction cleanup is needed
    /// on return (the callee owns it now).
    Handover,
}

// ─────────────────────────────────────────────────────────────
// sys_ipc_fast_call
// ─────────────────────────────────────────────────────────────

/// Perform a synchronous fast-path IPC call, transferring execution
/// from `caller` to `callee` with a capability transfer.
///
/// # Pipeline
///
/// 1. **Allocate Transaction ID** — Generates a unique `txn_id` via
///    `next_transaction_id()`.
/// 2. **Capability Transfer** — Calls `borrow_capability` (for
///    `IpcTransferKind::Borrow`) or `handover_capability` (for
///    `IpcTransferKind::Handover`). Both validate permissions,
///    synchronize the page table via the bridge, and insert the
///    capability into the receiver's arena.
/// 3. **Save State** — Saves the caller's current register state
///    into an `ActivationFrame` on the **caller's** activation stack.
///    This allows the kernel to restore the caller when `fast_return`
///    is called.
/// 4. **Set Caller Link** — Sets `callee.last_caller_id` to the
///    caller's thread ID so the kernel's return dispatch can find
///    the right context.
/// 5. **Context Switch** — Swaps the caller's and callee's register
///    state (registers, stack pointer, instruction pointer).
///    After this, `caller` holds the callee's saved context and
///    `callee` holds the caller's saved context.
///
/// # Arguments
///
/// * `caller` — Context of the thread initiating the IPC call.
///   Its registers are saved to the activation stack.
/// * `callee` — Context of the target thread.
///   Its registers define where execution will resume.
/// * `src_table` — Capability table of the caller's address space.
/// * `dst_table` — Capability table of the callee's address space.
/// * `bridge` — Page table bridge for hardware synchronization.
/// * `target_cap_id` — Capability ID in the sender's table to transfer.
/// * `new_start` — Start address for the borrowed/transferred range
///   (only used for `Borrow`; ignored for `Handover`).
/// * `new_size` — Size of the range (only used for `Borrow`).
/// * `new_permissions` — Permissions for the transferred capability
///   (only used for `Borrow`; handover preserves original permissions).
/// * `kind` — `Borrow` (ephemeral, auto-revoked on return) or
///   `Handover` (permanent, ownership transferred).
///
/// # Returns
///
/// The unique `txn_id` on success. The kernel should store this if
/// it needs to correlate the return with the original call.
pub fn sys_ipc_fast_call(
    caller: &mut ThreadContext,
    callee: &mut ThreadContext,
    src_table: &mut CapabilityTable,
    dst_table: &mut CapabilityTable,
    bridge: &mut impl PageTableBridge,
    ipi: &mut impl InterProcessorInterrupt,
    target_cap_id: CapId,
    new_start: usize,
    new_size: usize,
    new_permissions: Permissions,
    kind: IpcTransferKind,
) -> Result<u64, CapabilityError> {
    // Phase 1: Allocate a unique transaction ID.
    let txn_id = next_transaction_id();

    // Phase 2: Perform the capability transfer.
    match kind {
        IpcTransferKind::Borrow => {
            CapabilityTable::borrow_capability(
                src_table,
                dst_table,
                target_cap_id,
                new_start,
                new_size,
                new_permissions,
                txn_id,
                bridge,
                ipi,
            )?;
        }
        IpcTransferKind::Handover => {
            CapabilityTable::handover_capability(
                src_table,
                dst_table,
                target_cap_id,
                bridge,
                ipi,
            )?;
        }
    }

    // Phase 3: Save caller's state to an activation frame.
    let frame = ActivationFrame {
        caller_thread_id: caller.thread_id,
        callee_thread_id: callee.thread_id,
        txn_id,
        saved_registers: caller.registers,
    };

    caller.push_activation(frame)?;

    // Phase 4: Set the callee's caller link so the kernel dispatch
    // can find the right thread to restore on return.
    callee.last_caller_id = Some(caller.thread_id);

    // Phase 5: Context switch — swap register state.
    // After the swap, `caller.registers` holds the callee's saved
    // registers (what the callee was about to execute with), and
    // `callee.registers` holds the caller's saved registers (which
    // we saved in the activation frame above).
    //
    // In a real kernel, this is where we'd load the callee's registers
    // onto the actual CPU. Here we simulate by swapping the struct fields.
    core::mem::swap(&mut caller.registers, &mut callee.registers);
    core::mem::swap(&mut caller.stack_pointer, &mut callee.stack_pointer);
    core::mem::swap(&mut caller.instruction_pointer, &mut callee.instruction_pointer);

    Ok(txn_id)
}

// ─────────────────────────────────────────────────────────────
// sys_ipc_fast_return
// ─────────────────────────────────────────────────────────────

/// Return from a fast-path IPC call, restoring the **caller**'s
/// execution state and cleaning up ephemeral capabilities.
///
/// # Pipeline
///
/// 1. **Validate Caller** — Verifies that `callee.last_caller_id`
///    matches `caller.thread_id` (consistency check, not cryptography).
/// 2. **Pop Activation** — Pops the top `ActivationFrame` from
///    the **caller's** activation stack. This frame was pushed
///    during `sys_ipc_fast_call`.
/// 3. **End Transaction** — Calls `table.end_transaction(txn_id, bridge)`
///    to revoke all ephemeral capabilities and unmap borrowed pages
///    from the receiver's page tables.
/// 4. **Restore Registers** — Restores the caller's saved registers
///    from the activation frame back into the caller's context.
/// 5. **Clear Caller Link** — Clears `callee.last_caller_id` since
///    the transaction is complete.
///
/// # Arguments
///
/// * `caller` — The thread that made the original IPC call.
///   Its activation stack is popped, and its registers are restored.
/// * `callee` — The thread that is returning from the IPC call.
///   Used for verification and clearing the caller link.
/// * `table` — The capability table to clean up (the receiver's
///   table where ephemeral caps were inserted during the borrow).
/// * `bridge` — The page table bridge for unmapping borrowed pages.
///
/// # Returns
///
/// The `txn_id` of the cleaned-up transaction on success.
///
/// # Errors
///
/// * `NoActiveTransaction` — The caller has no pending activation
///   (return was called without a matching fast_call).
/// * `PermissionDenied` — The callee's `last_caller_id` doesn't
///   match the caller's thread ID (consistency violation).
pub fn sys_ipc_fast_return(
    caller: &mut ThreadContext,
    callee: &mut ThreadContext,
    table: &mut CapabilityTable,
    bridge: &mut impl PageTableBridge,
    ipi: &mut impl InterProcessorInterrupt,
) -> Result<u64, CapabilityError> {
    // Phase 1: Validate that the callee was actually called by
    // this caller (consistency check).
    if callee.last_caller_id != Some(caller.thread_id) {
        return Err(CapabilityError::PermissionDenied);
    }

    // Phase 2: Pop the top activation frame from the CALLER's stack.
    // The frame was pushed during sys_ipc_fast_call.
    let frame = caller.pop_activation()?;
    let txn_id = frame.txn_id;

    // Phase 3: End the transaction — revoke ephemeral caps and unmap
    // borrowed pages from the receiver's address space.
    table.end_transaction(txn_id, bridge, ipi);

    // Phase 4: Restore the caller's registers from the saved state.
    caller.registers = frame.saved_registers;

    // Phase 5: Clear the callee's caller link.
    callee.last_caller_id = None;

    Ok(txn_id)
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_table::test_bridges::NullBridge;
    use crate::smp::NullIPI;

    // ── Activation Stack Tests ──────────────────────────

    #[test]
    fn test_activation_push_pop() {
        let mut ctx = ThreadContext::new(1, 42);
        assert!(ctx.peek_activation().is_none());

        let frame = ActivationFrame {
            caller_thread_id: 1,
            callee_thread_id: 2,
            txn_id: 100,
            saved_registers: Registers::from_array([10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160]),
        };

        ctx.push_activation(frame).unwrap();
        assert!(ctx.peek_activation().is_some());
        assert_eq!(ctx.activation_depth, 1);

        let popped = ctx.pop_activation().unwrap();
        assert_eq!(popped.txn_id, 100);
        assert_eq!(popped.caller_thread_id, 1);
        assert_eq!(popped.callee_thread_id, 2);
        assert_eq!(popped.saved_registers.r[0], 10);
        assert_eq!(popped.saved_registers.r[7], 80);
        assert_eq!(ctx.activation_depth, 0);
        assert!(ctx.peek_activation().is_none());
    }

    #[test]
    fn test_pop_empty_activation_stack() {
        let mut ctx = ThreadContext::new(1, 42);
        let result = ctx.pop_activation();
        assert_eq!(result, Err(CapabilityError::NoActiveTransaction));
    }

    #[test]
    fn test_activation_stack_overflow() {
        let mut ctx = ThreadContext::new(1, 42);
        let frame = ActivationFrame {
            caller_thread_id: 1,
            callee_thread_id: 2,
            txn_id: 0,
            saved_registers: Registers::new(),
        };

        // Fill to max capacity
        for i in 0..MAX_ACTIVATION_DEPTH {
            let mut f = frame;
            f.txn_id = i as u64;
            assert!(ctx.push_activation(f).is_ok());
        }
        assert_eq!(ctx.activation_depth, MAX_ACTIVATION_DEPTH);

        // One more should overflow
        let result = ctx.push_activation(frame);
        assert_eq!(result, Err(CapabilityError::ActivationStackOverflow));
    }

    #[test]
    fn test_activation_stack_lifo_order() {
        let mut ctx = ThreadContext::new(1, 42);

        for i in 0..3 {
            ctx.push_activation(ActivationFrame {
                caller_thread_id: i,
                callee_thread_id: i + 10,
                txn_id: i as u64,
                saved_registers: Registers::new(),
            }).unwrap();
        }

        // Pop in reverse order
        assert_eq!(ctx.pop_activation().unwrap().txn_id, 2);
        assert_eq!(ctx.pop_activation().unwrap().txn_id, 1);
        assert_eq!(ctx.pop_activation().unwrap().txn_id, 0);
        assert!(ctx.pop_activation().is_err());
    }

    // ── Fast-Path IPC Tests ────────────────────────────

    /// Helper to build a pair of thread contexts with distinguishing
    /// register patterns for verifying context switch behavior.
    fn make_test_contexts() -> (ThreadContext, ThreadContext) {
        let mut caller = ThreadContext::new(100, 1);
        let mut callee = ThreadContext::new(200, 2);

        // Set distinct register patterns
        caller.registers = Registers::from_array([
            1, 2, 3, 4, 5, 6, 7, 8,
            9, 10, 11, 12, 13, 14, 15, 16,
        ]);
        caller.stack_pointer = 0x7000_0000;
        caller.instruction_pointer = 0x4000_0100;

        callee.registers = Registers::from_array([
            101, 102, 103, 104, 105, 106, 107, 108,
            109, 110, 111, 112, 113, 114, 115, 116,
        ]);
        callee.stack_pointer = 0x8000_0000;
        callee.instruction_pointer = 0x4000_0200;

        (caller, callee)
    }

    #[test]
    fn test_fast_call_context_switch() {
        let (mut caller, mut callee) = make_test_contexts();
        let mut src_table = CapabilityTable::new(1);
        let mut dst_table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = src_table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        let txn_id = sys_ipc_fast_call(
            &mut caller,
            &mut callee,
            &mut src_table,
            &mut dst_table,
            &mut bridge,
            &mut ipi,
            cap_id,
            0x1000, // new_start
            0x1000, // new_size
            Permissions::READ, // new_permissions
            IpcTransferKind::Borrow,
        ).unwrap();

        // Verify txn_id is valid
        assert!(txn_id > 0);

        // After context switch, caller should have callee's original registers
        assert_eq!(caller.registers.r[0], 101);
        assert_eq!(caller.registers.r[7], 108);
        assert_eq!(caller.stack_pointer, 0x8000_0000);
        assert_eq!(caller.instruction_pointer, 0x4000_0200);

        // After context switch, callee should have caller's original registers
        // (due to swap)
        assert_eq!(callee.registers.r[0], 1);
        assert_eq!(callee.registers.r[7], 8);
        assert_eq!(callee.stack_pointer, 0x7000_0000);
        assert_eq!(callee.instruction_pointer, 0x4000_0100);

        // Caller's activation stack should have the frame
        assert_eq!(caller.activation_depth, 1);
        let frame = caller.peek_activation().unwrap();
        assert_eq!(frame.txn_id, txn_id);
        assert_eq!(frame.caller_thread_id, 100);
        assert_eq!(frame.callee_thread_id, 200);

        // Callee should have last_caller_id set
        assert_eq!(callee.last_caller_id, Some(100));
    }

    #[test]
    fn test_fast_call_and_return_borrow() {
        let (mut caller, mut callee) = make_test_contexts();
        let mut src_table = CapabilityTable::new(1);
        let mut dst_table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = src_table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        // Perform the fast call (borrow)
        let txn_id = sys_ipc_fast_call(
            &mut caller,
            &mut callee,
            &mut src_table,
            &mut dst_table,
            &mut bridge,
            &mut ipi,
            cap_id,
            0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        // Verify borrow was created in receiver
        assert_eq!(dst_table.len(), 1);
        assert!(dst_table.active_borrows(txn_id) == 1);
        assert!(dst_table.validate_access(0x1000, 64, Permissions::READ));

        // Now simulate return: we need the caller's context (which has the
        // activation) and the callee's context (which has last_caller_id).
        // After the register swap, `callee` holds the original caller registers
        // and `caller` holds the callee's. On return, we restore from caller's
        // activation and the returned registers go into `caller.registers`.

        // But wait — after the call, `caller.registers` has callee's regs and
        // `callee.registers` has caller's regs. The activation frame saved
        // the ORIGINAL caller regs. On return, we pop from caller's stack
        // and set `caller.registers = frame.saved_registers` (original caller regs).

        let result = sys_ipc_fast_return(
            &mut caller,  // caller = the context with the activation
            &mut callee,  // callee = the context with last_caller_id
            &mut dst_table,
            &mut bridge,
            &mut ipi,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), txn_id);

        // Caller's registers should be restored to original state
        assert_eq!(caller.registers.r[0], 1);
        assert_eq!(caller.registers.r[7], 8);
        assert_eq!(caller.stack_pointer, 0x7000_0000);
        assert_eq!(caller.instruction_pointer, 0x4000_0100);

        // Callee's last_caller_id should be cleared
        assert!(callee.last_caller_id.is_none());

        // All borrowed caps should be revoked
        assert_eq!(dst_table.len(), 0);
        assert!(!dst_table.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_fast_call_handover() {
        let (mut caller, mut callee) = make_test_contexts();
        let mut src_table = CapabilityTable::new(1);
        let mut dst_table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = src_table.grant(0x1000, 0x2000, Permissions::READ_WRITE, None, 0).unwrap();

        // Perform handover via fast call
        sys_ipc_fast_call(
            &mut caller,
            &mut callee,
            &mut src_table,
            &mut dst_table,
            &mut bridge,
            &mut ipi,
            cap_id,
            0, 0, Permissions::NONE,  // ignored for Handover
            IpcTransferKind::Handover,
        ).unwrap();

        // Capability should be in receiver, not sender
        assert_eq!(src_table.len(), 0);
        assert_eq!(dst_table.len(), 1);
        assert!(dst_table.validate_access(0x1000, 64, Permissions::READ));
        assert!(!src_table.validate_access(0x1000, 64, Permissions::READ));

        // Return should succeed (end_transaction is a no-op for handover
        // since borrowed caps (with txn_id) don't exist — handover creates
        // permanent caps with no txn_id)
        let result = sys_ipc_fast_return(
            &mut caller,
            &mut callee,
            &mut dst_table,
            &mut bridge,
            &mut ipi,
        );
        assert!(result.is_ok());

        // Caller's registers restored
        assert_eq!(caller.registers.r[0], 1);
        assert!(callee.last_caller_id.is_none());

        // Receiver still has the capability (handover is permanent)
        assert_eq!(dst_table.len(), 1);
        assert!(dst_table.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_fast_call_and_return_nested() {
        // Test two levels of nesting: Thread A → Thread B → Thread C
        let mut thread_a = ThreadContext::new(1, 1);
        let mut thread_b = ThreadContext::new(2, 2);
        let mut thread_c = ThreadContext::new(3, 3);

        // Set distinct register patterns
        thread_a.registers = Registers::from_array([10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160]);
        thread_b.registers = Registers::from_array([210, 220, 230, 240, 250, 260, 270, 280, 290, 300, 310, 320, 330, 340, 350, 360]);
        thread_c.registers = Registers::from_array([410, 420, 430, 440, 450, 460, 470, 480, 490, 500, 510, 520, 530, 540, 550, 560]);

        let mut table_a = CapabilityTable::new(1);
        let mut table_b = CapabilityTable::new(2);
        let mut table_c = CapabilityTable::new(3);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_a = table_a.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        // A → B (borrow)
        let txn_ab = sys_ipc_fast_call(
            &mut thread_a, &mut thread_b,
            &mut table_a, &mut table_b, &mut bridge,
            &mut ipi,
            cap_a, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        assert_eq!(table_b.len(), 1);
        assert_eq!(thread_a.activation_depth, 1);

        // B → C (borrow) — thread_b is now "active" (has caller's regs after swap)
        let cap_b = table_b.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_bc = sys_ipc_fast_call(
            &mut thread_b, &mut thread_c,
            &mut table_b, &mut table_c, &mut bridge,
            &mut ipi,
            cap_b, 0x2000, 0x1000, Permissions::WRITE,
            IpcTransferKind::Borrow,
        ).unwrap();

        assert_eq!(table_b.len(), 2); // original cap + borrow from A
        assert_eq!(table_c.len(), 1); // borrow from B
        assert_eq!(thread_a.activation_depth, 1); // A still has its activation
        assert_eq!(thread_b.activation_depth, 1); // B has its activation for C

        // Verify thread_c has last_caller_id = thread_b
        assert_eq!(thread_c.last_caller_id, Some(2));

        // Unwind: C → B
        let _ = sys_ipc_fast_return(
            &mut thread_b, &mut thread_c,
            &mut table_c, &mut bridge,
            &mut ipi,
        ).unwrap();

        assert_eq!(table_c.len(), 0); // C's borrow cleaned up
        assert_eq!(thread_b.activation_depth, 0); // B's activation popped

        // Unwind: B → A
        let _ = sys_ipc_fast_return(
            &mut thread_a, &mut thread_b,
            &mut table_b, &mut bridge,
            &mut ipi,
        ).unwrap();

        assert_eq!(table_b.len(), 1); // B's own cap still present, borrow from A gone
        assert_eq!(thread_a.activation_depth, 0); // A's activation popped
        assert!(thread_b.last_caller_id.is_none());

        // A's registers restored to original
        assert_eq!(thread_a.registers.r[0], 10);
        assert_eq!(thread_a.registers.r[7], 80);
    }

    #[test]
    fn test_fast_return_no_active_transaction() {
        let mut caller = ThreadContext::new(1, 1);
        let mut callee = ThreadContext::new(2, 2);
        let mut table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        // Return without a matching fast_call — should fail
        let result = sys_ipc_fast_return(
            &mut caller,
            &mut callee,
            &mut table,
            &mut bridge,
            &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::PermissionDenied));
    }

    #[test]
    fn test_fast_call_oom_aborts_no_state_change() {
        let mut caller = ThreadContext::new(1, 1);
        let mut callee = ThreadContext::new(2, 2);
        let (original_caller_regs, original_callee_regs) = (caller.registers, callee.registers);

        let mut src_table = CapabilityTable::new(1);
        let mut dst_table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        // Fill receiver to OOM
        for _ in 0..super::super::MAX_CAPS {
            dst_table.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        }

        let cap_id = src_table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        // Fast call should fail — receiver full
        let result = sys_ipc_fast_call(
            &mut caller, &mut callee,
            &mut src_table, &mut dst_table, &mut bridge,
            &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        );
        assert_eq!(result, Err(CapabilityError::OutOfMemory));

        // No state should have changed — no activation pushed, no regs swapped
        assert!(caller.peek_activation().is_none());
        assert!(callee.last_caller_id.is_none());
        assert_eq!(caller.registers.r[0], original_caller_regs.r[0]);
        assert_eq!(callee.registers.r[0], original_callee_regs.r[0]);
    }

    #[test]
    fn test_fast_return_wrong_caller() {
        let mut caller = ThreadContext::new(1, 1);
        let mut callee = ThreadContext::new(2, 2);
        let mut src_table = CapabilityTable::new(1);
        let mut dst_table = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = src_table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        // Make the call
        sys_ipc_fast_call(
            &mut caller, &mut callee,
            &mut src_table, &mut dst_table, &mut bridge,
            &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        // Try to return with a different (wrong) caller context
        let mut wrong_caller = ThreadContext::new(999, 99);

        let result = sys_ipc_fast_return(
            &mut wrong_caller,
            &mut callee,
            &mut dst_table,
            &mut bridge,
            &mut ipi,
        );
        // wrong_caller.thread_id (999) != callee.last_caller_id (1)
        assert_eq!(result, Err(CapabilityError::PermissionDenied));
    }

    #[test]
    fn test_fast_call_multiple_independent_calls() {
        // Test that two independent fast-call/return cycles work.
        // Each call uses a separate table pair since fast_call requires
        // `&mut` access to both src and dst tables.
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller_a, mut callee_a) = make_test_contexts();
        let mut src_a = CapabilityTable::new(1);
        let mut dst_a = CapabilityTable::new(2);
        let cap_a = src_a.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_a = sys_ipc_fast_call(
            &mut caller_a, &mut callee_a,
            &mut src_a, &mut dst_a, &mut bridge,
            &mut ipi,
            cap_a, 0x1000, 0x100, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        let (mut caller_b, mut callee_b) = make_test_contexts();
        caller_b.thread_id = 300;
        callee_b.thread_id = 400;
        let mut src_b = CapabilityTable::new(1);
        let mut dst_b = CapabilityTable::new(3);
        let cap_b = src_b.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_b = sys_ipc_fast_call(
            &mut caller_b, &mut callee_b,
            &mut src_b, &mut dst_b, &mut bridge,
            &mut ipi,
            cap_b, 0x2000, 0x100, Permissions::WRITE,
            IpcTransferKind::Borrow,
        ).unwrap();

        assert_ne!(txn_a, txn_b);
        assert_eq!(caller_a.activation_depth, 1);
        assert_eq!(caller_b.activation_depth, 1);

        // Return in reverse order
        let result_b = sys_ipc_fast_return(
            &mut caller_b, &mut callee_b,
            &mut dst_b, &mut bridge,
            &mut ipi,
        ).unwrap();
        assert_eq!(result_b, txn_b);

        let result_a = sys_ipc_fast_return(
            &mut caller_a, &mut callee_a,
            &mut dst_a, &mut bridge,
            &mut ipi,
        ).unwrap();
        assert_eq!(result_a, txn_a);
    }

    // ── ThreadContext: Core ID Tests ─────────────────────

    #[test]
    fn test_thread_core_id_defaults_to_none() {
        let ctx = ThreadContext::new(1, 42);
        assert!(ctx.core_id.is_none());
    }

    #[test]
    fn test_thread_core_id_can_be_set() {
        let mut ctx = ThreadContext::new(1, 42);
        ctx.core_id = Some(3);
        assert_eq!(ctx.core_id, Some(3));
    }

    #[test]
    fn test_thread_core_id_is_independent_for_each_context() {
        let mut a = ThreadContext::new(1, 10);
        let mut b = ThreadContext::new(2, 20);
        a.core_id = Some(0);
        b.core_id = Some(1);
        assert_eq!(a.core_id, Some(0));
        assert_eq!(b.core_id, Some(1));
        assert_ne!(a.core_id, b.core_id);
    }
}
