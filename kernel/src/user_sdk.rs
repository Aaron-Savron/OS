// user_sdk.rs — SVRN-OS User-Space RAII Facade Layer
// Safe, idiomatic wrappers for the raw kernel fast-path IPC operations.
//
// Provides:
//   - TransactionGuard: RAII guard that auto-calls sys_ipc_fast_return on drop
//   - SessionFuture: Async-aware wrapper for cancellable transactions
//
// These bridges the gap between raw hardware manipulation and elegant,
// safe application development by guaranteeing that ephemeral capabilities
// are cleaned up even when the calling task panics, returns early via `?`,
// or is cancelled by the scheduler.
//
// Module hierarchy: included as `pub mod user_sdk;` from capability.rs

use crate::page_table::PageTableBridge;
use crate::smp::InterProcessorInterrupt;
use crate::task::{
    self, ThreadContext, IpcTransferKind,
    sys_ipc_fast_call, sys_ipc_fast_return,
};
use crate::{
    CapabilityTable, CapabilityError, CapId, Permissions,
};

// ─────────────────────────────────────────────────────────────
// Async Poll Primitive
// ─────────────────────────────────────────────────────────────

/// The result of polling an asynchronous session.
///
/// In a microkernel context, a future that returns `Pending` should
/// be re-queued by the scheduler and re-polled after the callee
/// thread signals completion (e.g., via a return syscall).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll<T> {
    /// The operation has completed with the given value.
    Ready(T),
    /// The operation is still in progress.
    Pending,
}

// ─────────────────────────────────────────────────────────────
// TransactionGuard — RAII Transaction Lifecycle
// ─────────────────────────────────────────────────────────────

/// RAII guard that ensures a fast-path IPC transaction is properly
/// cleaned up when it goes out of scope.
///
/// # Safety Guarantee
///
/// On `Drop`, this guard automatically calls `sys_ipc_fast_return` to:
///   1. Pop the activation frame from the caller's stack
///   2. Call `end_transaction` to revoke ephemeral capabilities
///   3. Unmap borrowed memory regions from the receiver's page tables
///   4. Restore the caller's saved register context
///
/// This ensures that capabilities are never leaked, even if the
/// calling task:
///   - Panics unexpectedly
///   - Returns early via the `?` operator
///   - Is cancelled by the scheduler
///   - Simply forgets to manually return the transaction
///
/// # Explicit Cleanup
///
/// Call `return_transaction()` for explicit, error-checked cleanup
/// before the guard naturally goes out of scope. After a successful
/// `return_transaction`, the `Drop` impl is a no-op.
pub struct TransactionGuard<'a, Bridge: PageTableBridge, Ipi: InterProcessorInterrupt> {
    /// Unique transaction ID for this IPC invocation.
    pub txn_id: u64,
    /// The thread that initiated the IPC call.
    caller_context: &'a mut ThreadContext,
    /// The thread that was the target of the IPC call.
    callee_context: &'a mut ThreadContext,
    /// The capability table to clean up on return
    /// (receiver's table, where ephemeral caps were inserted).
    table: &'a mut CapabilityTable,
    /// The page table bridge for hardware synchronization.
    bridge: &'a mut Bridge,
    /// The cross-core IPI mechanism for TLB shootdown.
    ipi: &'a mut Ipi,
    /// Whether the transaction is still active.
    /// Set to `false` after `return_transaction()` or on drop.
    active: bool,
}

impl<'a, Bridge: PageTableBridge, Ipi: InterProcessorInterrupt> TransactionGuard<'a, Bridge, Ipi> {
    /// Create a new `TransactionGuard` by initiating a fast-path IPC call.
    ///
    /// This internally calls `sys_ipc_fast_call`, which:
    ///   1. Allocates a unique transaction ID
    ///   2. Performs the capability transfer (borrow or handover) with
    ///      hardware page table synchronization via the bridge
    ///   3. Saves the caller's register state to an activation frame
    ///   4. Sets the callee's caller link
    ///   5. Swaps register contexts (simulated in the test environment)
    ///
    /// On success, the returned guard owns the transaction lifecycle.
    /// When the guard is dropped (or `return_transaction()` is called),
    /// the kernel automatically cleans up ephemeral capabilities and
    /// restores the caller's execution state.
    ///
    /// # Errors
    ///
    /// Returns `OutOfMemory` if the receiver's arena is full.
    /// Returns `InvalidCapability` if the target capability doesn't exist.
    /// Returns `PermissionDenied` if the sender lacks sufficient permissions.
    /// Returns `ActivationStackOverflow` if the caller's activation stack
    /// is full (max depth 8 exceeded).
    pub fn new(
        caller: &'a mut ThreadContext,
        callee: &'a mut ThreadContext,
        src_table: &'a mut CapabilityTable,
        dst_table: &'a mut CapabilityTable,
        bridge: &'a mut Bridge,
        ipi: &'a mut Ipi,
        target_cap_id: CapId,
        new_start: usize,
        new_size: usize,
        new_permissions: Permissions,
        kind: IpcTransferKind,
    ) -> Result<Self, CapabilityError> {
        let txn_id = sys_ipc_fast_call(
            caller,
            callee,
            src_table,
            dst_table,
            bridge,
            ipi,
            target_cap_id,
            new_start,
            new_size,
            new_permissions,
            kind,
        )?;

        Ok(TransactionGuard {
            txn_id,
            caller_context: caller,
            callee_context: callee,
            table: dst_table,
            bridge,
            ipi,
            active: true,
        })
    }

    /// Explicitly end the transaction by returning from the fast-path IPC.
    ///
    /// This calls `sys_ipc_fast_return`, which:
    ///   1. Validates the caller link (callee.last_caller_id matches caller)
    ///   2. Pops the activation frame from the caller's stack
    ///   3. Ends the transaction (revokes ephemeral caps + unmaps pages)
    ///   4. Restores the caller's saved register context
    ///   5. Clears the callee's caller link
    ///
    /// After a successful call, the guard is deactivated and `Drop` is a no-op.
    ///
    /// # Errors
    ///
    /// Returns `NoActiveTransaction` if the guard was already returned.
    /// Returns `PermissionDenied` if the caller link check fails.
    pub fn return_transaction(&mut self) -> Result<u64, CapabilityError> {
        if !self.active {
            return Err(CapabilityError::NoActiveTransaction);
        }
        let result = sys_ipc_fast_return(
            self.caller_context,
            self.callee_context,
            self.table,
            self.bridge,
            self.ipi,
        );
        if result.is_ok() {
            self.active = false;
        }
        result
    }

    /// Get the transaction ID.
    pub fn txn_id(&self) -> u64 {
        self.txn_id
    }

    /// Check if the transaction is still active (hasn't been returned yet).
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Get a reference to the caller's thread context.
    pub fn caller(&self) -> &ThreadContext {
        self.caller_context
    }

    /// Get a reference to the callee's thread context.
    pub fn callee(&self) -> &ThreadContext {
        self.callee_context
    }

    /// Get a reference to the capability table.
    pub fn table(&self) -> &CapabilityTable {
        self.table
    }
}

/// `Drop` implementation — automatic transaction cleanup.
///
/// If the guard is dropped while still active, `sys_ipc_fast_return`
/// is called automatically. Errors are silently ignored (panicking in
/// `Drop` would cause an abort, which is worse than a potential leak).
///
/// This is the core safety guarantee of the RAII facade: no matter how
/// a task exits — normal return, early `?`, panic, or cancellation —
/// the kernel resources are reclaimed.
impl<'a, Bridge: PageTableBridge, Ipi: InterProcessorInterrupt> Drop for TransactionGuard<'a, Bridge, Ipi> {
    fn drop(&mut self) {
        if self.active {
            let _ = sys_ipc_fast_return(
                self.caller_context,
                self.callee_context,
                self.table,
                self.bridge,
                self.ipi,
            );
            self.active = false;
        }
    }
}

// ─────────────────────────────────────────────────────────────
// SessionFuture — Async Transaction Wrapper
// ─────────────────────────────────────────────────────────────

/// An asynchronous session that wraps a `TransactionGuard` and
/// provides poll-based completion semantics.
///
/// In a microkernel async executor, a `SessionFuture` would be polled
/// after the callee thread signals completion (via a return syscall).
/// The future resolves when the transaction is complete.
///
/// If the future is dropped before completion (e.g., the awaiting task
/// is cancelled), the inner `TransactionGuard`'s `Drop` fires and
/// automatically cleans up the transaction.
///
/// # Usage
///
/// ```ignore
/// let guard = TransactionGuard::new(/* ... */)?;
/// let mut future = SessionFuture::new(guard);
///
/// // In an async executor loop:
/// match future.poll() {
///     Poll::Ready(txn_id) => { /* transaction complete */ }
///     Poll::Pending => { /* requeue and retry later */ }
/// }
///
/// // Or complete explicitly:
/// future.complete()?;
/// ```
pub struct SessionFuture<'a, Bridge: PageTableBridge, Ipi: InterProcessorInterrupt> {
    /// The inner transaction guard.
    guard: TransactionGuard<'a, Bridge, Ipi>,
    /// Whether the session has been completed.
    completed: bool,
}

impl<'a, Bridge: PageTableBridge, Ipi: InterProcessorInterrupt> SessionFuture<'a, Bridge, Ipi> {
    /// Wrap a `TransactionGuard` into an async session.
    pub fn new(guard: TransactionGuard<'a, Bridge, Ipi>) -> Self {
        SessionFuture {
            guard,
            completed: false,
        }
    }

    /// Poll the session for completion.
    ///
    /// Returns `Ready(txn_id)` if the transaction has been completed
    /// (via `complete()`), or `Pending` if it's still active.
    ///
    /// In a real executor, the callee thread would signal completion
    /// (e.g., via a syscall), and the executor would call `complete()`
    /// before re-polling this future.
    pub fn poll(&self) -> Poll<u64> {
        if self.completed {
            Poll::Ready(self.guard.txn_id())
        } else {
            Poll::Pending
        }
    }

    /// Explicitly complete the session, reclaiming all resources.
    ///
    /// This calls `return_transaction()` on the inner guard. After a
    /// successful call, resources are freed and the session is marked
    /// as completed. Subsequent `poll()` calls will return `Ready`.
    ///
    /// # Errors
    ///
    /// Propagates errors from `TransactionGuard::return_transaction`.
    pub fn complete(mut self) -> Result<u64, CapabilityError> {
        let result = self.guard.return_transaction();
        if result.is_ok() {
            self.completed = true;
        }
        result
    }

    /// Check if the session has been completed.
    pub fn is_completed(&self) -> bool {
        self.completed
    }

    /// Get a reference to the inner transaction guard.
    pub fn guard(&self) -> &TransactionGuard<'a, Bridge, Ipi> {
        &self.guard
    }

    /// Get the transaction ID.
    pub fn txn_id(&self) -> u64 {
        self.guard.txn_id()
    }

    /// Consume the future and return the inner guard without completing.
    /// The caller takes responsibility for the transaction lifecycle.
    pub fn into_guard(self) -> TransactionGuard<'a, Bridge, Ipi> {
        self.guard
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_table::test_bridges::NullBridge;
    use crate::smp::NullIPI;
    use crate::task::Registers;
    use crate::MAX_CAPS;

    // ── Helper ──────────────────────────────────────────

    /// Create a pair of thread contexts with distinct register patterns
    /// and corresponding capability tables for testing.
    fn make_test_pair(
        caller_id: u64,
        callee_id: u64,
        space_id: u32,
    ) -> (ThreadContext, ThreadContext, CapabilityTable, CapabilityTable) {
        let mut caller = ThreadContext::new(caller_id, space_id);
        let mut callee = ThreadContext::new(callee_id, space_id + 1);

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

        let mut src_table = CapabilityTable::new(space_id);
        let dst_table = CapabilityTable::new(space_id + 1);

        (caller, callee, src_table, dst_table)
    }

    fn grant_all(table: &mut CapabilityTable) -> CapId {
        table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap()
    }

    // ── TransactionGuard: Lifecycle Tests ──────────────

    #[test]
    fn test_guard_create_and_return() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let mut guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        assert!(guard.is_active());
        assert!(guard.txn_id() > 0);

        // Verify the borrow was created
        assert_eq!(guard.table().len(), 1);

        let txn_id = guard.return_transaction().unwrap();
        assert_eq!(txn_id, guard.txn_id());
        assert!(!guard.is_active());

        // Resources should be cleaned up after return
        assert_eq!(guard.table().len(), 0);
    }

    #[test]
    fn test_guard_drop_cleans_up() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        {
            let guard = TransactionGuard::new(
                &mut caller, &mut callee,
                &mut src, &mut dst, &mut bridge, &mut ipi,
                cap_id, 0x1000, 0x1000, Permissions::READ,
                IpcTransferKind::Borrow,
            ).unwrap();

            assert!(guard.is_active());
            assert_eq!(dst.len(), 1);
            // guard drops here — Drop should clean up
        }

        // After guard drops, resources should be reclaimed
        assert_eq!(dst.len(), 0);
        assert_eq!(caller.activation_depth, 0);
        assert!(callee.last_caller_id.is_none());
    }

    #[test]
    fn test_guard_double_return_errors() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let mut guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        // First return should succeed
        assert!(guard.return_transaction().is_ok());
        assert!(!guard.is_active());

        // Second return should fail — already inactive
        let result = guard.return_transaction();
        assert_eq!(result, Err(CapabilityError::NoActiveTransaction));
    }

    #[test]
    fn test_guard_handover_is_permanent() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let mut guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0, 0, Permissions::NONE,
            IpcTransferKind::Handover,
        ).unwrap();

        // Handover moved cap to dst
        assert_eq!(dst.len(), 1);
        assert_eq!(src.len(), 0);

        guard.return_transaction().unwrap();

        // Handover is permanent — cap should still be in dst after return
        assert_eq!(dst.len(), 1);
        assert!(dst.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_guard_oom_aborts_with_no_state_change() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        // Fill dst to OOM
        for _ in 0..MAX_CAPS {
            dst.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        }

        let result = TransactionGuard::<NullBridge, NullIPI>::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        );
        assert_eq!(result, Err(CapabilityError::OutOfMemory));

        // No state change — no activation pushed, no regs swapped
        assert!(caller.peek_activation().is_none());
        assert!(callee.last_caller_id.is_none());
        assert_eq!(src.len(), 1); // src still has its cap
    }

    #[test]
    fn test_guard_context_preserved_after_return() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let original_caller_regs = caller.registers;
        let cap_id = grant_all(&mut src);

        let mut guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        // After fast_call, caller has callee's regs (simulated context switch)
        assert_eq!(caller.registers.r[0], 101);

        guard.return_transaction().unwrap();

        // After return, caller's regs should be restored to originals
        assert_eq!(caller.registers.r[0], original_caller_regs.r[0]);
        assert_eq!(caller.registers.r[7], original_caller_regs.r[7]);
        assert_eq!(caller.stack_pointer, 0x7000_0000);
        assert_eq!(caller.instruction_pointer, 0x4000_0100);
    }

    // ── Guard: Drop Isolation Tests ───────────────────

    #[test]
    fn test_guard_drop_handles_handover() {
        // Dropping a guard after handover should clean up the activation
        // but NOT remove the handover cap (it's permanent, no txn_id)
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        {
            let guard = TransactionGuard::new(
                &mut caller, &mut callee,
                &mut src, &mut dst, &mut bridge, &mut ipi,
                cap_id, 0, 0, Permissions::NONE,
                IpcTransferKind::Handover,
            ).unwrap();

            assert!(guard.is_active());
            assert_eq!(dst.len(), 1);
            assert_eq!(src.len(), 0);
            // Drop should call fast_return, which calls end_transaction
            // end_transaction only removes caps with matching txn_id
            // Handover creates caps with txn_id: None, so they survive
        }

        // Activation cleaned up
        assert_eq!(caller.activation_depth, 0);
        assert!(callee.last_caller_id.is_none());

        // Handover caps are permanent — should still be in dst
        assert_eq!(dst.len(), 1);
        assert!(dst.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_guard_multiple_independent_transactions() {
        // Two guards for separate transactions — each cleans up independently
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller_a, mut callee_a, mut src_a, mut dst_a) = make_test_pair(1, 2, 10);
        let cap_a = grant_all(&mut src_a);

        let (mut caller_b, mut callee_b, mut src_b, mut dst_b) = make_test_pair(3, 4, 20);
        let cap_b = grant_all(&mut src_b);

        let mut guard_a = TransactionGuard::new(
            &mut caller_a, &mut callee_a,
            &mut src_a, &mut dst_a, &mut bridge, &mut ipi,
            cap_a, 0x1000, 0x100, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        let mut guard_b = TransactionGuard::new(
            &mut caller_b, &mut callee_b,
            &mut src_b, &mut dst_b, &mut bridge, &mut ipi,
            cap_b, 0x2000, 0x100, Permissions::WRITE,
            IpcTransferKind::Borrow,
        ).unwrap();

        // Both transactions active
        assert!(guard_a.is_active());
        assert!(guard_b.is_active());
        assert_ne!(guard_a.txn_id(), guard_b.txn_id());

        // Return in reverse order
        guard_b.return_transaction().unwrap();
        assert!(!guard_b.is_active());
        assert_eq!(dst_b.len(), 0);

        guard_a.return_transaction().unwrap();
        assert!(!guard_a.is_active());
        assert_eq!(dst_a.len(), 0);
    }

    // ── SessionFuture Tests ───────────────────────────

    #[test]
    fn test_future_poll_pending_before_complete() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        let future = SessionFuture::new(guard);
        assert!(!future.is_completed());

        // Poll before completion should return Pending
        assert_eq!(future.poll(), Poll::Pending);
    }

    #[test]
    fn test_future_complete_and_poll_ready() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();
        let txn_id = guard.txn_id();

        let mut future = SessionFuture::new(guard);
        assert!(!future.is_completed());

        // Complete the future
        let result = future.complete();
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), txn_id);

        // Now poll should return Ready
        assert!(future.is_completed());
        assert_eq!(future.poll(), Poll::Ready(txn_id));
    }

    #[test]
    fn test_future_drop_cleans_up_resources() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        {
            let guard = TransactionGuard::new(
                &mut caller, &mut callee,
                &mut src, &mut dst, &mut bridge, &mut ipi,
                cap_id, 0x1000, 0x1000, Permissions::READ,
                IpcTransferKind::Borrow,
            ).unwrap();

            let _future = SessionFuture::new(guard);
            // future dropped here without completing
            // Inner guard's Drop should clean up the transaction
        }

        // Resources should be reclaimed
        assert_eq!(dst.len(), 0);
        assert_eq!(caller.activation_depth, 0);
        assert!(callee.last_caller_id.is_none());
    }

    #[test]
    fn test_future_into_guard_transfers_ownership() {
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        let future = SessionFuture::new(guard);

        // Extract the guard back
        let mut guard_back = future.into_guard();
        assert!(guard_back.is_active());

        // Now we can return it manually
        guard_back.return_transaction().unwrap();
        assert!(!guard_back.is_active());
        assert_eq!(dst.len(), 0);
    }

    #[test]
    fn test_future_complete_after_drop_guard_active() {
        // Test that even if future is completed and guard is consumed,
        // the resources are properly cleaned up and Drop is a no-op
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let (mut caller, mut callee, mut src, mut dst) = make_test_pair(1, 2, 10);
        let cap_id = grant_all(&mut src);

        let guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut src, &mut dst, &mut bridge, &mut ipi,
            cap_id, 0x1000, 0x1000, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        let future = SessionFuture::new(guard);
        future.complete().unwrap();

        // After complete, resources released
        assert_eq!(dst.len(), 0);
    }

    // ── Edge Case: Nested Transactions ────────────────

    #[test]
    fn test_nested_guards_unwind_correctly() {
        // A → B → C with two TransactionGuards
        // Guard 1: A→B call, Guard 2: B→C call
        // Drop Guard 2 → B→C return, then Drop Guard 1 → A→B return
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let mut thread_a = ThreadContext::new(1, 1);
        let mut thread_b = ThreadContext::new(2, 2);
        let mut thread_c = ThreadContext::new(3, 3);
        let mut table_a = CapabilityTable::new(1);
        let mut table_b = CapabilityTable::new(2);
        let mut table_c = CapabilityTable::new(3);

        let cap_a = table_a.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let cap_b = table_b.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        // A → B
        let guard_ab = TransactionGuard::new(
            &mut thread_a, &mut thread_b,
            &mut table_a, &mut table_b, &mut bridge, &mut ipi,
            cap_a, 0x1000, 0x100, Permissions::READ,
            IpcTransferKind::Borrow,
        ).unwrap();

        // B → C (manually — B is now "active" as callee of A)
        let guard_bc = TransactionGuard::new(
            &mut thread_b, &mut thread_c,
            &mut table_b, &mut table_c, &mut bridge, &mut ipi,
            cap_b, 0x2000, 0x100, Permissions::WRITE,
            IpcTransferKind::Borrow,
        ).unwrap();

        assert_eq!(table_b.len(), 2); // B's own cap + borrow from A
        assert_eq!(table_c.len(), 1); // borrow from B

        // Unwind: C first, then A (LIFO — like Drop order)
        drop(guard_bc);
        assert_eq!(table_c.len(), 0); // C's borrow cleaned up
        assert_eq!(thread_b.activation_depth, 1); // Still has A→B activation

        drop(guard_ab);
        assert_eq!(table_b.len(), 1); // A's borrow gone, B's own cap remains
        assert!(!table_a.is_empty()); // A still has its cap
        assert_eq!(thread_a.activation_depth, 0);
        assert!(thread_b.last_caller_id.is_none());
    }

    // ── SMP / IPI Tracking Tests through User Facade ──

    #[test]
    fn test_guard_ipi_tracking_through_handover() {
        use crate::smp::TrackingIPI;

        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);

        // Set active cores to verify IPI propagation through the facade
        sender.set_active_cores(0b0001);
        receiver.set_active_cores(0b0010);

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        let mut caller = ThreadContext::new(1, 1);
        let mut callee = ThreadContext::new(2, 2);

        let guard = TransactionGuard::new(
            &mut caller, &mut callee,
            &mut sender, &mut receiver, &mut bridge, &mut ipi,
            cap_id, 0, 0, Permissions::NONE,
            IpcTransferKind::Handover,
        ).unwrap();

        // handover_capability triggered IPI broadcasts through the facade.
        // Should have broadcasts for both sender and receiver spaces.
        let records = ipi.shootdowns.borrow();
        assert!(records.len() >= 2);
        for (mask, _, _, _) in records.iter() {
            assert_eq!(*mask, 0b0011); // union of sender (0b0001) | receiver (0b0010)
        }

        guard.return_transaction().unwrap();
    }
}
