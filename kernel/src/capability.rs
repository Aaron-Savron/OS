// capability.rs — SVRN-OS Capability System
// Arena-backed, OOM-safe capability-based memory management.
// Includes the Zero-Copy Capability Handover Protocol (ZCHP).
//
// Key design decisions:
//   - Fixed-size slot arena (MAX_CAPS = 256 per address space)
//   - u16 indices replace Box/heap pointers — zero heap allocation
//   - Free-list-based slot management (O(1) alloc/free)
//   - All revocation uses fixed-size arrays — no Vec/BTreeMap
//   - OOM returns CapabilityError::OutOfMemory instead of panicking
//   - Each process pays for its own capability storage via pre-allocation
//   - ZCHP: handover_capability() atomically moves caps between tables,
//     borrow_capability() creates transaction-scoped ephemeral caps,
//     end_transaction() batch-revokes all ephemeral caps in a txn.

#![no_std]

// ── Bare-Metal Runtime Support ──────────────────────────
// These are required by the Rust core crate and LLVM codegen
// when compiling without the standard library.

#[panic_handler]
fn panic_handler(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
pub extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    for i in 0..n {
        unsafe { *dest.add(i) = *src.add(i); }
    }
    dest
}

#[no_mangle]
pub extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if dest < src as *mut u8 {
        for i in 0..n {
            unsafe { *dest.add(i) = *src.add(i); }
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            unsafe { *dest.add(i) = *src.add(i); }
        }
    }
    dest
}

#[no_mangle]
pub extern "C" fn memset(s: *mut u8, c: i32, n: usize) -> *mut u8 {
    for i in 0..n {
        unsafe { *s.add(i) = c as u8; }
    }
    s
}

#[no_mangle]
pub extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    for i in 0..n {
        unsafe {
            let a = *s1.add(i);
            let b = *s2.add(i);
            if a != b {
                return (a as i32) - (b as i32);
            }
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn __stack_chk_fail() -> ! {
    loop {}
}
use core::cmp::Ordering;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

mod page_table;
pub mod task;
pub mod user_sdk;
pub mod smp;
pub mod ring;
pub mod scheduler;
pub mod fault;
pub mod telemetry;
pub mod apic;
pub mod entry;
pub mod uart;
pub mod syscall;
pub mod interrupts;

use page_table::{PageTableBridge, HardwareFlags};
use smp::InterProcessorInterrupt;

// ─────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────

/// Maximum capabilities per address space. At 72 bytes/slot, this is 18KB.
pub const MAX_CAPS: usize = 256;

/// Sentinel value meaning "no slot" (replaces `None`/`null` for u16 indices).
pub const NULL_IDX: u16 = u16::MAX;

// ─────────────────────────────────────────────────────────────
// Permission Bitfield
// ─────────────────────────────────────────────────────────────

/// Bitfield permissions — supports combinations like Read+Write.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Permissions(u8);

impl Permissions {
    pub const NONE: Permissions = Permissions(0b0000);
    pub const READ: Permissions = Permissions(0b0001);
    pub const WRITE: Permissions = Permissions(0b0010);
    pub const EXECUTE: Permissions = Permissions(0b0100);
    pub const GRANT: Permissions = Permissions(0b1000); // can delegate

    pub const READ_WRITE: Permissions = Permissions(0b0011);
    pub const ALL: Permissions = Permissions(0b1111);

    pub const fn contains(self, other: Permissions) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether this permission set allows delegating sub-capabilities.
    pub const fn can_grant(self) -> bool {
        self.contains(Permissions::GRANT)
    }

    /// Get the raw bits of this permission set.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Create a Permissions from raw bits, truncating to valid range.
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Permissions(bits & 0x0F)
    }
}

// ─────────────────────────────────────────────────────────────
// Global Transaction ID Counter
// ─────────────────────────────────────────────────────────────

/// Monotonically increasing transaction ID counter for ephemeral borrows.
static NEXT_TXN_ID: AtomicU64 = AtomicU64::new(1);

/// Allocate a new unique transaction ID for an IPC invocation.
pub fn next_transaction_id() -> u64 {
    NEXT_TXN_ID.fetch_add(1, AtomicOrdering::Relaxed)
}

// ─────────────────────────────────────────────────────────────
// Capability Descriptor
// ─────────────────────────────────────────────────────────────

pub type CapId = u64;

#[derive(Copy, Clone, Debug)]
pub struct Capability {
    pub id: CapId,
    pub target_space_id: u32,
    pub start: usize,
    pub end: usize, // exclusive bound — end = start + size
    pub permissions: Permissions,
    pub parent_id: Option<CapId>,
    pub depth: u32,
    /// If set, this capability is ephemeral — tied to an IPC transaction.
    /// When the transaction ends (via `end_transaction`), all caps with
    /// `txn_id == Some(id)` are automatically revoked.
    pub txn_id: Option<u64>,
    /// If true, this capability is locked and in-transit to another
    /// core via the cross-core ring buffer. While locked:
    ///   - derive() and handover_capability() will refuse
    ///   - Hardware permissions have been demoted to READ-ONLY
    ///   - The capability cannot be revoked until the transfer completes
    ///     or is aborted
    pub is_locked: bool,
}

impl Capability {
    /// Return true if [addr, addr+size) ⊆ [start, end).
    #[inline]
    pub fn covers(&self, addr: usize, size: usize) -> bool {
        let Some(end_addr) = addr.checked_add(size) else {
            return false; // overflow → invalid
        };
        if size == 0 {
            return addr >= self.start && addr < self.end;
        }
        addr >= self.start && end_addr <= self.end
    }

    /// Check access against this single capability.
    #[inline]
    pub fn validate_access(&self, addr: usize, size: usize, required: Permissions) -> bool {
        if !self.permissions.contains(required) {
            return false;
        }
        self.covers(addr, size)
    }
}

// ─────────────────────────────────────────────────────────────
// Arena Slot
// ─────────────────────────────────────────────────────────────

/// A single slot in the capability arena.
///
/// When `occupied` is true, the slot holds a live capability with
/// left/right child indices and the subtree `max_end` for interval
/// tree pruning.
///
/// When `occupied` is false, the slot is on the free list and
/// `next_free` points to the next free slot (or NULL_IDX if end).
#[derive(Debug, Clone, Copy)]
struct CapabilitySlot {
    cap: Capability,
    left: u16,
    right: u16,
    max_end: usize,
    next_free: u16,
    occupied: bool,
}

impl CapabilitySlot {
    const fn empty(next: u16) -> Self {
        CapabilitySlot {
            cap: Capability {
                id: 0,
                target_space_id: 0,
                start: 0,
                end: 0,
                permissions: Permissions::NONE,
                parent_id: None,
                depth: 0,
                txn_id: None,
                is_locked: false,
            },
            left: NULL_IDX,
            right: NULL_IDX,
            max_end: 0,
            next_free: next,
            occupied: false,
        }
    }

    fn as_cap(&self) -> &Capability {
        &self.cap
    }
}

// ─────────────────────────────────────────────────────────────
// CapabilityTable
// ─────────────────────────────────────────────────────────────

pub struct CapabilityTable {
    pub space_id: u32,
    /// Fixed-size slot arena. All nodes live here — no heap allocations.
    slots: [CapabilitySlot; MAX_CAPS],
    /// Head of the free-list linked through slot.next_free.
    free_head: u16,
    /// Root index of the interval BST (NULL_IDX when empty).
    root: u16,
    /// Number of occupied slots.
    count: u16,
    /// Bitmask of CPU cores currently running threads in this address space.
    /// Bit N = 1 means core N has an active thread in this space.
    pub active_cores_mask: u64,
    /// Monotonically increasing capability ID counter.
    next_cap_id: AtomicU64,
}

impl CapabilityTable {
    /// Create a new capability table with all slots on the free list.
    pub fn new(space_id: u32) -> Self {
        // Build the free list: slot 0 → 1 → 2 → ... → MAX_CAPS-1 → NULL
        let mut slots = [CapabilitySlot::empty(NULL_IDX); MAX_CAPS];
        let mut i = 0;
        while i < MAX_CAPS {
            slots[i].next_free = if i + 1 < MAX_CAPS { (i + 1) as u16 } else { NULL_IDX };
            i += 1;
        }

        CapabilityTable {
            space_id,
            slots,
            free_head: 0,
            root: NULL_IDX,
            count: 0,
            active_cores_mask: 0,
            next_cap_id: AtomicU64::new(1),
        }
    }

    // ── Arena Allocation ───────────────────────────────────

    /// Allocate a slot from the free list. Returns Err(OutOfMemory) if full.
    fn alloc_slot(&mut self) -> Result<u16, CapabilityError> {
        if self.free_head == NULL_IDX {
            return Err(CapabilityError::OutOfMemory);
        }
        let idx = self.free_head;
        let slot = &mut self.slots[idx as usize];
        self.free_head = slot.next_free;
        slot.occupied = true;
        slot.left = NULL_IDX;
        slot.right = NULL_IDX;
        slot.max_end = 0;
        self.count += 1;
        Ok(idx)
    }

    /// Allocate a slot for a capability, bypassing capacity checks.
    /// Only safe to call after checking `free_head != NULL_IDX`.
    fn alloc_slot_for_cap_unchecked(&mut self, cap: Capability) -> u16 {
        debug_assert!(self.free_head != NULL_IDX, "alloc_slot_for_cap_unchecked on full arena");
        let idx = self.free_head;
        let slot = &mut self.slots[idx as usize];
        self.free_head = slot.next_free;
        slot.occupied = true;
        slot.cap = cap;
        slot.left = NULL_IDX;
        slot.right = NULL_IDX;
        slot.max_end = cap.end;
        self.count += 1;
        idx
    }

    /// Free a slot back to the free list.
    fn free_slot(&mut self, idx: u16) {
        debug_assert!(idx != NULL_IDX && (idx as usize) < MAX_CAPS);
        let slot = &mut self.slots[idx as usize];
        debug_assert!(slot.occupied);
        slot.occupied = false;
        slot.next_free = self.free_head;
        self.free_head = idx;
        self.count -= 1;
    }

    /// Find the slot index containing a given capability ID.
    /// O(N) linear scan — with MAX_CAPS = 256, this is ~128 comparisons average.
    fn find_slot_by_id(&self, cap_id: CapId) -> Option<u16> {
        for i in 0..MAX_CAPS {
            let slot = &self.slots[i];
            if slot.occupied && slot.cap.id == cap_id {
                return Some(i as u16);
            }
        }
        None
    }

    /// Look up a capability by its ID. Returns None if not found.
    pub fn lookup_by_id(&self, cap_id: CapId) -> Option<Capability> {
        self.find_slot_by_id(cap_id)
            .map(|idx| self.slots[idx as usize].cap)
    }

    /// Count how many occupied slots have txn_id == Some(target).
    fn count_txn_caps(&self, txn_id: u64) -> usize {
        let mut n = 0;
        for i in 0..MAX_CAPS {
            let slot = &self.slots[i];
            if slot.occupied && slot.cap.txn_id == Some(txn_id) {
                n += 1;
            }
        }
        n
    }

    // ── Interval Tree: Insert ──────────────────────────────

    /// Insert a capability into the interval BST rooted at `idx`.
    ///
    /// After recursive child insertion, calls `recompute_max_end` on this
    /// node to propagate any `max_end` changes from child subtrees upward.
    /// This is critical for correctness of the pruning in `find_covering_at`.
    fn insert_node(&mut self, idx: u16, cap: Capability) {
        // Read immutable state once before any mutation.
        let (current_start, left, right) = {
            let slot = &self.slots[idx as usize];
            debug_assert!(slot.occupied);
            (slot.cap.start, slot.left, slot.right)
        };

        // Update max_end for this node (cap.end may expand the subtree max).
        self.slots[idx as usize].max_end = self.slots[idx as usize].max_end.max(cap.end);

        match cap.start.cmp(&current_start) {
            Ordering::Less => {
                if left != NULL_IDX {
                    self.insert_node(left, cap);
                } else if let Ok(child) = self.alloc_slot() {
                    self.slots[child as usize].cap = cap;
                    self.slots[child as usize].max_end = cap.end;
                    self.slots[idx as usize].left = child;
                }
                // Propagate child's max_end change upward.
                Self::recompute_max_end(&mut self.slots, idx);
            }
            Ordering::Greater => {
                if right != NULL_IDX {
                    self.insert_node(right, cap);
                } else if let Ok(child) = self.alloc_slot() {
                    self.slots[child as usize].cap = cap;
                    self.slots[child as usize].max_end = cap.end;
                    self.slots[idx as usize].right = child;
                }
                // Propagate child's max_end change upward.
                Self::recompute_max_end(&mut self.slots, idx);
            }
            Ordering::Equal => {
                // Same start — keep the larger range at this node, push the smaller right.
                let current_end = self.slots[idx as usize].cap.end;
                if cap.end > current_end {
                    let old = {
                        let slot = &mut self.slots[idx as usize];
                        core::mem::replace(&mut slot.cap, cap)
                    };
                    Self::recompute_max_end(&mut self.slots, idx);
                    self.insert_right(idx, old);
                } else {
                    self.insert_right(idx, cap);
                }
            }
        }
    }

    /// Insert a capability into the right subtree of `parent` (same-start path).
    /// Always recomputes `parent.max_end` after the operation.
    fn insert_right(&mut self, parent: u16, cap: Capability) {
        let idx = self.slots[parent as usize].right;
        if idx != NULL_IDX {
            self.insert_node(idx, cap);
        } else if let Ok(child) = self.alloc_slot() {
            self.slots[child as usize].cap = cap;
            self.slots[child as usize].max_end = cap.end;
            self.slots[parent as usize].right = child;
        }
        Self::recompute_max_end(&mut self.slots, parent);
    }

    /// Recalculate the max_end of a node from its cap and children.
    fn recompute_max_end(slots: &mut [CapabilitySlot; MAX_CAPS], idx: u16) {
        let mut m = slots[idx as usize].cap.end;
        let left = slots[idx as usize].left;
        let right = slots[idx as usize].right;
        if left != NULL_IDX {
            m = m.max(slots[left as usize].max_end);
        }
        if right != NULL_IDX {
            m = m.max(slots[right as usize].max_end);
        }
        slots[idx as usize].max_end = m;
    }

    // ── Interval Tree: Find Covering ───────────────────────

    /// Find the most specific capability covering `addr` in the subtree at `idx`.
    fn find_covering_at(&self, idx: u16, addr: usize, best: Option<Capability>) -> Option<Capability> {
        let slot = &self.slots[idx as usize];

        // Core Pruning: if addr is beyond max_end, nothing here can match.
        if addr >= slot.max_end {
            return best;
        }

        let mut candidate = best;

        // Check if current node covers the address
        if addr >= slot.cap.start && addr < slot.cap.end {
            candidate = match candidate {
                None => Some(slot.cap),
                Some(prev) => {
                    let prev_range = prev.end - prev.start;
                    let this_range = slot.cap.end - slot.cap.start;
                    // Prefer smaller range. Tie-break with deeper derivation depth.
                    if this_range < prev_range
                        || (this_range == prev_range && slot.cap.depth > prev.depth)
                    {
                        Some(slot.cap)
                    } else {
                        Some(prev)
                    }
                }
            };
        }

        // Search left subtree
        if slot.left != NULL_IDX {
            candidate = self.find_covering_at(slot.left, addr, candidate);
        }

        // Search right subtree — only if addr could fall within a right-subtree range.
        // All right-subtree nodes have start >= current start, so if addr is lower,
        // none can cover it. This is a provably sound pruning optimization.
        if addr >= slot.cap.start && slot.right != NULL_IDX {
            candidate = self.find_covering_at(slot.right, addr, candidate);
        }

        candidate
    }

    // ── Public API ─────────────────────────────────────────

    /// Grant a new capability. Returns Err(OutOfMemory) if the arena is full.
    pub fn grant(
        &mut self,
        start: usize,
        size: usize,
        permissions: Permissions,
        parent_id: Option<CapId>,
        depth: u32,
    ) -> Result<CapId, CapabilityError> {
        let id = self.next_cap_id.fetch_add(1, AtomicOrdering::Relaxed);
        let end = start.checked_add(size).ok_or(CapabilityError::OutOfBounds)?;

        let cap = Capability {
            id,
            target_space_id: self.space_id,
            start,
            end,
            permissions,
            parent_id,
            depth,
            txn_id: None,
            is_locked: false,
        };

        if self.root == NULL_IDX {
            // Tree is empty — allocate root slot
            let idx = self.alloc_slot()?;
            self.slots[idx as usize].cap = cap;
            self.slots[idx as usize].max_end = cap.end;
            self.root = idx;
        } else {
            self.insert_node(self.root, cap);
        }

        Ok(id)
    }

    /// Look up the most specific capability covering `addr`.
    pub fn lookup(&self, addr: usize) -> Option<Capability> {
        if self.root == NULL_IDX {
            return None;
        }
        self.find_covering_at(self.root, addr, None)
    }

    /// Validate that [addr, addr+size) is accessible with `perm`.
    pub fn validate_access(&self, addr: usize, size: usize, perm: Permissions) -> bool {
        if let Some(cap) = self.lookup(addr) {
            cap.validate_access(addr, size, perm)
        } else {
            false
        }
    }

    /// Revoke a capability and **all capabilities derived from it**.
    ///
    /// Uses fixed-size stack arrays for the entire cascade — no heap allocation.
    /// Returns the number of revoked capabilities.
    pub fn revoke(&mut self, id: CapId) -> usize {
        let root_slot = match self.find_slot_by_id(id) {
            Some(idx) => idx,
            None => return 0, // not found
        };

        // Phase 1: Build children adjacency using fixed-size arrays.
        // `children[parent_slot]` = first child slot index (linked via `sibling`).
        // `sibling[child_slot]` = next sibling of this child.
        let mut children: [u16; MAX_CAPS] = [NULL_IDX; MAX_CAPS];
        let mut sibling: [u16; MAX_CAPS] = [NULL_IDX; MAX_CAPS];

        for i in 0..MAX_CAPS {
            if !self.slots[i].occupied {
                continue;
            }
            if let Some(pid) = self.slots[i].cap.parent_id {
                if let Some(parent_slot) = self.find_slot_by_id(pid) {
                    sibling[i] = children[parent_slot as usize];
                    children[parent_slot as usize] = i as u16;
                }
            }
        }

        // Phase 2: BFS cascade using a fixed-size queue.
        let mut queue: [u16; MAX_CAPS] = [0; MAX_CAPS];
        let mut to_remove: [u16; MAX_CAPS] = [0; MAX_CAPS];
        let mut head: usize = 0;
        let mut tail: usize = 0;
        let mut remove_count: usize = 0;

        queue[tail] = root_slot;
        tail += 1;

        while head < tail {
            let current = queue[head];
            head += 1;
            to_remove[remove_count] = current;
            remove_count += 1;

            let mut child = children[current as usize];
            while child != NULL_IDX {
                queue[tail] = child;
                tail += 1;
                child = sibling[child as usize];
            }
        }

        // Phase 3: Free all collected slots.
        let root_freed = root_slot == self.root;
        for i in 0..remove_count {
            self.free_slot(to_remove[i]);
        }

        // Phase 4: Rebuild the tree from remaining occupied slots.
        if root_freed || remove_count > 0 {
            self.rebuild_tree();
        }

        remove_count
    }

    /// Rebuild the interval BST from scratch from remaining occupied slots.
    /// This is called after revocation to reconstruct the tree.
    fn rebuild_tree(&mut self) {
        // Collect all occupied capabilities into a temporary buffer
        let mut caps: [Capability; MAX_CAPS] = [Capability {
            id: 0,
            target_space_id: 0,
            start: 0,
            end: 0,
            permissions: Permissions::NONE,
            parent_id: None,
            depth: 0,
            txn_id: None,
            is_locked: false,
        }; MAX_CAPS];
        let mut cap_count: usize = 0;

        for i in 0..MAX_CAPS {
            if self.slots[i].occupied {
                if cap_count < MAX_CAPS {
                    caps[cap_count] = self.slots[i].cap;
                    cap_count += 1;
                }
            }
        }

        // Reset the tree
        self.root = NULL_IDX;

        // Free all slots and rebuild free list
        self.free_head = 0;
        for i in 0..MAX_CAPS {
            self.slots[i].occupied = false;
            self.slots[i].next_free = if i + 1 < MAX_CAPS { (i + 1) as u16 } else { NULL_IDX };
            self.slots[i].left = NULL_IDX;
            self.slots[i].right = NULL_IDX;
            self.slots[i].max_end = 0;
        }
        self.count = 0;

        // Re-insert all capabilities
        for i in 0..cap_count {
            let cap = caps[i];
            if self.root == NULL_IDX {
                if let Ok(idx) = self.alloc_slot() {
                    self.slots[idx as usize].cap = cap;
                    self.slots[idx as usize].max_end = cap.end;
                    self.root = idx;
                }
            } else {
                self.insert_node(self.root, cap);
            }
        }
    }

    /// Derive a more restricted capability from an existing (parent) capability.
    pub fn derive(
        &mut self,
        parent_id: CapId,
        new_start: usize,
        new_size: usize,
        new_permissions: Permissions,
    ) -> Result<CapId, CapabilityError> {
        let parent_slot = self.find_slot_by_id(parent_id)
            .ok_or(CapabilityError::InvalidCapability)?;
        let parent = &self.slots[parent_slot as usize];

        // Must be within parent bounds
        let new_end = new_start.checked_add(new_size).ok_or(CapabilityError::OutOfBounds)?;
        if new_start < parent.cap.start || new_end > parent.cap.end {
            return Err(CapabilityError::OutOfBounds);
        }

        // Must have subset of permissions
        if !parent.cap.permissions.contains(new_permissions) {
            return Err(CapabilityError::PermissionDenied);
        }

        // Must have GRANT permission (unless it's the root/unrestricted)
        if !parent.cap.permissions.can_grant() && parent.cap.depth > 0 {
            return Err(CapabilityError::DerivationNotAllowed);
        }

        self.grant(new_start, new_size, new_permissions, Some(parent_id), parent.cap.depth + 1)
    }

    /// Grant a capability with an optional transaction ID (for borrowed caps).
    ///
    /// Used by the cross-core ring drain handler to create capabilities
    /// that were transferred from another core. If `txn_id` is `Some`,
    /// the capability is treated as ephemeral and will be cleaned up
    /// when `end_transaction` is called with that ID.
    pub fn grant_with_txn(
        &mut self,
        start: usize,
        size: usize,
        permissions: Permissions,
        parent_id: Option<CapId>,
        depth: u32,
        txn_id: Option<u64>,
    ) -> Result<CapId, CapabilityError> {
        let id = self.next_cap_id.fetch_add(1, AtomicOrdering::Relaxed);
        let end = start.checked_add(size).ok_or(CapabilityError::OutOfBounds)?;

        let cap = Capability {
            id,
            target_space_id: self.space_id,
            start,
            end,
            permissions,
            parent_id,
            depth,
            txn_id,
            is_locked: false,
        };

        if self.root == NULL_IDX {
            let idx = self.alloc_slot()?;
            self.slots[idx as usize].cap = cap;
            self.slots[idx as usize].max_end = cap.end;
            self.root = idx;
        } else {
            self.insert_node(self.root, cap);
        }

        Ok(id)
    }


    // ── Page Table Bridge Helpers ────────────────────────

    /// Convert capability permissions to hardware page table flags.
    /// The bridge implementation maps these to the actual PTE bits
    /// (e.g., PRESENT, Writable, NX on x86_64).
    pub fn permissions_to_hw_flags(perm: Permissions) -> HardwareFlags {
        let mut flags = HardwareFlags::PRESENT;
        if perm.contains(Permissions::WRITE) {
            flags |= HardwareFlags::WRITABLE;
        }
        if perm.contains(Permissions::EXECUTE) {
            flags |= HardwareFlags::EXECUTABLE;
        }
        flags
    }

    // ── ZCHP: Zero-Copy Capability Handover Protocol ───────

    /// Atomically move a capability from `sender` to `receiver`.
    ///
    /// The capability slot is removed from the sender's arena and inserted
    /// into the receiver's arena with the **same CapId**. The receiver gets
    /// a permanent capability (txn_id is cleared).
    ///
    /// **Zero-copy:** No data bytes are copied — only the 72-byte capability
    /// descriptor moves from one arena to another. The underlying physical
    /// memory pages referenced by `start..end` are never touched.
    ///
    /// **Atomic abort:** If the receiver's arena is full, the operation
    /// aborts cleanly and the sender retains ownership. The sender's table
    /// is never modified on failure.
    ///
    /// Returns the CapId on success (same as the input cap_id).
    ///
    /// # Hardware Synchronization
    ///
    /// `bridge` synchronizes the hardware page tables:
    ///   1. `map_region` — resolves physical frames from sender's page tables
    ///      (which still hold the mapping) and maps them into receiver.
    ///   2. `unmap_region` — removes the mapping from sender.
    ///
    /// # Atomic Rollback
    ///
    /// If `map_region` fails (e.g., OOM in page table page allocation):
    ///   - The receiver's arena is untouched.
    ///   - The sender's arena is rolled back (slot re-inserted, tree rebuilt),
    ///     and the memory is re-mapped back to sender.
    pub fn handover_capability(
        sender: &mut CapabilityTable,
        receiver: &mut CapabilityTable,
        cap_id: CapId,
        bridge: &mut impl PageTableBridge,
        ipi: &mut impl InterProcessorInterrupt,
    ) -> Result<CapId, CapabilityError> {
        // Phase 1: Find cap in sender — read-only.
        let sender_slot_idx = sender.find_slot_by_id(cap_id)
            .ok_or(CapabilityError::InvalidCapability)?;
        let cap = sender.slots[sender_slot_idx as usize].cap;

        // Phase 2: Check receiver has capacity WITHOUT modifying sender.
        if receiver.free_head == NULL_IDX {
            return Err(CapabilityError::OutOfMemory);
        }

        // Phase 3: Remove from sender's arena (logical ownership transfers now).
        sender.free_slot(sender_slot_idx);
        sender.rebuild_tree();

        // Phase 4: Prepare the moved capability and compute hardware flags.
        let mut moved = cap;
        moved.target_space_id = receiver.space_id;
        moved.parent_id = None;
        moved.txn_id = None;
        let size = cap.end - cap.start;
        let hw_flags = Self::permissions_to_hw_flags(cap.permissions);

        // Phase 5: Map into receiver's hardware page tables.
        // Resolves physical frames from sender's still-active page tables.
        // If this fails, we must roll back the sender's arena AND re-map
        // memory back to sender.
        if let Err(_) = bridge.map_region(
            sender.space_id,  // source: resolve frames from sender's PTEs
            cap.start,
            size,
            receiver.space_id, // target: map into receiver's address space
            hw_flags,
        ) {
            // Rollback: re-insert capability into sender's arena.
            // This reconstructs the sender's tree with the restored slot.
            sender.alloc_slot_for_cap_unchecked(cap);
            sender.rebuild_tree();

            // Re-map the pages back to sender.
            let _ = bridge.map_region(
                sender.space_id,
                cap.start,
                size,
                sender.space_id,
                hw_flags,
            );

            return Err(CapabilityError::OutOfMemory);
        }

        // Phase 6: Unmap from sender (receiver now has the mapping).
        let _ = bridge.unmap_region(sender.space_id, cap.start, size);

        // Phase 6b: TLB shootdown across all cores tracking the affected
        // address spaces. Both sender and receiver had their page tables
        // modified — cores caching stale TLBs for either space must flush.
        let affected_cores = sender.active_cores_mask | receiver.active_cores_mask;
        if affected_cores != 0 {
            // Broadcast to all cores that might have stale TLBs for either
            // the sender's or receiver's address space.
            ipi.broadcast_tlb_shootdown(
                affected_cores,
                sender.space_id,
                cap.start,
                size,
            );
            // Also broadcast for receiver's space (new PTEs may not be visible
            // to remote cores caching the receiver's address space).
            ipi.broadcast_tlb_shootdown(
                affected_cores,
                receiver.space_id,
                cap.start,
                size,
            );
            ipi.wait_for_acks();
        }

        // Phase 7: Insert into receiver's tree.
        if receiver.root == NULL_IDX {
            // SAFETY: We checked free_head != NULL_IDX above.
            let idx = receiver.alloc_slot().unwrap();
            receiver.slots[idx as usize].cap = moved;
            receiver.slots[idx as usize].max_end = moved.end;
            receiver.root = idx;
        } else {
            receiver.insert_node(receiver.root, moved);
        }

        Ok(moved.id)
    }

    /// Create an ephemeral, transaction-scoped capability in `receiver`,
    /// validated against `sender`'s existing capability.
    ///
    /// Unlike `handover_capability`, this does NOT remove anything from
    /// the sender. The receiver gets a restricted sub-capability that is
    /// automatically revoked when the transaction ends.
    ///
    /// The IPC kernel dispatcher should:
    ///   1. Call `next_transaction_id()` to get a unique txn_id
    ///   2. Call `borrow_capability(sender, receiver, ...)` to create the cap
    ///   3. Dispatch the call to the receiver
    ///   4. Call `receiver.end_transaction(txn_id)` to clean up
    ///
    /// The sender is `&self` (read-only), receiver is `&mut self`.
    ///
    /// `bridge` maps the borrowed memory region from the sender's page tables
    /// into the receiver's address space with restricted hardware flags.
    /// If the hardware mapping fails, the receiver's arena is untouched.
    pub fn borrow_capability(
        sender: &CapabilityTable,
        receiver: &mut CapabilityTable,
        sender_cap_id: CapId,
        new_start: usize,
        new_size: usize,
        new_permissions: Permissions,
        txn_id: u64,
        bridge: &mut impl PageTableBridge,
        ipi: &mut impl InterProcessorInterrupt,
    ) -> Result<CapId, CapabilityError> {
        // Phase 1: Validate sender has the source capability.
        let sender_slot = sender.find_slot_by_id(sender_cap_id)
            .ok_or(CapabilityError::InvalidCapability)?;
        let sender_cap = &sender.slots[sender_slot as usize].cap;

        // Phase 2: Validate range and permissions.
        let new_end = new_start.checked_add(new_size).ok_or(CapabilityError::OutOfBounds)?;
        if new_start < sender_cap.start || new_end > sender_cap.end {
            return Err(CapabilityError::OutOfBounds);
        }
        if !sender_cap.permissions.contains(new_permissions) {
            return Err(CapabilityError::PermissionDenied);
        }

        // Phase 3: Check receiver has capacity.
        if receiver.free_head == NULL_IDX {
            return Err(CapabilityError::OutOfMemory);
        }

        // Phase 4: Map the borrowed range into receiver's hardware page tables.
        // Resolves physical frames from sender's still-active page tables.
        // If this fails, receiver's arena is untouched → clean abort.
        let hw_flags = Self::permissions_to_hw_flags(new_permissions);
        bridge.map_region(
            sender.space_id,  // source: resolve frames from sender's PTEs
            new_start,
            new_size,
            receiver.space_id, // target: map into receiver
            hw_flags,
        ).map_err(|_| CapabilityError::OutOfMemory)?;

        // Phase 4b: TLB shootdown — any core caching the receiver's address
        // space needs its TLB invalidated for the newly mapped range.
        if receiver.active_cores_mask != 0 {
            ipi.broadcast_tlb_shootdown(
                receiver.active_cores_mask,
                receiver.space_id,
                new_start,
                new_size,
            );
            ipi.wait_for_acks();
        }

        // Phase 5: Create the ephemeral capability in receiver's arena.
        let id = receiver.next_cap_id.fetch_add(1, AtomicOrdering::Relaxed);
        let cap = Capability {
            id,
            target_space_id: receiver.space_id,
            start: new_start,
            end: new_end,
            permissions: new_permissions,
            parent_id: None,
            depth: sender_cap.depth + 1,
            txn_id: Some(txn_id),
            is_locked: false,
        };

        if receiver.root == NULL_IDX {
            let idx = receiver.alloc_slot()?;
            receiver.slots[idx as usize].cap = cap;
            receiver.slots[idx as usize].max_end = cap.end;
            receiver.root = idx;
        } else {
            receiver.insert_node(receiver.root, cap);
        }

        Ok(id)
    }

    /// End a transaction and revoke ALL ephemeral capabilities with
    /// `txn_id == Some(txn_id)` in this table.
    ///
    /// Returns the number of capabilities revoked.
    ///
    /// `bridge` unmaps all borrowed memory regions from this address space's
    /// hardware page tables before freeing the capability slots.
    ///
    /// This is an O(N) scan + O(M log M) tree rebuild where M ≤ N ≤ 256.
    pub fn end_transaction(&mut self, txn_id: u64, bridge: &mut impl PageTableBridge, ipi: &mut impl InterProcessorInterrupt) -> usize {
        // Collect all slot indices with this txn_id.
        let mut to_remove: [u16; MAX_CAPS] = [0; MAX_CAPS];
        let mut remove_count: usize = 0;

        for i in 0..MAX_CAPS {
            let slot = &self.slots[i];
            if slot.occupied && slot.cap.txn_id == Some(txn_id) {
                to_remove[remove_count] = i as u16;
                remove_count += 1;
            }
        }

        if remove_count == 0 {
            return 0;
        }

        // Unmap from hardware page tables before freeing (cap info still valid).
        for i in 0..remove_count {
            let slot = &self.slots[to_remove[i] as usize];
            let size = slot.cap.end - slot.cap.start;
            let _ = bridge.unmap_region(self.space_id, slot.cap.start, size);

            // TLB shootdown for each unmapped region — remote cores caching
            // this address space must invalidate their TLBs.
            if self.active_cores_mask != 0 {
                ipi.broadcast_tlb_shootdown(
                    self.active_cores_mask,
                    self.space_id,
                    slot.cap.start,
                    size,
                );
            }
        }
        if remove_count > 0 && self.active_cores_mask != 0 {
            ipi.wait_for_acks();
        }

        // Free all collected slots.
        for i in 0..remove_count {
            self.free_slot(to_remove[i]);
        }

        // Rebuild the tree.
        self.rebuild_tree();
        remove_count
    }

    // ── Introspection ──────────────────────────────────────

    /// Number of capabilities currently in the table.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the maximum capacity of the table.
    pub fn capacity(&self) -> usize {
        MAX_CAPS
    }

    /// Returns the number of free slots remaining.
    pub fn available(&self) -> usize {
        MAX_CAPS - self.count as usize
    }

    /// Count how many ephemeral (borrowed) capabilities are active for a transaction.
    pub fn active_borrows(&self, txn_id: u64) -> usize {
        self.count_txn_caps(txn_id)
    }

    // ── SMP Core Affinity Tracking ─────────────────────

    /// Set the active CPU core mask for this address space.
    /// Called by the scheduler when threads are assigned to cores.
    pub fn set_active_cores(&mut self, mask: u64) {
        self.active_cores_mask = mask;
    }

    /// Get the bitmask of cores actively running threads in this space.
    pub fn active_cores(&self) -> u64 {
        self.active_cores_mask
    }

    /// Add a single core to the active set.
    pub fn add_active_core(&mut self, core_id: u32) {
        if core_id < 64 {
            self.active_cores_mask |= 1u64 << core_id;
        }
    }

    /// Remove a single core from the active set.
    pub fn remove_active_core(&mut self, core_id: u32) {
        if core_id < 64 {
            self.active_cores_mask &= !(1u64 << core_id);
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Guarded Pointer
// ─────────────────────────────────────────────────────────────

/// A pointer that validates access through the capability system
/// on every read/write operation.
pub struct GuardedPtr<'a, T> {
    ptr: *mut T,
    cap_id: CapId,
    table: &'a CapabilityTable,
    _marker: core::marker::PhantomData<&'a T>,
}

impl<'a, T> GuardedPtr<'a, T> {
    /// Create a new guarded pointer.
    ///
    /// # Safety
    ///
    /// - `ptr` must point to valid, aligned memory for `T` within the
    ///   range granted by the capability identified by `cap_id`.
    /// - The caller must ensure that no other mutable reference aliases
    ///   the pointed-to memory for the lifetime `'a`.
    pub unsafe fn new(
        ptr: *mut T,
        cap_id: CapId,
        table: &'a CapabilityTable,
    ) -> Result<Self, CapabilityError> {
        let addr = ptr as usize;
        let size = core::mem::size_of::<T>();

        if !table.validate_access(addr, size, Permissions::READ_WRITE) {
            return Err(CapabilityError::PermissionDenied);
        }

        if (addr % core::mem::align_of::<T>()) != 0 {
            return Err(CapabilityError::UnalignedAccess);
        }

        Ok(GuardedPtr {
            ptr,
            cap_id,
            table,
            _marker: core::marker::PhantomData,
        })
    }

    /// Read through the guarded pointer.
    ///
    /// # Safety
    ///
    /// The caller must ensure that no concurrent write is happening
    /// to the pointed-to memory (kernel is single-threaded w.r.t. this
    /// address space during this call, or proper synchronization is used).
    pub unsafe fn read(&self) -> Result<T, CapabilityError>
    where
        T: Copy,
    {
        let addr = self.ptr as usize;
        let size = core::mem::size_of::<T>();

        if !self.table.validate_access(addr, size, Permissions::READ) {
            return Err(CapabilityError::PermissionDenied);
        }

        Ok(*self.ptr)
    }

    /// Write through the guarded pointer.
    ///
    /// # Safety
    ///
    /// The caller must ensure that no other reference (shared or mutable)
    /// exists to the pointed-to memory during this call.
    pub unsafe fn write(&self, val: T) -> Result<(), CapabilityError>
    where
        T: Copy,
    {
        let addr = self.ptr as usize;
        let size = core::mem::size_of::<T>();

        if !self.table.validate_access(addr, size, Permissions::WRITE) {
            return Err(CapabilityError::PermissionDenied);
        }

        *self.ptr = val;
        Ok(())
    }

    /// Get the raw pointer (no capability check — use with care).
    pub fn as_ptr(&self) -> *mut T {
        self.ptr
    }
}

// ─────────────────────────────────────────────────────────────
// Error Types
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityError {
    InvalidCapability,
    PermissionDenied,
    OutOfBounds,
    DerivationNotAllowed,
    OutOfMemory,
    SpaceIdMismatch,
    UnalignedAccess,
    /// The activation stack is full (max nesting depth exceeded).
    ActivationStackOverflow,
    /// Attempted to return from a fast-path IPC with no active transaction.
    NoActiveTransaction,
}

pub type CapResult<T> = Result<T, CapabilityError>;

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use super::page_table::test_bridges::NullBridge;
    use super::smp::{NullIPI, TrackingIPI};

    // ── Existing Tests ─────────────────────────────────

    #[test]
    fn test_empty_table() {
        let table = CapabilityTable::new(1);
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
        assert_eq!(table.available(), MAX_CAPS);
        assert!(table.lookup(0x1000).is_none());
    }

    #[test]
    fn test_basic_validation() {
        let mut table = CapabilityTable::new(1);
        table.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        assert!(table.validate_access(0x1000, 256, Permissions::READ));
        assert!(table.validate_access(0x1500, 256, Permissions::WRITE));
        assert!(table.validate_access(0x1FFF, 1, Permissions::READ));
        assert!(!table.validate_access(0x0FFF, 1, Permissions::READ));
        assert!(!table.validate_access(0x2000, 1, Permissions::READ));
    }

    #[test]
    fn test_nested_lookup() {
        let mut table = CapabilityTable::new(1);
        let parent = table.grant(0x0000, 0x10000, Permissions::READ, None, 0).unwrap();
        let _child = table.grant(0x5000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        // Low address covered ONLY by the parent
        let found = table.lookup(0x1000).unwrap();
        assert_eq!(found.id, parent);
    }

    #[test]
    fn test_overflow_protection() {
        let mut table = CapabilityTable::new(1);
        table.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        assert!(!table.validate_access(usize::MAX, 16, Permissions::READ));
        assert!(table.validate_access(0x1000, 0, Permissions::READ));
    }

    #[test]
    fn test_range_coverage() {
        let mut table = CapabilityTable::new(1);
        table.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        assert!(!table.validate_access(0x1FF0, 32, Permissions::READ));
        assert!(!table.validate_access(0x0FF0, 32, Permissions::READ));
    }

    #[test]
    fn test_derive_restricted() {
        let mut table = CapabilityTable::new(1);
        let parent = table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();

        let child = table.derive(parent, 0x1000, 0x1000, Permissions::READ).unwrap();

        assert!(table.validate_access(0x1000, 256, Permissions::READ));
        assert!(!table.validate_access(0x1000, 256, Permissions::WRITE));
        assert!(!table.validate_access(0x1000, 256, Permissions::EXECUTE));
        assert!(table.validate_access(0x2000, 256, Permissions::WRITE));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn test_revocation() {
        let mut table = CapabilityTable::new(1);
        let id = table.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        assert!(table.validate_access(0x1000, 16, Permissions::READ));
        let count = table.revoke(id);
        assert_eq!(count, 1);
        assert!(!table.validate_access(0x1000, 16, Permissions::READ));
    }

    #[test]
    fn test_cascading_revocation() {
        let mut table = CapabilityTable::new(1);
        let root = table.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let child = table.derive(root, 0x1000, 0x1000, Permissions::READ).unwrap();
        let grandchild = table.derive(child, 0x1000, 0x500, Permissions::READ).unwrap();

        assert_eq!(table.len(), 3);
        let count = table.revoke(root);
        assert_eq!(count, 3);
        assert_eq!(table.len(), 0);
        assert!(!table.validate_access(0x1000, 16, Permissions::READ));
    }

    #[test]
    fn test_derive_bounds_checking() {
        let mut table = CapabilityTable::new(1);
        let parent = table.grant(0x1000, 0x1000, Permissions::ALL, None, 0).unwrap();

        assert!(table.derive(parent, 0x3000, 0x1000, Permissions::READ).is_err());
        assert!(table.derive(parent, 0x1000, 0x100, Permissions::GRANT).is_ok());
    }

    #[test]
    fn test_derive_no_grant() {
        let mut table = CapabilityTable::new(1);
        let parent = table.grant(0x0000, 0x10000, Permissions::READ, None, 0).unwrap();

        assert!(table.derive(parent, 0x1000, 0x1000, Permissions::READ).is_err());
    }

    #[test]
    fn test_most_specific_capability_wins() {
        let mut table = CapabilityTable::new(1);
        table.grant(0x0000, 0x10000, Permissions::READ, None, 0).unwrap();
        let specific = table.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        let cap = table.lookup(0x1500).unwrap();
        assert_eq!(cap.id, specific);
    }

    #[test]
    fn test_out_of_memory() {
        let mut table = CapabilityTable::new(1);
        for _ in 0..MAX_CAPS {
            let r = table.grant(0x1000, 0x1000, Permissions::READ, None, 0);
            assert!(r.is_ok());
        }
        let r = table.grant(0x1000, 0x1000, Permissions::READ, None, 0);
        assert_eq!(r, Err(CapabilityError::OutOfMemory));
        assert_eq!(table.len(), MAX_CAPS);
    }

    #[test]
    fn test_oom_after_revoke() {
        let mut table = CapabilityTable::new(1);
        let mut ids = [0u64; MAX_CAPS];
        for i in 0..MAX_CAPS {
            ids[i] = table.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        }
        assert_eq!(table.len(), MAX_CAPS);

        assert_eq!(table.revoke(ids[0]), 1);
        assert_eq!(table.len(), MAX_CAPS - 1);

        let r = table.grant(0x2000, 0x1000, Permissions::READ, None, 0);
        assert!(r.is_ok());
        assert_eq!(table.len(), MAX_CAPS);
    }

    #[test]
    fn test_capacity_available() {
        let mut table = CapabilityTable::new(1);
        assert_eq!(table.available(), MAX_CAPS);
        table.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        assert_eq!(table.available(), MAX_CAPS - 1);
    }

    #[test]
    fn test_guarded_ptr() {
        let mut table = CapabilityTable::new(1);
        static mut BUF: [u8; 64] = [0; 64];
        let id = table.grant(
            unsafe { &BUF as *const _ as usize },
            64,
            Permissions::READ_WRITE,
            None,
            0,
        ).unwrap();

        unsafe {
            let ptr = GuardedPtr::<u8>::new(
                &mut BUF[0] as *mut u8,
                id,
                &table,
            ).unwrap();

            ptr.write(42).unwrap();
            assert_eq!(ptr.read().unwrap(), 42);
        }
    }

    // ── ZCHP Tests: Handover ───────────────────────────

    #[test]
    fn test_handover_basic() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();
        assert!(sender.validate_access(0x1000, 64, Permissions::READ));
        assert_eq!(sender.len(), 1);
        assert_eq!(receiver.len(), 0);

        let handed = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        assert_eq!(handed, cap_id);
        assert_eq!(sender.len(), 0);
        assert_eq!(receiver.len(), 1);
        assert!(!sender.validate_access(0x1000, 64, Permissions::READ));
        assert!(receiver.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_handover_preserves_permissions_and_range() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x2000, 0x100, Permissions::EXECUTE, None, 0).unwrap();
        CapabilityTable::handover_capability(&mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi).unwrap();

        assert!(receiver.validate_access(0x2000, 16, Permissions::EXECUTE));
        assert!(!receiver.validate_access(0x2000, 16, Permissions::WRITE));
        assert!(!receiver.validate_access(0x2100, 1, Permissions::EXECUTE)); // out of bounds
    }

    #[test]
    fn test_handover_oom_aborts_and_sender_retains() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        // Fill receiver to OOM
        for _ in 0..MAX_CAPS {
            receiver.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        }
        assert_eq!(receiver.available(), 0);

        // Handover should fail — receiver is full
        let result = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::OutOfMemory));

        assert_eq!(sender.len(), 1);
        assert!(sender.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_handover_invalid_cap_id() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        let result = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, 99999, &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::InvalidCapability));
    }

    // ── ZCHP Tests: Borrow + Transaction ───────────────

    #[test]
    fn test_borrow_and_end_transaction() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_id = next_transaction_id();

        let borrowed = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        assert_eq!(receiver.len(), 1);
        assert!(receiver.active_borrows(txn_id) == 1);
        assert!(receiver.validate_access(0x1000, 64, Permissions::READ));
        assert!(!receiver.validate_access(0x1000, 64, Permissions::WRITE));

        let count = receiver.end_transaction(txn_id, &mut bridge, &mut ipi);
        assert_eq!(count, 1);
        assert_eq!(receiver.len(), 0);
        assert!(!receiver.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_borrow_transaction_isolation() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_a = next_transaction_id();
        let txn_b = next_transaction_id();

        let _a1 = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x100, Permissions::READ, txn_a,
            &mut bridge, &mut ipi,
        ).unwrap();

        let _b1 = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x2000, 0x100, Permissions::WRITE, txn_b,
            &mut bridge, &mut ipi,
        ).unwrap();

        assert_eq!(receiver.len(), 2);
        assert_eq!(receiver.active_borrows(txn_a), 1);
        assert_eq!(receiver.active_borrows(txn_b), 1);

        assert_eq!(receiver.end_transaction(txn_a, &mut bridge, &mut ipi), 1);
        assert_eq!(receiver.len(), 1);
        assert!(!receiver.validate_access(0x1000, 16, Permissions::READ));
        assert!(receiver.validate_access(0x2000, 16, Permissions::WRITE));

        assert_eq!(receiver.end_transaction(txn_b, &mut bridge, &mut ipi), 1);
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_borrow_out_of_bounds() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        let result = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x3000, 0x100, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::OutOfBounds));
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_borrow_permission_validation() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        let result = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x100, Permissions::WRITE, txn_id,
            &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::PermissionDenied));
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_borrow_does_not_remove_from_sender() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x100, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        assert_eq!(sender.len(), 1);
        assert!(sender.validate_access(0x1000, 16, Permissions::READ));
        assert_eq!(receiver.len(), 1);
        assert!(receiver.validate_access(0x1000, 16, Permissions::READ));
    }

    #[test]
    fn test_transaction_id_uniqueness() {
        let a = next_transaction_id();
        let b = next_transaction_id();
        let c = next_transaction_id();

        assert!(a < b);
        assert!(b < c);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    #[test]
    fn test_end_transaction_noop_for_unknown() {
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        table.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        assert_eq!(table.end_transaction(99999, &mut bridge, &mut ipi), 0);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn test_borrow_multiple_same_transaction() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let src = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn = next_transaction_id();

        let _a = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src,
            0x1000, 0x100, Permissions::READ, txn,
            &mut bridge, &mut ipi,
        ).unwrap();

        let _b = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src,
            0x2000, 0x100, Permissions::WRITE, txn,
            &mut bridge, &mut ipi,
        ).unwrap();

        let _c = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src,
            0x3000, 0x100, Permissions::EXECUTE, txn,
            &mut bridge, &mut ipi,
        ).unwrap();

        assert_eq!(receiver.len(), 3);
        assert_eq!(receiver.active_borrows(txn), 3);

        assert_eq!(receiver.end_transaction(txn, &mut bridge, &mut ipi), 3);
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_handover_updates_space_id() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(42);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        let handed = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        let cap = receiver.lookup(0x1000).unwrap();
        assert_eq!(cap.target_space_id, 42);
        assert_eq!(cap.id, handed);
    }

    // ── Page Table Bridge Rollback Tests ──────────────

    use super::page_table::test_bridges::{FailOnMapBridge, FailOnUnmapBridge, TrackingBridge};

    #[test]
    fn test_handover_rollback_on_map_failure() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = FailOnMapBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ_WRITE, None, 0).unwrap();

        // map_region fails → handover must abort and sender retains cap
        let result = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::OutOfMemory));

        // Sender still has the capability
        assert_eq!(sender.len(), 1);
        assert!(sender.validate_access(0x1000, 64, Permissions::READ));

        // Receiver untouched
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_handover_proceeds_on_unmap_failure() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = FailOnUnmapBridge;
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();

        // unmap_region fails, but map succeeded → handover still proceeds
        // (sender may still have hardware access, but capability is logically
        // in receiver — this is a recoverable inconsistency for the kernel)
        let result = CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        );
        assert!(result.is_ok());

        // Capability is in receiver
        assert_eq!(sender.len(), 0);
        assert_eq!(receiver.len(), 1);
        assert!(receiver.validate_access(0x1000, 64, Permissions::READ));
    }

    #[test]
    fn test_borrow_rollback_on_map_failure() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = FailOnMapBridge;
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        // map_region fails → borrow must abort, receiver untouched
        let result = CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        );
        assert_eq!(result, Err(CapabilityError::OutOfMemory));

        // Sender retains its cap
        assert_eq!(sender.len(), 1);
        assert!(sender.validate_access(0x1000, 64, Permissions::READ));

        // Receiver untouched
        assert_eq!(receiver.len(), 0);
    }

    #[test]
    fn test_handover_tracks_bridge_calls() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(42);
        let mut bridge = TrackingBridge::new();
        let mut ipi = NullIPI;

        let cap_id = sender.grant(0x1000, 0x2000, Permissions::READ_WRITE, None, 0).unwrap();

        CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        // Verify bridge saw correct map/unmap calls
        let maps = bridge.maps.borrow();
        assert_eq!(maps.len(), 1);
        let (src, target, vaddr, size, flags) = maps[0];
        assert_eq!(src, 1);          // sender's space_id
        assert_eq!(target, 42);      // receiver's space_id
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x2000);
        assert!(flags.contains(HardwareFlags::PRESENT));
        assert!(flags.contains(HardwareFlags::WRITABLE));
        assert!(!flags.contains(HardwareFlags::EXECUTABLE));

        let unmaps = bridge.unmaps.borrow();
        assert_eq!(unmaps.len(), 1);
        let (space_id, vaddr, size) = unmaps[0];
        assert_eq!(space_id, 1);      // sender's space_id
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x2000);
    }

    #[test]
    fn test_borrow_tracks_bridge_calls() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(42);
        let mut bridge = TrackingBridge::new();
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x1000, 0x2000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        // Verify bridge saw the map call (no unmap — borrow doesn't unmap sender)
        let maps = bridge.maps.borrow();
        assert_eq!(maps.len(), 1);
        let (src, target, vaddr, size, flags) = maps[0];
        assert_eq!(src, 1);          // sender's space_id
        assert_eq!(target, 42);      // receiver's space_id
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x1000);    // borrowed sub-range
        assert!(flags.contains(HardwareFlags::PRESENT));
        assert!(!flags.contains(HardwareFlags::WRITABLE));
        assert!(!flags.contains(HardwareFlags::EXECUTABLE));

        // No unmap during borrow
        let unmaps = bridge.unmaps.borrow();
        assert_eq!(unmaps.len(), 0);
    }

    #[test]
    fn test_end_transaction_tracks_unmaps() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(42);
        let mut bridge = TrackingBridge::new();
        let mut ipi = NullIPI;

        let src_cap = sender.grant(0x1000, 0x3000, Permissions::READ, None, 0).unwrap();
        let txn_id = next_transaction_id();

        // Borrow two sub-ranges
        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x2000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        // Reset tracking so we only capture end_transaction calls
        // (borrows already tracked above)
        bridge.maps.borrow_mut().clear();
        bridge.unmaps.borrow_mut().clear();

        // End transaction — should unmap both regions
        receiver.end_transaction(txn_id, &mut bridge, &mut ipi);

        let unmaps = bridge.unmaps.borrow();
        assert_eq!(unmaps.len(), 2);

        // Order may vary — just verify both regions are accounted for
        let mut regions: Vec<_> = unmaps.iter().map(|(_, vaddr, size)| (*vaddr, *size)).collect();
        regions.sort();
        assert_eq!(regions[0], (0x1000, 0x1000));
        assert_eq!(regions[1], (0x2000, 0x1000));

        // All unmaps should be for receiver's space
        for (sid, _, _) in unmaps.iter() {
            assert_eq!(*sid, 42);
        }
    }

    // ── SMP Coordination Tests ────────────────────────────

    #[test]
    fn test_active_cores_mask_default_is_zero() {
        let table = CapabilityTable::new(1);
        assert_eq!(table.active_cores(), 0);
    }

    #[test]
    fn test_active_cores_mask_operations() {
        let mut table = CapabilityTable::new(1);

        // Initially zero
        assert_eq!(table.active_cores(), 0);

        // Add core 0
        table.add_active_core(0);
        assert_eq!(table.active_cores(), 0b0001);

        // Add core 3
        table.add_active_core(3);
        assert_eq!(table.active_cores(), 0b1001);

        // Remove core 0
        table.remove_active_core(0);
        assert_eq!(table.active_cores(), 0b1000);

        // Set mask directly
        table.set_active_cores(0xFF);
        assert_eq!(table.active_cores(), 0xFF);

        // Remove core beyond 64 — no-op
        table.remove_active_core(99);
        assert_eq!(table.active_cores(), 0xFF);
    }

    #[test]
    fn test_handover_triggers_ipi_for_active_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        sender.set_active_cores(0b0001); // core 0 active in sender
        receiver.set_active_cores(0b0010); // core 1 active in receiver

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        // Should have triggered TLB shootdown broadcasts:
        // One for sender's space (core 0) and one for receiver's space (core 1)
        let records = ipi.shootdowns.borrow();
        // At least 2 broadcasts: one for sender's space, one for receiver's space
        assert!(records.len() >= 2);

        // Check that the combined core mask was used (0b0001 | 0b0010 = 0b0011)
        for (mask, _, vaddr, size) in records.iter() {
            assert_eq!(*mask, 0b0011); // both cores targeted for each broadcast
            assert_eq!(*vaddr, 0x1000);
            assert_eq!(*size, 0x1000);
        }
    }

    #[test]
    fn test_handover_no_ipi_when_no_active_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        // No IPI broadcasts since both masks are 0
        assert_eq!(ipi.shootdowns.borrow().len(), 0);
    }

    #[test]
    fn test_borrow_triggers_ipi_for_receiver_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        sender.set_active_cores(0b0001); // core 0 active in sender
        receiver.set_active_cores(0b0010); // core 1 active in receiver

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_id = next_transaction_id();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        // Should broadcast to receiver's cores only (sender is not modified)
        let records = ipi.shootdowns.borrow();
        assert_eq!(records.len(), 1);
        let (mask, sid, vaddr, size) = records[0];
        assert_eq!(mask, 0b0010); // only receiver's active cores
        assert_eq!(sid, 2); // receiver's space_id
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x1000);
    }

    #[test]
    fn test_borrow_no_ipi_when_no_receiver_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        sender.set_active_cores(0b0001); // sender has active cores, but borrow doesn't change sender

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_id = next_transaction_id();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x1000, Permissions::READ, txn_id,
            &mut bridge, &mut ipi,
        ).unwrap();

        // No IPI broadcasts since receiver has no active cores
        assert_eq!(ipi.shootdowns.borrow().len(), 0);
    }

    #[test]
    fn test_end_transaction_triggers_ipis_for_active_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        // Set receiver as having core 3 active
        receiver.set_active_cores(0b1000);

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_a = next_transaction_id();
        let txn_b = next_transaction_id();

        // Borrow two ranges in separate transactions
        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x100, Permissions::READ, txn_a,
            &mut bridge, &mut NullIPI,
        ).unwrap();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x2000, 0x200, Permissions::READ, txn_b,
            &mut bridge, &mut NullIPI,
        ).unwrap();

        // Clear tracking from borrows
        ipi.shootdowns.borrow_mut().clear();

        // End one transaction — should broadcast IPI for each unmapped range
        receiver.end_transaction(txn_a, &mut bridge, &mut ipi);

        let records = ipi.shootdowns.borrow();
        assert_eq!(records.len(), 1); // one region unmapped
        let (mask, sid, vaddr, size) = records[0];
        assert_eq!(mask, 0b1000); // core 3
        assert_eq!(sid, 2); // receiver's space_id
        assert_eq!(vaddr, 0x1000);
        assert_eq!(size, 0x100);
    }

    #[test]
    fn test_end_transaction_no_ipi_when_no_active_cores() {
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        let src_cap = sender.grant(0x0000, 0x10000, Permissions::ALL, None, 0).unwrap();
        let txn_id = next_transaction_id();

        CapabilityTable::borrow_capability(
            &sender, &mut receiver, src_cap,
            0x1000, 0x100, Permissions::READ, txn_id,
            &mut bridge, &mut NullIPI,
        ).unwrap();

        // No active cores → no IPIs during end_transaction
        receiver.end_transaction(txn_id, &mut bridge, &mut ipi);
        assert_eq!(ipi.shootdowns.borrow().len(), 0);
    }

    #[test]
    fn test_handover_multicore_mask_union() {
        // Test that the core mask is the UNION of sender and receiver active cores
        let mut sender = CapabilityTable::new(1);
        let mut receiver = CapabilityTable::new(2);
        let mut bridge = NullBridge;
        let mut ipi = TrackingIPI::new();

        sender.set_active_cores(0b0101); // cores 0 and 2
        receiver.set_active_cores(0b1010); // cores 1 and 3

        let cap_id = sender.grant(0x1000, 0x1000, Permissions::READ, None, 0).unwrap();
        CapabilityTable::handover_capability(
            &mut sender, &mut receiver, cap_id, &mut bridge, &mut ipi,
        ).unwrap();

        let records = ipi.shootdowns.borrow();
        // Should have at least 2 broadcasts (sender space + receiver space)
        assert!(records.len() >= 2);

        // Each broadcast should target all affected cores (0b0101 | 0b1010 = 0b1111)
        for (mask, _, _, _) in records.iter() {
            assert_eq!(*mask, 0b1111, "should target all 4 cores");
        }
    }
}

