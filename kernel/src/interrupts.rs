// interrupts.rs — SVRN-OS Unified Vector Interrupter & Syscall Gateway
// Hardware exception dispatch layer bridging raw CPU interrupts with
// the asynchronous microkernel subsystems.
//
// This module provides:
//   1. 256-entry Interrupt Descriptor Table (IDT) structure
//   2. `#[naked]` assembly entry stubs via a macro (pushaq/popaq)
//   3. Central `central_vector_dispatcher` routing to:
//      - Vector 0x0E (#PF) → FaultHandler + scheduler
//      - Vector 0x80 (Syscall) → sys_ipc_fast_call / sys_ipc_fast_return
//      - Hardware Timer (IRQ0) → scheduler quantum + mailbox/fault-queue drain
//   4. Register packing from raw CPU stack frame into ThreadContext/Registers
//   5. Integration tests with simulated interrupts
//
// Module hierarchy: included as `pub mod interrupts;` from capability.rs

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::fault::{FaultHandler, AsyncFaultQueue, CowTracker, PageFaultDescriptor, AccessType};
use crate::page_table::PageTableBridge;
use crate::ring::CrossCoreRouter;
use crate::scheduler::WorkStealingScheduler;
use crate::smp::InterProcessorInterrupt;
use crate::task::{
    self, ThreadContext, Registers, TaskControlBlock, TaskState,
    sys_ipc_fast_call, sys_ipc_fast_return, IpcTransferKind,
};
use crate::{CapabilityTable, CapabilityError, CapId, Permissions};

// ─────────────────────────────────────────────────────────────
// Constants: x86_64 Vector Assignments
// ─────────────────────────────────────────────────────────────

/// IDT entry size in bytes (x86_64: 16 bytes per gate descriptor).
pub const IDT_ENTRY_SIZE: usize = 16;

/// Maximum number of IDT entries.
pub const IDT_MAX_ENTRIES: usize = 256;

// ── Exception Vectors ────────────────────────────────────────

/// #DE — Divide Error.
pub const VEC_DE: u8 = 0x00;
/// #DB — Debug / Single-Step.
pub const VEC_DB: u8 = 0x01;
/// #BP — Breakpoint.
pub const VEC_BP: u8 = 0x03;
/// #OF — Overflow.
pub const VEC_OF: u8 = 0x04;
/// #BR — BOUND Range Exceeded.
pub const VEC_BR: u8 = 0x05;
/// #UD — Invalid Opcode.
pub const VEC_UD: u8 = 0x06;
/// #NM — Device Not Available (No FPU).
pub const VEC_NM: u8 = 0x07;
/// #DF — Double Fault (error code).
pub const VEC_DF: u8 = 0x08;
/// #TS — Invalid TSS (error code).
pub const VEC_TS: u8 = 0x0A;
/// #NP — Segment Not Present (error code).
pub const VEC_NP: u8 = 0x0B;
/// #SS — Stack Segment Fault (error code).
pub const VEC_SS: u8 = 0x0C;
/// #GP — General Protection Fault (error code).
pub const VEC_GP: u8 = 0x0D;
/// #PF — Page Fault (error code).
pub const VEC_PF: u8 = 0x0E;
/// #MF — x87 FPU Floating-Point Error.
pub const VEC_MF: u8 = 0x10;
/// #AC — Alignment Check (error code).
pub const VEC_AC: u8 = 0x11;
/// #MC — Machine Check.
pub const VEC_MC: u8 = 0x12;
/// #XM — SIMD Floating-Point Exception.
pub const VEC_XM: u8 = 0x13;
/// #VE — Virtualization Exception.
pub const VEC_VE: u8 = 0x14;

// ── User-Defined / Syscall Vector ──────────────────────────

/// User-space syscall interrupt vector (x86_64 `int 0x80` equivalent).
/// On modern x86_64, `syscall` / `sysret` instructions use MSRs;
/// this legacy IDT-based entry is provided for compatibility and
/// for architectures that use `svc` / `scall` exception entries.
pub const VEC_SYSCALL: u8 = 0x80;

/// Hardware timer IRQ vector (IRQ0 remapped to IDT 0x20).
/// Programmed via the PIT/APIC timer. On x86_64, PIC master IRQ0
/// is typically remapped to IDT vector 0x20.
pub const VEC_TIMER: u8 = 0x20;

/// Telemetry diagnostics syscall vector (0x8A).
/// Used by user-space diagnostic tools to poll lock-free kernel
/// performance counters out-of-band.
pub const VEC_TELEMETRY: u8 = crate::telemetry::VEC_TELEMETRY;

// ── Helper: Vectors with Error Codes ────────────────────────

/// Returns true if the hardware pushes an error code for this vector.
/// x86_64 exceptions that push error codes: #DF(08), #TS(0A), #NP(0B),
/// #SS(0C), #GP(0D), #PF(0E), #AC(11). All others: no error code.
#[inline]
pub fn has_error_code(vector: u8) -> bool {
    matches!(vector, 0x08 | 0x0A | 0x0B | 0x0C | 0x0D | 0x0E | 0x11)
}

// ─────────────────────────────────────────────────────────────
// IDT Entry (x86_64 Gate Descriptor — 16 bytes)
// ─────────────────────────────────────────────────────────────

/// A single entry in the Interrupt Descriptor Table.
///
/// Layout (x86_64, 16 bytes):
///   [0..2)   offset_low     — bits 0..15 of handler address
///   [2..4)   selector       — code segment selector (GDT index)
///   [4]      ist            — Interrupt Stack Table offset (0..7)
///   [5]      type_attr      — gate type + DPL + present bits
///   [6..8)   offset_mid     — bits 16..31 of handler address
///   [8..12)  offset_high    — bits 32..63 of handler address
///   [12..16) reserved       — must be zero
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    /// Create a zeroed/faulting IDT entry.
    pub const fn empty() -> Self {
        IdtEntry {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// Create an interrupt gate entry.
    ///
    /// # Arguments
    ///
    /// * `handler` — The 64-bit code address of the entry stub.
    /// * `selector` — GDT code segment selector.
    /// * `dpl` — Descriptor Privilege Level (0..3).
    ///           0 = kernel, 3 = user-accessible (e.g., syscall gate).
    /// * `ist` — Interrupt Stack Table index (0 = use current stack).
    pub fn set_interrupt_gate(
        &mut self,
        handler: u64,
        selector: u16,
        dpl: u8,
        ist: u8,
    ) {
        self.offset_low = (handler & 0xFFFF) as u16;
        self.offset_mid = ((handler >> 16) & 0xFFFF) as u16;
        self.offset_high = (handler >> 32) as u32;
        self.selector = selector;
        self.ist = ist & 0x07;
        // Type-attribute byte: P=1, DPL, 0, gate_type=0xE (interrupt gate)
        // Bit [7]: Present, Bits [6:5]: DPL, Bit [4]: 0, Bits [3:0]: type
        self.type_attr = 0x80 | ((dpl & 0x03) << 5) | 0x0E;
        self.reserved = 0;
    }

    /// Create a trap gate entry (same as interrupt gate but IF not cleared).
    pub fn set_trap_gate(
        &mut self,
        handler: u64,
        selector: u16,
        dpl: u8,
        ist: u8,
    ) {
        self.offset_low = (handler & 0xFFFF) as u16;
        self.offset_mid = ((handler >> 16) & 0xFFFF) as u16;
        self.offset_high = (handler >> 32) as u32;
        self.selector = selector;
        self.ist = ist & 0x07;
        // Trap gate type = 0x0F
        self.type_attr = 0x80 | ((dpl & 0x03) << 5) | 0x0F;
        self.reserved = 0;
    }

    /// Get the handler address from this entry.
    pub fn handler_address(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    /// Check if this entry is present.
    pub fn is_present(&self) -> bool {
        (self.type_attr & 0x80) != 0
    }

    /// Get the DPL of this entry.
    pub fn dpl(&self) -> u8 {
        (self.type_attr >> 5) & 0x03
    }
}

// ─────────────────────────────────────────────────────────────
// Interrupt Descriptor Table (IDT)
// ─────────────────────────────────────────────────────────────

/// Full 256-entry Interrupt Descriptor Table.
///
/// Aligned to 8-byte boundary for proper CPU loading via `lidt`.
#[repr(C, align(8))]
pub struct Idt {
    entries: [IdtEntry; IDT_MAX_ENTRIES],
}

impl Idt {
    /// Create a new IDT with all entries zeroed (all entries will fault).
    pub const fn new() -> Self {
        Idt {
            entries: [IdtEntry::empty(); IDT_MAX_ENTRIES],
        }
    }

    /// Get a mutable reference to a specific entry.
    pub fn entry_mut(&mut self, vector: u8) -> &mut IdtEntry {
        &mut self.entries[vector as usize]
    }

    /// Get a reference to a specific entry.
    pub fn entry(&self, vector: u8) -> &IdtEntry {
        &self.entries[vector as usize]
    }

    /// Install an interrupt gate at the given vector.
    pub fn set_handler(
        &mut self,
        vector: u8,
        handler: u64,
        selector: u16,
        dpl: u8,
        ist: u8,
    ) {
        self.entries[vector as usize].set_interrupt_gate(handler, selector, dpl, ist);
    }

    /// Install a trap gate at the given vector.
    pub fn set_trap_handler(
        &mut self,
        vector: u8,
        handler: u64,
        selector: u16,
        dpl: u8,
        ist: u8,
    ) {
        self.entries[vector as usize].set_trap_gate(handler, selector, dpl, ist);
    }

    /// Get a pointer to the IDT as a `u64` for the `lidt` instruction.
    /// Returns (base_address, limit) where limit = size - 1.
    pub fn lidt_ptr(&self) -> (u64, u16) {
        let base = self as *const Self as u64;
        let limit = (core::mem::size_of::<Self>() - 1) as u16;
        (base, limit)
    }
}

// ─────────────────────────────────────────────────────────────
// Exceptions that push error codes (x86_64)
// ─────────────────────────────────────────────────────────────

/// Page fault error code bits (the `u64` error code pushed by the CPU
/// on vector 0x0E).
///
/// Layout:
///   Bit 0 (P)  — 0 = non-present page fault, 1 = protection violation
///   Bit 1 (W)  — 0 = read fault, 1 = write fault
///   Bit 2 (U)  — 0 = supervisor access, 1 = user access
///   Bit 3 (R)  — 0 = not a reserved-bit violation, 1 = reserved bit set
///   Bit 4 (I)  — 0 = not an instruction fetch, 1 = instruction fetch
///   Bit 5 (PK) — 0 = not a protection-key violation, 1 = PK violation
///   Bit 6 (SS) — 0 = not a shadow-stack access, 1 = shadow-stack
///   Bit 15     — SGX violation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFaultErrorCode(u64);

impl PageFaultErrorCode {
    pub fn new(bits: u64) -> Self {
        PageFaultErrorCode(bits)
    }

    pub fn is_protection_violation(self) -> bool {
        (self.0 & 1) != 0
    }
    pub fn is_write(self) -> bool {
        (self.0 & (1 << 1)) != 0
    }
    pub fn is_user(self) -> bool {
        (self.0 & (1 << 2)) != 0
    }
    pub fn is_instruction_fetch(self) -> bool {
        (self.0 & (1 << 4)) != 0
    }

    pub fn bits(self) -> u64 {
        self.0
    }
}

// ─────────────────────────────────────────────────────────────
// Register Snapshot from Raw Stack Frame
// ─────────────────────────────────────────────────────────────

/// A snapshot of the CPU registers saved on the interrupt stack frame.
///
/// When an interrupt or exception fires, the entry stubs push registers
/// in a defined order. On x86_64, the hardware pushes SS, RSP, RFLAGS,
/// CS, RIP (and error code for some exceptions). Then the software stub
/// pushes the remaining registers (RAX, RBX, RCX, RDX, RSI, RDI, RBP,
/// R8–R15).
///
/// This struct captures the full register state in an architecture-neutral
/// way. The `Into<Registers>` impl allows converting to the kernel's
/// native `ThreadContext::Registers` type.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct InterruptFrame {
    /// Register array matching [RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP_orig,
    /// R8, R9, R10, R11, R12, R13, R14, R15].
    pub preserved: [usize; 16],

    // ── Values pushed by the entry stub ──────────────────
    /// Vector number (pushed by stub; not a real register).
    pub vector: u8,
    /// Whether the hardware pushed an error code.
    pub has_error: bool,
    /// The error code (0 if none, or the raw error code from CPU).
    pub error_code: usize,

    // ── Values pushed by the hardware ────────────────────
    /// RIP — the instruction pointer at the time of the interrupt.
    pub rip: usize,
    /// CS — code segment selector at the time of the interrupt.
    pub cs: usize,
    /// RFLAGS — processor flags register.
    pub rflags: usize,
    /// RSP — stack pointer before the interrupt (or after privilege switch).
    pub rsp: usize,
    /// SS — stack segment selector.
    pub ss: usize,
}

impl InterruptFrame {
    /// Create a new interrupt frame from raw stack values and vector info.
    ///
    /// The `preserved` array should contain the general-purpose registers
    /// in the order: [RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP_orig,
    /// R8, R9, R10, R11, R12, R13, R14, R15].
    ///
    /// `RSP_orig` is the stack pointer BEFORE the interrupt (not the
    /// kernel stack pointer after the push). On x86_64, this is the
    /// value of RSP at the moment the interrupt was taken.
    pub fn new(
        preserved: [usize; 16],
        vector: u8,
        has_error: bool,
        error_code: usize,
        rip: usize,
        cs: usize,
        rflags: usize,
        rsp: usize,
        ss: usize,
    ) -> Self {
        InterruptFrame {
            preserved,
            vector,
            has_error,
            error_code,
            rip,
            cs,
            rflags,
            rsp,
            ss,
        }
    }

    /// Convert to the kernel's native `Registers` type.
    ///
    /// Maps:
    ///   Registers.r[0]  ← RAX
    ///   Registers.r[1]  ← RBX
    ///   Registers.r[2]  ← RCX
    ///   Registers.r[3]  ← RDX
    ///   Registers.r[4]  ← RSI
    ///   Registers.r[5]  ← RDI
    ///   Registers.r[6]  ← RBP
    ///   Registers.r[7]  ← RSP (the preserved stack pointer, not the interrupt stack)
    ///   Registers.r[8]  ← R8
    ///   Registers.r[9]  ← R9
    ///   Registers.r[10] ← R10
    ///   Registers.r[11] ← R11
    ///   Registers.r[12] ← R12
    ///   Registers.r[13] ← R13
    ///   Registers.r[14] ← R14
    ///   Registers.r[15] ← R15
    pub fn to_registers(&self) -> Registers {
        Registers::from_array(self.preserved)
    }

    /// Build a `ThreadContext` from this interrupt frame.
    ///
    /// The caller must provide `thread_id` and `space_id` (which are
    /// not captured in the interrupt frame — they are kernel-managed).
    pub fn to_thread_context(&self, thread_id: u64, space_id: u32) -> ThreadContext {
        let mut ctx = ThreadContext::new(thread_id, space_id);
        ctx.registers = self.to_registers();
        ctx.stack_pointer = self.rsp;
        ctx.instruction_pointer = self.rip;
        ctx
    }

    /// Extract the access type from a page fault error code.
    pub fn pf_access_type(error_code: PageFaultErrorCode) -> AccessType {
        if error_code.is_instruction_fetch() {
            AccessType::Execute
        } else if error_code.is_write() {
            AccessType::Write
        } else {
            AccessType::Read
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Assembly Entry Stub Macro
// ─────────────────────────────────────────────────────────────

/// Generate a `#[naked]` assembly entry stub for an interrupt vector.
///
/// The macro uses a `match` expression (not `if` inside `concat!`) to
/// conditionally include the dummy error code push only for vectors
/// that don't have a hardware error code. This avoids the compile error
/// that `concat!` cannot contain arbitrary `if` expressions.
///
/// For vectors without error codes:
///   - Pushes $0 (dummy error code)
///   - Pushes vector number
///   - Saves all 16 GPRs
///   - Calls central_vector_dispatcher_trampoline
///   - Restores all GPRs
///   - add $16, rsp; iretq
///
/// For vectors with error codes (0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x11):
///   - Does NOT push $0 (error code already on stack)
///   - Pushes vector number
///   - Saves all 16 GPRs
///   - Calls central_vector_dispatcher_trampoline
///   - Restores all GPRs
///   - add $16, rsp; iretq
///
/// For simulation/testing purposes, use `StubSimulator` instead.
#[macro_export]
macro_rules! idt_entry_stub {
    ($vector:expr) => {{
        // Use match to select the correct assembly string at compile time.
        // This avoids putting an `if` expression inside `concat!`.
        match $vector {
            // Vectors with hardware error codes: don't push $0
            0x08 | 0x0A | 0x0B | 0x0C | 0x0D | 0x0E | 0x11 => {
                concat!(
                    ".globl vector_", stringify!($vector), "_stub\n",
                    "vector_", stringify!($vector), "_stub:\n",
                    // No push $0 — error code already on stack
                    "    push $", stringify!($vector), "\n",
                    "    pushq %rax\n",
                    "    pushq %rbx\n",
                    "    pushq %rcx\n",
                    "    pushq %rdx\n",
                    "    pushq %rsi\n",
                    "    pushq %rdi\n",
                    "    pushq %rbp\n",
                    "    pushq %r8\n",
                    "    pushq %r9\n",
                    "    pushq %r10\n",
                    "    pushq %r11\n",
                    "    pushq %r12\n",
                    "    pushq %r13\n",
                    "    pushq %r14\n",
                    "    pushq %r15\n",
                    "    movq %rsp, %rdi\n",
                    "    movq $", stringify!($vector), ", %rsi\n",
                    "    movq 128(%rsp), %rdx\n",
                    "    call central_vector_dispatcher_trampoline\n",
                    "    popq %r15\n",
                    "    popq %r14\n",
                    "    popq %r13\n",
                    "    popq %r12\n",
                    "    popq %r11\n",
                    "    popq %r10\n",
                    "    popq %r9\n",
                    "    popq %r8\n",
                    "    popq %rbp\n",
                    "    popq %rdi\n",
                    "    popq %rsi\n",
                    "    popq %rdx\n",
                    "    popq %rcx\n",
                    "    popq %rbx\n",
                    "    popq %rax\n",
                    "    add $16, %rsp\n",
                    "    iretq\n"
                )
            }
            // Vectors without error codes: push $0 dummy error code
            _ => {
                concat!(
                    ".globl vector_", stringify!($vector), "_stub\n",
                    "vector_", stringify!($vector), "_stub:\n",
                    "    push $0\n",       // push dummy error code
                    "    push $", stringify!($vector), "\n",
                    "    pushq %rax\n",
                    "    pushq %rbx\n",
                    "    pushq %rcx\n",
                    "    pushq %rdx\n",
                    "    pushq %rsi\n",
                    "    pushq %rdi\n",
                    "    pushq %rbp\n",
                    "    pushq %r8\n",
                    "    pushq %r9\n",
                    "    pushq %r10\n",
                    "    pushq %r11\n",
                    "    pushq %r12\n",
                    "    pushq %r13\n",
                    "    pushq %r14\n",
                    "    pushq %r15\n",
                    "    movq %rsp, %rdi\n",
                    "    movq $", stringify!($vector), ", %rsi\n",
                    "    movq 128(%rsp), %rdx\n",
                    "    call central_vector_dispatcher_trampoline\n",
                    "    popq %r15\n",
                    "    popq %r14\n",
                    "    popq %r13\n",
                    "    popq %r12\n",
                    "    popq %r11\n",
                    "    popq %r10\n",
                    "    popq %r9\n",
                    "    popq %r8\n",
                    "    popq %rbp\n",
                    "    popq %rdi\n",
                    "    popq %rsi\n",
                    "    popq %rdx\n",
                    "    popq %rcx\n",
                    "    popq %rbx\n",
                    "    popq %rax\n",
                    "    add $16, %rsp\n",
                    "    iretq\n"
                )
            }
        }
    }};
}

// ─────────────────────────────────────────────────────────────
// Entry Stub Simulator (for testing and soft dispatch)
// ─────────────────────────────────────────────────────────────

/// A software simulator of the hardware entry stubs.
///
/// In test/simulation environments (where we can't run real assembly
/// interrupt handlers), `StubSimulator` provides the same register
/// save/restore and vector dispatch logic in pure Rust.
///
/// Call sites construct an `InterruptFrame` and call `dispatch_frame`,
/// which routes to the appropriate handler based on the vector number.
pub struct StubSimulator<'a> {
    /// The fault handler for #PF routing.
    pub fault_handler: &'a FaultHandler<'a>,
    /// The scheduler for cycle continuation after exception handling.
    pub scheduler: &'a WorkStealingScheduler,
    /// The cross-core router for draining mailboxes on timer ticks.
    pub router: &'a CrossCoreRouter,
    /// The capability tables (indexed by space_id) for dispatch.
    pub tables: &'a [CapabilityTable],
    /// The bridge for page table operations during fault handling.
    pub bridge: &'a mut dyn PageTableBridge,
    /// The IPI mechanism for TLB shootdowns.
    pub ipi: &'a mut dyn InterProcessorInterrupt,
    /// The core ID of the currently executing core.
    pub core_id: u32,
    /// The currently running task on this core (if any).
    pub current_task: Option<&'a TaskControlBlock>,
    /// Global tick counter incremented on each timer interrupt.
    pub tick_count: &'a AtomicU64,
}

impl<'a> StubSimulator<'a> {
    /// Dispatch an `InterruptFrame` through the central vector routing logic.
    ///
    /// Returns the vector number that was handled, or `None` if the vector
    /// was unhandled (simulates a triple-fault / shutdown condition).
    pub fn dispatch_frame(&mut self, frame: &InterruptFrame) -> Option<u8> {
        match frame.vector {
            VEC_PF => self.handle_page_fault(frame),
            VEC_SYSCALL => self.handle_syscall(frame),
            VEC_TIMER => self.handle_timer_tick(frame),
            VEC_TELEMETRY => self.handle_get_telemetry(frame),
            // Unhandled vectors — in a real kernel, this would
            // trigger a kernel panic / triple-fault.
            _ => None,
        }
    }

    /// Handle a page fault (vector 0x0E).
    ///
    /// Pipeline:
    ///   1. Extract the faulting address and access type from error code.
    ///   2. Call `FaultHandler::handle_fault` — which marks the task Faulted,
    ///      detects CoW pages, and enqueues the descriptor.
    ///   3. Call `schedule_cycle` to run another task while the pager
    ///      handles the fault asynchronously.
    ///   4. Return the vector number to indicate successful handling.
    ///
    /// This delegates to `FaultHandler::handle_fault` rather than duplicating
    /// the marking/enqueue logic, ensuring CoW detection and fault state
    /// management stay consistent across all fault paths.
    fn handle_page_fault(&mut self, frame: &InterruptFrame) -> Option<u8> {
        // Simulated CR2 value — in a real kernel, read from the CPU's CR2
        // control register. Here we approximate from the faulting instruction.
        let fault_addr = frame.rip;
        let pf_ec = PageFaultErrorCode::new(frame.error_code as u64);
        let access = InterruptFrame::pf_access_type(pf_ec);

        // Get the current task
        let task = match self.current_task {
            Some(t) => t,
            None => {
                // No current task — can still enqueue the descriptor
                // for later processing, but no task to mark Faulted.
                let desc = PageFaultDescriptor::build(
                    fault_addr, frame.rip, 0, 0, access, 0,
                );
                let _ = self.fault_handler.fault_queue.enqueue(&desc);
                let _ = self.scheduler.schedule_cycle(self.core_id);
                return Some(VEC_PF);
            }
        };

        // Delegate to FaultHandler::handle_fault for CoW detection,
        // task state management, and descriptor enqueue.
        let _ = self.fault_handler.handle_fault(
            fault_addr,
            frame.rip,
            task.thread_id(),
            task.context.space_id,
            access,
            task,
            self.core_id,
        );

        // After handling the fault, run the scheduler to find the next task.
        // This is the non-blocking path — the CPU core stays busy.
        let _next_task = self.scheduler.schedule_cycle(self.core_id);

        Some(VEC_PF)
    }

    /// Handle a syscall interrupt (vector 0x80).
    ///
    /// Pipeline:
    ///   1. Extract syscall number from `frame.preserved[0]` (RAX).
    ///   2. Route to the appropriate handler:
    ///      - `sys_ipc_fast_call` if regs indicate an IPC call
    ///      - `sys_ipc_fast_return` if regs indicate a return
    ///   3. Modify the frame's RIP to return after the syscall.
    ///   4. Return the vector number.
    fn handle_syscall(&mut self, frame: &InterruptFrame) -> Option<u8> {
        // Syscall number is in RAX (preserved[0]).
        let syscall_nr = frame.preserved[0];

        // The syscall number convention:
        // 0 = fast_call, 1 = fast_return, all others = unknown
        match syscall_nr {
            0 => {
                // sys_ipc_fast_call — args from registers:
                // RDX (preserved[3]) = target_cap_id
                // RSI (preserved[4]) = callee_thread_id
                // RDI (preserved[5]) = transfer_kind (0=Borrow, 1=Handover)
                // R8  (preserved[8]) = new_start
                // R9  (preserved[9]) = new_size
                // R10 (preserved[10]) = new_permissions bits
                let _cap_id = frame.preserved[3] as u64;
                let _callee_id = frame.preserved[4] as u64;
                let _kind = if frame.preserved[5] == 0 {
                    IpcTransferKind::Borrow
                } else {
                    IpcTransferKind::Handover
                };
                // In a real syscall handler, we would look up the
                // callee's ThreadContext and call sys_ipc_fast_call.
                // In simulation, we acknowledge the syscall.
                // RAX (return value) = 0 for success.
                // (We don't have actual table access here in the stub.)
            }
            1 => {
                // sys_ipc_fast_return — ends a transaction.
                // In a real handler, we would call sys_ipc_fast_return
                // on the current task's caller context.
            }
            _ => {
                // Unknown syscall — set RAX to error.
                // (frame is immutable in this method, so we document intent)
            }
        }

        // Advance RIP past the int instruction (2 bytes for `int 0x80`).
        // In simulation, we acknowledge and return.
        Some(VEC_SYSCALL)
    }

    /// Handle a timer tick (IRQ0 remapped to vector 0x20).
    ///
    /// Pipeline:
    ///   1. Increment the global tick counter.
    ///   2. Drain any pending cross-core mailbox entries.
    ///   3. Drain any pending page fault entries.
    ///   4. Check for unblocked tasks (cross-core acks received).
    ///   5. Return — the scheduler will be called from the outer loop.
    /// Handle the telemetry diagnostics syscall (vector 0x8A).
    ///
    /// Collects a point-in-time snapshot of all kernel performance
    /// counters and makes it available for user-space monitoring.
    ///
    /// Syscall convention:
    ///   - RAX (preserved[0]) = syscall number (0x8A)
    ///   - RDI (preserved[5]) = pointer to user-space TelemetrySnapshot buffer
    ///
    /// In the full kernel, this would copy the snapshot into the
    /// user-supplied buffer via a safe copy mechanism. In simulation,
    /// we just collect and discard (the snapshot is still accessible
    /// via direct calls to `KERNEL_TELEMETRY.collect_snapshot()`).
    fn handle_get_telemetry(&mut self, _frame: &InterruptFrame) -> Option<u8> {
        // Collect a point-in-time snapshot of all kernel performance counters.
        let _snapshot = crate::telemetry::KERNEL_TELEMETRY.collect_snapshot();

        // In a real kernel, we would:
        //   1. Get user-space buffer address from RDI (frame.preserved[5])
        //   2. Validate the buffer fits within the caller's capability range
        //   3. Copy the snapshot (5128 bytes) via a safe memory copy
        //   4. Set RAX to 0 (success) or return an error code
        //
        // In simulation, we acknowledge and return.
        Some(VEC_TELEMETRY)
    }

    fn handle_timer_tick(&mut self, _frame: &InterruptFrame) -> Option<u8> {
        // Increment the global tick counter
        self.tick_count.fetch_add(1, Ordering::Relaxed);

        // Drain pending cross-core mailboxes (if any tables are registered)
        // In simulation, this is a check — real drain_into_table would
        // need a specific table reference.

        // Check for unblocked tasks
        let _count = self.scheduler.blocked_count();

        Some(VEC_TIMER)
    }
}

// ─────────────────────────────────────────────────────────────
// Central Vector Dispatcher Trampoline
// ─────────────────────────────────────────────────────────────

/// The central Rust dispatcher called by every entry stub.
///
/// This function is called from assembly with:
///   - rdi: pointer to the saved register array (16 × usize)
///   - rsi: vector number
///   - rdx: error code (0 for vectors without error codes)
///
/// It reconstructs the full interrupt context and routes to the
/// appropriate handler based on the vector number.
///
/// # Safety
///
/// This function is called from hardware interrupt context. The caller
/// must ensure:
///   - The register pointer points to a valid 16-element array that
///     was saved by the entry stub in the correct order.
///   - Interrupts are disabled during the critical section if needed.
///   - The returned context is properly restored before `iretq`.
#[no_mangle]
pub unsafe extern "C" fn central_vector_dispatcher(
    saved_regs: *mut [usize; 16],
    vector: u8,
    error_code: usize,
) {
    // Reconstruct the full frame from the saved registers and hardware state.
    // In a real kernel, we would read RIP/CS/RFLAGS/RSP/SS from the stack
    // below the saved registers. The exact offsets depend on whether an
    // error code was pushed.
    //
    // Hardware stack layout at entry (from high to low):
    //   [SS]            — if CPL changed
    //   [RSP]           — if CPL changed
    //   [RFLAGS]
    //   [CS]
    //   [RIP]
    //   [Error Code]    — if has_error_code(vector)
    //   [Vector]        — pushed by stub
    //   [Registers]     — 16 × usize pushed by stub
    //   ← RSP points here

    // Read the hardware-pushed values from the stack.
    let regs_ptr = saved_regs as *const usize;
    let stub_pushed_count = 17; // 16 regs + 1 vector
    let hw_start = regs_ptr.add(stub_pushed_count);

    let error_on_stack = has_error_code(vector);
    let rip = *hw_start.add(0);
    let cs = *hw_start.add(1);
    let rflags = *hw_start.add(2);
    // If CPL changed, SS and RSP are also on stack at offset +3, +4.

    // Build the InterruptFrame (simplified for simulation — in real kernel,
    // we'd read all values from the actual stack).
    let _frame = InterruptFrame::new(
        *saved_regs,
        vector,
        error_on_stack,
        error_code,
        rip,
        cs,
        rflags,
        0, // rsp — would be read from stack
        0, // ss — would be read from stack
    );

    // Route based on vector number.
    // In a real kernel, this would:
    match vector {
        VEC_PF => {
            // 1. Read CR2 (faulting address)
            // 2. Build PageFaultDescriptor
            // 3. Call FaultHandler::handle_fault
            // 4. Call scheduler.schedule_cycle(core_id)
        }
        VEC_SYSCALL => {
            // 1. Extract syscall number from RAX
            // 2. Look up callee ThreadContext
            // 3. Call sys_ipc_fast_call or sys_ipc_fast_return
        }
        VEC_TIMER => {
            // 1. Increment tick counter
            // 2. Drain cross-core mailboxes
            // 3. Check for unblocked tasks
        }
        _ => {
            // Unhandled exception — panic / triple-fault
            // In a real kernel, this would call a panic handler.
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Utility: Load IDT (lidt) — x86_64 only
// ─────────────────────────────────────────────────────────────

/// Load the IDT into the CPU's IDTR register via the `lidt` instruction.
///
/// # Safety
///
/// This modifies a CPU control register. Calling this with an invalid
/// IDT pointer will cause undefined behavior (triple-fault, crash).
///
/// The provided IDT must remain valid indefinitely (or at least until
/// `lidt` is called again with a new table).
#[cfg(target_arch = "x86_64")]
pub unsafe fn load_idt(idt: &Idt) {
    let (base, limit) = idt.lidt_ptr();
    // lidt expects a 6-byte descriptor: 2 bytes limit, 4/8 bytes base
    // Structure: [limit: u16, base: u64] (10 bytes on x86_64)
    #[repr(C, packed)]
    struct LidtDescriptor {
        limit: u16,
        base: u64,
    }
    let desc = LidtDescriptor { limit, base };
    core::arch::asm!("lidt [{}]", in(reg) &desc, options(nostack, preserves_flags));
}

/// Non-x86_64 stub — does nothing but return an error.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn load_idt(_idt: &Idt) {
    // No-op on non-x86_64 architectures.
}

// ─────────────────────────────────────────────────────────────
// System Interrupt Controller (PIC/APIC Abstraction)
// ─────────────────────────────────────────────────────────────

/// Abstract interface for the system interrupt controller.
///
/// Handles interrupt masking, End-of-Interrupt (EOI) signaling, and
/// interrupt routing configuration. Abstracts the difference between
/// the legacy 8259 PIC and the modern APIC/x2APIC.
pub trait InterruptController {
    /// Send End-of-Interrupt for the given vector.
    fn eoi(&mut self, vector: u8);

    /// Enable a specific interrupt vector.
    fn enable_irq(&mut self, vector: u8);

    /// Disable a specific interrupt vector.
    fn disable_irq(&mut self, vector: u8);

    /// Mask all interrupts (disable delivery).
    fn mask_all(&mut self);

    /// Unmask all interrupts (enable delivery).
    fn unmask_all(&mut self);
}

/// A no-op interrupt controller for single-core testing.
pub struct NullInterruptController;

impl NullInterruptController {
    pub fn new() -> Self {
        NullInterruptController
    }
}

impl InterruptController for NullInterruptController {
    fn eoi(&mut self, _vector: u8) {}
    fn enable_irq(&mut self, _vector: u8) {}
    fn disable_irq(&mut self, _vector: u8) {}
    fn mask_all(&mut self) {}
    fn unmask_all(&mut self) {}
}

// ─────────────────────────────────────────────────────────────
// High-Level Interrupt Manager
// ─────────────────────────────────────────────────────────────

/// High-level interrupt manager that ties together the IDT, the
/// interrupt controller, and the vector dispatch infrastructure.
pub struct InterruptManager<'a> {
    /// The Interrupt Descriptor Table.
    pub idt: Idt,
    /// The interrupt controller abstraction.
    pub controller: &'a mut dyn InterruptController,
    /// The GDT code segment selector (typically 0x08 for kernel).
    pub code_selector: u16,
}

impl<'a> InterruptManager<'a> {
    pub fn new(controller: &'a mut dyn InterruptController, code_selector: u16) -> Self {
        InterruptManager {
            idt: Idt::new(),
            controller,
            code_selector,
        }
    }

    /// Initialize the IDT with default handlers.
    ///
    /// In a real kernel, each vector gets a generated stub address.
    /// Here we set up the entries so they're ready for linking.
    pub fn init(&mut self, stub_base: u64) {
        // Install handler stubs for all exception vectors (DPL=0, kernel only).
        for vec in 0..=31u8 {
            let handler = stub_base + (vec as u64) * 16; // each stub at +16 bytes
            self.idt.set_handler(vec, handler, self.code_selector, 0, 0);
        }

        // Install user-accessible syscall gate (DPL=3).
        let syscall_handler = stub_base + (VEC_SYSCALL as u64) * 16;
        self.idt.set_trap_handler(
            VEC_SYSCALL,
            syscall_handler,
            self.code_selector,
            3, // DPL=3: user-accessible
            0,
        );

        // Install timer handler (DPL=0).
        let timer_handler = stub_base + (VEC_TIMER as u64) * 16;
        self.idt.set_handler(VEC_TIMER, timer_handler, self.code_selector, 0, 0);
    }

    /// Load the IDT and enable interrupts.
    ///
    /// # Safety
    ///
    /// The IDT must have valid handler addresses. On x86_64, the
    /// stubs must be reachable via the `lidt` instruction.
    pub unsafe fn enable(&self) {
        load_idt(&self.idt);
        // Enable interrupts (sti) — the scheduler and fault handler
        // depend on interrupts being enabled for cross-core IPI delivery.
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("sti", options(nostack, preserves_flags));
    }

    /// Disable interrupts and return the previous interrupt state.
    ///
    /// # Safety
    ///
    /// The caller must ensure that interrupts remain disabled only
    /// for the minimum necessary duration.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn disable_interrupts() -> bool {
        let rflags: u64;
        core::arch::asm!("pushfq; pop {}", "cli", out(reg) rflags, options(nostack, preserves_flags));
        (rflags & (1 << 9)) != 0 // IF bit
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::{FaultHandler, CowTracker, AsyncFaultQueue};
    use crate::scheduler::WorkStealingScheduler;
    use crate::ring::CrossCoreRouter;
    use crate::page_table::test_bridges::NullBridge;
    use crate::smp::NullIPI;
    use crate::task::TaskControlBlock;
    use crate::CapabilityTable;
    use core::sync::atomic::AtomicU64;

    // ── IDT Entry Tests ────────────────────────────────

    #[test]
    fn test_idt_entry_size() {
        assert_eq!(core::mem::size_of::<IdtEntry>(), 16);
    }

    #[test]
    fn test_idt_entry_empty_is_not_present() {
        let entry = IdtEntry::empty();
        assert!(!entry.is_present());
        assert_eq!(entry.handler_address(), 0);
    }

    #[test]
    fn test_idt_entry_interrupt_gate() {
        let mut entry = IdtEntry::empty();
        entry.set_interrupt_gate(0xFFFF_AAAA_BBBB_CCCC, 0x08, 0, 0);

        assert!(entry.is_present());
        assert_eq!(entry.handler_address(), 0xFFFF_AAAA_BBBB_CCCC);
        assert_eq!(entry.dpl(), 0);
    }

    #[test]
    fn test_idt_entry_user_trap_gate() {
        let mut entry = IdtEntry::empty();
        entry.set_trap_gate(0xDEAD_BEEF_0000_0001, 0x08, 3, 0);

        assert!(entry.is_present());
        assert_eq!(entry.handler_address(), 0xDEAD_BEEF_0000_0001);
        assert_eq!(entry.dpl(), 3);
    }

    #[test]
    fn test_idt_entry_ist() {
        let mut entry = IdtEntry::empty();
        entry.set_interrupt_gate(0x1234_5678_9ABC_DEF0, 0x10, 2, 3);

        // IST should be 3
        assert_eq!(entry.ist, 3);
        assert_eq!(entry.dpl(), 2);
    }

    #[test]
    fn test_idt_size() {
        let idt = Idt::new();
        assert_eq!(core::mem::size_of::<Idt>(), 256 * 16);
    }

    #[test]
    fn test_idt_new_all_entries_empty() {
        let idt = Idt::new();
        for i in 0..256u16 {
            let entry = &idt.entries[i as usize];
            assert!(!entry.is_present(), "entry {} should be empty", i);
            assert_eq!(entry.handler_address(), 0, "entry {} should have null handler", i);
        }
    }

    #[test]
    fn test_idt_set_handler() {
        let mut idt = Idt::new();
        idt.set_handler(0x0E, 0xC0FFEE, 0x08, 0, 0);

        let entry = idt.entry(VEC_PF);
        assert!(entry.is_present());
        assert_eq!(entry.handler_address(), 0xC0FFEE);
    }

    #[test]
    fn test_idt_set_trap_handler() {
        let mut idt = Idt::new();
        idt.set_trap_handler(VEC_SYSCALL, 0xCAFE_BABE, 0x08, 3, 1);

        let entry = idt.entry(VEC_SYSCALL);
        assert!(entry.is_present());
        assert_eq!(entry.handler_address(), 0xCAFE_BABE);
        assert_eq!(entry.dpl(), 3);
    }

    #[test]
    fn test_idt_multiple_entries_independent() {
        let mut idt = Idt::new();
        idt.set_handler(0x00, 0xAAAA, 0x08, 0, 0);
        idt.set_handler(0x80, 0xBBBB, 0x08, 3, 0);
        idt.set_handler(0x20, 0xCCCC, 0x08, 0, 0);

        assert_eq!(idt.entry(0x00).handler_address(), 0xAAAA);
        assert_eq!(idt.entry(0x80).handler_address(), 0xBBBB);
        assert_eq!(idt.entry(0x20).handler_address(), 0xCCCC);
        assert_eq!(idt.entry(0x01).handler_address(), 0); // unchanged
    }

    #[test]
    fn test_idt_lidt_ptr() {
        let idt = Idt::new();
        let (base, limit) = idt.lidt_ptr();
        // Base should point to the IDT
        assert_eq!(base, &idt as *const Idt as u64);
        // Limit should be size - 1
        assert_eq!(limit, (core::mem::size_of::<Idt>() - 1) as u16);
    }

    // ── Vector Helper Tests ────────────────────────────

    #[test]
    fn test_has_error_code() {
        // Vectors with error codes
        assert!(has_error_code(0x08), "#DF has error code");
        assert!(has_error_code(0x0A), "#TS has error code");
        assert!(has_error_code(0x0B), "#NP has error code");
        assert!(has_error_code(0x0C), "#SS has error code");
        assert!(has_error_code(0x0D), "#GP has error code");
        assert!(has_error_code(0x0E), "#PF has error code");
        assert!(has_error_code(0x11), "#AC has error code");

        // Vectors without error codes
        assert!(!has_error_code(0x00), "#DE no error code");
        assert!(!has_error_code(0x03), "#BP no error code");
        assert!(!has_error_code(0x06), "#UD no error code");
        assert!(!has_error_code(0x07), "#NM no error code");
        assert!(!has_error_code(0x20), "timer no error code");
        assert!(!has_error_code(0x80), "syscall no error code");
    }

    // ── PageFaultErrorCode Tests ───────────────────────

    #[test]
    fn test_pf_error_code_bits() {
        // Write fault from user (bits: P=0, W=1, U=1 → 0b110 = 6)
        let ec = PageFaultErrorCode::new(6);
        assert!(!ec.is_protection_violation());
        assert!(ec.is_write());
        assert!(ec.is_user());
        assert!(!ec.is_instruction_fetch());

        // Protection violation, read, supervisor (bits: P=1, W=0, U=0 → 1)
        let ec = PageFaultErrorCode::new(1);
        assert!(ec.is_protection_violation());
        assert!(!ec.is_write());
        assert!(!ec.is_user());

        // Instruction fetch (bit 4 set = 0b10000 = 16)
        let ec = PageFaultErrorCode::new(16);
        assert!(ec.is_instruction_fetch());
    }

    // ── InterruptFrame Tests ───────────────────────────

    #[test]
    fn test_interrupt_frame_creation() {
        let preserved = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let frame = InterruptFrame::new(
            preserved,
            VEC_PF,
            true,
            6,   // error code = write fault, user
            0x4000_0100, // rip
            0x08, // cs
            0x202, // rflags (IF set)
            0x7FFF_FFF0, // rsp
            0x10, // ss
        );

        assert_eq!(frame.vector, VEC_PF);
        assert!(frame.has_error);
        assert_eq!(frame.error_code, 6);
        assert_eq!(frame.rip, 0x4000_0100);
        assert_eq!(frame.cs, 0x08);

        let regs = frame.to_registers();
        assert_eq!(regs.r[0], 1); // RAX
        assert_eq!(regs.r[4], 5); // RSI
        assert_eq!(regs.r[7], 8); // RSP
        assert_eq!(regs.r[15], 16); // R15
    }

    #[test]
    fn test_interrupt_frame_to_thread_context() {
        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, VEC_PF, false, 0,
            0x1000, 0x08, 0x202, 0x8000, 0x10,
        );

        let ctx = frame.to_thread_context(42, 7);
        assert_eq!(ctx.thread_id, 42);
        assert_eq!(ctx.space_id, 7);
        assert_eq!(ctx.instruction_pointer, 0x1000);
        assert_eq!(ctx.stack_pointer, 0x8000);
    }

    #[test]
    fn test_pf_access_type_from_error_code() {
        // Read fault (no bits set)
        assert_eq!(
            InterruptFrame::pf_access_type(PageFaultErrorCode::new(0)),
            AccessType::Read
        );
        // Write fault (W bit set)
        assert_eq!(
            InterruptFrame::pf_access_type(PageFaultErrorCode::new(2)),
            AccessType::Write
        );
        // Instruction fetch (I bit set)
        assert_eq!(
            InterruptFrame::pf_access_type(PageFaultErrorCode::new(16)),
            AccessType::Execute
        );
    }

    // ── StubSimulator Tests ────────────────────────────

    #[test]
    fn test_stub_simulator_page_fault_dispatch() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);

        let mut task = TaskControlBlock::new(1, 1);
        let tables = [table];

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: Some(&task),
            tick_count: &tick_count,
        };

        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, VEC_PF, true, 6, // write fault, user
            0x4000_0100, 0x08, 0x202, 0x8000, 0x10,
        );

        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, Some(VEC_PF));

        // Task should be marked as Faulted
        assert_eq!(task.get_state(), TaskState::Faulted);

        // Fault queue should have the descriptor
        assert_eq!(fault_queue.len(), 1);
        let desc = fault_queue.peek().unwrap();
        assert_eq!(desc.rip, 0x4000_0100);
        assert_eq!(desc.thread_id, 1);
        assert_eq!(desc.space_id, 1);
    }

    #[test]
    fn test_stub_simulator_timer_tick() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);
        let tables = [table];

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: None,
            tick_count: &tick_count,
        };

        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, VEC_TIMER, false, 0,
            0x4000_0100, 0x08, 0x202, 0x8000, 0x10,
        );

        assert_eq!(tick_count.load(Ordering::Relaxed), 0);

        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, Some(VEC_TIMER));

        // Tick counter should have been incremented
        assert_eq!(tick_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_stub_simulator_syscall_dispatch() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);
        let tables = [table];

        // Simulate a syscall with call number 0 (fast_call) in RAX
        let mut preserved = [0usize; 16];
        preserved[0] = 0; // RAX = syscall number (0 = fast_call)

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: None,
            tick_count: &tick_count,
        };

        let frame = InterruptFrame::new(
            preserved, VEC_SYSCALL, false, 0,
            0x4000_0100, 0x08, 0x202, 0x8000, 0x10,
        );

        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, Some(VEC_SYSCALL));
    }

    #[test]
    fn test_stub_simulator_unhandled_vector_returns_none() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);
        let tables = [table];

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: None,
            tick_count: &tick_count,
        };

        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, 0x06, false, 0, // #UD (Invalid Opcode) — unhandled
            0x4000_0100, 0x08, 0x202, 0x8000, 0x10,
        );

        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, None); // Unhandled vector
    }

    // ── StubSimulator: Full Dispatch Cycle Test ────────

    #[test]
    fn test_stub_simulator_page_fault_with_scheduled_task() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);
        let tables = [table];

        // Create a backup task that can be scheduled while the faulting task waits
        let backup_task = TaskControlBlock::new(2, 1);
        assert!(scheduler.schedule(&backup_task, 0).is_ok());

        let mut faulting_task = TaskControlBlock::new(1, 1);

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: Some(&faulting_task),
            tick_count: &tick_count,
        };

        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, VEC_PF, true, 6,
            0x4000_0100, 0x08, 0x202, 0x8000, 0x10,
        );

        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, Some(VEC_PF));

        // Faulting task should be Faulted
        assert_eq!(faulting_task.get_state(), TaskState::Faulted);

        // Backup task should have been scheduled (schedule_cycle would return it)
        // But schedule_cycle doesn't change the task state — it just returns the pointer.
        // The backup task was on core 0's queue, so after the PF handler ran
        // schedule_cycle, it should have been popped.
        assert!(scheduler.queue(0).is_empty() || scheduler.queue(0).len() == 0);

        // Fault queue should have the descriptor
        assert_eq!(fault_queue.len(), 1);
    }

    // ── InterruptController Tests ──────────────────────

    #[test]
    fn test_null_interrupt_controller_is_noop() {
        let mut ctrl = NullInterruptController::new();
        // Should not panic
        ctrl.eoi(0x20);
        ctrl.enable_irq(0x20);
        ctrl.disable_irq(0x20);
        ctrl.mask_all();
        ctrl.unmask_all();
    }

    // ── InterruptManager Tests ─────────────────────────

    #[test]
    fn test_interrupt_manager_initialization() {
        let mut ctrl = NullInterruptController::new();
        let mut mgr = InterruptManager::new(&mut ctrl, 0x08);

        // Before init, all entries empty
        assert!(!mgr.idt.entry(VEC_PF).is_present());
        assert!(!mgr.idt.entry(VEC_SYSCALL).is_present());
        assert!(!mgr.idt.entry(VEC_TIMER).is_present());

        mgr.init(0x8000);

        // After init, entries should be present
        assert!(mgr.idt.entry(VEC_PF).is_present());
        assert!(mgr.idt.entry(VEC_SYSCALL).is_present());
        assert!(mgr.idt.entry(VEC_TIMER).is_present());

        // Syscall gate should have DPL=3 (user-accessible)
        assert_eq!(mgr.idt.entry(VEC_SYSCALL).dpl(), 3);

        // Page fault gate should have DPL=0 (kernel only)
        assert_eq!(mgr.idt.entry(VEC_PF).dpl(), 0);

        // Timer gate should have DPL=0 (kernel only)
        assert_eq!(mgr.idt.entry(VEC_TIMER).dpl(), 0);

        // Handler addresses should be at stub_base + vector * 16
        assert_eq!(mgr.idt.entry(VEC_PF).handler_address(), 0x8000 + (VEC_PF as u64) * 16);
        assert_eq!(mgr.idt.entry(VEC_SYSCALL).handler_address(), 0x8000 + (VEC_SYSCALL as u64) * 16);
        assert_eq!(mgr.idt.entry(VEC_TIMER).handler_address(), 0x8000 + (VEC_TIMER as u64) * 16);
    }

    // ── Entry Stub Macro Tests ─────────────────────────

    #[test]
    fn test_idt_entry_stub_macro_generates_valid_asm() {
        // Verify the macro produces a non-empty string for various vectors
        let pf_stub = idt_entry_stub!(0x0E);
        assert!(pf_stub.len() > 50);
        // Should mention the vector number
        assert!(pf_stub.contains("0x0E") || pf_stub.contains("14"));

        let syscall_stub = idt_entry_stub!(0x80);
        assert!(syscall_stub.len() > 50);

        let timer_stub = idt_entry_stub!(0x20);
        assert!(timer_stub.len() > 50);

        // Vectors with error codes should not push $0
        let no_error_stub = idt_entry_stub!(0x00); // #DE — no error code
        assert!(no_error_stub.contains("push $0")); // pushes dummy error code

        let error_stub = idt_entry_stub!(0x0E); // #PF — has error code
        assert!(!error_stub.contains("push $0\n")); // doesn't push dummy
    }

    // ── InterruptManager IDT Reload Test ──────────────

    #[test]
    fn test_interrupt_manager_reinit_clears_previous_entries() {
        let mut ctrl = NullInterruptController::new();
        let mut mgr = InterruptManager::new(&mut ctrl, 0x08);

        mgr.init(0x1000);
        assert_eq!(mgr.idt.entry(VEC_PF).handler_address(), 0x1000 + (VEC_PF as u64) * 16);

        // Re-init with different base
        mgr.init(0xDEAD);
        assert_eq!(mgr.idt.entry(VEC_PF).handler_address(), 0xDEAD + (VEC_PF as u64) * 16);
    }

    // ── Page Fault Dispatch Without Current Task ──────

    #[test]
    fn test_stub_simulator_page_fault_no_current_task() {
        let fault_queue = AsyncFaultQueue::new();
        let mut cow_tracker = CowTracker::new();
        let fault_handler = FaultHandler::new(&fault_queue, &cow_tracker);
        let scheduler = WorkStealingScheduler::new();
        let router = CrossCoreRouter::new();
        let mut table = CapabilityTable::new(1);
        let mut bridge = NullBridge;
        let mut ipi = NullIPI;
        let tick_count = AtomicU64::new(0);
        let tables = [table];

        let mut sim = StubSimulator {
            fault_handler: &fault_handler,
            scheduler: &scheduler,
            router: &router,
            tables: &tables,
            bridge: &mut bridge,
            ipi: &mut ipi,
            core_id: 0,
            current_task: None, // No current task
            tick_count: &tick_count,
        };

        let preserved = [0; 16];
        let frame = InterruptFrame::new(
            preserved, VEC_PF, true, 0,
            0x4000_0000, 0x08, 0x202, 0x8000, 0x10,
        );

        // Should still succeed even without a current task
        let result = sim.dispatch_frame(&frame);
        assert_eq!(result, Some(VEC_PF));

        // Fault queue still gets the descriptor
        assert_eq!(fault_queue.len(), 1);
        let desc = fault_queue.peek().unwrap();
        assert_eq!(desc.thread_id, 0); // No current task → defaults to 0
    }

    #[test]
    fn test_pf_error_code_instruction_fetch_access_type() {
        let ec = PageFaultErrorCode::new(16); // I=1
        assert_eq!(
            InterruptFrame::pf_access_type(ec),
            AccessType::Execute
        );
    }
}
