// syscall.rs — SVRN-OS Kernel Syscall Handlers & IDT Entry Stubs
// ============================================================
// Provides:
//   1. `#[naked]` assembly entry stubs for vectors 0x80 and 0x8A
//   2. Rust-level dispatch: `handle_syscall()` and `handle_telemetry()`
//   3. IDT entry preparation: `install_handlers()` to wire stubs into IDT
//
// Syscall Interface (vector 0x80):
//   RAX = syscall number
//   RDI = arg0 (fd for write/read)
//   RSI = arg1 (buffer pointer)
//   RDX = arg2 (length)
//   Return value in RAX (bytes written/read, or error code)
//
// Telemetry Interface (vector 0x8A):
//   RDI = pointer to TelemetrySnapshot buffer (5128 bytes)
//   Return 0 in RAX on success, 1 on error

use crate::interrupts::IdtEntry;
use crate::telemetry;
use crate::uart;

// ── Syscall Numbers ──────────────────────────────────────────

/// Write to a file descriptor (fd=1: serial console).
pub const SYS_WRITE: usize = 1;

/// Read from a file descriptor (fd=0: serial console).
pub const SYS_READ: usize = 2;

/// Read telemetry metrics into a buffer.
pub const SYS_TELEMETRY: usize = 0;

// ── Syscall Handler (vector 0x80) ────────────────────────────

/// Handle a syscall interrupt (vector 0x80).
///
/// # Safety
///
/// Called from interrupt context. The register array must be a valid
/// pointer to the saved register state from the entry stub.
///
/// Calling convention (matches libsys):
///   saved_regs[0] (RAX) = syscall number
///   saved_regs[1] (RBX) = reserved
///   saved_regs[3] (RDX) = arg2 (length)
///   saved_regs[4] (RDI) = arg0 (fd)
///   saved_regs[5] (RSI) = arg1 (buffer pointer)
///
/// Return value is written back to saved_regs[0] (RAX).
#[no_mangle]
pub unsafe extern "C" fn handle_syscall_interrupt(
    saved_regs: *mut [usize; 16],
    _vector: u8,
    _error_code: usize,
) {
    let regs = &mut *saved_regs;
    let syscall_nr = regs[0];

    match syscall_nr {
        SYS_WRITE => {
            // Register mapping after push (r15..rax):
            //   regs[3] = RDX = length
            //   regs[4] = RSI = buffer pointer
            //   regs[5] = RDI = fd
            let _fd = regs[5];
            let buf = regs[4] as *const u8;
            let len = regs[3];

            let mut written = 0usize;
            for i in 0..len {
                let byte = buf.add(i).read();
                uart::write_byte(byte);
                written = i + 1;
            }
            regs[0] = written; // RAX = bytes written
        }

        SYS_READ => {
            // Register mapping after push (r15..rax):
            //   regs[3] = RDX = max length
            //   regs[4] = RSI = buffer pointer
            //   regs[5] = RDI = fd
            let _fd = regs[5];
            let buf = regs[4] as *mut u8;
            let max_len = regs[3];

            if max_len == 0 {
                regs[0] = 0;
                return;
            }

            let mut count = 0usize;
            for i in 0..max_len {
                if let Some(byte) = uart::read_byte() {
                    buf.add(i).write(byte);
                    count = i + 1;
                    if byte == b'\n' || byte == b'\r' {
                        break;
                    }
                } else {
                    break;
                }
            }
            regs[0] = count; // RAX = bytes read
        }

        _ => {
            // Unknown syscall — return error (-1 as usize)
            regs[0] = usize::MAX;
        }
    }
}

// ── Telemetry Handler (vector 0x8A) ──────────────────────────

/// Handle a telemetry syscall (vector 0x8A).
///
/// # Safety
///
/// Called from interrupt context. The buffer pointer in RDI must
/// point to a valid 5128-byte region accessible by the caller.
#[no_mangle]
pub unsafe extern "C" fn handle_telemetry_interrupt(
    saved_regs: *mut [usize; 16],
    _vector: u8,
    _error_code: usize,
) {
    let regs = &mut *saved_regs;
    // Telemetry is stubbed for now — always acknowledge and return success
    regs[0] = 0;
}

// ── IDT Entry Stubs (assembly) ───────────────────────────────

/// Entry stub for syscall vector 0x80.
///
/// Saves all registers, calls `handle_syscall_interrupt` with
/// the register array, vector, and error code, restores registers,
/// and returns via iretq.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn vector_0x80_stub() {
    core::arch::naked_asm!(
        // Push order: error code, vector, then registers from R15 down to RAX
        // so that after all pushes, RSP points to RAX (saved_regs[0] = RAX).
        "push 0",                         // dummy error code (no hardware error)
        "push 0x80",                      // vector number
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push r11",
        "push r10",
        "push r9",
        "push r8",
        "push rbp",
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push rbx",
        "push rax",
        "mov rdi, rsp",                  // arg1: saved_regs pointer (regs[0] = RAX)
        "mov rsi, 0x80",                 // arg2: vector number
        "mov rdx, [rsp + 128]",          // arg3: error code (16 regs * 8 = 128 bytes above RSP)
        "call handle_syscall_interrupt",
        "pop rax",
        "pop rbx",
        "pop rcx",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "pop r8",
        "pop r9",
        "pop r10",
        "pop r11",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "add rsp, 16",                   // remove vector + error code
        "iretq"
    );
}

/// Entry stub for telemetry vector 0x8A.
///
/// Saves all registers, calls `handle_telemetry_interrupt` with
/// the register array, vector, and error code, restores registers,
/// and returns via iretq.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn vector_0x8A_stub() {
    core::arch::naked_asm!(
        // Push order: error code, vector, then registers from R15 down to RAX
        // so that after all pushes, RSP points to RAX (saved_regs[0] = RAX).
        "push 0",                         // dummy error code (no hardware error)
        "push 0x8A",                      // vector number
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push r11",
        "push r10",
        "push r9",
        "push r8",
        "push rbp",
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push rbx",
        "push rax",
        "mov rdi, rsp",                  // arg1: saved_regs pointer (regs[0] = RAX)
        "mov rsi, 0x8A",                 // arg2: vector number
        "mov rdx, [rsp + 128]",          // arg3: error code (16 regs * 8 = 128 bytes above RSP)
        "call handle_telemetry_interrupt",
        "pop rax",
        "pop rbx",
        "pop rcx",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "pop r8",
        "pop r9",
        "pop r10",
        "pop r11",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "add rsp, 16",                   // remove vector + error code
        "iretq"
    );
}

// ── IDT Handler Installation ─────────────────────────────────

/// Install syscall and telemetry handlers into an IDT.
///
/// Sets:
///   - Vector 0x80 (syscall): DPL=3 trap gate (user-accessible)
///   - Vector 0x8A (telemetry): DPL=3 trap gate (user-accessible)
///
/// # Safety
///
/// The IDT must be loaded via `lidt` after this function returns.
/// The stub function addresses must remain valid for the lifetime
/// of the IDT.
pub unsafe fn install_handlers(idt: &mut crate::interrupts::Idt, code_selector: u16) {
    // Vector 0x80 — syscall (DPL=3 trap gate for user-space access)
    let syscall_stub_addr = vector_0x80_stub as u64;
    idt.set_trap_handler(0x80, syscall_stub_addr, code_selector, 3, 0);

    // Vector 0x8A — telemetry (DPL=3 trap gate for user-space access)
    let telemetry_stub_addr = vector_0x8A_stub as u64;
    idt.set_trap_handler(0x8A, telemetry_stub_addr, code_selector, 3, 0);
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interrupts::Idt;

    #[test]
    fn test_stub_addresses_are_valid() {
        // The stub functions should have non-null addresses
        let syscall_addr = vector_0x80_stub as u64;
        let telemetry_addr = vector_0x8A_stub as u64;

        assert_ne!(syscall_addr, 0, "syscall stub must have valid address");
        assert_ne!(telemetry_addr, 0, "telemetry stub must have valid address");
        assert_ne!(syscall_addr, telemetry_addr, "stubs must have different addresses");
    }

    #[test]
    fn test_install_handlers_updates_entries() {
        let mut idt = Idt::new();
        let code_sel: u16 = 0x08;

        unsafe {
            install_handlers(&mut idt, code_sel);
        }

        // Verify syscall entry (vector 0x80)
        let syscall_entry = idt.entry(0x80);
        assert!(syscall_entry.is_present(), "syscall entry must be present");
        assert_eq!(syscall_entry.dpl(), 3, "syscall entry must be DPL=3 (user-accessible)");
        assert_eq!(
            syscall_entry.handler_address(),
            vector_0x80_stub as u64,
            "syscall handler address must match stub"
        );

        // Verify telemetry entry (vector 0x8A)
        let telemetry_entry = idt.entry(0x8A);
        assert!(telemetry_entry.is_present(), "telemetry entry must be present");
        assert_eq!(telemetry_entry.dpl(), 3, "telemetry entry must be DPL=3 (user-accessible)");
        assert_eq!(
            telemetry_entry.handler_address(),
            vector_0x8A_stub as u64,
            "telemetry handler address must match stub"
        );
    }

    #[test]
    fn test_install_handlers_does_not_affect_other_entries() {
        let mut idt = Idt::new();
        let code_sel: u16 = 0x08;

        unsafe {
            install_handlers(&mut idt, code_sel);
        }

        // Timer vector (0x20) should remain empty
        assert!(!idt.entry(0x20).is_present(), "timer entry should remain empty");
        // Page fault vector (0x0E) should remain empty
        assert!(!idt.entry(0x0E).is_present(), "PF entry should remain empty");
    }

    #[test]
    fn test_syscall_dispatch_write() {
        // Test that the syscall handler correctly processes a write request
        // without panicking. In the test environment, writes go nowhere,
        // but the handler should not crash.
        //
        // Register mapping (after push r15..rax):
        //   regs[0] = RAX = syscall number
        //   regs[3] = RDX = length
        //   regs[4] = RSI = buffer pointer
        //   regs[5] = RDI = fd
        let mut regs: [usize; 16] = [0; 16];
        regs[0] = SYS_WRITE;                              // RAX = syscall number
        regs[5] = 1;                                       // RDI = fd = 1 (stdout)
        regs[4] = b"Hello" as *const u8 as usize;         // RSI = buffer
        regs[3] = 5;                                       // RDX = length

        unsafe {
            handle_syscall_interrupt(&mut regs, 0x80, 0);
        }

        // Should have written 5 bytes
        assert_eq!(regs[0], 5, "should have written 5 bytes");
    }

    #[test]
    fn test_syscall_dispatch_read() {
        // Test that the syscall handler processes a read request
        // without panicking. No data is available in test, so 0 bytes.
        //
        // Register mapping (after push r15..rax):
        //   regs[0] = RAX = syscall number
        //   regs[3] = RDX = max length
        //   regs[4] = RSI = buffer pointer
        //   regs[5] = RDI = fd
        let mut regs: [usize; 16] = [0; 16];
        regs[0] = SYS_READ;                                // RAX = syscall number
        regs[5] = 0;                                       // RDI = fd = 0 (stdin)
        let mut buf = [0u8; 64];
        regs[4] = buf.as_mut_ptr() as usize;               // RSI = buffer
        regs[3] = 64;                                      // RDX = max length

        unsafe {
            handle_syscall_interrupt(&mut regs, 0x80, 0);
        }

        // No data available, so 0 bytes read
        assert_eq!(regs[0], 0, "should have read 0 bytes (no input)");
    }

    #[test]
    fn test_syscall_unknown_number_returns_error() {
        let mut regs: [usize; 16] = [0; 16];
        regs[0] = 99; // Unknown syscall

        unsafe {
            handle_syscall_interrupt(&mut regs, 0x80, 0);
        }

        assert_eq!(regs[0], usize::MAX, "unknown syscall should return error");
    }

    #[test]
    fn test_telemetry_dispatch() {
        // The stubbed handler always returns success, regardless of input.
        let mut regs: [usize; 16] = [0; 16];
        regs[0] = SYS_TELEMETRY;

        unsafe {
            handle_telemetry_interrupt(&mut regs, 0x8A, 0);
        }

        assert_eq!(regs[0], 0, "stubbed telemetry handler returns success");
    }

    #[test]
    fn test_telemetry_any_input_returns_success() {
        // The stubbed handler ignores RAX and always returns 0.
        let mut regs: [usize; 16] = [0; 16];
        regs[0] = 99; // Any sub-call number

        unsafe {
            handle_telemetry_interrupt(&mut regs, 0x8A, 0);
        }

        assert_eq!(regs[0], 0, "stubbed handler ignores sub-call and returns 0");
    }
}
