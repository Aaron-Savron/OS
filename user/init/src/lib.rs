// user/init/src/lib.rs — SVRN-OS Micro-Init Interactive Shell
// ============================================================
// The very first user-space process to run on SVRN-OS.
// Provides a serial REPL with commands to inspect the 64-core
// work-stealing runtime via the int 0x80/0x8A syscall interfaces.
//
// Compiled as a `--crate-type staticlib` and linked into the
// kernel binary. Called from entry.rs::kernel_main via extern "C".
//
// Commands:
//   help     — Display available commands
//   sysinfo  — Query telemetry via int 0x8A and print per-core metrics
//   clear    — Clear terminal screen (ANSI escape)

#![no_std]

// ── Panic Handler ────────────────────────────────────────────

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // We can't safely use syscalls during a panic, so just halt
    loop {
        core::hint::spin_loop();
    }
}

// ── Syscall Numbers (match kernel/src/syscall.rs) ────────────

const SYS_WRITE: usize = 1;
const SYS_READ: usize = 2;
const SYS_TELEMETRY: usize = 0;

// ── Standard File Descriptors ───────────────────────────────

const STDIN: usize = 0;
const STDOUT: usize = 1;

// ── Telemetry Snapshot Structures (mirror kernel layout) ────

/// Per-core telemetry snapshot (80 bytes).
#[derive(Clone, Copy)]
#[repr(C)]
struct CoreTelemetrySnapshot {
    total_pushes: u64,
    total_pops: u64,
    successful_steals: u64,
    failed_theft_attempts: u64,
    total_page_faults: u64,
    cow_splits: u64,
    fault_queue_overruns: u64,
    descriptors_enqueued: u64,
    descriptors_drained: u64,
    acks_processed: u64,
}

/// Full telemetry snapshot across all 64 cores (5128 bytes).
#[derive(Clone, Copy)]
#[repr(C)]
struct TelemetrySnapshot {
    per_core: [CoreTelemetrySnapshot; 64],
    timestamp: u64,
}

// Compile-time assertion: TelemetrySnapshot must be exactly 5128 bytes
const _: () = assert!(core::mem::size_of::<TelemetrySnapshot>() == 5128);

// ── Raw Syscall Functions (inline assembly) ─────────────────

/// Perform a raw `int 0x80` syscall.
#[inline]
unsafe fn syscall_0x80(syscall_nr: usize, arg0: usize, arg1: usize, arg2: usize) -> usize {
    let result: usize;
    core::arch::asm!(
        "int 0x80",
        inlateout("rax") syscall_nr => result,
        in("rdi") arg0,
        in("rsi") arg1,
        in("rdx") arg2,
        options(nostack, preserves_flags)
    );
    result
}

/// Perform a raw `int 0x8A` (telemetry) syscall.
#[inline]
unsafe fn syscall_0x8A(subcall: usize, buffer: usize) -> usize {
    let result: usize;
    core::arch::asm!(
        "int 0x8A",
        inlateout("rax") subcall => result,
        in("rdi") buffer,
        options(nostack, preserves_flags)
    );
    result
}

// ── High-Level Syscall Wrappers ─────────────────────────────

/// Write bytes to a file descriptor.
fn sys_write(fd: usize, buf: &[u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    unsafe { syscall_0x80(SYS_WRITE, fd, buf.as_ptr() as usize, buf.len()) }
}

/// Write a string to stdout.
fn write_str(s: &str) {
    sys_write(STDOUT, s.as_bytes());
}

/// Write a single byte to stdout.
fn putchar(byte: u8) {
    sys_write(STDOUT, &[byte]);
}

/// Write a newline to stdout.
fn newline() {
    putchar(b'\n');
}

/// Read a single byte from stdin (non-blocking).
/// Returns `None` if no data is available.
fn read_byte() -> Option<u8> {
    let mut byte: u8 = 0;
    let count = unsafe { syscall_0x80(SYS_READ, STDIN, &mut byte as *mut u8 as usize, 1) };
    if count > 0 { Some(byte) } else { None }
}

/// Read a single byte from stdin (blocking).
/// Spins until a byte is available.
fn read_byte_blocking() -> u8 {
    loop {
        if let Some(b) = read_byte() {
            return b;
        }
    }
}

/// Read a line of input from stdin (blocking with echo).
///
/// Returns the number of characters read (excluding newline).
/// The buffer is NOT null-terminated — use the returned count.
fn read_line(buf: &mut [u8]) -> usize {
    let mut count = 0;
    loop {
        let byte = read_byte_blocking();

        match byte {
            b'\r' | b'\n' => {
                putchar(b'\n');
                break;
            }
            0x08 | 0x7F => {
                // Backspace: delete last character
                if count > 0 {
                    count -= 1;
                    putchar(0x08);
                    putchar(b' ');
                    putchar(0x08);
                }
            }
            0x03 => {
                // Ctrl+C: cancel current line
                while count > 0 {
                    count -= 1;
                    putchar(0x08);
                    putchar(b' ');
                    putchar(0x08);
                }
                putchar(b'^');
                putchar(b'C');
                putchar(b'\n');
            }
            0x20..=0x7E => {
                // Printable ASCII: echo and store
                if count < buf.len() - 1 {
                    buf[count] = byte;
                    count += 1;
                    putchar(byte);
                }
            }
            _ => {} // Ignore other control characters
        }
    }
    count
}

/// Query the kernel telemetry engine via int 0x8A.
///
/// NOTE: The telemetry handler is currently stubbed and returns
/// success without writing snapshot data. This function returns
/// `None` to indicate the snapshot engine is not yet wired.
/// Once the handler is active, this will return `Some(TelemetrySnapshot)`
/// with live per-core statistics.
fn sys_get_metrics() -> Option<TelemetrySnapshot> {
    // Send a telemetry query to the kernel via int 0x8A.
    // For now, just acknowledge and return None to avoid a large
    // stack allocation for a buffer the stub won't fill.
    let result = unsafe {
        // Pass null buffer — the stub ignores it
        syscall_0x8A(SYS_TELEMETRY, 0)
    };
    if result == 0 {
        // Handler acknowledged, but no data available yet
        None
    } else {
        None
    }
}

// ── REPL Commands ───────────────────────────────────────────

/// Display the help text.
fn cmd_help() {
    write_str("\r\n");
    write_str("SVRN-OS Microkernel Shell Commands:\r\n");
    write_str("  help     - Display this help message\r\n");
    write_str("  sysinfo  - Print system metrics across all 64 cores\r\n");
    write_str("  clear    - Clear the terminal screen\r\n");
    write_str("\r\n");
}

/// Print telemetry metrics from the kernel.
///
/// NOTE: Telemetry is currently stubbed — the handler acknowledges
/// the request but returns no data. This function will display
/// live per-core statistics once the snapshot engine is wired up.
fn cmd_sysinfo() {
    write_str("\r\n=== SVRN-OS System Metrics ===\r\n");

    match sys_get_metrics() {
        None => {
            write_str("[ERROR] Telemetry syscall failed\r\n");
        }
        Some(_snapshot) => {
            write_str("[INFO] Telemetry engine acknowledged request\r\n");
            write_str("[INFO] Full per-core statistics pending — snapshot wiring in progress\r\n");
        }
    }
    write_str("\r\n");
}

/// Clear the terminal screen using ANSI escape codes.
fn cmd_clear() {
    // ANSI: ESC[2J clears whole screen, ESC[H moves cursor home
    write_str("\x1B[2J\x1B[H");
}

// ── Init Entry Point ─────────────────────────────────────────

/// The Micro-Init REPL entry point.
///
/// Called from entry.rs::kernel_main after all hardware
/// initialization completes. Runs an infinite read-eval-print
/// loop (REPL) on the COM1 serial console.
///
/// Uses `int 0x80` for I/O (sys_write, sys_read) and
/// `int 0x8A` for telemetry queries.
///
/// # Safety
///
/// This function runs in kernel mode with the IDT loaded.
/// The kernel's syscall handler must be installed at vector 0x80
/// and the telemetry handler at vector 0x8A.
#[no_mangle]
pub extern "C" fn init_main() -> ! {
    // Print boot banner
    write_str("SVRN-OS Microkernel Interactive Shell\r\n");
    write_str("64 cores | Capability-Based | Lock-Free Work Stealing\r\n");
    write_str("\r\n");

    // ── Boot Notice ──────────────────────────────────────────
    // Telemetry query deferred — will be enabled once the snapshot
    // handler is fully wired. The REPL is ready to accept commands.
    write_str("\r\n");
    write_str("Type 'help' for available commands.\r\n");
    write_str("\r\n");

    // ── REPL Loop ─────────────────────────────────────────
    loop {
        write_str("svrn_os> ");

        // Read a line of input
        let mut buf = [0u8; 255];
        let count = read_line(&mut buf);

        if count == 0 {
            continue;
        }

        // Null-terminate and convert to lowercase for comparison
        // by checking first few characters
        let cmd = &buf[..count];

        // Match commands
        match cmd {
            b"help" | b"h" | b"?" => cmd_help(),
            b"sysinfo" | b"info" | b"si" => cmd_sysinfo(),
            b"clear" | b"clr" => cmd_clear(),
            _ => {
                write_str("Unknown command: ");
                sys_write(STDOUT, cmd);
                write_str("\r\n");
                write_str("Type 'help' for available commands.\r\n");
            }
        }
    }
}
