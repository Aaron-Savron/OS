// libsys — SVRN-OS User-Space Runtime Library
// ============================================================
// Lightweight no_std library that translates standard Rust-style
// syscall operations into raw x86_64 interrupt gate calls.
//
// This library is compiled separately from the kernel and linked
// into user-space ELF binaries (init, drivers, etc.).
//
// Syscall interface:
//   int 0x80 (vector 0x80): general-purpose syscalls
//     RAX = syscall number
//     RDI = arg0
//     RSI = arg1
//     RDX = arg2
//     Return: RAX
//
//   int 0x8A (vector 0x8A): telemetry syscall
//     RAX = sub-call number (0 = get_snapshot)
//     RDI = buffer pointer
//     Return: RAX (0 = success)

#![no_std]

// ── Panic Handler ────────────────────────────────────────────

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ── Syscall Numbers (must match kernel/src/syscall.rs) ───────

const SYS_WRITE: usize = 1;
const SYS_READ: usize = 2;
const SYS_TELEMETRY: usize = 0;

// ── Standard File Descriptors ────────────────────────────────

pub const STDIN: usize = 0;
pub const STDOUT: usize = 1;
pub const STDERR: usize = 2;

// ── Telemetry Snapshot Structures ────────────────────────────
// Must match the kernel's telemetry::TelemetrySnapshot layout.

/// Per-core telemetry snapshot (80 bytes).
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

/// Full telemetry snapshot across all cores (5128 bytes).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct TelemetrySnapshot {
    pub per_core: [CoreTelemetrySnapshot; 64],
    pub timestamp: u64,
}

// ── Raw Syscall Functions ────────────────────────────────────

/// Perform a raw `int 0x80` syscall.
///
/// # Arguments
/// * `syscall_nr` — System call number (passed in RAX)
/// * `arg0` — First argument (passed in RDI)
/// * `arg1` — Second argument (passed in RSI)
/// * `arg2` — Third argument (passed in RDX)
///
/// # Returns
/// The value of RAX after the syscall returns.
///
/// # Safety
/// The kernel-side handler must be installed for vector 0x80.
#[inline]
pub unsafe fn syscall_0x80(syscall_nr: usize, arg0: usize, arg1: usize, arg2: usize) -> usize {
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
///
/// # Arguments
/// * `subcall` — Sub-call number (passed in RAX)
/// * `buffer` — Buffer pointer (passed in RDI)
///
/// # Returns
/// The value of RAX after the syscall returns.
///
/// # Safety
/// The kernel-side handler must be installed for vector 0x8A.
#[inline]
pub unsafe fn syscall_0x8A(subcall: usize, buffer: usize) -> usize {
    let result: usize;
    core::arch::asm!(
        "int 0x8A",
        inlateout("rax") subcall => result,
        in("rdi") buffer,
        options(nostack, preserves_flags)
    );
    result
}

// ── High-Level Syscall Wrappers ──────────────────────────────

/// Write `len` bytes from `buf` to file descriptor `fd`.
///
/// Returns the number of bytes actually written.
pub fn sys_write(fd: usize, buf: &[u8]) -> usize {
    let len = buf.len();
    if len == 0 {
        return 0;
    }
    unsafe {
        syscall_0x80(SYS_WRITE, fd, buf.as_ptr() as usize, len)
    }
}

/// Write a string to file descriptor `fd`.
///
/// Returns the number of bytes written.
pub fn sys_write_str(fd: usize, s: &str) -> usize {
    sys_write(fd, s.as_bytes())
}

/// Read up to `max_len` bytes from file descriptor `fd` into `buf`.
///
/// Returns the number of bytes actually read.
pub fn sys_read(fd: usize, buf: &mut [u8]) -> usize {
    let max_len = buf.len();
    if max_len == 0 {
        return 0;
    }
    unsafe {
        syscall_0x80(SYS_READ, fd, buf.as_mut_ptr() as usize, max_len)
    }
}

/// Read a single byte from file descriptor `fd`.
///
/// Returns `Some(byte)` if data is available, `None` otherwise.
pub fn sys_read_byte(fd: usize) -> Option<u8> {
    let mut byte: u8 = 0;
    let count = unsafe {
        syscall_0x80(SYS_READ, fd, &mut byte as *mut u8 as usize, 1)
    };
    if count > 0 {
        Some(byte)
    } else {
        None
    }
}

/// Collect a telemetry snapshot from the kernel.
///
/// Returns the snapshot on success, or None if the syscall failed.
pub fn sys_get_metrics() -> Option<TelemetrySnapshot> {
    let mut snapshot: TelemetrySnapshot = unsafe {
        core::mem::zeroed()
    };
    let result = unsafe {
        syscall_0x8A(SYS_TELEMETRY, &mut snapshot as *mut TelemetrySnapshot as usize)
    };
    if result == 0 {
        Some(snapshot)
    } else {
        None
    }
}

// ── Convenience I/O Functions ────────────────────────────────

/// Write a byte to stdout.
pub fn putchar(byte: u8) {
    let buf = [byte];
    sys_write(STDOUT, &buf);
}

/// Write a string to stdout followed by a newline.
pub fn println(s: &str) {
    sys_write_str(STDOUT, s);
    sys_write(STDOUT, b"\n");
}

/// Write a newline to stdout.
pub fn newline() {
    sys_write(STDOUT, b"\n");
}

/// Read a line from stdin into a fixed-size buffer.
///
/// Returns the number of characters read (excluding newline).
/// The buffer is NOT null-terminated — use the returned count.
pub fn read_line(buf: &mut [u8]) -> usize {
    let mut count = 0;
    loop {
        let byte = match sys_read_byte(STDIN) {
            Some(b) => b,
            None => continue,
        };

        match byte {
            b'\r' | b'\n' => {
                putchar(b'\n');
                break;
            }
            0x08 | 0x7F => {
                if count > 0 {
                    count -= 1;
                    putchar(0x08);
                    putchar(b' ');
                    putchar(0x08);
                }
            }
            0x03 => {
                // Ctrl+C: clear line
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
                if count < buf.len() - 1 {
                    buf[count] = byte;
                    count += 1;
                    putchar(byte);
                }
            }
            _ => {}
        }
    }
    count
}

// ── Formatting Helpers ───────────────────────────────────────

/// Write a hex byte as two hex characters.
pub fn write_hex_byte(byte: u8) {
    let hex = b"0123456789ABCDEF";
    putchar(hex[((byte >> 4) & 0x0F) as usize]);
    putchar(hex[(byte & 0x0F) as usize]);
}

/// Write a 64-bit value as 16 hex digits.
pub fn write_hex64(value: u64) {
    putchar(b'0');
    putchar(b'x');
    for i in (0..16).rev() {
        write_hex_byte((value >> (i * 4)) as u8);
    }
}

/// Write a decimal u64 value.
pub fn write_dec(value: u64) {
    if value == 0 {
        putchar(b'0');
        return;
    }
    let mut buf: [u8; 20] = [0; 20];
    let mut i = 19;
    let mut v = value;
    while v > 0 {
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i -= 1;
    }
    for j in (i + 1)..20 {
        putchar(buf[j]);
    }
}

// ─────────────────────────────────────────────────────────────
// Tests (run as `cargo test` in the user-space environment)
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telemetry_snapshot_size() {
        assert_eq!(core::mem::size_of::<TelemetrySnapshot>(), 5128);
        assert_eq!(core::mem::size_of::<CoreTelemetrySnapshot>(), 80);
    }

    #[test]
    fn test_syscall_numbers_match() {
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_READ, 2);
        assert_eq!(SYS_TELEMETRY, 0);
    }

    #[test]
    fn test_write_empty_buf() {
        assert_eq!(sys_write(STDOUT, &[]), 0);
    }

    #[test]
    fn test_read_empty_buf() {
        let mut buf = [];
        assert_eq!(sys_read(STDIN, &mut buf), 0);
    }

    #[test]
    fn test_write_hex_byte() {
        // Just ensure no panic
        write_hex_byte(0xAB);
        write_hex_byte(0x00);
        write_hex_byte(0xFF);
    }

    #[test]
    fn test_write_dec() {
        write_dec(0);
        write_dec(12345);
        write_dec(18446744073709551615);
    }

    #[test]
    fn test_write_hex64() {
        write_hex64(0xDEAD_BEEF_CAFE_BABE);
        newline();
    }
}
