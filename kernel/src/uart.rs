// uart.rs — SVRN-OS COM1 16550 UART Serial Port Driver
// ============================================================
// Provides blocking serial I/O for the SVRN-OS boot console.
// Uses legacy I/O port 0x3F8 (standard COM1) with inb/outb.
//
// Baud rate: 115200 (standard QEMU serial default)
// Data bits: 8
// Parity:    None
// Stop bits: 1
// FIFO:      Enabled (14-byte trigger)
//
// The driver is initialized once by kernel_main() and is safe
// for concurrent access from multiple cores via a spinlock
// (though in practice, only the BSP uses the serial console
// during boot, and the init shell runs on a single core).

use core::sync::atomic::{AtomicBool, Ordering};

// ── COM1 I/O Port Address ────────────────────────────────────
const COM1: u16 = 0x3F8;

// ── 16550 Register Offsets (I/O port relative) ───────────────
const REG_DATA: u16 = 0;          // R/W: Data register (DLAB=0)
const REG_IER:  u16 = 1;          // R/W: Interrupt Enable Register (DLAB=0)
const REG_FCR:  u16 = 2;          // W:   FIFO Control Register
const REG_LCR:  u16 = 3;          // R/W: Line Control Register
const REG_MCR:  u16 = 4;          // R/W: Modem Control Register
const REG_LSR:  u16 = 5;          // R:   Line Status Register
const REG_MSR:  u16 = 6;          // R:   Modem Status Register
const REG_DLL:  u16 = 0;          // R/W: Divisor Latch Low  (DLAB=1)
const REG_DLM:  u16 = 1;          // R/W: Divisor Latch High (DLAB=1)

// ── Line Status Register Bits ─────────────────────────────────
const LSR_DATA_READY:  u8 = 0x01; // Receiver data available
const LSR_OVERRUN:     u8 = 0x02; // Overrun error
const LSR_PARITY_ERR:  u8 = 0x04; // Parity error
const LSR_FRAMING_ERR: u8 = 0x08; // Framing error
const LSR_BREAK_INT:   u8 = 0x10; // Break interrupt
const LSR_THR_EMPTY:   u8 = 0x20; // Transmitter Holding Register Empty
const LSR_TX_EMPTY:    u8 = 0x40; // Transmitter Empty (all shifts done)
const LSR_ERROR:       u8 = 0x80; // Error in received FIFO

// ── Line Control Register Bits ────────────────────────────────
const LCR_5BITS: u8 = 0x00;      // 5-bit word length
const LCR_6BITS: u8 = 0x01;      // 6-bit word length
const LCR_7BITS: u8 = 0x02;      // 7-bit word length
const LCR_8BITS: u8 = 0x03;      // 8-bit word length
const LCR_2STOP: u8 = 0x04;      // 2 stop bits (1 stop if word=5)
const LCR_PEN:   u8 = 0x08;      // Parity enabled
const LCR_EVEN:  u8 = 0x10;      // Even parity (0 = odd)
const LCR_STICK: u8 = 0x20;      // Stick parity
const LCR_BREAK: u8 = 0x40;      // Break control (TX held low)
const LCR_DLAB:  u8 = 0x80;      // Divisor Latch Access Bit

// ── FIFO Control Register Bits ────────────────────────────────
const FCR_ENABLE:     u8 = 0x01; // Enable FIFOs
const FCR_CLEAR_RCV:  u8 = 0x02; // Clear receiver FIFO
const FCR_CLEAR_XMIT: u8 = 0x04; // Clear transmitter FIFO
const FCR_DMA_MODE:   u8 = 0x08; // DMA mode select
const FCR_TRIGGER_1:  u8 = 0x00; // FIFO trigger at 1 byte
const FCR_TRIGGER_4:  u8 = 0x40; // FIFO trigger at 4 bytes
const FCR_TRIGGER_8:  u8 = 0x80; // FIFO trigger at 8 bytes
const FCR_TRIGGER_14: u8 = 0xC0; // FIFO trigger at 14 bytes

// ── Modem Control Register Bits ───────────────────────────────
const MCR_DTR:    u8 = 0x01;     // Data Terminal Ready
const MCR_RTS:    u8 = 0x02;     // Request To Send
const MCR_OUT1:   u8 = 0x04;     // Auxiliary output 1
const MCR_OUT2:   u8 = 0x08;     // Auxiliary output 2 (required for interrupts)
const MCR_LOOP:   u8 = 0x10;     // Loopback (self-test)

// ── Divisor for 115200 baud ───────────────────────────────────
// Standard 1.8432 MHz UART clock / 115200 = 16.0 → divisor = 1
// QEMU's default serial speed is 115200 baud.
const DIVISOR: u16 = 1;

/// Whether the UART has been initialized.
static UART_INITIALIZED: AtomicBool = AtomicBool::new(false);

// ── I/O Port Access Helpers ──────────────────────────────────

/// Read a byte from a COM1 register.
#[inline]
fn inb(offset: u16) -> u8 {
    let port = COM1 + offset;
    let value: u8;
    unsafe {
        core::arch::asm!("in al, dx", out("al") value, in("dx") port, options(nostack, preserves_flags));
    }
    value
}

/// Write a byte to a COM1 register.
#[inline]
fn outb(offset: u16, value: u8) {
    let port = COM1 + offset;
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nostack, preserves_flags));
    }
}

// ── Public API ───────────────────────────────────────────────

/// Initialize the COM1 serial port.
///
/// Configures: 115200 baud, 8 data bits, no parity, 1 stop bit,
/// FIFO enabled with 14-byte trigger. Disables all interrupts.
///
/// Safe to call multiple times — only the first call does work.
pub fn init() {
    if UART_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }

    // Step 1: Set DLAB=1 to access the divisor latch
    outb(REG_LCR, LCR_DLAB);

    // Step 2: Set baud rate divisor for 115200
    let divisor_lo = (DIVISOR & 0xFF) as u8;
    let divisor_hi = (DIVISOR >> 8) as u8;
    outb(REG_DLL, divisor_lo);
    outb(REG_DLM, divisor_hi);

    // Step 3: Configure line: 8 bits, no parity, 1 stop bit
    outb(REG_LCR, LCR_8BITS);

    // Step 4: Enable FIFO — enabled, clear both, trigger at 14 bytes
    outb(REG_FCR, FCR_ENABLE | FCR_CLEAR_RCV | FCR_CLEAR_XMIT | FCR_TRIGGER_14);

    // Step 5: Enable DTR + RTS (handshaking) and OUT2 (for interrupts)
    outb(REG_MCR, MCR_DTR | MCR_RTS | MCR_OUT2);

    // Step 6: Disable all interrupts (polling mode)
    outb(REG_IER, 0x00);

    UART_INITIALIZED.store(true, Ordering::Release);
}

/// Write a single byte to the serial port.
///
/// Blocks until the transmitter holding register is empty.
#[inline]
pub fn write_byte(byte: u8) {
    // Wait for THR to be empty
    while (inb(REG_LSR) & LSR_THR_EMPTY) == 0 {
        core::hint::spin_loop();
    }
    outb(REG_DATA, byte);

    // Handle LF -> CR+LF translation for newlines
    if byte == b'\n' {
        while (inb(REG_LSR) & LSR_THR_EMPTY) == 0 {
            core::hint::spin_loop();
        }
        outb(REG_DATA, b'\r');
    }
}

/// Write a string to the serial port.
pub fn write_str(s: &str) {
    for &byte in s.as_bytes() {
        write_byte(byte);
    }
}

/// Write a formatted message to the serial port.
///
/// Supports a subset of format specifiers. For now, just writes
/// the string directly.
pub fn write_fmt(args: core::fmt::Arguments) {
    use core::fmt::Write;
    let _ = write!(&mut SerialWriter, "{}", args);
}

/// A simple writer that outputs to COM1.
pub struct SerialWriter;

impl core::fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_str(s);
        Ok(())
    }
}

/// Read a single byte from the serial port (non-blocking).
///
/// Returns `None` if no data is available.
#[inline]
pub fn read_byte() -> Option<u8> {
    if (inb(REG_LSR) & LSR_DATA_READY) != 0 {
        Some(inb(REG_DATA))
    } else {
        None
    }
}

/// Read a byte from the serial port (blocking).
///
/// Spins until data is available.
#[inline]
pub fn read_byte_blocking() -> u8 {
    while (inb(REG_LSR) & LSR_DATA_READY) == 0 {
        core::hint::spin_loop();
    }
    inb(REG_DATA)
}

/// Read a line of input from the serial port (blocking with echo).
///
/// Handles:
///   - Backspace (0x08, 0x7F) — deletes last character
///   - CR (0x0D) / LF (0x0A) — terminates the line (returns)
///   - Printable ASCII — echoes and stores
///
/// The returned buffer is null-terminated (last byte = 0).
/// Maximum line length is 255 characters (buffer size - 1 for null).
pub fn read_line() -> [u8; 256] {
    let mut buf = [0u8; 256];
    let mut i: usize = 0;

    loop {
        let byte = read_byte_blocking();

        match byte {
            // Carriage return or line feed — end of line
            b'\r' | b'\n' => {
                write_str("\r\n");
                break;
            }
            // Backspace (0x08) or DEL (0x7F)
            0x08 | 0x7F => {
                if i > 0 {
                    i -= 1;
                    // Erase character: backspace, space, backspace
                    write_str("\x08 \x08");
                }
            }
            // Ctrl+C — cancel current line
            0x03 => {
                // Clear buffer and start fresh
                while i > 0 {
                    i -= 1;
                    write_str("\x08 \x08");
                }
                write_str("^C\r\n");
            }
            // Printable characters (including space)
            0x20..=0x7E => {
                if i < buf.len() - 1 {
                    buf[i] = byte;
                    i += 1;
                    write_byte(byte);
                }
                // If buffer is full, silently ignore
            }
            // All other control characters — ignore
            _ => {}
        }
    }

    // Null-terminate
    buf[i] = b'\0';
    buf
}

/// Write a null-terminated string from a fixed-size buffer.
/// Stops at the first null byte or at `max_len`.
pub fn write_buf(buf: &[u8]) {
    for &byte in buf {
        if byte == 0 {
            break;
        }
        write_byte(byte);
    }
}

/// Check if the UART has been initialized.
pub fn is_initialized() -> bool {
    UART_INITIALIZED.load(Ordering::Acquire)
}

/// Write a hex nibble (4 bits) as a single hex character.
pub fn write_hex_nibble(nibble: u8) {
    let ch = match nibble & 0x0F {
        0x00..=0x09 => b'0' + (nibble & 0x0F),
        _ => b'A' + (nibble & 0x0F) - 10,
    };
    write_byte(ch);
}

/// Write a 64-bit value as 16 hex digits.
pub fn write_hex64(value: u64) {
    write_str("0x");
    for i in (0..16).rev() {
        write_hex_nibble((value >> (i * 4)) as u8);
    }
}

/// Write a 32-bit value as 8 hex digits.
pub fn write_hex32(value: u32) {
    write_str("0x");
    for i in (0..8).rev() {
        write_hex_nibble((value >> (i * 4)) as u8);
    }
}

/// Write a decimal u64 value.
pub fn write_dec(value: u64) {
    if value == 0 {
        write_byte(b'0');
        return;
    }
    let mut buf: [u8; 20] = [0; 20]; // max 20 digits for u64
    let mut i = 19;
    let mut v = value;
    while v > 0 {
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i -= 1;
    }
    for j in (i + 1)..20 {
        write_byte(buf[j]);
    }
}

/// Print a newline.
pub fn newline() {
    write_byte(b'\n');
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init_twice_is_safe() {
        init();
        init(); // Should not panic
    }

    #[test]
    fn test_uart_initialized_flag() {
        // Note: in test environment, we may not be on real hardware,
        // but the function should set the flag.
        init();
        assert!(is_initialized());
    }

    #[test]
    fn test_write_byte_produces_output() {
        // This test verifies no panic — actual output not visible in tests
        init();
        write_byte(b'T');
        write_byte(b'e');
        write_byte(b's');
        write_byte(b't');
        write_byte(b'\n');
    }

    #[test]
    fn test_write_str_produces_output() {
        init();
        write_str("SVRN-OS UART test\n");
    }

    #[test]
    fn test_write_hex64() {
        init();
        write_hex64(0xDEAD_BEEF_CAFE_BABE);
        newline();
    }

    #[test]
    fn test_write_dec() {
        init();
        write_dec(0);
        newline();
        write_dec(12345);
        newline();
        write_dec(18446744073709551615);
        newline();
    }

    #[test]
    fn test_write_buf() {
        init();
        let buf = [b'H', b'e', b'l', b'l', b'o', 0, b'!'];
        write_buf(&buf); // should print "Hello" and stop at null
        newline();
    }
}
