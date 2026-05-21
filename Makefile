# Makefile — SVRN-OS Build Toolchain
# ============================================================
# Targets:
#   all          — Build the kernel binary (svrn_os.bin)
#   iso          — Generate a bootable GRUB ISO image (svrn_os.iso)
#   run          — Launch QEMU with svrn_os.iso (64 cores, serial console)
#   run-nox      — Launch QEMU headless (-nographic, no display)
#   run-accel    — Launch QEMU with KVM acceleration
#   check        — Compile-check all Rust modules (no linking)
#   clean        — Remove all build artifacts
# ============================================================
#
# Build Pipeline:
#   1. Assemble boot.S + trampoline.S with GAS (x86_64-linux-gnu-as)
#   2. Compile Rust to static library with --target x86_64-unknown-none
#   3. Link with ld directly (not through rustc) using custom linker script
#
# The raw ld link step produces a proper ELF executable (EXEC type)
# with PT_LOAD program headers that GRUB's Multiboot2 loader can parse.

# ── Tools ─────────────────────────────────────────────────────
AS          := x86_64-linux-gnu-as
LD          := x86_64-linux-gnu-ld
RUSTC       := rustc
GRUB_MKRESCUE := grub-mkrescue
QEMU        := qemu-system-x86_64
RM          := rm -f
MKDIR       := mkdir -p
CP          := cp

# ── Rust Target ───────────────────────────────────────────────
# Bare-metal x86_64 target (no OS, no standard library).
# Install with: rustup target add x86_64-unknown-none
TARGET      := x86_64-unknown-none

# ── Directories ───────────────────────────────────────────────
KERNEL_SRC  := kernel/src
BUILD_DIR   := build
ISOFILES    := isofiles
ISO_DIR     := $(ISOFILES)/boot/grub

# ── Files ─────────────────────────────────────────────────────
RUST_CRATE  := $(KERNEL_SRC)/capability.rs
BOOT_ASM    := $(KERNEL_SRC)/boot.S
TRAMP_ASM   := $(KERNEL_SRC)/trampoline.S
LINKER_SCRIPT := kernel/linker.ld

BOOT_OBJ    := $(BUILD_DIR)/boot.o
TRAMP_OBJ   := $(BUILD_DIR)/trampoline.o
KERNEL_LIB  := $(BUILD_DIR)/libkernel.a
KERNEL_BIN  := svrn_os.bin
KERNEL_ISO  := svrn_os.iso

# ── User-Space Source Files ─────────────────────────────────────
LIBSYS_SRC  := user/libsys/src/lib.rs
INIT_SRC    := user/init/src/lib.rs
LIBSYS_LIB  := $(BUILD_DIR)/liblibsys.a
INIT_LIB    := $(BUILD_DIR)/libinit.a

# ── Rust Flags (Kernel) ──────────────────────────────────────────
#   --target x86_64-unknown-none : bare-metal target
#   -C panic=abort                : no unwinding on panic
#   --crate-type staticlib         : produces .a archive (not .rlib)
RUST_FLAGS  := --target $(TARGET) \
               --edition 2021 \
               -C panic=abort \
               -A warnings \
               --crate-type staticlib

# ── Rust Flags (User-Space) ───────────────────────────────────────
# Same flags as kernel — user-space binaries also compile as
# no_std staticlibs that link into the final kernel ELF.
USER_RUST_FLAGS := --target $(TARGET) \
                   --edition 2021 \
                   -C panic=abort \
                   -A warnings \
                   --crate-type staticlib

# ── Assembler Flags ───────────────────────────────────────────
AS_FLAGS    :=

# ── Linker Flags ──────────────────────────────────────────────
#   -nostdlib  : no CRT startup files or libc
#   -static    : static linking (no dynamic libraries)
#   -m elf_x86_64 : x86_64 emulation mode for BFD linker
#   -T         : custom linker script
LD_FLAGS    := -nostdlib \
               -static \
               -m elf_x86_64 \
               -T $(LINKER_SCRIPT) \
               --allow-multiple-definition

# ── QEMU Flags ────────────────────────────────────────────────
# Common: 64 cores, 512 MB RAM, no-reboot on triple-fault
QEMU_FLAGS  := -smp 64,cores=64,threads=1 \
               -m 512M \
               -cdrom $(KERNEL_ISO) \
               -boot order=d \
               -no-reboot -no-shutdown \
               -d cpu_reset

# Graphical mode: serial to stdio (visible in QEMU window)
QEMU_SERIAL := -serial stdio

# Headless mode: -nographic redirects all serial to stdio implicitly
QEMU_NOX    := -nographic

# QEMU flags with KVM acceleration
QEMU_ACCEL  := -enable-kvm -cpu host

# ============================================================
# Targets
# ============================================================

.PHONY: all iso run run-nox run-accel check clean

all: $(KERNEL_BIN)

# ── Step 1: Assemble boot.S ───────────────────────────────────
$(BOOT_OBJ): $(BOOT_ASM) | $(BUILD_DIR)
	$(AS) $(AS_FLAGS) $< -o $@

# ── Step 2: Assemble trampoline.S ─────────────────────────────
$(TRAMP_OBJ): $(TRAMP_ASM) | $(BUILD_DIR)
	$(AS) $(AS_FLAGS) $< -o $@

# ── Step 3: Compile kernel Rust crate to static library ───────
# Produces a .a archive (staticlib) compiled for the bare-metal
# x86_64-unknown-none target. This includes the core crate and
# compiler_builtins resolved from the target's sysroot.
$(KERNEL_LIB): $(RUST_CRATE) $(wildcard $(KERNEL_SRC)/*.rs) | $(BUILD_DIR)
	$(RUSTC) $(RUST_FLAGS) $< -o $@

# ── Step 4a: Compile user-space libsys to static library ──────
# User-space runtime library providing syscall wrappers (int 0x80).
$(LIBSYS_LIB): $(LIBSYS_SRC) | $(BUILD_DIR)
	$(RUSTC) $(USER_RUST_FLAGS) $< -o $@

# ── Step 4b: Compile user-space init REPL to static library ───
# The Micro-Init interactive shell (help/sysinfo/clear commands).
# Uses inline int 0x80/0x8A syscall wrappers, so no crate deps.
$(INIT_LIB): $(INIT_SRC) | $(BUILD_DIR)
	$(RUSTC) $(USER_RUST_FLAGS) $< -o $@

# ── Step 5: Link kernel binary (includes user-space libraries) ─
# Direct ld invocation produces a proper ELF executable (EXEC)
# with PT_LOAD program headers. The static libraries are searched
# for symbol resolution, including core crate intrinsics and the
# init REPL entry point (init_main).
$(KERNEL_BIN): $(BOOT_OBJ) $(TRAMP_OBJ) $(KERNEL_LIB) $(LINKER_SCRIPT) $(INIT_LIB) $(LIBSYS_LIB)
	$(LD) $(LD_FLAGS) -o $@ $(BOOT_OBJ) $(KERNEL_LIB) $(TRAMP_OBJ) $(INIT_LIB) $(LIBSYS_LIB)
	@echo "=== Kernel built: $@ ==="
	@file $@
	@stat --format='Size: %s bytes' $@
	@echo "Architecture: 64-bit x86"
	@echo "Entry point: _start"
	@echo "Load address: 0x100000"
	@echo ""

# ── Create build directory ────────────────────────────────────
$(BUILD_DIR):
	$(MKDIR) $(BUILD_DIR)

# ── Embedded GRUB Configuration ──────────────────────────────
# Generated inline so the ISO build is self-contained.
# Survives `make clean` without relying on a separate source file.
define GRUB_CFG_CONTENT
# grub.cfg — SVRN-OS GRUB Boot Configuration
# Boot protocol: Multiboot2 (tag-based header in kernel binary)
# Kernel path:   /boot/svrn_os.bin
# Boot device:   CD-ROM (hd0)

set default="0"
set timeout="0"

# Serial console for kernel debug output (COM1, 115200 baud)
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_output console serial
terminal_input console serial

menuentry "SVRN-OS Microkernel (64 cores)" {
    multiboot2 /boot/svrn_os.bin
}

menuentry "Reboot" {
    reboot
}

menuentry "Shutdown" {
    halt
}
endef
export GRUB_CFG_CONTENT

# ── ISO image (self-contained, generates grub.cfg inline) ─────
iso: $(KERNEL_ISO)

$(KERNEL_ISO): $(KERNEL_BIN)
	$(MKDIR) $(ISOFILES)/boot/grub
	$(CP) $(KERNEL_BIN) $(ISOFILES)/boot/svrn_os.bin
	printf '%s' "$$GRUB_CFG_CONTENT" > $(ISOFILES)/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -o $(KERNEL_ISO) $(ISOFILES)
	@echo "=== ISO generated: $(KERNEL_ISO) ==="
	@file $(KERNEL_ISO)
	@stat --format='Size: %s bytes' $(KERNEL_ISO)
	@echo ""

# ── QEMU targets ──────────────────────────────────────────────
run: $(KERNEL_ISO)
	@echo "=== Launching SVRN-OS in QEMU (64 cores) ==="
	$(QEMU) $(QEMU_FLAGS) $(QEMU_SERIAL)

run-nox: $(KERNEL_ISO)
	@echo "=== Launching SVRN-OS headless (serial console) ==="
	$(QEMU) $(QEMU_FLAGS) $(QEMU_NOX)

run-accel: $(KERNEL_ISO)
	@echo "=== Launching SVRN-OS with KVM acceleration ==="
	$(QEMU) $(QEMU_FLAGS) $(QEMU_SERIAL) $(QEMU_ACCEL)

# ── Compile check (all Rust crates) ───────────────────────────
check:
	TMPDIR=/tmp $(RUSTC) $(RUST_FLAGS) $(RUST_CRATE) -o /tmp/__svrn_check.o && rm -f /tmp/__svrn_check.o
	TMPDIR=/tmp $(RUSTC) $(USER_RUST_FLAGS) $(LIBSYS_SRC) -o /tmp/__svrn_check_libsys.o && rm -f /tmp/__svrn_check_libsys.o
	TMPDIR=/tmp $(RUSTC) $(USER_RUST_FLAGS) $(INIT_SRC) -o /tmp/__svrn_check_init.o && rm -f /tmp/__svrn_check_init.o
	@echo "=== Compile check passed ==="

# ── Quick build (compile Rust + link, skip ISO) ───────────────
quick: $(KERNEL_BIN)
	@echo "=== Quick build complete ==="

# ── Clean ─────────────────────────────────────────────────────
clean:
	$(RM) -r $(BUILD_DIR)
	$(RM) -r $(ISOFILES)
	$(RM) $(KERNEL_BIN)
	$(RM) $(KERNEL_ISO)
	@echo "=== Clean complete ==="
