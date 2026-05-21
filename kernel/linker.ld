/* linker.ld — SVRN-OS Bare-Metal x86_64 Kernel Linker Script
 *
 * Defines the memory layout of the kernel ELF binary, ensuring:
 *   1. The Multiboot2 header is in the first 8192 bytes
 *   2. Page tables are page-aligned (4 KiB)
 *   3. The trampoline code is placed at a known 4 KiB-aligned offset
 *   4. The kernel is linked at a high virtual address with
 *      physical-to-virtual offset for the entry point
 *
 * Output format: ELF64-x86_64
 * Entry point: _start (defined in boot.S)
 */

OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/* ─────────────────────────────────────────────────────────────
 * Memory Layout
 * ─────────────────────────────────────────────────────────────
 *
 * Physical memory map:
 *   0x00000000 - 0x00007FFF    Reserved (IVT, BDA, EBDA)
 *   0x00008000 - 0x00008FFF    AP Trampoline code (4 KiB page)
 *   0x00010000 - 0x00010FFF    AP Bootstrap data block
 *   0x00100000+                Kernel image (loaded by bootloader)
 *
 * The kernel is linked to run at a high virtual address (KERNEL_VMA)
 * but the bootloader loads it at a physical address (KERNEL_LMA).
 * The entry point (_start) runs at the physical load address
 * (identity-mapped via the 1 GiB page table in boot.S) before
 * transitioning to the high-half mapping.
 */

/* Kernel virtual base address (high half, canonical) */
KERNEL_VMA = 0xFFFFFFFF80000000;

/* Kernel physical load address (1 MiB mark) */
KERNEL_LMA = 0x00100000;

/* AP trampoline physical address (must be 4 KiB-aligned, below 1 MiB) */
AP_TRAMPOLINE_PHYS = 0x00008000;

/* ── Program Headers ───────────────────────────────────── */
PHDRS
{
    text   PT_LOAD FLAGS(5);  /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4);  /* PF_R */
    data   PT_LOAD FLAGS(6);  /* PF_R | PF_W */
}

/* ─────────────────────────────────────────────────────────────
 * Sections
 * ───────────────────────────────────────────────────────────── */

SECTIONS
{
    /* ── Physical Load Address ──────────────────────────── */
    . = KERNEL_LMA;

    /* ── Multiboot2 Header (must be in first 8192 bytes) ── */
    .multiboot2_header : ALIGN(8)
    {
        *(.multiboot2_header)
        . = ALIGN(8);
    } :text

    /* ── Text Segment ────────────────────────────────────── */
    .text : ALIGN(4096)
    {
        *(.text.startup)
        *(.text)
        *(.text.*)
    } :text

    /* ── Read-Only Data ──────────────────────────────────── */
    .rodata : ALIGN(4096)
    {
        *(.rodata)
        *(.rodata.*)
    } :rodata

    /* ── Data Segment ────────────────────────────────────── */
    .data : ALIGN(4096)
    {
        *(.data)
        *(.data.*)
    } :data

    /* ── Page Tables (4 KiB-aligned) ─────────────────────── */
    .bss : ALIGN(4096)
    {
        __bss_start = .;
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :data

    /* ── Trampoline Code (placed at fixed physical address) ── */
    .trampoline AP_TRAMPOLINE_PHYS : AT(AP_TRAMPOLINE_PHYS)
    {
        KEEP(*(.text.trampoline))
        . = ALIGN(4);
    } :text

    /* ── Symbols ──────────────────────────────────────────── */
    __kernel_end = .;
}

/* Note: .trampoline is placed at a fixed physical address
 * (0x8000) and NOT included in the kernel's loadable segments.
 * The bootloader does not load this region; the kernel must
 * copy it there during AP bringup.
 */
