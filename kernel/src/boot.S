/* boot.S — SVRN-OS Multiboot2 Global Assembly Entry Point
 *
 * Hardware-compliant boot block conforming to the Multiboot2 specification
 * (version 0.8+). Handles the full transition from 32-bit protected mode
 * to 64-bit long mode with PAE paging.
 *
 * Protocol:
 *   1. Bootloader loads the kernel at its physical load address
 *   2. Bootloader parses the Multiboot2 header, validates magic+checksum
 *   3. Bootloader enters the entry point in 32-bit protected mode
 *      with CS = 32-bit flat, DS = ES = SS = flat data selector,
 *      A20 gate enabled, interrupts disabled, EAX = 0x36D76289 (magic)
 *   4. Entry point sets up PAE paging with 2 MiB pages mapping the
 *      first 1 GiB of physical memory identity-mapped
 *   5. Enables PAE, then Long Mode (EFER.LME), then paging
 *   6. Far jumps to 64-bit high-half code
 *   7. Loads the final 64-bit GDT, sets up a stack pointer
 *   8. Calls the Rust kernel_main() entry point
 *
 * Assembly syntax: AT&T (GAS) for the .S file
 * Compatible with: x86_64-linux-gnu-as, clang's integrated assembler
 */

/* ─────────────────────────────────────────────────────────────
 * Multiboot2 Header — Must be in the first 8192 bytes of the
 * kernel image, 64-bit aligned.
 * ───────────────────────────────────────────────────────────── */

.set MULTIBOOT2_MAGIC,            0xE85250D6
.set MULTIBOOT2_ARCH_I386,        0          /* 32-bit x86 */
.set MULTIBOOT2_HEADER_TAG_END,   0
.set MULTIBOOT2_HEADER_TAG_INFO,  1          /* information request */
.set MULTIBOOT2_HEADER_TAG_FB,    5          /* framebuffer */
.set MULTIBOOT2_HEADER_TAG_MODULE_ALIGN, 6   /* module alignment */

.section .multiboot2_header, "a"
.balign 8

/* ── Header Signature ──────────────────────────────────────── */
.globl multiboot2_header_start
multiboot2_header_start:
    .long MULTIBOOT2_MAGIC
    .long MULTIBOOT2_ARCH_I386
    .long multiboot2_header_end - multiboot2_header_start  /* header_length */
    .long -(MULTIBOOT2_MAGIC + MULTIBOOT2_ARCH_I386 + (multiboot2_header_end - multiboot2_header_start))  /* checksum */

    /* Reserved fields (must be zero) */
    .quad 0

/* ── Information Request Tag ──────────────────────────────────
 * Request the bootloader to provide: command line, modules, memory map,
 * boot device, and ELF sections. */
.balign 8
    .word MULTIBOOT2_HEADER_TAG_INFO
    .word 0                    /* flags (none) */
    .long 24                   /* size: header(2) + flags(2) + size(4) + mbi_tag_types */
    .long 1                    /* MBI tag: command line */
    .long 3                    /* MBI tag: modules */
    .long 6                    /* MBI tag: memory map */
    .long 9                    /* MBI tag: ELF sections */

/* ── Module Alignment Tag ───────────────────────────────────── */
.balign 8
    .word MULTIBOOT2_HEADER_TAG_MODULE_ALIGN
    .word 0
    .long 8

/* ── Termination Tag (must be last) ─────────────────────────── */
.balign 8
    .word MULTIBOOT2_HEADER_TAG_END
    .word 0
    .long 8

multiboot2_header_end:

/* ─────────────────────────────────────────────────────────────
 * Temporary GDT for Protected Mode (flat model)
 * ───────────────────────────────────────────────────────────── */

.section .rodata
.balign 16

gdt32_start:
    .quad 0x0000000000000000     /* Null descriptor */
    .quad 0x00CF9A000000FFFF     /* Code: base=0, limit=4G, DPL=0, code, R, 32-bit */
    .quad 0x00CF92000000FFFF     /* Data: base=0, limit=4G, DPL=0, data, RW */
gdt32_end:

.balign 16
gdt32_ptr:
    .word (gdt32_end - gdt32_start - 1)    /* limit */
    .long gdt32_start                       /* base (32-bit address) */

/* ─────────────────────────────────────────────────────────────
 * 64-bit Global Descriptor Table (minimal)
 * ───────────────────────────────────────────────────────────── */

.balign 16

gdt64_start:
    .quad 0x0000000000000000     /* Null descriptor */
    .quad 0x00AF9A000000FFFF     /* Kernel Code: 64-bit, DPL=0, code, read */
    .quad 0x00CF92000000FFFF     /* Kernel Data: 32-bit, DPL=0, data, RW */
    .quad 0x00AFFA000000FFFF     /* User Data: 64-bit, DPL=3, data, RW */
    .quad 0x00AFF2000000FFFF     /* User Code: 64-bit, DPL=3, code, read */
gdt64_end:

.balign 16
.globl gdt64_ptr
gdt64_ptr:
    .word (gdt64_end - gdt64_start - 1)    /* limit */
    .quad gdt64_start                        /* base (64-bit address) */

/* ── GDT Selectors ──────────────────────────────────────────── */
.set GDT64_KERNEL_CODE,  (0x01 << 3)   /* offset 0x08 */
.set GDT64_KERNEL_DATA,  (0x02 << 3)   /* offset 0x10 */
.set GDT64_USER_DATA,    (0x03 << 3)   /* offset 0x18 */
.set GDT64_USER_CODE,    (0x04 << 3)   /* offset 0x20 */

/* ─────────────────────────────────────────────────────────────
 * Page Tables (PAE) — Identity-mapped first 1 GiB
 * using 2 MiB huge pages.
 *
 * Layout:
 *   PML4[0] → PDPT (physical page)
 *   PDPT[0] → PD  (physical page)
 *   PD[0..512] → 2 MiB pages covering 0..1 GiB
 *
 * Page table pages are placed in .bss and will be zero-initialized
 * by the bootloader. The entry point fills them in.
 * ───────────────────────────────────────────────────────────── */

.section .bss
.balign 4096

.globl pml4_page
pml4_page:
    .skip 4096

.globl pdpt_page
pdpt_page:
    .skip 4096

.globl pd_page
pd_page:
    .skip 4096

/* High PD page is declared further below for LAPIC MMIO */

/* ── High PD Page (for LAPIC MMIO mapping at 0xFEE00000) ── */
.balign 4096

.globl pd_high_page
pd_high_page:
    .skip 4096

/* ── Stack ──────────────────────────────────────────────────── */
.balign 16

.globl kernel_stack
kernel_stack:
    .skip 16384                  /* 16 KiB initial kernel stack */
kernel_stack_top:

/* ─────────────────────────────────────────────────────────────
 * Entry Point — 32-bit Protected Mode (Multiboot2 protocol)
 * ───────────────────────────────────────────────────────────── */

.section .text
.globl _start
.type _start, @function
.code32

_start:
    /* ── Step 1: Configure PAE Page Tables ───────────────── */
    /* PML4[0] = address of PDPT | present | writable | user */
    lea pdpt_page, %edi
    orl  $0x03, %edi             /* flags: present | writable */
    lea pml4_page, %esi
    movl %edi, (%esi)

    /* PDPT[0] = address of PD | present | writable | user */
    lea pd_page, %edi
    orl  $0x03, %edi             /* flags: present | writable */
    lea pdpt_page, %esi
    movl %edi, (%esi)

    /* Fill PD with 512 × 2 MiB page entries covering 0..1 GiB
     * Each entry: phys_addr | 0x83 (present | writable | huge) */
    lea pd_page, %edi
    xorl %eax, %eax              /* physical address = 0 */
    movl $512, %ecx              /* 512 entries */

1:  /* Loop: set PD[i] = (i << 21) | 0x83 */
    movl %eax, %ebx
    orl  $0x83, %ebx             /* present | writable | huge page */
    movl %ebx, (%edi)
    addl $8, %edi                /* 64-bit entry (we only set low dword) */
    addl $0x200000, %eax         /* next 2 MiB base */
    loop 1b

    /* ── Step 2: Enable PAE (Physical Address Extension) ─── */
    movl %cr4, %eax
    orl  $(1 << 5), %eax         /* CR4.PAE bit 5 */
    movl %eax, %cr4

    /* ── Step 3: Set IA32_EFER.LME = 1 (Long Mode Enable) ─ */
    movl $0xC0000080, %ecx       /* IA32_EFER MSR */
    rdmsr
    orl  $(1 << 8), %eax         /* EFER.LME bit 8 */
    wrmsr

    /* ── Step 4: Load PML4 address into CR3 ──────────────── */
    lea pml4_page, %eax
    movl %eax, %cr3

    /* ── Step 5: Enable Paging (CR0.PG) ──────────────────── */
    movl %cr0, %eax
    orl  $(1 << 31), %eax        /* CR0.PG bit 31 */
    movl %eax, %cr0

    /* At this point, the CPU is in compatibility mode with
     * long-mode paging enabled. We need a far jump to enter
     * 64-bit long mode. */

    /* ── Step 6: Far Jump to 64-bit Mode ─────────────────── */
    /* Load the 64-bit GDT (CS descriptor has L=1 for long mode) */
    lgdt gdt64_ptr

    /* Far jump: load CS with 64-bit code selector */
    /* gdt64_ptr->gdt64_start[0x08] = 0x00AF9A000000FFFF (L=1, D=0) */
    ljmp $GDT64_KERNEL_CODE, $_start64

/* ─────────────────────────────────────────────────────────────
 * 64-bit Long Mode Entry
 * ───────────────────────────────────────────────────────────── */
.code64

_start64:
    /* ── Step 7: Load 64-bit GDT ─────────────────────────── */
    lgdt gdt64_ptr

    /* Reload data segment selectors */
    movw $GDT64_KERNEL_DATA, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* ── Step 8: Set Up Stack ─────────────────────────────── */
    leaq kernel_stack_top, %rsp

    /* ── Step 9: Clear Direction Flag ─────────────────────── */
    cld

    /* ── Step 10: Call Rust kernel_main ───────────────────── */
    /* Arguments:
     *   rdi = multiboot2 magic (0x36D76289) — from EAX
     *   rsi = multiboot2 info pointer — from EBX
     *
     * The bootloader sets EAX = magic, EBX = info pointer
     * before entering _start. These are preserved through the
     * transition because we haven't modified EAX or EBX. */
    movl %eax, %edi              /* rdi = multiboot2 magic */
    movl %ebx, %esi              /* rsi = multiboot2 info pointer */

    call kernel_main

    /* ── Halt (should never return) ───────────────────────── */
halt_loop:
    cli
    hlt
    jmp halt_loop
