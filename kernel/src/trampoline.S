/* trampoline.S — SVRN-OS AP Wakeup Trampoline (16-bit → 64-bit)
 *
 * The INIT-SIPI-SIPI sequence wakes each Application Processor (AP)
 * and directs it to begin executing at the physical address pointed
 * to by the SIPI vector (a 4 KiB-aligned page number in the first
 * 1 MiB of physical memory). This code is copied to that page by
 * the Bootstrap Processor (BSP) before the SIPIs are sent.
 *
 * Entry: Real mode (16-bit), CS:IP = trampoline_phys_addr:0x0000.
 *        The A20 gate is enabled by the BSP before SIPIs.
 *        Interrupts are disabled.
 *
 * Exit:  64-bit long mode, calling ap_entry(core_id) in Rust.
 *
 * Protocol:
 *   1. 16-bit real mode: set segment registers, load GDT
 *   2. Switch to protected mode (CR0.PE = 1)
 *   3. 32-bit protected mode: enable PAE, load shared page tables
 *   4. Enable long mode (EFER.LME = 1), enable paging
 *   5. Jump to 64-bit long mode
 *   6. Read LAPIC ID via CPUID (hardware ID)
 *   7. Retrieve per-core stack pointer from the AP bootstrap block
 *   8. Call the Rust function ap_entry(core_id: u64)
 *
 * Memory Layout (shared AP bootstrap block at a known physical
 * address, published by the BSP before SIPI sequence):
 *
 *   Offset  Size  Field
 *   ──────────────────────────────────────────────
 *   0x0000  4096  Trampoline code (this file) copied here
 *   0x1000  8     pml4_address (physical address of shared PML4)
 *   0x1008  8     gdt64_ptr_address (physical of gdt64_ptr from boot.S)
 *   0x1010  8     ap_entry_fn (64-bit address of Rust ap_entry)
 *   0x1018  8×64  Per-core stack pointers (stack_top[core_id])
 *   0x1218  8×64  Per-core TLS base addresses
 *
 * This block must reside in memory accessible to real mode (below
 * 1 MiB, typically at 0x8000 – 0x8FFF or wherever the trampoline
 * page is placed).
 *
 * Assembly syntax: AT&T (GAS)
 */

/* ── Constants ─────────────────────────────────────────────── */

/* SIPI vector => physical address: vector << 12.
 * If the trampoline is at 0x8000, the SIPI vector is 0x08.
 * The boot code chooses this address; we compile as position-
 * independent and rely on being copied to the correct page. */
.set TRAMPOLINE_PHYS_BASE,        0x8000
.set TRAMPOLINE_OFFSET,           0x8000

/* AP bootstrap block fields (relative to TRAMPOLINE_PHYS_BASE) */
.set APB_PML4_ADDR,               (TRAMPOLINE_PHYS_BASE + 0x1000)
.set APB_GDT64_PTR_ADDR,          (TRAMPOLINE_PHYS_BASE + 0x1008)
.set APB_ENTRY_FN,                (TRAMPOLINE_PHYS_BASE + 0x1010)
.set APB_STACK_TOP,               (TRAMPOLINE_PHYS_BASE + 0x1018)
.set APB_TLS_BASE,                (TRAMPOLINE_PHYS_BASE + 0x1218)

/* GDT selectors for trampoline */
.set GDT32_CODE_SEL,              (0x01 << 3)   /* 32-bit code at offset 0x08 */
.set GDT32_DATA_SEL,              (0x02 << 3)   /* 32-bit data at offset 0x10 */
.set GDT64_CODE_SEL,              (0x03 << 3)   /* 64-bit code at offset 0x18 */

/* ─────────────────────────────────────────────────────────────
 * GDT for the trampoline (loaded locally for each AP)
 * ───────────────────────────────────────────────────────────── */

.section .text.trampoline, "ax"
.code16

.globl ap_trampoline_start
ap_trampoline_start:

    /* ── Step 1: Real-mode setup ────────────────────────── */
    cli
    cld

    /* Set up segments: all flat base 0 */
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    /* Set up a small real-mode stack below the trampoline code */
    movw $(TRAMPOLINE_PHYS_BASE >> 4), %ax
    movw %ax, %ss
    movw $0xFFF0, %sp              /* stack grows down from 0x7FF0 */

    /* ── Step 2: Load GDT for Protected Mode ─────────────── */
    /* GDT is embedded here in the trampoline code.
     * lgdt requires (address, limit). The address must be
     * a linear address. In real mode, this is physical. */
    lgdtl (trampoline_gdt32_ptr - ap_trampoline_start + TRAMPOLINE_OFFSET)

    /* ── Step 3: Enter Protected Mode ────────────────────── */
    movl %cr0, %eax
    orl  $0x01, %eax               /* CR0.PE = 1 (Protection Enable) */
    movl %eax, %cr0

    /* Far jump to 32-bit mode to load CS selector */
    .byte 0x66, 0xEA               /* ljmp with operand-size override */
    .long (trampoline_32bit - ap_trampoline_start + TRAMPOLINE_OFFSET)
    .word GDT32_CODE_SEL           /* CS = 32-bit code selector */

/* ─────────────────────────────────────────────────────────────
 * 32-bit Protected Mode — Enable PAE, Load PML4, Enter Long Mode
 * ───────────────────────────────────────────────────────────── */

.code32

trampoline_32bit:
    /* Reload data segment selectors */
    movw $GDT32_DATA_SEL, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    /* ── Step 4: Enable PAE ──────────────────────────────── */
    movl %cr4, %eax
    orl  $(1 << 5), %eax           /* CR4.PAE = 1 */
    movl %eax, %cr4

    /* ── Step 5: Load PML4 address from bootstrap block ──── */
    movl APB_PML4_ADDR, %eax       /* load physical PML4 address */
    movl %eax, %cr3

    /* ── Step 6: Enable Long Mode (EFER.LME) ─────────────── */
    movl $0xC0000080, %ecx         /* IA32_EFER MSR */
    rdmsr
    orl  $(1 << 8), %eax           /* EFER.LME = 1 */
    wrmsr

    /* ── Step 7: Enable Paging ───────────────────────────── */
    movl %cr0, %eax
    orl  $(1 << 31), %eax          /* CR0.PG = 1 (Paging) */
    movl %eax, %cr0

    /* ── Step 8: Far Jump to 64-bit Mode ─────────────────── */
    .byte 0x66, 0xEA               /* ljmp with operand-size override */
    .long (trampoline_64bit - ap_trampoline_start + TRAMPOLINE_OFFSET)
    .word GDT64_CODE_SEL           /* CS = 64-bit code selector at offset 0x18, L=1 */

/* ─────────────────────────────────────────────────────────────
 * 64-bit Long Mode — Read LAPIC ID, Set Up Stack, Call Rust
 * ───────────────────────────────────────────────────────────── */

.code64

trampoline_64bit:
    /* Reload data segment selectors (using selector 0x10 for 64-bit flat data) */
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    /* ── Step 9: Read APIC ID via CPUID ──────────────────── */
    xorl %eax, %eax
    incl %eax                      /* EAX = 1 (CPUID leaf 1) */
    cpuid
    /* EBX[31:24] = initial APIC ID */
    shrl $24, %ebx
    movl %ebx, %edi                /* rdi = core_id (APIC ID) */

    /* ── Step 10: Look up per-core stack pointer ─────────── */
    /* stack_top[core_id] is at APB_STACK_TOP + core_id * 8 */
    movq $APB_STACK_TOP, %rsi
    movq (%rsi, %rdi, 8), %rsp     /* rsp = stack_top[core_id] */

    /* ── Step 11: Call Rust ap_entry(core_id) ────────────── */
    /* rdi already contains core_id (APIC ID) from step 9 */
    movq $APB_ENTRY_FN, %rax
    movq (%rax), %rax              /* rax = ap_entry function pointer */
    call *%rax                     /* call ap_entry(core_id) */

    /* Should never return — but if it does, halt */
trampoline_halt:
    cli
    hlt
    jmp trampoline_halt

/* ─────────────────────────────────────────────────────────────
 * Trampoline GDT (for Protected Mode transition)
 * Embedded directly in the trampoline code so it's position-
 * independent and accessible after copy.
 * ───────────────────────────────────────────────────────────── */

.balign 16
trampoline_gdt32:
    .quad 0x0000000000000000       /* Null descriptor */
    .quad 0x00CF9A000000FFFF       /* Code: 32-bit, base=0, limit=4G, DPL=0 (offset 0x08) */
    .quad 0x00CF92000000FFFF       /* Data: 32-bit, base=0, limit=4G, DPL=0 (offset 0x10) */
    .quad 0x00AF9A000000FFFF       /* Code: 64-bit, base=0, limit=4G, DPL=0, L=1 (offset 0x18) */
trampoline_gdt32_end:

.balign 8
trampoline_gdt32_ptr:
    .word (trampoline_gdt32_end - trampoline_gdt32 - 1)   /* limit */
    .long (trampoline_gdt32 - ap_trampoline_start + TRAMPOLINE_OFFSET)  /* base (linear addr) */

/* End of trampoline — marker for size calculation */
.globl ap_trampoline_end
ap_trampoline_end:

/* ─────────────────────────────────────────────────────────────
 * Symbol exports for the BSP to read trampoline size
 * and copy the code to the target page.
 * ───────────────────────────────────────────────────────────── */

.globl ap_trampoline_size
ap_trampoline_size:
    .long (ap_trampoline_end - ap_trampoline_start)

.globl ap_trampoline_phys_base
ap_trampoline_phys_base:
    .quad TRAMPOLINE_PHYS_BASE
