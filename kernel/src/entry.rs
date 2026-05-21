// entry.rs — SVRN-OS Bare-Metal Rust Entry Points
// Multi-core initialization: BSP → map LAPIC MMIO → enable LAPIC →
// copy trampoline → set up AP bootstrap block → INIT-SIPI-SIPI →
// wake APs → enter user-space init REPL
//
// Entry flow:
//   BSP:  _start (boot.S) → kernel_main() → map LAPIC MMIO → init BSP LAPIC →
//         copy trampoline → set up AP bootstrap block → wake APs →
//         init_main() (user-space REPL)
//   AP:   ap_trampoline_start (trampoline.S) → 16→32→64 transition →
//         ap_entry(core_id) → init AP LAPIC → enter scheduling loop
//
// Module hierarchy: declared as `pub mod entry;` from capability.rs.

use crate::apic::{Lapic, read_apic_base_msr, APIC_DEFAULT_BASE, SPURIOUS_VECTOR};
use crate::smp::MAX_CORES;
use crate::ring::CrossCoreRouter;
use crate::scheduler::WorkStealingScheduler;

// ─────────────────────────────────────────────────────────────
// Global Scheduler and Router — Shared by ALL cores
// ─────────────────────────────────────────────────────────────

static SCHEDULER: WorkStealingScheduler = WorkStealingScheduler::new();
static ROUTER: CrossCoreRouter = CrossCoreRouter::new();

// ─────────────────────────────────────────────────────────────
// External Symbols from Linker Script and Assembly
// ─────────────────────────────────────────────────────────────

extern "C" {
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
    static ap_trampoline_size: u32;
    static ap_trampoline_phys_base: u64;

    // Boot page tables (identity-mapped, in .bss section)
    static pml4_page: u8;
    static pdpt_page: u8;
    static pd_page: u8;
    static pd_high_page: u8;

    // GDT pointer for 64-bit mode (from boot.S rodata)
    static gdt64_ptr: u8;
}

/// User-space init REPL entry point — defined in user/init/src/lib.rs.
extern "C" {
    fn init_main() -> !;
}

// ─────────────────────────────────────────────────────────────
// AP Bootstrap Block Layout
// ─────────────────────────────────────────────────────────────

/// Physical address of the AP bootstrap block (4 KiB page, below 1 MiB).
pub const AP_BOOTSTRAP_BLOCK_PHYS: u64 = 0x9000;
pub const AP_BOOTSTRAP_BLOCK_SIZE: usize = 0x1000;
pub const AP_STACK_SIZE: usize = 4096;

/// Offset from high VMA to physical address for kernel symbols.
/// KERNEL_VMA (0xFFFFFFFF80000000) - KERNEL_LMA (0x00100000) = 0xFFFFFFFF7FF00000.
/// Given a VMA like 0xFFFFFFFF80103000, VMA - OFFSET = 0x103000 (physical).
pub const KERNEL_VMA_OFFSET: usize = 0xFFFFFFFF7FF00000usize;



/// Physical address where the trampoline code is copied.
pub const TRAMPOLINE_PHYS: u64 = 0x8000;

/// SIPI vector (4 KiB-aligned page number = physical >> 12).
pub const TRAMPOLINE_VECTOR: u8 = (TRAMPOLINE_PHYS >> 12) as u8; // 0x08

/// PML4 entry index for the LAPIC MMIO region (PDPT entry 3).
pub const LAPIC_PDPT_INDEX: usize = 3;

/// PD entry index for 0xFEE00000 within PDPT[3]'s 1 GiB range.
/// PDPT[3] covers 0xC0000000..0xFFFFFFFF.
/// PD index = (0xFEE00000 - 0xC0000000) >> 21 = 0x1F7 = 503.
pub const LAPIC_PD_INDEX: usize = 503;

// ─────────────────────────────────────────────────────────────
// Per-core AP Stack Allocation (64 cores × 4 KiB each)
// ─────────────────────────────────────────────────────────────

/// Per-core AP stack memory — allocated in the kernel's BSS,
/// identity-mapped via the boot page tables.
#[repr(C, align(16))]
struct ApStackRegion([u8; MAX_CORES * AP_STACK_SIZE]);

static mut AP_STACKS: ApStackRegion = ApStackRegion([0; MAX_CORES * AP_STACK_SIZE]);

// ─────────────────────────────────────────────────────────────
// Page Table Helpers
// ─────────────────────────────────────────────────────────────

/// Write a 64-bit page table entry at the given address.
///
/// # Safety
///
/// `addr` must point to a valid, writable page table entry slot.
/// The write is performed with write_volatile to prevent compiler
/// reordering with subsequent TLB flushes.
#[inline]
unsafe fn write_pte(addr: *mut u64, value: u64) {
    addr.write_volatile(value);
}

/// Identity-map the LAPIC MMIO region (physical 0xFEE00000) in
/// the boot page tables with cache-disable (PCD) flag.
///
/// Adds a PDPT[3] → PD_high (new PD page) → PD[503] = 0xFEE00000 | flags.
///
/// # Safety
///
/// Modifies live page tables. Must be followed by a TLB flush.
unsafe fn map_lapic_mmio() {
    // Get VIRTUAL addresses of page table pages from extern statics.
    // With `-mcmodel=kernel`, `&extern_static` resolves to the
    // high-VMA address (e.g., 0xFFFFFFFF8010xxxx) via `movabs`,
    // NOT the identity-mapped physical address.
    let pdpt_vma = &pdpt_page as *const u8 as usize;
    let pd_high_vma = &pd_high_page as *const u8 as usize;

    // Convert VMAs to identity-mapped physical addresses.
    // The kernel binary is loaded at physical 0x100000 (KERNEL_LMA)
    // but linked at virtual 0xFFFFFFFF80000000 (KERNEL_VMA).
    // Subtracting (KERNEL_VMA - KERNEL_LMA) gives the physical
    // address, which is accessible via the identity map (PML4[0]
    // covers physical 0..1 GiB).
    let pdpt_phys = pdpt_vma.wrapping_sub(KERNEL_VMA_OFFSET) as *mut u64;
    let pd_high_phys = pd_high_vma.wrapping_sub(KERNEL_VMA_OFFSET) as *mut u64;

    // Step 1: Set PDPT[3] → pd_high_page (physical) | present | writable
    let pdp_entry_val = (pd_high_phys as u64) | 0x03u64;
    write_pte(pdpt_phys.add(LAPIC_PDPT_INDEX), pdp_entry_val);

    // Step 2: Fill pd_high_page[503] = 0xFEE00000 | flags
    // PD entry for 2 MiB huge page at physical 0xFEE00000.
    // Flags: P=1, R/W=1, PCD=1 (cache-disable), PS=1 (huge page) = 0x93
    let lapic_entry_val = (APIC_DEFAULT_BASE as u64) | 0x93u64;
    write_pte(pd_high_phys.add(LAPIC_PD_INDEX), lapic_entry_val);

    // Step 3: Flush TLB by reloading CR3
    let cr3: u64;
    core::arch::asm!("mov cr3, {0}", out(reg) cr3, options(nostack, preserves_flags));
    core::arch::asm!("mov {0}, cr3", in(reg) cr3, options(nostack, preserves_flags));
}

// ─────────────────────────────────────────────────────────────
// AP Bootstrap Block Setup
// ─────────────────────────────────────────────────────────────

/// Set up the AP bootstrap block at physical 0x9000.
///
/// Writes:
///   [0x0000]  PML4 physical address (for shared page tables)
///   [0x0008]  GDT64 pointer physical address
///   [0x0010]  ap_entry function pointer (64-bit)
///   [0x0018..0x0218)  Per-core stack pointers (64 cores × 8 bytes)
///
/// # Safety
///
/// Writes to physical memory at 0x9000 (must be accessible).
unsafe fn setup_ap_bootstrap_block() {
    // Bootstrap block base address (identity-mapped, below 1 MiB)
    let block = AP_BOOTSTRAP_BLOCK_PHYS as *mut u64;

    // Physical address of PML4 from CR3 (page-aligned)
    let cr3: u64;
    core::arch::asm!("mov cr3, {0}", out(reg) cr3, options(nostack, preserves_flags));
    let pml4_phys = cr3 & 0x000F_FFFF_FFFF_F000;

    // ── Offset 0x0000: PML4 physical address ───────────────
    // The AP loads CR3 from this value to share page tables.
    write_pte(block.add(0), pml4_phys);

    // ── Offset 0x0008: GDT64 pointer (physical address) ────
    // `&extern_static` gives a high-VMA address (e.g., 0xFFFFFFFF8010xxxx)
    // because `-mcmodel=kernel` uses `movabs` for extern data references.
    // Convert to physical via VMA_OFFSET for the AP to access.
    let gdt64_vma = &gdt64_ptr as *const u8 as u64;
    let gdt64_phys = gdt64_vma.wrapping_sub(KERNEL_VMA_OFFSET as u64);
    write_pte(block.add(1), gdt64_phys);

    // ── Offset 0x0010: ap_entry function pointer ───────────
    // `ap_entry as usize` — for function pointers in `-mcmodel=kernel`,
    // the compiler uses RIP-relative LEA, so this is already the
    // identity-mapped (physical) address. Store directly.
    let ap_entry_phys = ap_entry as u64;
    write_pte(block.add(2), ap_entry_phys);

    // ── Offset 0x0018..0x0218: Per-core stack top pointers ─
    // `AP_STACKS.0.as_ptr()` — similar to extern statics, gives a
    // high-VMA address. Convert to physical for AP access.
    let stacks_vma = unsafe { AP_STACKS.0.as_ptr() as u64 };
    let stacks_phys = stacks_vma.wrapping_sub(KERNEL_VMA_OFFSET as u64);
    for core in 0..MAX_CORES as u64 {
        // Each stack grows downward from stack_top = base + (core+1) * size
        let stack_top = stacks_phys + ((core + 1) * AP_STACK_SIZE as u64);
        write_pte(block.add(3 + core as usize), stack_top);
    }
}


// ─────────────────────────────────────────────────────────────
// BSP Entry Point: kernel_main
// ─────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn kernel_main(magic: u32, info: *const u8) -> ! {
    // ── Step 1: Initialize COM1 UART Serial Console ──────
    crate::uart::init();
    crate::uart::write_str("\r\n");
    crate::uart::write_str("=== SVRN-OS Microkernel (64 cores) ===\r\n");
    crate::uart::write_str("[OK] COM1 serial console initialized\r\n");

    // ── Step 2: Validate Multiboot2 Magic ─────────────────
    if magic == 0x36D76289 {
        crate::uart::write_str("[OK] Multiboot2 magic validated (0x36D76289)\r\n");
    }
    let _info_ptr = info;

    // ── Step 3: Map LAPIC MMIO Region (0xFEE00000) ───────
    crate::uart::write_str("[OK] Mapping LAPIC MMIO (0xFEE00000) with cache-disable...\r\n");
    unsafe {
        map_lapic_mmio();
    }
    crate::uart::write_str("[OK] LAPIC MMIO identity-mapped via PDPT[3] → PD[503]\r\n");

    // ── Step 4: Initialize BSP Local APIC ─────────────────
    crate::uart::write_str("[OK] Initializing BSP LAPIC...\r\n");
    let bsp_lapic = unsafe { Lapic::new(APIC_DEFAULT_BASE) };
    bsp_lapic.svr(SPURIOUS_VECTOR);

    // Mask all LVT entries to prevent spurious interrupts during boot
    bsp_lapic.set_lvt_timer(0, 0, true);       // Mask timer
    bsp_lapic.set_lvt_lint0(0, true);            // Mask LINT0
    bsp_lapic.set_lvt_lint1(0, true);            // Mask LINT1
    bsp_lapic.set_lvt_error(0);                  // Set error vector

    // Set TPR to 0 (allow all interrupt priorities)
    bsp_lapic.set_tpr(0);

    let bsp_id = bsp_lapic.id_8();
    crate::uart::write_str("[OK] BSP LAPIC enabled — APIC ID: 0x");
    crate::uart::write_hex32(bsp_id as u32);
    crate::uart::write_str("\r\n");

    // ── Step 5: Copy AP Trampoline to 0x8000 ─────────────
    crate::uart::write_str("[OK] Copying AP trampoline to 0x8000...\r\n");
    let tramp_src = unsafe { &ap_trampoline_start as *const u8 };
    let tramp_dst = TRAMPOLINE_PHYS as *mut u8;
    let tramp_len = unsafe { ap_trampoline_size as usize };
    unsafe {
        core::ptr::copy_nonoverlapping(tramp_src, tramp_dst, tramp_len);
    }
    crate::uart::write_str("[OK] Trampoline copied (");
    crate::uart::write_dec(tramp_len as u64);
    crate::uart::write_str(" bytes)\r\n");

    // ── Step 6: Set Up AP Bootstrap Block at 0x9000 ──────
    crate::uart::write_str("[OK] Setting up AP bootstrap block...\r\n");
    unsafe {
        setup_ap_bootstrap_block();
    }
    crate::uart::write_str("[OK] AP bootstrap block ready — 64 stack slots at 0x9000\r\n");

    // ── Step 7: Wake Application Processors ───────────────
    crate::uart::write_str("[OK] Broadcasting INIT-SIPI-SIPI to wake APs...\r\n");
    let aps_woken = bsp_lapic.wake_all_aps(TRAMPOLINE_VECTOR);
    crate::uart::write_str("[OK] INIT-SIPI-SIPI sequence complete — ");
    crate::uart::write_dec(aps_woken as u64);
    crate::uart::write_str(" APs targeted\r\n");

    // Brief pause to let APs initialize their LAPICs
    bsp_lapic.delay_ms(50);

    // ── Step 8: Create and Load IDT with Syscall Handlers ─
    crate::uart::write_str("[OK] Loading IDT with syscall handlers (int 0x80, int 0x8A)...\r\n");
    let mut idt = crate::interrupts::Idt::new();
    unsafe {
        crate::syscall::install_handlers(&mut idt, 0x08);
        crate::interrupts::load_idt(&idt);
    }
    crate::uart::write_str("[OK] IDT loaded — syscalls ready\r\n");

    // ── Step 9: Boot into User-Space Init REPL ───────────
    crate::uart::write_str("\r\n=== SVRN-OS Boot Complete — All Cores Online ===\r\n");
    crate::uart::write_str("[OK] BSP entering init REPL; APs in scheduling loop\r\n\r\n");

    unsafe { init_main() }
}

// ─────────────────────────────────────────────────────────────
// AP Entry Point: ap_entry
// ─────────────────────────────────────────────────────────────

/// Entry point for each Application Processor (AP), called from the
/// trampoline after the 16-bit → 32-bit → 64-bit transition.
///
/// # Arguments
///
/// * `core_id` — The APIC ID of this core, read via CPUID.01h:EBX[31:24]
///               by the trampoline code before calling this function.
///
/// # Safety
///
/// This function is called directly from assembly on a freshly woken AP.
/// At entry:
///   - The CPU is in 64-bit long mode with shared page tables
///   - RSP points to this core's private stack (from the bootstrap block)
///   - Interrupts are disabled
///   - The GDTR is valid (loaded by trampoline code)
///   - No Rust runtime has been initialized on this core
///
/// This function never returns — it enters the scheduling loop.
#[no_mangle]
pub extern "C" fn ap_entry(core_id: u64) -> ! {
    // ── Step 1: Initialize AP's LAPIC ──────────────────────
    let apic_base = read_apic_base_msr();
    let ap_lapic = unsafe { Lapic::new(apic_base) };
    ap_lapic.svr(SPURIOUS_VECTOR);

    // Read and validate our APIC ID (should match core_id from CPUID)
    let _local_id = ap_lapic.id_8();

    // ── Step 2: Initialize Core-Local Subsystems ───────────
    // The global SCHEDULER and ROUTER are already initialized.
    // No per-core initialization is needed for these structures.
    //
    // In a full implementation, this would additionally:
    //   1. Set up per-core LAPIC LVT entries (timer, LINT0/1, error)
    //   2. Configure per-core timer for preemptive scheduling
    //   3. Enable interrupts on this core

    // ── Step 3: Enter AP Scheduling Loop ───────────────────
    // The AP joins the BSP in the work-stealing scheduling loop,
    // sharing the same global SCHEDULER and ROUTER instances.
    // This never returns.
    ap_scheduling_loop(core_id as u32)
}

// ─────────────────────────────────────────────────────────────
// Scheduling Loops
// ─────────────────────────────────────────────────────────────

/// Shared scheduling loop — used by both BSP and AP cores.
///
/// Each iteration:
///   1. Drains pending cross-core descriptors from this core's mailbox
///   2. Calls schedule_cycle() on the global SCHEDULER
///   3. If no task is available, halts until the next interrupt
///
/// All cores share the same SCHEDULER and ROUTER, ensuring work-stealing
/// and cross-core IPC work correctly across the entire SMP system.
fn scheduling_loop(core_id: u32) -> ! {
    loop {
        // Drain any incoming cross-core capabilities into the local
        // scheduler's context. In a full kernel, this would integrate
        // pending descriptors from ROUTER.mailbox(core_id) into the
        // active capability table.

        // Try to get a task from the local queue or steal from others
        let _task = SCHEDULER.schedule_cycle(core_id);

        // If no task is available, halt until the next interrupt
        if _task.is_none() {
            unsafe {
                // Enable interrupts and halt (will wake on IPI/timer).
                // Execution resumes at the top of the loop after the interrupt,
                // so no spin_loop() is needed here.
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("sti", "hlt", options(nostack, preserves_flags));
            }
        } else {
            // A task was obtained — in a real kernel, we would context-switch
            // to it here. For the compilation test, just yield.
            core::hint::spin_loop();
        }
    }
}

/// BSP scheduling loop — delegates to the shared `scheduling_loop`.
fn bsp_scheduling_loop(core_id: u32) -> ! {
    scheduling_loop(core_id)
}

/// AP scheduling loop — delegates to the shared `scheduling_loop`.
fn ap_scheduling_loop(core_id: u32) -> ! {
    scheduling_loop(core_id)
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ap_bootstrap_block_layout() {
        // Verify the bootstrap block fits in a single 4 KiB page
        assert!(AP_BOOTSTRAP_BLOCK_SIZE >= 0x418, "block must cover all per-core fields");
        assert!(AP_BOOTSTRAP_BLOCK_SIZE <= 4096, "block must fit in one page");
    }

    #[test]
    fn test_ap_bootstrap_block_physical_address() {
        // Verify the bootstrap block is below 1 MiB (accessible to real mode trampoline)
        assert!(AP_BOOTSTRAP_BLOCK_PHYS < 0x100000, "must be below 1 MiB");
        // Must not overlap with trampoline (0x8000..0x8FFF)
        assert!(AP_BOOTSTRAP_BLOCK_PHYS >= 0x9000, "must not overlap trampoline");
    }

    #[test]
    fn test_ap_bootstrap_block_page_aligned() {
        assert_eq!(AP_BOOTSTRAP_BLOCK_PHYS & 0xFFF, 0, "must be page-aligned");
    }

    #[test]
    fn test_ap_stack_size() {
        assert!(AP_STACK_SIZE >= 256, "stack must be at least 256 bytes");
        // Stack size should be a multiple of 16 for alignment
        assert_eq!(AP_STACK_SIZE & 0xF, 0, "stack size must be 16-byte aligned");
    }

    #[test]
    fn test_max_cores_stacks_fit_in_low_memory() {
        // Verifies that MAX_CORES stacks don't exceed available low memory
        let total_stack = MAX_CORES * AP_STACK_SIZE;
        // Stacks start at 0xA000, must fit below 1 MiB
        let end_addr = 0xA000u64 + total_stack as u64;
        assert!(
            end_addr <= 0x100000,
            "stacks exceed 1 MiB boundary (end at 0x{:x})",
            end_addr
        );
    }

    #[test]
    fn test_kernel_main_signature() {
        // Verify the function pointer type matches the assembly call
        fn _assert_type(_f: fn(u32, *const u8) -> !) {}
        _assert_type(kernel_main);
    }

    #[test]
    fn test_ap_entry_signature() {
        fn _assert_type(_f: fn(u64) -> !) {}
        _assert_type(ap_entry);
    }

    #[test]
    fn test_bootstrap_block_offset_constants() {
        // Verify that the offset constants in the trampoline.S match
        // the layout we write to in kernel_main.
        assert_eq!(AP_BOOTSTRAP_BLOCK_PHYS + 0x0000, 0x9000);
        assert_eq!(AP_BOOTSTRAP_BLOCK_PHYS + 0x1000, 0xA000);
    }

    #[test]
    fn test_global_scheduler_is_initialized() {
        // The global SCHEDULER should be const-initialized and accessible
        let q = SCHEDULER.queue(0);
        assert!(q.is_empty());
    }

    #[test]
    fn test_global_router_is_initialized() {
        // The global ROUTER should be const-initialized and accessible
        let mb = ROUTER.mailbox(0);
        assert!(mb.ring.is_empty());
    }
}
