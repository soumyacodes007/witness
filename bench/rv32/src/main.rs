//! Witness verify pipeline on bare-metal RV32IMAC (QEMU `virt`, M-mode).
//!
//! For each captured fixture: deserialize the request (postcard), then run
//! 1. `header::verify_head` (oracle signature: secp256k1 recovery),
//! 2. `proofs::verify_bundle` (every MPT node: keccak + RLP),
//! 3. `device::verify_and_analyze` (all of the above + revm on the proven state, effects,
//!    policy, bounds, wrapped-tx build and second simulation),
//! and one secp256k1 signature (what the signer adds). Reports retired instructions
//! (`minstret`; with QEMU `-icount shift=0` this is an exact instruction count), peak heap
//! over the pipeline, and peak stack.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};
use linked_list_allocator::LockedHeap;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::policy::DeviceConfig;
use witness_core::{device, header, proofs};

core::arch::global_asm!(
    r#"
    .section .text.start
    .globl _start
_start:
    la sp, _stack_top
    la t0, _sbss
    la t1, _ebss
1:  bgeu t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:  call bench_main
3:  j 3b
"#
);

// ---------------------------------------------------------------- heap with peak tracking

const HEAP_SIZE: usize = 32 * 1024 * 1024; // generous: we measure, the Dabao budget is checked after
static mut HEAP_MEM: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

struct Counting {
    inner: LockedHeap,
    cur: AtomicUsize,
    peak: AtomicUsize,
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { self.inner.alloc(l) };
        if !p.is_null() {
            let c = self.cur.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            self.peak.fetch_max(c, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { self.inner.dealloc(p, l) };
        self.cur.fetch_sub(l.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOC: Counting = Counting { inner: LockedHeap::empty(), cur: AtomicUsize::new(0), peak: AtomicUsize::new(0) };

fn heap_now() -> usize {
    ALLOC.cur.load(Ordering::Relaxed)
}
fn heap_reset_peak() {
    ALLOC.peak.store(heap_now(), Ordering::Relaxed);
}
fn heap_peak() -> usize {
    ALLOC.peak.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------- QEMU virt devices

struct Uart;
impl Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            unsafe { core::ptr::write_volatile(0x1000_0000 as *mut u8, b) };
        }
        Ok(())
    }
}

fn exit(code: u32) -> ! {
    // sifive_test finisher: 0x5555 = pass, (code << 16) | 0x3333 = fail
    let v = if code == 0 { 0x5555 } else { (code << 16) | 0x3333 };
    unsafe { core::ptr::write_volatile(0x0010_0000 as *mut u32, v) };
    loop {}
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "PANIC: {info}");
    exit(1)
}

fn instret() -> u64 {
    loop {
        let (hi, lo, hi2): (u32, u32, u32);
        unsafe {
            core::arch::asm!("csrr {0}, minstreth", "csrr {1}, minstret", "csrr {2}, minstreth",
                out(reg) hi, out(reg) lo, out(reg) hi2)
        };
        if hi == hi2 {
            return ((hi as u64) << 32) | lo as u64;
        }
    }
}

fn sp() -> usize {
    let s: usize;
    unsafe { core::arch::asm!("mv {0}, sp", out(reg) s) };
    s
}

// ---------------------------------------------------------------- stack painting

const PAINT: usize = 4 * 1024 * 1024;
const PATTERN: u32 = 0xA5A5_5A5A;

#[inline(never)]
fn paint_stack(top: usize) {
    let lo = top - PAINT;
    let hi = sp() - 512;
    let mut p = lo;
    while p < hi {
        unsafe { core::ptr::write_volatile(p as *mut u32, PATTERN) };
        p += 4;
    }
}

fn stack_used(top: usize) -> usize {
    let mut p = top - PAINT;
    while unsafe { core::ptr::read_volatile(p as *const u32) } == PATTERN {
        p += 4;
    }
    top - p
}

// ---------------------------------------------------------------- the bench

const FIXTURES: &[(&str, &[u8])] = &[
    ("honest-eth-send", include_bytes!("../data/honest-eth-send.bin")),
    ("vault-deposit", include_bytes!("../data/vault-deposit.bin")),
    ("honest-safe-usdc", include_bytes!("../data/honest-safe-usdc.bin")),
    ("bybit-safe-delegatecall", include_bytes!("../data/bybit-safe-delegatecall.bin")),
    ("hegota-migrate", include_bytes!("../data/hegota-migrate.bin")),
    ("l1-delegation", include_bytes!("../data/l1-delegation.bin")),
    ("l1-eth-send", include_bytes!("../data/l1-eth-send.bin")),
    ("l1-minimal-delegation", include_bytes!("../data/l1-minimal-delegation.bin")),
    ("l1-minimal-eth-send", include_bytes!("../data/l1-minimal-eth-send.bin")),
];

type Req = (DeviceConfig, alloy_primitives::Address, u64, Intent, ProofBundle);

#[unsafe(no_mangle)]
extern "C" fn bench_main() -> ! {
    unsafe { ALLOC.inner.lock().init(core::ptr::addr_of_mut!(HEAP_MEM) as *mut u8, HEAP_SIZE) };
    let top = sp();
    let mut u = Uart;
    let _ = writeln!(u, "witness rv32imac bench (QEMU virt, -icount shift=0: minstret = instructions)");
    let _ = writeln!(
        u,
        "RESULT|fixture|bundle_bytes|heap_after_decode|header_insns|proofs_insns|pipeline_insns|pipeline_heap_peak|outcome"
    );
    let mut stack_max = 0;
    for (name, data) in FIXTURES {
        paint_stack(top);
        let base_heap = heap_now();
        let (cfg, dev, tip, intent, bundle): Req = postcard::from_bytes(data).expect("decode");
        let decoded = heap_now() - base_heap;

        let i0 = instret();
        let head = header::verify_head_cfg(&bundle.head, &cfg).expect("header");
        let i1 = instret();
        let st = proofs::verify_bundle(head.header.state_root, &bundle).expect("proofs");
        let i2 = instret();
        drop(st);

        heap_reset_peak();
        let h0 = heap_now();
        let i3 = instret();
        let r = device::verify_and_analyze(&cfg, dev, tip, &bundle, &intent);
        let i4 = instret();
        let peak = heap_peak() - h0;
        let outcome = match &r {
            Ok(v) => match v.analysis.refusal() {
                Some(rf) => alloc::format!("refused {:?}", rf.code),
                None if v.analysis.plan.is_some() => alloc::string::String::from("plan ready to sign"),
                None => alloc::string::String::from("no plan"),
            },
            Err(rf) => alloc::format!("refused {:?}", rf.code),
        };
        // Cross-architecture check: hash of the exact verify -> signer hand-off.
        let wire = r.map(|v| witness_core::wire::VerifiedWire::from_verified(&v));
        let wire_hash = alloy_primitives::keccak256(postcard::to_allocvec(&wire).expect("encode"));
        let _ = writeln!(u, "WIRE|{name}|{wire_hash}");
        drop(wire);
        let s = stack_used(top);
        stack_max = stack_max.max(s);
        let _ = writeln!(
            u,
            "RESULT|{name}|{}|{decoded}|{}|{}|{}|{peak}|{outcome}",
            data.len(),
            i1 - i0,
            i2 - i1,
            i4 - i3
        );
    }

    // What the signer adds: one deterministic (RFC 6979) secp256k1 signature.
    use k256::ecdsa::SigningKey;
    let key = SigningKey::from_bytes(&[7u8; 32].into()).expect("key");
    let i0 = instret();
    let _sig = key.sign_prehash_recoverable(&[0x42u8; 32]).expect("sign");
    let i1 = instret();
    let _ = writeln!(u, "SIGN|secp256k1_sign_insns|{}", i1 - i0);
    let _ = writeln!(u, "STACK|peak_bytes|{stack_max}");
    let _ = writeln!(u, "DONE");
    exit(0)
}
