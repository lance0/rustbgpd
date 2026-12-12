//! Allocation bound for RFC 7606 §3 (g) duplicate-attribute recovery.
//!
//! An UPDATE may repeat one attribute type thousands of times. Decoding it
//! must allocate the same amount however many repeats it carries: one
//! record per duplicated type, never one per occurrence.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustbgpd_wire::attribute::{
    ExtendedCommunity, LargeCommunity, PathAttribute, decode_path_attributes_revised,
    encode_path_attributes,
};

// The counter is process-wide but gated per measuring thread; the lock keeps
// two measuring tests from resetting it under each other in a parallel run.
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

// Count only the measuring thread; libtest threads allocate concurrently.
thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

struct CountingAllocator {
    allocations: AtomicUsize,
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator {
    allocations: AtomicUsize::new(0),
};

// SAFETY: every call delegates to `System` unchanged; counting only reads
// thread-local state and bumps an atomic.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.count();
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        self.count();
        // SAFETY: forwarded with the caller's pointer and layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

impl CountingAllocator {
    fn count(&self) {
        // `try_with`: the allocator runs in TLS destructors too.
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            self.allocations.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// ORIGIN, `AS_PATH` and `NEXT_HOP`, then `repeats` + 1 copies of `item`.
fn duplicate_attributes(item: &[u8], repeats: usize) -> Vec<u8> {
    let mut buf = vec![0x40, 1, 1, 0];
    buf.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9]);
    buf.extend([0x40, 3, 4, 10, 0, 0, 2]);
    for _ in 0..=repeats {
        buf.extend(item);
    }
    buf
}

fn decode_allocations(item: &[u8], repeats: usize) -> usize {
    let _guard = MEASURE_LOCK.lock().unwrap();
    let buf = duplicate_attributes(item, repeats);
    ALLOCATOR.allocations.store(0, Ordering::Relaxed);
    COUNTING.set(true);
    let decoded = decode_path_attributes_revised(&buf, true, false, &[]);
    COUNTING.set(false);
    let allocations = ALLOCATOR.allocations.load(Ordering::Relaxed);
    decoded.expect("duplicates are recoverable");
    allocations
}

/// Load-bearing: one record, detail string, or error data copy per repeat
/// of any cause (duplicate, AS 0, AS_SET) fails here.
#[test]
fn duplicate_attribute_decode_allocations_do_not_grow_with_repeats() {
    for item in [
        &[0x80, 4, 4, 0, 0, 0, 5][..],             // MED
        &[0x40, 2, 6, 2, 1, 0, 0, 0, 0][..],       // AS_PATH with AS 0
        &[0x40, 2, 6, 1, 1, 0, 0, 0xFD, 0xE9][..], // AS_PATH with AS_SET
    ] {
        let few = decode_allocations(item, 2);
        let many = decode_allocations(item, 6_000);
        assert_eq!(few, many, "{item:?}: 2 repeats {few}, 6000 repeats {many}");
    }
}

fn encode_allocations(attribute: PathAttribute) -> usize {
    let _guard = MEASURE_LOCK.lock().unwrap();
    ALLOCATOR.allocations.store(0, Ordering::Relaxed);
    COUNTING.set(true);
    let mut encoded = Vec::new();
    encode_path_attributes(&[attribute], &mut encoded, true, false).expect("encodes");
    COUNTING.set(false);
    ALLOCATOR.allocations.load(Ordering::Relaxed)
}

/// Load-bearing: a short large-community list carries no set allocation, so
/// it costs exactly what another 192-byte attribute costs. Reintroducing the
/// per-encode `HashSet` adds one allocation and fails the equality.
#[test]
fn large_community_encode_short_list_allocates_like_a_plain_attribute() {
    let large = PathAttribute::LargeCommunities(
        (0..16)
            .map(|id| LargeCommunity::new(65_000, id, id + 1))
            .collect(),
    );
    let plain =
        PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::ORIGIN_VALIDATION_VALID; 24]);
    let large_allocations = encode_allocations(large);
    let plain_allocations = encode_allocations(plain);
    assert_eq!(
        large_allocations, plain_allocations,
        "16 large communities {large_allocations}, 24 extended {plain_allocations}"
    );
}
