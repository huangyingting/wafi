//! The harness itself: it passes linear work and fails the three usual ways
//! work grows faster than its input.

use super::*;
use std::collections::VecDeque;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn input(n: usize) -> Vec<u8> {
    vec![b'a'; n]
}

/// Reads every byte, one at a time.
fn scan(data: &[u8]) {
    for &b in data {
        black_box(b);
    }
}

#[test]
fn linear_work_passes() {
    assert_linear("a scan", 16 * 1024, 64, input, |data, piece| {
        let mut buffer = Vec::new();
        for part in data.chunks(piece) {
            buffer.extend_from_slice(part);
            scan(part);
        }
        black_box(buffer);
    });
}

#[test]
#[should_panic(expected = "in pieces: 16 times the input takes")]
fn a_buffer_scanned_again_with_every_piece_fails() {
    assert_linear("a rescan", 16 * 1024, 64, input, |data, piece| {
        let mut buffer = Vec::new();
        for part in data.chunks(piece) {
            buffer.extend_from_slice(part);
            scan(&buffer);
        }
    });
}

#[test]
#[should_panic(expected = "allocates")]
fn a_buffer_copied_with_every_piece_fails() {
    assert_linear("a copy", 16 * 1024, 64, input, |data, piece| {
        let mut buffer = Vec::new();
        for part in data.chunks(piece) {
            buffer = black_box([&buffer[..], part].concat());
        }
    });
}

#[test]
#[should_panic(expected = "in one piece: 16 times the input takes")]
fn a_buffer_moved_for_every_message_fails() {
    assert_linear("a drain", 16 * 1024, 64, input, |data, _| {
        let mut buffer = data.to_vec();
        while !buffer.is_empty() {
            black_box(buffer.drain(..buffer.len().min(8)).count());
            black_box(&mut buffer);
        }
    });
}

#[test]
fn a_bounded_table_passes() {
    let table = std::cell::RefCell::new(VecDeque::new());
    assert_bounded(
        "a queue",
        100,
        |i| {
            let mut table = table.borrow_mut();
            table.push_back(i);
            if table.len() > 100 {
                table.pop_front();
            }
        },
        || table.borrow().len(),
    );
}

#[test]
#[should_panic(expected = "capacity 100")]
fn an_unbounded_table_fails() {
    let table = std::cell::RefCell::new(Vec::new());
    assert_bounded(
        "a list",
        100,
        |i| table.borrow_mut().push(i),
        || table.borrow().len(),
    );
}

/// The cache most tables keyed by clients are built on.
#[test]
fn the_shared_cache_stays_within_its_capacity() {
    let cache = crate::cache::Cache::<u64, u64>::new(1000);
    assert_bounded(
        "Cache",
        1000,
        |i| {
            cache.get_or_insert_with(i, 1, || i);
        },
        || cache.len(),
    );
}

fn cost(micros: u64) -> Work {
    Work {
        allocated: 0,
        cpu: Duration::from_micros(micros),
    }
}

#[test]
fn a_pause_in_one_run_is_not_work() {
    let mut runs = 0;
    assert_split_confirmed("a pause", 100, 1, || {
        runs += 1;
        (cost(10), cost(if runs == 1 { 40_000 } else { 20 }))
    });
    assert_eq!(runs, 2);
}

#[test]
#[should_panic(expected = "pieces take")]
fn work_over_the_allowance_in_every_run_fails() {
    assert_split_confirmed("a rescan", 100, 1, || (cost(10), cost(40_000)));
}
