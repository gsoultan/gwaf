// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Keeps the memory of finished transactions for the next ones.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::ruleset::Ruleset;
use crate::transaction::State;

/// The largest state worth keeping. One request with a large body should not
/// make a pool of states that size.
const MAX_STATE: usize = 768 << 10;

/// The most memory the whole pool holds.
const MAX_POOL: usize = 16 << 20;

/// States and the ruleset in force, split up so that threads rarely meet.
///
/// Every transaction needs the ruleset as well, so it is kept beside the states
/// and one short lock serves both.
#[derive(Debug)]
pub(crate) struct Pool {
    first: Shard,
    others: Box<[Shard]>,
}

/// On its own cache lines, or shards would slow each other down all the same.
#[derive(Debug)]
#[repr(align(128))]
struct Shard(Mutex<Shelf>);

#[derive(Debug)]
struct Shelf {
    rules: Arc<Ruleset>,
    states: Vec<State>,
    bytes: usize,
}

impl Shard {
    fn lock(&self) -> MutexGuard<'_, Shelf> {
        // Nothing in here can be left half done by a panic.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Pool {
    pub(crate) fn new(rules: &Arc<Ruleset>) -> Self {
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let shard = || {
            Shard(Mutex::new(Shelf {
                rules: Arc::clone(rules),
                states: Vec::new(),
                bytes: 0,
            }))
        };
        let others = (threads * 2).min(128);
        Self {
            first: shard(),
            others: std::iter::repeat_with(shard).take(others).collect(),
        }
    }

    /// The calling thread's shard.
    fn shard(&self) -> &Shard {
        static THREADS: AtomicUsize = AtomicUsize::new(0);
        thread_local! {
            static THREAD: Cell<usize> = Cell::new(THREADS.fetch_add(1, Ordering::Relaxed));
        }
        // During a thread's end its own number may be gone.
        let thread = THREAD.try_with(Cell::get).unwrap_or_default();
        let place = thread % (self.others.len() + 1);
        self.others.get(place).unwrap_or(&self.first)
    }

    /// The ruleset in force and a state, new when none is waiting.
    pub(crate) fn take(&self) -> (Arc<Ruleset>, State) {
        let mut shelf = self.shard().lock();
        let rules = Arc::clone(&shelf.rules);
        let state = shelf.states.pop();
        if let Some(state) = &state {
            shelf.bytes = shelf.bytes.saturating_sub(state.retained());
        }
        drop(shelf);
        (rules, state.unwrap_or_default())
    }

    pub(crate) fn put(&self, mut state: State) {
        state.release();
        let size = state.retained();
        if size > MAX_STATE {
            return;
        }
        let mut shelf = self.shard().lock();
        if shelf.bytes + size <= MAX_POOL / (self.others.len() + 1) {
            shelf.bytes += size;
            shelf.states.push(state);
        }
    }

    pub(crate) fn rules(&self) -> Arc<Ruleset> {
        Arc::clone(&self.shard().lock().rules)
    }

    pub(crate) fn set_rules(&self, rules: &Arc<Ruleset>) {
        for shard in self.others.iter().chain([&self.first]) {
            // The old ruleset may be large, so it is freed outside the lock.
            let old = std::mem::replace(&mut shard.lock().rules, Arc::clone(rules));
            drop(old);
        }
    }
}
