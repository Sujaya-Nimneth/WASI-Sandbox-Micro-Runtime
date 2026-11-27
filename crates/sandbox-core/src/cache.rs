use std::collections::{HashMap, VecDeque};

use parking_lot::Mutex;
use wasmtime::component::{Component, InstancePre};

use crate::compat::SandboxStoreState;
use crate::validator::ComponentInspect;

/// Cached pre-compiled Wasmtime component paired with its pre-linked [`InstancePre`].
#[derive(Clone)]
pub struct CachedComponent {
    /// Compiled Wasmtime component.
    pub component: Component,
    /// Pre-linked instance template ready for sub-millisecond pooled instantiation.
    pub instance_pre: InstancePre<SandboxStoreState>,
    /// Structural inspection metadata.
    pub inspect: ComponentInspect,
}

/// Content-addressed bounded LRU cache of compiled [`Component`] artifacts.
pub struct ComponentCache {
    capacity: usize,
    inner: Mutex<CacheInner>,
}

struct CacheInner {
    map: HashMap<[u8; 32], CachedComponent>,
    lru: VecDeque<[u8; 32]>,
}

impl ComponentCache {
    /// Creates a cache holding up to `capacity` compiled components.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                lru: VecDeque::new(),
            }),
        }
    }

    /// Looks up a compiled component by SHA-256 digest and refreshes its LRU position.
    #[must_use]
    pub fn get(&self, digest: &[u8; 32]) -> Option<CachedComponent> {
        let mut guard = self.inner.lock();
        let entry = guard.map.get(digest).cloned()?;
        if let Some(pos) = guard.lru.iter().position(|k| k == digest) {
            guard.lru.remove(pos);
        }
        guard.lru.push_back(*digest);
        Some(entry)
    }

    /// Inserts or refreshes a compiled component, evicting the oldest entry if full.
    pub fn insert(&self, digest: [u8; 32], value: CachedComponent) {
        let mut guard = self.inner.lock();
        if guard.map.contains_key(&digest) {
            if let Some(pos) = guard.lru.iter().position(|k| k == &digest) {
                guard.lru.remove(pos);
            }
            guard.lru.push_back(digest);
            guard.map.insert(digest, value);
            return;
        }
        while guard.map.len() >= self.capacity {
            if let Some(oldest) = guard.lru.pop_front() {
                guard.map.remove(&oldest);
            } else {
                break;
            }
        }
        guard.lru.push_back(digest);
        guard.map.insert(digest, value);
    }

    /// Returns the number of currently cached components.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map.len()
    }

    /// Returns `true` when no components are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.lock().map.is_empty()
    }
}
