use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;

use crate::error::VfsError;
use crate::inode::BaseEntry;
use crate::path::VfsPath;

const DEFAULT_EPOCH_NS: u64 = 1_700_000_000_000_000_000;

/// Immutable read-only base layer shared via `Arc` across concurrent sandbox runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseLayer {
    entries: BTreeMap<VfsPath, BaseEntry>,
}

impl BaseLayer {
    /// Creates an empty base layer containing only the virtual root `/`.
    #[must_use]
    pub fn empty() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            VfsPath::root(),
            BaseEntry::Dir {
                modified_ns: DEFAULT_EPOCH_NS,
            },
        );
        Self { entries }
    }

    /// Creates the default playground fixture layer shared by `vfs-scratchpad` and demos.
    #[must_use]
    pub fn default_playground() -> Self {
        let mut builder = BaseLayerBuilder::new();
        let _ = builder.mkdir("/fixtures");
        let _ = builder.mkdir("/work");
        let _ = builder.mkdir("/tmp");
        let _ = builder.file(
            "/fixtures/welcome.txt",
            "Welcome to WASI Sandbox Micro-Runtime VFS!\nThis base layer is shared read-only across sandboxes.\n",
        );
        let _ = builder.file(
            "/fixtures/notes.md",
            "# Sandbox Notes\n- Ephemeral CoW overlay active\n",
        );
        let _ = builder.file(
            "/fixtures/temp.log",
            "ephemeral-fixture-line-1\nephemeral-fixture-line-2\n",
        );
        let _ = builder.file(
            "/fixtures/config.json",
            r#"{"environment":"sandbox","readonly_base":true}"#,
        );
        builder.build()
    }

    /// Looks up a base fixture set by policy name.
    #[must_use]
    pub fn from_fixture_name(name: Option<&str>) -> Arc<Self> {
        match name {
            Some("playground" | "default") => Arc::new(Self::default_playground()),
            _ => Arc::new(Self::empty()),
        }
    }

    /// Returns the entry at `path`, if present.
    #[must_use]
    pub fn get(&self, path: &VfsPath) -> Option<&BaseEntry> {
        self.entries.get(path)
    }

    /// Iterates over all entries in sorted path order.
    pub fn iter(&self) -> impl Iterator<Item = (&VfsPath, &BaseEntry)> {
        self.entries.iter()
    }
}

/// Builder for constructing immutable [`BaseLayer`] snapshots.
#[derive(Debug, Clone)]
pub struct BaseLayerBuilder {
    entries: BTreeMap<VfsPath, BaseEntry>,
    timestamp_ns: u64,
}

impl Default for BaseLayerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseLayerBuilder {
    /// Initializes a builder with root `/`.
    #[must_use]
    pub fn new() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            VfsPath::root(),
            BaseEntry::Dir {
                modified_ns: DEFAULT_EPOCH_NS,
            },
        );
        Self {
            entries,
            timestamp_ns: DEFAULT_EPOCH_NS,
        }
    }

    /// Ensures a directory (and any missing ancestors) exists in the base layer.
    pub fn mkdir(&mut self, path: &str) -> Result<&mut Self, VfsError> {
        let parsed = VfsPath::from_absolute(path, 4096)?;
        self.ensure_ancestors(&parsed);
        self.entries.entry(parsed).or_insert(BaseEntry::Dir {
            modified_ns: self.timestamp_ns,
        });
        Ok(self)
    }

    /// Inserts an immutable file (auto-creating parent directories).
    pub fn file(&mut self, path: &str, data: impl Into<Bytes>) -> Result<&mut Self, VfsError> {
        let parsed = VfsPath::from_absolute(path, 4096)?;
        if parsed.is_root() {
            return Err(VfsError::IsADirectory("/".into()));
        }
        if let Some(parent) = parsed.parent() {
            self.ensure_ancestors(&parent);
        }
        self.entries
            .insert(parsed, BaseEntry::file(data, self.timestamp_ns));
        Ok(self)
    }

    /// Inserts a symbolic link (auto-creating parent directories).
    pub fn symlink(
        &mut self,
        path: &str,
        target: impl Into<String>,
    ) -> Result<&mut Self, VfsError> {
        let parsed = VfsPath::from_absolute(path, 4096)?;
        if parsed.is_root() {
            return Err(VfsError::IsADirectory("/".into()));
        }
        if let Some(parent) = parsed.parent() {
            self.ensure_ancestors(&parent);
        }
        self.entries.insert(
            parsed,
            BaseEntry::Symlink {
                target: target.into(),
                modified_ns: self.timestamp_ns,
            },
        );
        Ok(self)
    }

    /// Freezes the builder into an immutable [`BaseLayer`].
    #[must_use]
    pub fn build(self) -> BaseLayer {
        BaseLayer {
            entries: self.entries,
        }
    }

    fn ensure_ancestors(&mut self, dir: &VfsPath) {
        let mut current = VfsPath::root();
        for seg in dir.segments() {
            if let Ok(next) = current.join_segment(seg, 4096) {
                self.entries.entry(next.clone()).or_insert(BaseEntry::Dir {
                    modified_ns: self.timestamp_ns,
                });
                current = next;
            }
        }
    }
}
