use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use globset::{Glob, GlobSet, GlobSetBuilder};
use sandbox_policy::{VfsMode, VfsPolicy};

use crate::diff::{DiffEntry, VfsDiff, preview_utf8};
use crate::error::VfsError;
use crate::inode::{BaseEntry, DirEntry, FileKind, Metadata, OpenFlags, OverlayEntry, sha256_hex};
use crate::layer::BaseLayer;
use crate::path::VfsPath;
use crate::quota::QuotaTracker;

/// Opaque handle to an open virtual file descriptor inside [`VfsInstance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VfsFd(pub u32);

#[derive(Debug, Clone)]
enum FdTarget {
    File {
        path: VfsPath,
        flags: OpenFlags,
        cursor: u64,
    },
    Directory {
        path: VfsPath,
    },
}

#[derive(Debug, Clone)]
enum ResolvedEntry<'a> {
    Base(&'a BaseEntry),
    Overlay(&'a OverlayEntry),
}

impl ResolvedEntry<'_> {
    fn kind(&self) -> Option<FileKind> {
        match self {
            Self::Base(b) => Some(b.kind()),
            Self::Overlay(o) => o.kind(),
        }
    }

    fn metadata(&self) -> Option<Metadata> {
        match self {
            Self::Base(b) => Some(Metadata {
                kind: b.kind(),
                size_bytes: b.size_bytes(),
                modified_ns: b.modified_ns(),
                from_base_layer: true,
            }),
            Self::Overlay(o) => match o {
                OverlayEntry::Dir { modified_ns } => Some(Metadata {
                    kind: FileKind::Directory,
                    size_bytes: 0,
                    modified_ns: *modified_ns,
                    from_base_layer: false,
                }),
                OverlayEntry::File { data, modified_ns } => Some(Metadata {
                    kind: FileKind::RegularFile,
                    size_bytes: data.len() as u64,
                    modified_ns: *modified_ns,
                    from_base_layer: false,
                }),
                OverlayEntry::Symlink {
                    target,
                    modified_ns,
                } => Some(Metadata {
                    kind: FileKind::Symlink,
                    size_bytes: target.len() as u64,
                    modified_ns: *modified_ns,
                    from_base_layer: false,
                }),
                OverlayEntry::Whiteout => None,
            },
        }
    }
}

/// Per-sandbox ephemeral Copy-on-Write virtual filesystem instance.
#[derive(Debug)]
pub struct VfsInstance {
    base: Arc<BaseLayer>,
    policy: VfsPolicy,
    denied_globs: GlobSet,
    overlay: BTreeMap<VfsPath, OverlayEntry>,
    quota: QuotaTracker,
    fds: BTreeMap<u32, FdTarget>,
    next_fd: u32,
    clock_ns: u64,
}

impl VfsInstance {
    /// Creates a new isolated VFS instance backed by `base` and governed by `policy`.
    pub fn new(base: Arc<BaseLayer>, policy: VfsPolicy) -> Result<Self, VfsError> {
        let mut glob_builder = GlobSetBuilder::new();
        for pattern in &policy.denied_globs {
            let glob = Glob::new(pattern).map_err(|err| {
                VfsError::InvalidPath(format!("invalid denied_glob `{pattern}`: {err}"))
            })?;
            glob_builder.add(glob);
        }
        let denied_globs = glob_builder
            .build()
            .map_err(|err| VfsError::InvalidPath(format!("failed building globset: {err}")))?;

        let quota = QuotaTracker::new(policy.quota_bytes, policy.max_inodes, policy.max_open_fds);

        Ok(Self {
            base,
            policy,
            denied_globs,
            overlay: BTreeMap::new(),
            quota,
            fds: BTreeMap::new(),
            next_fd: 3, // reserve 0,1,2 conceptually for stdio
            clock_ns: 1_700_000_000_000_000_000,
        })
    }

    /// Returns the configured VFS mode.
    #[must_use]
    pub const fn mode(&self) -> VfsMode {
        self.policy.mode
    }

    /// Returns a reference to the quota tracker.
    #[must_use]
    pub const fn quota(&self) -> &QuotaTracker {
        &self.quota
    }

    /// Returns the underlying immutable base layer.
    #[must_use]
    pub fn base_layer(&self) -> &Arc<BaseLayer> {
        &self.base
    }

    fn ensure_enabled(&self) -> Result<(), VfsError> {
        if self.policy.mode == VfsMode::Disabled {
            Err(VfsError::Disabled)
        } else {
            Ok(())
        }
    }

    fn ensure_writable(&self) -> Result<(), VfsError> {
        match self.policy.mode {
            VfsMode::Disabled => Err(VfsError::Disabled),
            VfsMode::ReadOnly => Err(VfsError::ReadOnly),
            VfsMode::CopyOnWrite => Ok(()),
        }
    }

    fn next_timestamp(&mut self) -> u64 {
        self.clock_ns = self.clock_ns.saturating_add(1_000);
        self.clock_ns
    }

    fn check_denied_glob(&self, path: &VfsPath) -> Result<(), VfsError> {
        let s = path.as_str();
        let trimmed = s.strip_prefix('/').unwrap_or(s);
        if self.denied_globs.is_match(s)
            || (!trimmed.is_empty() && self.denied_globs.is_match(trimmed))
        {
            return Err(VfsError::PermissionDenied(format!(
                "path `{s}` matches vfs.denied_globs"
            )));
        }
        Ok(())
    }

    fn raw_lookup(&self, path: &VfsPath) -> Option<ResolvedEntry<'_>> {
        if let Some(overlay) = self.overlay.get(path) {
            return match overlay {
                OverlayEntry::Whiteout => None,
                other => Some(ResolvedEntry::Overlay(other)),
            };
        }
        // If any ancestor has a Whiteout in the overlay, this base path is hidden.
        let mut cursor = path.parent();
        while let Some(anc) = cursor {
            if matches!(self.overlay.get(&anc), Some(OverlayEntry::Whiteout)) {
                return None;
            }
            cursor = anc.parent();
        }
        self.base.get(path).map(ResolvedEntry::Base)
    }

    /// Resolves `raw_path` relative to `base_dir`, enforcing root confinement,
    /// `denied_globs`, and `max_symlink_hops` across intermediate and optional final symlinks.
    pub fn resolve_path(
        &self,
        base_dir: Option<&VfsPath>,
        raw_path: &str,
        follow_last_symlink: bool,
    ) -> Result<VfsPath, VfsError> {
        self.ensure_enabled()?;
        let initial = VfsPath::resolve_lexical(base_dir, raw_path, self.policy.max_path_len)?;
        self.resolve_canonical(&initial, follow_last_symlink, 0)
    }

    fn resolve_canonical(
        &self,
        path: &VfsPath,
        follow_last_symlink: bool,
        depth: usize,
    ) -> Result<VfsPath, VfsError> {
        if depth > self.policy.max_symlink_hops {
            return Err(VfsError::SymlinkLoop(path.to_string()));
        }

        let segments: Vec<&str> = path.segments().collect();
        if segments.is_empty() {
            self.check_denied_glob(&VfsPath::root())?;
            return Ok(VfsPath::root());
        }

        let mut current = VfsPath::root();
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            current = current.join_segment(seg, self.policy.max_path_len)?;
            self.check_denied_glob(&current)?;

            match self.raw_lookup(&current) {
                Some(
                    ResolvedEntry::Base(BaseEntry::Symlink { target, .. })
                    | ResolvedEntry::Overlay(OverlayEntry::Symlink { target, .. }),
                ) if !is_last || follow_last_symlink => {
                    let parent = current.parent().unwrap_or_else(VfsPath::root);
                    let resolved_target =
                        VfsPath::resolve_lexical(Some(&parent), target, self.policy.max_path_len)?;
                    let canonical_target =
                        self.resolve_canonical(&resolved_target, true, depth + 1)?;
                    let remainder = &segments[idx + 1..];
                    if remainder.is_empty() {
                        return Ok(canonical_target);
                    }
                    let mut rebuilt = canonical_target;
                    for rem_seg in remainder {
                        rebuilt = rebuilt.join_segment(rem_seg, self.policy.max_path_len)?;
                    }
                    return self.resolve_canonical(&rebuilt, follow_last_symlink, depth + 1);
                }
                Some(
                    ResolvedEntry::Base(BaseEntry::Dir { .. })
                    | ResolvedEntry::Overlay(OverlayEntry::Dir { .. }),
                ) => {}
                Some(_) if !is_last => {
                    return Err(VfsError::NotADirectory(current.to_string()));
                }
                None if !is_last => {
                    return Err(VfsError::NotFound(current.to_string()));
                }
                _ => {}
            }
        }

        Ok(current)
    }

    /// Opens the root directory `/` as a virtual directory descriptor.
    pub fn open_root(&mut self) -> Result<VfsFd, VfsError> {
        self.ensure_enabled()?;
        self.quota.try_reserve_fd()?;
        let fd = self.allocate_fd(FdTarget::Directory {
            path: VfsPath::root(),
        });
        Ok(fd)
    }

    /// Opens a virtual file or directory relative to `base_fd` (or `/` if `None`).
    pub fn open_at(
        &mut self,
        base_fd: Option<VfsFd>,
        raw_path: &str,
        flags: OpenFlags,
        follow_symlinks: bool,
    ) -> Result<VfsFd, VfsError> {
        self.ensure_enabled()?;
        self.quota.check_fd_available()?;
        if flags.is_mutating() {
            self.ensure_writable()?;
        }

        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };

        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, follow_symlinks)?;
        let existing_kind = self.raw_lookup(&resolved).and_then(|e| e.kind());

        match existing_kind {
            Some(FileKind::Directory) => {
                if flags.write || flags.create || flags.truncate {
                    return Err(VfsError::IsADirectory(resolved.to_string()));
                }
                self.quota.try_reserve_fd()?;
                Ok(self.allocate_fd(FdTarget::Directory { path: resolved }))
            }
            Some(FileKind::Symlink) => {
                // Only reachable when `follow_symlinks == false`.
                Err(VfsError::PermissionDenied(format!(
                    "refusing to open symlink `{resolved}` with NO_FOLLOW"
                )))
            }
            Some(FileKind::RegularFile) => {
                if flags.create && flags.exclusive {
                    return Err(VfsError::AlreadyExists(resolved.to_string()));
                }
                if flags.is_mutating() {
                    self.copy_up_file(&resolved)?;
                    if flags.truncate {
                        self.truncate_path(&resolved, 0)?;
                    }
                }
                self.quota.try_reserve_fd()?;
                Ok(self.allocate_fd(FdTarget::File {
                    path: resolved,
                    flags,
                    cursor: 0,
                }))
            }
            None => {
                if !flags.create {
                    return Err(VfsError::NotFound(resolved.to_string()));
                }
                let parent = resolved
                    .parent()
                    .ok_or_else(|| VfsError::InvalidPath(resolved.to_string()))?;
                match self.raw_lookup(&parent).and_then(|e| e.kind()) {
                    Some(FileKind::Directory) => {}
                    Some(_) => return Err(VfsError::NotADirectory(parent.to_string())),
                    None => return Err(VfsError::NotFound(parent.to_string())),
                }
                let ts = self.next_timestamp();
                self.insert_overlay_entry(
                    resolved.clone(),
                    OverlayEntry::File {
                        data: Vec::new(),
                        modified_ns: ts,
                    },
                )?;
                self.quota.try_reserve_fd()?;
                Ok(self.allocate_fd(FdTarget::File {
                    path: resolved,
                    flags,
                    cursor: 0,
                }))
            }
        }
    }

    /// Reads up to `len` bytes from `fd` advancing its cursor.
    pub fn read_fd(&mut self, fd: VfsFd, len: usize) -> Result<Vec<u8>, VfsError> {
        let (path, flags, cursor) = match self.fds.get(&fd.0) {
            Some(FdTarget::File {
                path,
                flags,
                cursor,
            }) => (path.clone(), *flags, *cursor),
            Some(FdTarget::Directory { path }) => {
                return Err(VfsError::IsADirectory(path.to_string()));
            }
            None => return Err(VfsError::BadDescriptor(fd.0)),
        };

        if !flags.read {
            return Err(VfsError::PermissionDenied(
                "descriptor not opened for reading".into(),
            ));
        }

        let bytes = self.pread_path(&path, cursor, len)?;
        if let Some(FdTarget::File { cursor: c, .. }) = self.fds.get_mut(&fd.0) {
            *c = c.saturating_add(bytes.len() as u64);
        }
        Ok(bytes)
    }

    /// Reads up to `len` bytes at `offset` without modifying descriptor cursor.
    pub fn pread_fd(&self, fd: VfsFd, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let (path, flags) = match self.fds.get(&fd.0) {
            Some(FdTarget::File { path, flags, .. }) => (path, *flags),
            Some(FdTarget::Directory { path }) => {
                return Err(VfsError::IsADirectory(path.to_string()));
            }
            None => return Err(VfsError::BadDescriptor(fd.0)),
        };

        if !flags.read {
            return Err(VfsError::PermissionDenied(
                "descriptor not opened for reading".into(),
            ));
        }

        self.pread_path(path, offset, len)
    }

    fn pread_path(&self, path: &VfsPath, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let slice = match self.raw_lookup(path) {
            Some(ResolvedEntry::Base(BaseEntry::File { data, .. })) => data.as_ref(),
            Some(ResolvedEntry::Overlay(OverlayEntry::File { data, .. })) => data.as_slice(),
            Some(_) => return Err(VfsError::IsADirectory(path.to_string())),
            None => return Err(VfsError::NotFound(path.to_string())),
        };
        let Ok(start) = usize::try_from(offset) else {
            return Ok(Vec::new());
        };
        if start >= slice.len() || len == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len).min(slice.len());
        Ok(slice[start..end].to_vec())
    }

    /// Writes `buf` to `fd`, honoring `append` mode and advancing the cursor.
    pub fn write_fd(&mut self, fd: VfsFd, buf: &[u8]) -> Result<usize, VfsError> {
        self.ensure_writable()?;
        let (path, flags, cursor) = match self.fds.get(&fd.0) {
            Some(FdTarget::File {
                path,
                flags,
                cursor,
            }) => (path.clone(), *flags, *cursor),
            Some(FdTarget::Directory { path }) => {
                return Err(VfsError::IsADirectory(path.to_string()));
            }
            None => return Err(VfsError::BadDescriptor(fd.0)),
        };

        if !flags.write {
            return Err(VfsError::PermissionDenied(
                "descriptor not opened for writing".into(),
            ));
        }

        self.copy_up_file(&path)?;
        let write_offset = if flags.append {
            self.file_len(&path)?
        } else {
            cursor
        };

        let written = self.pwrite_path(&path, write_offset, buf)?;
        if let Some(FdTarget::File { cursor: c, .. }) = self.fds.get_mut(&fd.0) {
            *c = write_offset.saturating_add(written as u64);
        }
        Ok(written)
    }

    /// Writes `buf` at explicit `offset` without mutating the descriptor cursor.
    pub fn pwrite_fd(&mut self, fd: VfsFd, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.ensure_writable()?;
        let (path, flags) = match self.fds.get(&fd.0) {
            Some(FdTarget::File { path, flags, .. }) => (path.clone(), *flags),
            Some(FdTarget::Directory { path }) => {
                return Err(VfsError::IsADirectory(path.to_string()));
            }
            None => return Err(VfsError::BadDescriptor(fd.0)),
        };

        if !flags.write {
            return Err(VfsError::PermissionDenied(
                "descriptor not opened for writing".into(),
            ));
        }

        self.copy_up_file(&path)?;
        self.pwrite_path(&path, offset, buf)
    }

    /// Truncates or zero-extends an open writable regular file descriptor.
    pub fn truncate_fd(&mut self, fd: VfsFd, new_size: u64) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let (path, flags) = match self.fds.get(&fd.0) {
            Some(FdTarget::File { path, flags, .. }) => (path.clone(), *flags),
            Some(FdTarget::Directory { path }) => {
                return Err(VfsError::IsADirectory(path.to_string()));
            }
            None => return Err(VfsError::BadDescriptor(fd.0)),
        };
        if !flags.write {
            return Err(VfsError::PermissionDenied(
                "descriptor not opened for writing".into(),
            ));
        }
        self.copy_up_file(&path)?;
        self.truncate_path(&path, new_size)
    }

    /// Closes an open virtual file descriptor and releases its FD quota slot.
    pub fn close_fd(&mut self, fd: VfsFd) -> Result<(), VfsError> {
        if self.fds.remove(&fd.0).is_none() {
            return Err(VfsError::BadDescriptor(fd.0));
        }
        self.quota.release_fd();
        Ok(())
    }

    /// Returns metadata for `raw_path` relative to `base_fd` (or `/`).
    pub fn stat_at(
        &self,
        base_fd: Option<VfsFd>,
        raw_path: &str,
        follow_symlinks: bool,
    ) -> Result<Metadata, VfsError> {
        self.ensure_enabled()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, follow_symlinks)?;
        self.raw_lookup(&resolved)
            .and_then(|e| e.metadata())
            .ok_or_else(|| VfsError::NotFound(resolved.to_string()))
    }

    /// Returns metadata for an open descriptor.
    pub fn stat_fd(&self, fd: VfsFd) -> Result<Metadata, VfsError> {
        self.ensure_enabled()?;
        let Some(FdTarget::File { path, .. } | FdTarget::Directory { path }) = self.fds.get(&fd.0)
        else {
            return Err(VfsError::BadDescriptor(fd.0));
        };
        self.raw_lookup(path)
            .and_then(|e| e.metadata())
            .ok_or_else(|| VfsError::NotFound(path.to_string()))
    }

    /// Lists direct children of the directory at `raw_path` relative to `base_fd` (or `/`).
    pub fn readdir_at(
        &self,
        base_fd: Option<VfsFd>,
        raw_path: &str,
    ) -> Result<Vec<DirEntry>, VfsError> {
        self.ensure_enabled()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, true)?;
        self.readdir_canonical(&resolved)
    }

    /// Lists direct children of an open directory descriptor.
    pub fn readdir_fd(&self, fd: VfsFd) -> Result<Vec<DirEntry>, VfsError> {
        self.ensure_enabled()?;
        let path = self.dir_path_for_fd(fd)?;
        self.readdir_canonical(&path)
    }

    fn readdir_canonical(&self, dir: &VfsPath) -> Result<Vec<DirEntry>, VfsError> {
        match self.raw_lookup(dir).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => {}
            Some(_) => return Err(VfsError::NotADirectory(dir.to_string())),
            None => return Err(VfsError::NotFound(dir.to_string())),
        }

        let mut names = BTreeSet::new();
        for (path, _) in self.base.iter() {
            if path.parent().as_ref() == Some(dir)
                && let Some(name) = path.file_name()
            {
                names.insert(name.to_string());
            }
        }
        for (path, entry) in &self.overlay {
            if path.parent().as_ref() == Some(dir)
                && let Some(name) = path.file_name()
            {
                match entry {
                    OverlayEntry::Whiteout => {
                        names.remove(name);
                    }
                    _ => {
                        names.insert(name.to_string());
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Ok(child) = dir.join_segment(&name, self.policy.max_path_len)
                && let Some(meta) = self.raw_lookup(&child).and_then(|e| e.metadata())
            {
                out.push(DirEntry {
                    name,
                    kind: meta.kind,
                    size_bytes: meta.size_bytes,
                });
            }
        }
        Ok(out)
    }

    /// Creates a new empty directory.
    pub fn mkdir_at(&mut self, base_fd: Option<VfsFd>, raw_path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, false)?;
        if self.raw_lookup(&resolved).is_some() {
            return Err(VfsError::AlreadyExists(resolved.to_string()));
        }
        let parent = resolved
            .parent()
            .ok_or_else(|| VfsError::AlreadyExists("/".into()))?;
        match self.raw_lookup(&parent).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => {}
            Some(_) => return Err(VfsError::NotADirectory(parent.to_string())),
            None => return Err(VfsError::NotFound(parent.to_string())),
        }
        let ts = self.next_timestamp();
        self.insert_overlay_entry(resolved, OverlayEntry::Dir { modified_ns: ts })
    }

    /// Removes an empty directory (excluding `/`).
    pub fn rmdir_at(&mut self, base_fd: Option<VfsFd>, raw_path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, false)?;
        if resolved.is_root() {
            return Err(VfsError::PermissionDenied(
                "cannot remove virtual root `/`".into(),
            ));
        }
        match self.raw_lookup(&resolved).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => {}
            Some(_) => return Err(VfsError::NotADirectory(resolved.to_string())),
            None => return Err(VfsError::NotFound(resolved.to_string())),
        }
        if !self.readdir_canonical(&resolved)?.is_empty() {
            return Err(VfsError::DirectoryNotEmpty(resolved.to_string()));
        }
        self.remove_entry(&resolved);
        Ok(())
    }

    /// Unlinks a regular file or symlink (never a directory).
    pub fn unlink_at(&mut self, base_fd: Option<VfsFd>, raw_path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, false)?;
        match self.raw_lookup(&resolved).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => return Err(VfsError::IsADirectory(resolved.to_string())),
            Some(_) => {}
            None => return Err(VfsError::NotFound(resolved.to_string())),
        }
        self.remove_entry(&resolved);
        Ok(())
    }

    /// Creates a symbolic link at `link_path` pointing to `target` (validated on follow).
    pub fn symlink_at(
        &mut self,
        base_fd: Option<VfsFd>,
        target: &str,
        link_path: &str,
    ) -> Result<(), VfsError> {
        self.ensure_writable()?;
        if target.is_empty() || target.contains('\0') {
            return Err(VfsError::InvalidPath("invalid symlink target".into()));
        }
        if target.len() > self.policy.max_path_len {
            return Err(VfsError::NameTooLong {
                len: target.len(),
                max: self.policy.max_path_len,
            });
        }
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), link_path, false)?;
        if self.raw_lookup(&resolved).is_some() {
            return Err(VfsError::AlreadyExists(resolved.to_string()));
        }
        let parent = resolved
            .parent()
            .ok_or_else(|| VfsError::AlreadyExists("/".into()))?;
        match self.raw_lookup(&parent).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => {}
            Some(_) => return Err(VfsError::NotADirectory(parent.to_string())),
            None => return Err(VfsError::NotFound(parent.to_string())),
        }
        let ts = self.next_timestamp();
        self.insert_overlay_entry(
            resolved,
            OverlayEntry::Symlink {
                target: target.to_string(),
                modified_ns: ts,
            },
        )
    }

    /// Reads the raw target string of a symbolic link without following it.
    pub fn readlink_at(&self, base_fd: Option<VfsFd>, raw_path: &str) -> Result<String, VfsError> {
        self.ensure_enabled()?;
        let base_dir = match base_fd {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let resolved = self.resolve_path(base_dir.as_ref(), raw_path, false)?;
        match self.raw_lookup(&resolved) {
            Some(
                ResolvedEntry::Base(BaseEntry::Symlink { target, .. })
                | ResolvedEntry::Overlay(OverlayEntry::Symlink { target, .. }),
            ) => Ok(target.clone()),
            Some(_) => Err(VfsError::InvalidPath(format!(
                "`{resolved}` is not a symbolic link"
            ))),
            None => Err(VfsError::NotFound(resolved.to_string())),
        }
    }

    /// Renames/moves a file, symlink, or directory within the virtual root.
    pub fn rename_at(
        &mut self,
        old_base: Option<VfsFd>,
        old_raw: &str,
        new_base: Option<VfsFd>,
        new_raw: &str,
    ) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let old_dir = match old_base {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let new_dir = match new_base {
            Some(fd) => Some(self.dir_path_for_fd(fd)?),
            None => None,
        };
        let old_path = self.resolve_path(old_dir.as_ref(), old_raw, false)?;
        let new_path = self.resolve_path(new_dir.as_ref(), new_raw, false)?;
        if old_path.is_root() || new_path.is_root() {
            return Err(VfsError::PermissionDenied(
                "cannot rename virtual root `/`".into(),
            ));
        }
        if old_path == new_path {
            return Ok(());
        }
        let Some(old_kind) = self.raw_lookup(&old_path).and_then(|e| e.kind()) else {
            return Err(VfsError::NotFound(old_path.to_string()));
        };
        if old_kind == FileKind::Directory && new_path.starts_with_path(&old_path) {
            return Err(VfsError::InvalidRename(format!(
                "cannot move directory `{old_path}` into its descendant `{new_path}`"
            )));
        }
        let new_parent = new_path
            .parent()
            .ok_or_else(|| VfsError::InvalidPath(new_path.to_string()))?;
        match self.raw_lookup(&new_parent).and_then(|e| e.kind()) {
            Some(FileKind::Directory) => {}
            Some(_) => return Err(VfsError::NotADirectory(new_parent.to_string())),
            None => return Err(VfsError::NotFound(new_parent.to_string())),
        }

        if let Some(dst_kind) = self.raw_lookup(&new_path).and_then(|e| e.kind()) {
            match (old_kind, dst_kind) {
                (FileKind::Directory, FileKind::Directory) => {
                    if !self.readdir_canonical(&new_path)?.is_empty() {
                        return Err(VfsError::DirectoryNotEmpty(new_path.to_string()));
                    }
                    self.remove_entry(&new_path);
                }
                (FileKind::Directory, _) => {
                    return Err(VfsError::NotADirectory(new_path.to_string()));
                }
                (_, FileKind::Directory) => {
                    return Err(VfsError::IsADirectory(new_path.to_string()));
                }
                _ => self.remove_entry(&new_path),
            }
        }

        if old_kind == FileKind::Directory {
            let subtree = self.collect_subtree_paths(&old_path);
            for src in subtree {
                let rel = src.as_str().strip_prefix(old_path.as_str()).unwrap_or("");
                let dst_str = format!("{}{}", new_path.as_str(), rel);
                let dst = VfsPath::from_absolute(&dst_str, self.policy.max_path_len)?;
                self.copy_single_node(&src, dst)?;
            }
            // Remove source subtree in reverse order (children before parent)
            let mut rev = self.collect_subtree_paths(&old_path);
            rev.reverse();
            for src in rev {
                self.remove_entry(&src);
            }
        } else {
            self.copy_single_node(&old_path, new_path)?;
            self.remove_entry(&old_path);
        }

        Ok(())
    }

    /// Computes a deterministic, path-sorted [`VfsDiff`] comparing final state against [`BaseLayer`].
    #[must_use]
    pub fn compute_diff(&self) -> VfsDiff {
        if self.policy.mode != VfsMode::CopyOnWrite {
            return VfsDiff::default();
        }

        let mut all_paths = BTreeSet::new();
        for (p, _) in self.base.iter() {
            if !p.is_root() {
                all_paths.insert(p.clone());
            }
        }
        for p in self.overlay.keys() {
            if !p.is_root() {
                all_paths.insert(p.clone());
            }
        }

        let mut diff = VfsDiff::default();
        for path in all_paths {
            match (self.base.get(&path), self.raw_lookup(&path)) {
                (None, Some(ResolvedEntry::Overlay(ov))) => {
                    record_created(&mut diff, &path, ov);
                }
                (Some(base), None) => {
                    record_deleted(&mut diff, &path, base);
                }
                (Some(base), Some(ResolvedEntry::Overlay(ov))) => {
                    record_modified(&mut diff, &path, base, ov);
                }
                _ => {}
            }
        }
        diff
    }

    fn dir_path_for_fd(&self, fd: VfsFd) -> Result<VfsPath, VfsError> {
        match self.fds.get(&fd.0) {
            Some(FdTarget::Directory { path }) => Ok(path.clone()),
            Some(FdTarget::File { path, .. }) => Err(VfsError::NotADirectory(path.to_string())),
            None => Err(VfsError::BadDescriptor(fd.0)),
        }
    }

    fn allocate_fd(&mut self, target: FdTarget) -> VfsFd {
        let fd = self.next_fd;
        self.next_fd = self.next_fd.wrapping_add(1).max(3);
        self.fds.insert(fd, target);
        VfsFd(fd)
    }

    fn file_len(&self, path: &VfsPath) -> Result<u64, VfsError> {
        match self.raw_lookup(path) {
            Some(ResolvedEntry::Base(BaseEntry::File { data, .. })) => Ok(data.len() as u64),
            Some(ResolvedEntry::Overlay(OverlayEntry::File { data, .. })) => Ok(data.len() as u64),
            Some(_) => Err(VfsError::IsADirectory(path.to_string())),
            None => Err(VfsError::NotFound(path.to_string())),
        }
    }

    fn copy_up_file(&mut self, path: &VfsPath) -> Result<(), VfsError> {
        if let Some(OverlayEntry::File { .. }) = self.overlay.get(path) {
            return Ok(());
        }
        if let Some(BaseEntry::File { data, .. }) = self.base.get(path) {
            let copied = data.to_vec();
            let ts = self.next_timestamp();
            self.insert_overlay_entry(
                path.clone(),
                OverlayEntry::File {
                    data: copied,
                    modified_ns: ts,
                },
            )?;
        }
        Ok(())
    }

    fn copy_single_node(&mut self, src: &VfsPath, dst: VfsPath) -> Result<(), VfsError> {
        let ts = self.next_timestamp();
        let cloned = match self.raw_lookup(src) {
            Some(ResolvedEntry::Base(BaseEntry::File { data, .. })) => OverlayEntry::File {
                data: data.to_vec(),
                modified_ns: ts,
            },
            Some(
                ResolvedEntry::Base(BaseEntry::Dir { .. })
                | ResolvedEntry::Overlay(OverlayEntry::Dir { .. }),
            ) => OverlayEntry::Dir { modified_ns: ts },
            Some(
                ResolvedEntry::Base(BaseEntry::Symlink { target, .. })
                | ResolvedEntry::Overlay(OverlayEntry::Symlink { target, .. }),
            ) => OverlayEntry::Symlink {
                target: target.clone(),
                modified_ns: ts,
            },
            Some(ResolvedEntry::Overlay(OverlayEntry::File { data, .. })) => OverlayEntry::File {
                data: data.clone(),
                modified_ns: ts,
            },
            Some(ResolvedEntry::Overlay(OverlayEntry::Whiteout)) | None => {
                return Err(VfsError::NotFound(src.to_string()));
            }
        };
        self.insert_overlay_entry(dst, cloned)
    }

    fn collect_subtree_paths(&self, root: &VfsPath) -> Vec<VfsPath> {
        let mut set = BTreeSet::new();
        for (p, _) in self.base.iter() {
            if p.starts_with_path(root) && self.raw_lookup(p).is_some() {
                set.insert(p.clone());
            }
        }
        for p in self.overlay.keys() {
            if p.starts_with_path(root) && self.raw_lookup(p).is_some() {
                set.insert(p.clone());
            }
        }
        set.into_iter().collect()
    }

    fn insert_overlay_entry(&mut self, path: VfsPath, entry: OverlayEntry) -> Result<(), VfsError> {
        let new_bytes = match &entry {
            OverlayEntry::File { data, .. } => data.len(),
            _ => 0,
        };

        let existing = self.overlay.get(&path);
        let needs_inode = match existing {
            None | Some(OverlayEntry::Whiteout) => true,
            Some(_) => false,
        };
        let old_bytes = match existing {
            Some(OverlayEntry::File { data, .. }) => data.len(),
            _ => 0,
        };

        if needs_inode {
            self.quota.try_reserve_inode()?;
        }

        if new_bytes > old_bytes
            && let Err(err) = self.quota.try_reserve_bytes(new_bytes - old_bytes)
        {
            if needs_inode {
                self.quota.release_inode();
            }
            return Err(err);
        } else if old_bytes > new_bytes {
            self.quota.release_bytes(old_bytes - new_bytes);
        }

        self.overlay.insert(path, entry);
        Ok(())
    }

    fn remove_entry(&mut self, path: &VfsPath) {
        if let Some(prev) = self.overlay.remove(path) {
            match prev {
                OverlayEntry::File { data, .. } => {
                    self.quota.release_bytes(data.len());
                    self.quota.release_inode();
                }
                OverlayEntry::Dir { .. } | OverlayEntry::Symlink { .. } => {
                    self.quota.release_inode();
                }
                OverlayEntry::Whiteout => {}
            }
        }
        if self.base.get(path).is_some() {
            self.overlay.insert(path.clone(), OverlayEntry::Whiteout);
        }
    }

    fn pwrite_path(&mut self, path: &VfsPath, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let ts = self.next_timestamp();
        let offset_usize = usize::try_from(offset).map_err(|_| VfsError::QuotaExceeded {
            requested: usize::MAX,
            limit: self.quota.max_bytes(),
        })?;
        let end = offset_usize
            .checked_add(buf.len())
            .ok_or(VfsError::QuotaExceeded {
                requested: usize::MAX,
                limit: self.quota.max_bytes(),
            })?;

        let cur_len = match self.overlay.get(path) {
            Some(OverlayEntry::File { data, .. }) => data.len(),
            _ => return Err(VfsError::NotFound(path.to_string())),
        };

        if end > cur_len {
            self.quota.try_reserve_bytes(end - cur_len)?;
        }

        if let Some(OverlayEntry::File { data, modified_ns }) = self.overlay.get_mut(path) {
            if end > data.len() {
                data.resize(end, 0);
            }
            data[offset_usize..end].copy_from_slice(buf);
            *modified_ns = ts;
        }
        Ok(buf.len())
    }

    fn truncate_path(&mut self, path: &VfsPath, new_size: u64) -> Result<(), VfsError> {
        let ts = self.next_timestamp();
        let target_len = usize::try_from(new_size).map_err(|_| VfsError::QuotaExceeded {
            requested: usize::MAX,
            limit: self.quota.max_bytes(),
        })?;

        let cur_len = match self.overlay.get(path) {
            Some(OverlayEntry::File { data, .. }) => data.len(),
            _ => return Err(VfsError::NotFound(path.to_string())),
        };

        if target_len > cur_len {
            self.quota.try_reserve_bytes(target_len - cur_len)?;
        } else if target_len < cur_len {
            self.quota.release_bytes(cur_len - target_len);
        }

        if let Some(OverlayEntry::File { data, modified_ns }) = self.overlay.get_mut(path) {
            data.resize(target_len, 0);
            *modified_ns = ts;
        }
        Ok(())
    }
}

fn record_created(diff: &mut VfsDiff, path: &VfsPath, ov: &OverlayEntry) {
    match ov {
        OverlayEntry::File { data, .. } => {
            let size = data.len() as u64;
            diff.created_count += 1;
            diff.net_byte_delta += i64::try_from(size).unwrap_or(i64::MAX);
            diff.entries.push(DiffEntry::Created {
                path: path.to_string(),
                size_bytes: size,
                sha256: sha256_hex(data),
                preview: preview_utf8(data),
            });
        }
        OverlayEntry::Dir { .. } => {
            diff.created_count += 1;
            diff.entries.push(DiffEntry::Created {
                path: path.to_string(),
                size_bytes: 0,
                sha256: String::new(),
                preview: None,
            });
        }
        OverlayEntry::Symlink { target, .. } => {
            let size = target.len() as u64;
            diff.created_count += 1;
            diff.net_byte_delta += i64::try_from(size).unwrap_or(i64::MAX);
            diff.entries.push(DiffEntry::Created {
                path: path.to_string(),
                size_bytes: size,
                sha256: sha256_hex(target.as_bytes()),
                preview: Some(target.clone()),
            });
        }
        OverlayEntry::Whiteout => {}
    }
}

fn base_sha256(base: &BaseEntry) -> String {
    match base {
        BaseEntry::File { sha256, .. } => sha256.clone(),
        BaseEntry::Symlink { target, .. } => sha256_hex(target.as_bytes()),
        BaseEntry::Dir { .. } => String::new(),
    }
}

fn record_deleted(diff: &mut VfsDiff, path: &VfsPath, base: &BaseEntry) {
    let old_size = base.size_bytes();
    diff.deleted_count += 1;
    diff.net_byte_delta -= i64::try_from(old_size).unwrap_or(i64::MAX);
    diff.entries.push(DiffEntry::Deleted {
        path: path.to_string(),
        old_size_bytes: old_size,
        old_sha256: base_sha256(base),
    });
}

fn record_modified(diff: &mut VfsDiff, path: &VfsPath, base: &BaseEntry, ov: &OverlayEntry) {
    let old_size = base.size_bytes();
    let old_sha = base_sha256(base);
    match ov {
        OverlayEntry::File { data, .. } => {
            let new_size = data.len() as u64;
            let new_sha = sha256_hex(data);
            if base.kind() != FileKind::RegularFile || new_sha != old_sha {
                let delta = i64::try_from(new_size).unwrap_or(i64::MAX)
                    - i64::try_from(old_size).unwrap_or(i64::MAX);
                diff.modified_count += 1;
                diff.net_byte_delta += delta;
                diff.entries.push(DiffEntry::Modified {
                    path: path.to_string(),
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    byte_delta: delta,
                    old_sha256: old_sha,
                    new_sha256: new_sha,
                    preview: preview_utf8(data),
                });
            }
        }
        OverlayEntry::Symlink { target, .. } => {
            let new_size = target.len() as u64;
            let new_sha = sha256_hex(target.as_bytes());
            if base.kind() != FileKind::Symlink || new_sha != old_sha {
                let delta = i64::try_from(new_size).unwrap_or(i64::MAX)
                    - i64::try_from(old_size).unwrap_or(i64::MAX);
                diff.modified_count += 1;
                diff.net_byte_delta += delta;
                diff.entries.push(DiffEntry::Modified {
                    path: path.to_string(),
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    byte_delta: delta,
                    old_sha256: old_sha,
                    new_sha256: new_sha,
                    preview: Some(target.clone()),
                });
            }
        }
        OverlayEntry::Dir { .. } => {
            if base.kind() != FileKind::Directory {
                let delta = -i64::try_from(old_size).unwrap_or(i64::MAX);
                diff.modified_count += 1;
                diff.net_byte_delta += delta;
                diff.entries.push(DiffEntry::Modified {
                    path: path.to_string(),
                    old_size_bytes: old_size,
                    new_size_bytes: 0,
                    byte_delta: delta,
                    old_sha256: old_sha,
                    new_sha256: String::new(),
                    preview: None,
                });
            }
        }
        OverlayEntry::Whiteout => {}
    }
}
