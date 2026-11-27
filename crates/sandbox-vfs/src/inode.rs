use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Node type inside the virtual filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// Directory node.
    Directory,
    /// Regular byte file.
    RegularFile,
    /// Symbolic link storing a virtual target string.
    Symlink,
}

/// Stat metadata returned for any virtual filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Entry kind.
    pub kind: FileKind,
    /// Size in bytes (for regular files or symlink target length).
    pub size_bytes: u64,
    /// Virtual modification timestamp in Unix nanoseconds.
    pub modified_ns: u64,
    /// True when the entry resides in the immutable base layer without `CoW` modification.
    pub from_base_layer: bool,
}

/// Directory listing item returned by `readdir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Entry basename (never contains `/`).
    pub name: String,
    /// Entry kind.
    pub kind: FileKind,
    /// Entry byte size.
    pub size_bytes: u64,
}

/// Flags controlling virtual file opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct OpenFlags {
    /// Allow reading bytes from the descriptor.
    pub read: bool,
    /// Allow writing bytes to the descriptor.
    pub write: bool,
    /// Create the file if it does not exist.
    pub create: bool,
    /// Fail with `AlreadyExists` if the file already exists (requires `create`).
    pub exclusive: bool,
    /// Truncate existing regular file length to 0 on open.
    pub truncate: bool,
    /// Seek to end before every write.
    pub append: bool,
}

impl OpenFlags {
    /// Opens an existing file strictly for reading.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            create: false,
            exclusive: false,
            truncate: false,
            append: false,
        }
    }

    /// Opens or creates a file for reading and writing, truncating existing content.
    #[must_use]
    pub const fn create_truncate() -> Self {
        Self {
            read: true,
            write: true,
            create: true,
            exclusive: false,
            truncate: true,
            append: false,
        }
    }

    /// Returns `true` if any flag attempts to mutate the filesystem.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        self.write || self.create || self.truncate || self.append
    }
}

/// Immutable entry stored in a shared [`crate::BaseLayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseEntry {
    /// Directory node.
    Dir {
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
    /// Immutable file payload with pre-computed SHA-256 digest.
    File {
        /// Shared zero-copy byte payload.
        data: Bytes,
        /// Lowercase hex SHA-256 digest of `data`.
        sha256: String,
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
    /// Symbolic link target.
    Symlink {
        /// Raw symlink target string.
        target: String,
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
}

impl BaseEntry {
    /// Creates an immutable regular file entry with pre-computed SHA-256 digest.
    #[must_use]
    pub fn file(bytes: impl Into<Bytes>, modified_ns: u64) -> Self {
        let data = bytes.into();
        let sha256 = sha256_hex(&data);
        Self::File {
            data,
            sha256,
            modified_ns,
        }
    }

    /// Returns the entry's [`FileKind`].
    #[must_use]
    pub const fn kind(&self) -> FileKind {
        match self {
            Self::Dir { .. } => FileKind::Directory,
            Self::File { .. } => FileKind::RegularFile,
            Self::Symlink { .. } => FileKind::Symlink,
        }
    }

    /// Returns the entry's byte size.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::Dir { .. } => 0,
            Self::File { data, .. } => data.len() as u64,
            Self::Symlink { target, .. } => target.len() as u64,
        }
    }

    /// Returns the entry's modification timestamp.
    #[must_use]
    pub const fn modified_ns(&self) -> u64 {
        match self {
            Self::Dir { modified_ns }
            | Self::File { modified_ns, .. }
            | Self::Symlink { modified_ns, .. } => *modified_ns,
        }
    }
}

/// Mutable per-run entry inside [`crate::layer::CowOverlay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayEntry {
    /// Directory created or touched in the overlay.
    Dir {
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
    /// Copy-on-Write file buffer.
    File {
        /// Mutable byte contents.
        data: Vec<u8>,
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
    /// Symbolic link created in the overlay.
    Symlink {
        /// Raw symlink target string.
        target: String,
        /// Modification timestamp in virtual nanoseconds.
        modified_ns: u64,
    },
    /// Deletion tombstone hiding an underlying [`BaseEntry`].
    Whiteout,
}

impl OverlayEntry {
    /// Returns `Some(FileKind)` unless this entry is a deletion tombstone.
    #[must_use]
    pub const fn kind(&self) -> Option<FileKind> {
        match self {
            Self::Dir { .. } => Some(FileKind::Directory),
            Self::File { .. } => Some(FileKind::RegularFile),
            Self::Symlink { .. } => Some(FileKind::Symlink),
            Self::Whiteout => None,
        }
    }
}

/// Computes lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}
