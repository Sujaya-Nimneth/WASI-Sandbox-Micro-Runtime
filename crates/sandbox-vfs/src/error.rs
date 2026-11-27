use thiserror::Error;

/// Typed errors emitted by the in-memory Copy-on-Write virtual filesystem.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VfsError {
    /// Virtual filesystem access is disabled by policy.
    #[error("virtual filesystem is disabled by sandbox policy")]
    Disabled,

    /// Target path does not exist.
    #[error("no such file or directory: {0}")]
    NotFound(String),

    /// Target path already exists (`O_EXCL` or `mkdir`/`symlink`).
    #[error("file or directory already exists: {0}")]
    AlreadyExists(String),

    /// Path component is not a directory.
    #[error("not a directory: {0}")]
    NotADirectory(String),

    /// Operation is invalid on a directory.
    #[error("is a directory: {0}")]
    IsADirectory(String),

    /// Directory is not empty (`rmdir`).
    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),

    /// Mutation rejected because VFS mode is `ReadOnly`.
    #[error("filesystem is read-only")]
    ReadOnly,

    /// Operation denied by policy (e.g., `denied_globs` or missing FD rights).
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Path attempted to traverse above virtual root `/`.
    #[error("path escape blocked outside virtual root: {0}")]
    PathEscape(String),

    /// Symlink dereference exceeded `max_symlink_hops`.
    #[error("too many levels of symbolic links: {0}")]
    SymlinkLoop(String),

    /// Write/allocate/truncate would exceed `vfs.quota_bytes`.
    #[error("VFS byte quota exceeded (requested {requested} bytes, limit {limit} bytes)")]
    QuotaExceeded {
        /// Bytes required for the operation.
        requested: usize,
        /// Configured quota ceiling.
        limit: usize,
    },

    /// Creating a new inode would exceed `vfs.max_inodes`.
    #[error("VFS inode limit exceeded (limit {limit})")]
    InodeLimitExceeded {
        /// Configured maximum inode count.
        limit: usize,
    },

    /// Opening a new descriptor would exceed `vfs.max_open_fds`.
    #[error("too many open file descriptors (limit {limit})")]
    TooManyOpenFiles {
        /// Configured open FD limit.
        limit: usize,
    },

    /// Path syntax is invalid (empty, NUL byte, or Windows prefix).
    #[error("invalid virtual path: {0}")]
    InvalidPath(String),

    /// Path exceeds `vfs.max_path_len`.
    #[error("path length {len} exceeds maximum {max}")]
    NameTooLong {
        /// Actual path byte length.
        len: usize,
        /// Configured maximum path length.
        max: usize,
    },

    /// Unknown or closed file descriptor.
    #[error("bad file descriptor: {0}")]
    BadDescriptor(u32),

    /// Attempted invalid directory rename (e.g. moving directory into its own subtree).
    #[error("invalid rename operation: {0}")]
    InvalidRename(String),
}
