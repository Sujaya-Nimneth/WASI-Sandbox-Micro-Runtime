use serde::{Deserialize, Serialize};

const MAX_PREVIEW_BYTES: usize = 4096;

/// Structured post-run filesystem diff comparing final `CoW` state to the immutable base layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VfsDiff {
    /// Total newly created files/symlinks/directories.
    pub created_count: usize,
    /// Total modified files/symlinks.
    pub modified_count: usize,
    /// Total deleted files/symlinks/directories.
    pub deleted_count: usize,
    /// Net byte delta (`sum(new) - sum(old)`).
    pub net_byte_delta: i64,
    /// Path-sorted individual diff entries.
    pub entries: Vec<DiffEntry>,
}

/// Individual path change recorded in [`VfsDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum DiffEntry {
    /// Path did not exist in the base layer and was created during the run.
    Created {
        /// Virtual path.
        path: String,
        /// Final size in bytes.
        size_bytes: u64,
        /// Lowercase hex SHA-256 digest of final payload (empty for directories).
        sha256: String,
        /// Optional UTF-8 preview (capped at 4 KiB).
        preview: Option<String>,
    },
    /// Path existed in the base layer and was overwritten or replaced.
    Modified {
        /// Virtual path.
        path: String,
        /// Original base-layer size in bytes.
        old_size_bytes: u64,
        /// Final CoW-layer size in bytes.
        new_size_bytes: u64,
        /// Signed byte difference (`new - old`).
        byte_delta: i64,
        /// Original SHA-256 digest.
        old_sha256: String,
        /// New SHA-256 digest.
        new_sha256: String,
        /// Optional UTF-8 preview of new content (capped at 4 KiB).
        preview: Option<String>,
    },
    /// Path existed in the base layer and was deleted (`Whiteout`).
    Deleted {
        /// Virtual path.
        path: String,
        /// Original base-layer size in bytes.
        old_size_bytes: u64,
        /// Original SHA-256 digest.
        old_sha256: String,
    },
}

/// Produces an optional UTF-8 text preview up to 4 KiB for UI inspection.
#[must_use]
pub fn preview_utf8(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    let slice = &bytes[..bytes.len().min(MAX_PREVIEW_BYTES)];
    let text = std::str::from_utf8(slice).ok()?;
    if bytes.len() > MAX_PREVIEW_BYTES {
        Some(format!(
            "{text}\n… [truncated {} bytes]",
            bytes.len() - MAX_PREVIEW_BYTES
        ))
    } else {
        Some(text.to_string())
    }
}
