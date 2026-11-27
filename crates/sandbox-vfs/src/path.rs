use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::VfsError;

/// Canonical virtual path anchored strictly at `/` with zero host OS coupling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VfsPath(String);

impl VfsPath {
    /// Returns the virtual root path `/`.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_string())
    }

    /// Parses and normalizes a virtual path against `base` (defaults to `/` for absolute paths).
    ///
    /// Rejects NUL bytes, Windows drive/UNC prefixes, and any `..` component that attempts
    /// to climb above the virtual root `/`.
    pub fn resolve_lexical(
        base: Option<&Self>,
        raw: &str,
        max_path_len: usize,
    ) -> Result<Self, VfsError> {
        if raw.is_empty() {
            return Err(VfsError::InvalidPath("empty path".into()));
        }
        if raw.contains('\0') {
            return Err(VfsError::InvalidPath("path contains NUL byte".into()));
        }
        if raw.contains('\\') || has_windows_drive_prefix(raw) {
            return Err(VfsError::InvalidPath(format!(
                "unsupported backslash or drive prefix in `{raw}`"
            )));
        }
        if raw.len() > max_path_len {
            return Err(VfsError::NameTooLong {
                len: raw.len(),
                max: max_path_len,
            });
        }

        let mut stack: Vec<&str> = if raw.starts_with('/') {
            Vec::new()
        } else if let Some(base_dir) = base {
            base_dir.segments().collect()
        } else {
            Vec::new()
        };

        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(VfsError::PathEscape(raw.to_string()));
                    }
                }
                normal => stack.push(normal),
            }
        }

        let normalized = if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        };

        if normalized.len() > max_path_len {
            return Err(VfsError::NameTooLong {
                len: normalized.len(),
                max: max_path_len,
            });
        }

        Ok(Self(normalized))
    }

    /// Parses an absolute virtual path anchored at `/`.
    pub fn from_absolute(raw: &str, max_path_len: usize) -> Result<Self, VfsError> {
        Self::resolve_lexical(None, raw, max_path_len)
    }

    /// Returns the string slice representation (always begins with `/`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this path is the virtual root `/`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Iterates over individual non-empty path segments.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// Returns the parent directory path (`None` only for `/`).
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) | None => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_string())),
        }
    }

    /// Returns the final segment name (`None` for `/`).
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            return None;
        }
        self.0.rsplit('/').next()
    }

    /// Joins a single child segment onto this path.
    pub fn join_segment(&self, segment: &str, max_path_len: usize) -> Result<Self, VfsError> {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.contains('/')
            || segment.contains('\0')
            || segment.contains('\\')
        {
            return Err(VfsError::InvalidPath(format!(
                "invalid child segment `{segment}`"
            )));
        }
        let joined = if self.is_root() {
            format!("/{segment}")
        } else {
            format!("{}/{segment}", self.0)
        };
        if joined.len() > max_path_len {
            return Err(VfsError::NameTooLong {
                len: joined.len(),
                max: max_path_len,
            });
        }
        Ok(Self(joined))
    }

    /// Returns `true` if `self` is equal to `prefix` or a strict descendant of `prefix`.
    #[must_use]
    pub fn starts_with_path(&self, prefix: &Self) -> bool {
        if prefix.is_root() {
            return true;
        }
        self.0 == prefix.0
            || self
                .0
                .strip_prefix(&prefix.0)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
