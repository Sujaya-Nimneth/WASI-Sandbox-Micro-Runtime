use crate::error::VfsError;

/// Exact resource quota accounting for an ephemeral Copy-on-Write VFS overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaTracker {
    used_bytes: usize,
    max_bytes: usize,
    inode_count: usize,
    max_inodes: usize,
    open_fds: usize,
    max_open_fds: usize,
}

impl QuotaTracker {
    /// Creates a tracker configured from [`sandbox_policy::VfsPolicy`] limits.
    #[must_use]
    pub const fn new(max_bytes: usize, max_inodes: usize, max_open_fds: usize) -> Self {
        Self {
            used_bytes: 0,
            max_bytes,
            inode_count: 0,
            max_inodes,
            open_fds: 0,
            max_open_fds,
        }
    }

    /// Returns total bytes currently consumed by `CoW` overlay files.
    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Returns configured maximum byte ceiling.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns current overlay inode count.
    #[must_use]
    pub const fn inode_count(&self) -> usize {
        self.inode_count
    }

    /// Returns current open file descriptor count.
    #[must_use]
    pub const fn open_fds(&self) -> usize {
        self.open_fds
    }

    /// Reserves `additional` bytes prior to writing or copying-up a file.
    pub fn try_reserve_bytes(&mut self, additional: usize) -> Result<(), VfsError> {
        let next = self
            .used_bytes
            .checked_add(additional)
            .ok_or(VfsError::QuotaExceeded {
                requested: usize::MAX,
                limit: self.max_bytes,
            })?;
        if next > self.max_bytes {
            return Err(VfsError::QuotaExceeded {
                requested: next,
                limit: self.max_bytes,
            });
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Releases `freed` bytes when truncating or unlinking an overlay file.
    pub fn release_bytes(&mut self, freed: usize) {
        self.used_bytes = self.used_bytes.saturating_sub(freed);
    }

    /// Reserves one overlay inode slot.
    pub fn try_reserve_inode(&mut self) -> Result<(), VfsError> {
        if self.inode_count >= self.max_inodes {
            return Err(VfsError::InodeLimitExceeded {
                limit: self.max_inodes,
            });
        }
        self.inode_count += 1;
        Ok(())
    }

    /// Releases one overlay inode slot.
    pub fn release_inode(&mut self) {
        self.inode_count = self.inode_count.saturating_sub(1);
    }

    /// Verifies at least one open file descriptor slot is available without reserving it.
    pub const fn check_fd_available(&self) -> Result<(), VfsError> {
        if self.open_fds >= self.max_open_fds {
            return Err(VfsError::TooManyOpenFiles {
                limit: self.max_open_fds,
            });
        }
        Ok(())
    }

    /// Reserves one open file descriptor slot.
    pub fn try_reserve_fd(&mut self) -> Result<(), VfsError> {
        self.check_fd_available()?;
        self.open_fds += 1;
        Ok(())
    }

    /// Releases one open file descriptor slot.
    pub fn release_fd(&mut self) {
        self.open_fds = self.open_fds.saturating_sub(1);
    }
}
