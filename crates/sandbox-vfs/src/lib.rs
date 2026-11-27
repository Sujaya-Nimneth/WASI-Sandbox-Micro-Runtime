#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Ephemeral in-memory Copy-on-Write virtual filesystem with strict root confinement and diffing.

pub mod diff;
pub mod error;
pub mod inode;
pub mod instance;
pub mod layer;
pub mod path;
pub mod quota;

pub use diff::{DiffEntry, VfsDiff};
pub use error::VfsError;
pub use inode::{BaseEntry, DirEntry, FileKind, Metadata, OpenFlags};
pub use instance::{VfsFd, VfsInstance};
pub use layer::{BaseLayer, BaseLayerBuilder};
pub use path::VfsPath;
pub use quota::QuotaTracker;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use proptest::prelude::*;
    use sandbox_policy::{VfsMode, VfsPolicy};

    use super::*;
    use crate::inode::sha256_hex;

    fn cow_policy() -> VfsPolicy {
        VfsPolicy {
            mode: VfsMode::CopyOnWrite,
            quota_bytes: 64 * 1024,
            max_inodes: 128,
            max_open_fds: 16,
            max_path_len: 1024,
            max_symlink_hops: 6,
            base_fixture: Some("playground".into()),
            denied_globs: Vec::new(),
        }
    }

    #[test]
    fn at_2_1_cow_isolation_preserves_base_layer() {
        let base = Arc::new(BaseLayer::default_playground());
        let before_config = base
            .get(&VfsPath::from_absolute("/fixtures/config.json", 1024).unwrap())
            .cloned();

        let mut vfs_a = VfsInstance::new(Arc::clone(&base), cow_policy()).unwrap();
        let mut vfs_b = VfsInstance::new(Arc::clone(&base), cow_policy()).unwrap();

        let fd_a = vfs_a
            .open_at(
                None,
                "/fixtures/config.json",
                OpenFlags::create_truncate(),
                true,
            )
            .unwrap();
        vfs_a.write_fd(fd_a, br#"{"owner":"A"}"#).unwrap();
        vfs_a.close_fd(fd_a).unwrap();

        // vfs_b must still see the untouched base fixture
        let fd_b = vfs_b
            .open_at(None, "/fixtures/config.json", OpenFlags::read_only(), true)
            .unwrap();
        let read_b = vfs_b.read_fd(fd_b, 1024).unwrap();
        assert_eq!(
            String::from_utf8(read_b).unwrap(),
            r#"{"environment":"sandbox","readonly_base":true}"#
        );
        vfs_b.close_fd(fd_b).unwrap();

        // Deleting in vfs_b does not affect vfs_a or base
        vfs_b.unlink_at(None, "/fixtures/config.json").unwrap();
        assert!(vfs_b.stat_at(None, "/fixtures/config.json", true).is_err());
        assert!(vfs_a.stat_at(None, "/fixtures/config.json", true).is_ok());

        drop(vfs_a);
        drop(vfs_b);
        assert_eq!(
            base.get(&VfsPath::from_absolute("/fixtures/config.json", 1024).unwrap()),
            before_config.as_ref()
        );
    }

    #[test]
    fn at_2_2_whiteout_semantics_and_diff() {
        let base = Arc::new(BaseLayer::default_playground());
        let mut vfs = VfsInstance::new(base, cow_policy()).unwrap();

        vfs.unlink_at(None, "/fixtures/temp.log").unwrap();
        assert_eq!(
            vfs.stat_at(None, "/fixtures/temp.log", true),
            Err(VfsError::NotFound("/fixtures/temp.log".into()))
        );

        let entries = vfs.readdir_at(None, "/fixtures").unwrap();
        assert!(!entries.iter().any(|e| e.name == "temp.log"));

        // Re-creating a deleted base file produces a Modified diff against the base layer
        let fd = vfs
            .open_at(
                None,
                "/fixtures/temp.log",
                OpenFlags::create_truncate(),
                true,
            )
            .unwrap();
        vfs.write_fd(fd, b"reborn").unwrap();
        vfs.close_fd(fd).unwrap();

        let diff = vfs.compute_diff();
        assert_eq!(diff.modified_count, 1);
        assert_eq!(diff.deleted_count, 0);
        assert!(matches!(
            &diff.entries[0],
            DiffEntry::Modified { path, new_size_bytes: 6, .. } if path == "/fixtures/temp.log"
        ));
    }

    #[test]
    fn at_2_3_root_confinement_and_symlink_escape_defense() {
        let base = Arc::new(BaseLayer::default_playground());
        let mut vfs = VfsInstance::new(base, cow_policy()).unwrap();

        // Traversal above virtual root is explicitly blocked
        assert!(matches!(
            vfs.open_at(None, "/../../etc/passwd", OpenFlags::read_only(), true),
            Err(VfsError::PathEscape(_))
        ));
        assert!(matches!(
            vfs.open_at(
                None,
                "/fixtures/../../../etc/passwd",
                OpenFlags::read_only(),
                true
            ),
            Err(VfsError::PathEscape(_))
        ));

        // Symlink to non-existent /etc/passwd stays inside virtual root and fails NotFound
        vfs.symlink_at(None, "/etc/passwd", "/tmp/leak").unwrap();
        assert!(matches!(
            vfs.open_at(None, "/tmp/leak", OpenFlags::read_only(), true),
            Err(VfsError::NotFound(_))
        ));

        // Symlink attempting `..` escape above root fails PathEscape
        vfs.symlink_at(None, "../../etc/shadow", "/tmp/escape")
            .unwrap();
        assert!(matches!(
            vfs.open_at(None, "/tmp/escape", OpenFlags::read_only(), true),
            Err(VfsError::PathEscape(_))
        ));

        // Circular symlink triggers SymlinkLoop
        vfs.symlink_at(None, "/tmp/b", "/tmp/a").unwrap();
        vfs.symlink_at(None, "/tmp/a", "/tmp/b").unwrap();
        assert!(matches!(
            vfs.open_at(None, "/tmp/a", OpenFlags::read_only(), true),
            Err(VfsError::SymlinkLoop(_))
        ));
    }

    #[test]
    fn at_2_4_quota_inode_and_fd_enforcement() {
        let base = Arc::new(BaseLayer::empty());
        let policy = VfsPolicy {
            mode: VfsMode::CopyOnWrite,
            quota_bytes: 10,
            max_inodes: 2,
            max_open_fds: 2,
            ..VfsPolicy::default()
        };
        let mut vfs = VfsInstance::new(base, policy).unwrap();

        let fd1 = vfs
            .open_at(None, "/a.txt", OpenFlags::create_truncate(), true)
            .unwrap();
        assert_eq!(vfs.write_fd(fd1, b"123456").unwrap(), 6);
        assert!(matches!(
            vfs.write_fd(fd1, b"78901"),
            Err(VfsError::QuotaExceeded {
                requested: 11,
                limit: 10
            })
        ));
        // Previously written bytes stay intact
        assert_eq!(vfs.pread_fd(fd1, 0, 10).unwrap(), b"123456");

        let fd2 = vfs
            .open_at(None, "/b.txt", OpenFlags::create_truncate(), true)
            .unwrap();
        assert!(matches!(
            vfs.open_at(None, "/c.txt", OpenFlags::create_truncate(), true),
            Err(VfsError::TooManyOpenFiles { limit: 2 })
        ));

        vfs.close_fd(fd2).unwrap();
        // Inode limit (2) still blocks creating /c.txt
        assert!(matches!(
            vfs.open_at(None, "/c.txt", OpenFlags::create_truncate(), true),
            Err(VfsError::InodeLimitExceeded { limit: 2 })
        ));

        // Unlinking /b.txt frees an inode slot
        vfs.unlink_at(None, "/b.txt").unwrap();
        let fd3 = vfs
            .open_at(None, "/c.txt", OpenFlags::create_truncate(), true)
            .unwrap();
        vfs.close_fd(fd3).unwrap();
        vfs.close_fd(fd1).unwrap();
    }

    #[test]
    fn at_2_5_readonly_mode_rejects_all_mutations() {
        let base = Arc::new(BaseLayer::default_playground());
        let policy = VfsPolicy {
            mode: VfsMode::ReadOnly,
            ..VfsPolicy::default()
        };
        let mut vfs = VfsInstance::new(base, policy).unwrap();

        let fd = vfs
            .open_at(None, "/fixtures/welcome.txt", OpenFlags::read_only(), true)
            .unwrap();
        let content = vfs.read_fd(fd, 256).unwrap();
        assert_ne!(content, Vec::<u8>::new());
        vfs.close_fd(fd).unwrap();

        assert_eq!(
            vfs.open_at(None, "/new.txt", OpenFlags::create_truncate(), true),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(vfs.mkdir_at(None, "/dir"), Err(VfsError::ReadOnly));
        assert_eq!(
            vfs.unlink_at(None, "/fixtures/temp.log"),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            vfs.rename_at(None, "/fixtures/temp.log", None, "/fixtures/x.log"),
            Err(VfsError::ReadOnly)
        );
        assert_eq!(vfs.compute_diff(), VfsDiff::default());
    }

    #[test]
    fn static_invariant_no_std_fs_imports_in_sandbox_vfs() {
        let files = [
            include_str!("lib.rs"),
            include_str!("error.rs"),
            include_str!("path.rs"),
            include_str!("inode.rs"),
            include_str!("layer.rs"),
            include_str!("quota.rs"),
            include_str!("diff.rs"),
            include_str!("instance.rs"),
        ];
        for (idx, src) in files.iter().enumerate() {
            let without_test_mod = if idx == 0 {
                src.split("#[cfg(test)]").next().unwrap_or(src)
            } else {
                src
            };
            assert!(
                !without_test_mod.contains("std::fs"),
                "sandbox-vfs must never import std::fs"
            );
        }
    }

    #[derive(Debug, Clone)]
    enum Op {
        Write(u8, Vec<u8>),
        Truncate(u8, u8),
        Unlink(u8),
        Rename(u8, u8),
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0u8..5, prop::collection::vec(any::<u8>(), 0..64)).prop_map(|(i, b)| Op::Write(i, b)),
            (0u8..5, 0u8..64).prop_map(|(i, n)| Op::Truncate(i, n)),
            (0u8..5).prop_map(Op::Unlink),
            (0u8..5, 0u8..5).prop_map(|(a, b)| Op::Rename(a, b)),
        ]
    }

    proptest! {
        #[test]
        fn at_2_6_cow_quota_and_diff_invariants(ops in prop::collection::vec(op_strategy(), 1..40)) {
            let mut builder = BaseLayerBuilder::new();
            builder.file("/f0", b"base0".as_slice()).unwrap();
            builder.file("/f1", b"base11".as_slice()).unwrap();
            let base = Arc::new(builder.build());

            let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::from([
                ("/f0".into(), b"base0".to_vec()),
                ("/f1".into(), b"base11".to_vec()),
            ]);

            let mut vfs = VfsInstance::new(Arc::clone(&base), cow_policy()).unwrap();

            for op in ops {
                match op {
                    Op::Write(idx, bytes) => {
                        let p = format!("/f{idx}");
                        let fd = vfs.open_at(None, &p, OpenFlags::create_truncate(), true).unwrap();
                        vfs.write_fd(fd, &bytes).unwrap();
                        vfs.close_fd(fd).unwrap();
                        model.insert(p, bytes);
                    }
                    Op::Truncate(idx, sz) => {
                        let p = format!("/f{idx}");
                        if let Some(entry) = model.get_mut(&p) {
                            let mut flags = OpenFlags::read_only();
                            flags.write = true;
                            let fd = vfs.open_at(None, &p, flags, true).unwrap();
                            vfs.truncate_fd(fd, u64::from(sz)).unwrap();
                            vfs.close_fd(fd).unwrap();
                            entry.resize(usize::from(sz), 0);
                        }
                    }
                    Op::Unlink(idx) => {
                        let p = format!("/f{idx}");
                        if model.remove(&p).is_some() {
                            vfs.unlink_at(None, &p).unwrap();
                        }
                    }
                    Op::Rename(a, b) => {
                        let src = format!("/f{a}");
                        let dst = format!("/f{b}");
                        if let Some(data) = model.remove(&src) {
                            vfs.rename_at(None, &src, None, &dst).unwrap();
                            model.insert(dst, data);
                        }
                    }
                }
            }

            // Reconstruct expected state from BaseLayer + VfsDiff
            let mut reconstructed: BTreeMap<String, String> = BTreeMap::from([
                ("/f0".into(), sha256_hex(b"base0")),
                ("/f1".into(), sha256_hex(b"base11")),
            ]);
            for entry in vfs.compute_diff().entries {
                match entry {
                    DiffEntry::Created { path, sha256, .. }
                    | DiffEntry::Modified { path, new_sha256: sha256, .. } => {
                        reconstructed.insert(path, sha256);
                    }
                    DiffEntry::Deleted { path, .. } => {
                        reconstructed.remove(&path);
                    }
                }
            }

            let expected_hashes: BTreeMap<String, String> = model
                .into_iter()
                .map(|(k, v)| (k, sha256_hex(&v)))
                .collect();
            prop_assert_eq!(reconstructed, expected_hashes);
        }
    }
}
