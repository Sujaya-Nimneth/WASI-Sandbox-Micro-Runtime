use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use sandbox_policy::{VfsMode, VfsPolicy};
use sandbox_vfs::{FileKind, Metadata, OpenFlags as VfsOpenFlags, VfsError, VfsFd, VfsInstance};
use serde_json::json;
use wasmtime::component::{HasData, Linker, Resource, ResourceTable};
use wasmtime_wasi::p2::bindings::clocks::wall_clock;
use wasmtime_wasi_io::poll::Pollable;
use wasmtime_wasi_io::streams::{
    DynInputStream, DynOutputStream, InputStream, OutputStream, StreamError, StreamResult,
};

use crate::compat::SandboxStoreState;
use crate::report::{Decision, TraceCategory};
use crate::tracer::HostcallTracer;

pub mod bindings {
    use wasmtime_wasi::TrappableError;

    wasmtime::component::bindgen!({
        path: "wit/p2",
        world: "vfs-host",
        require_store_data_send: true,
        imports: { default: tracing | trappable },
        trappable_error_type: {
            "wasi:filesystem/types.error-code" => VfsTrappableError,
        },
        with: {
            "wasi:io/poll": wasmtime_wasi_io::bindings::wasi::io::poll,
            "wasi:io/streams": wasmtime_wasi_io::bindings::wasi::io::streams,
            "wasi:io/error": wasmtime_wasi_io::bindings::wasi::io::error,
            "wasi:clocks/wall-clock": wasmtime_wasi::p2::bindings::clocks::wall_clock,
            "wasi:filesystem/types.descriptor": super::VfsDescriptor,
            "wasi:filesystem/types.directory-entry-stream": super::VfsDirStream,
        },
    });

    pub type VfsTrappableError = TrappableError<wasi::filesystem::types::ErrorCode>;
}

use bindings::VfsTrappableError;
use bindings::wasi::filesystem::{preopens, types};

type FsResult<T> = Result<T, VfsTrappableError>;

/// Resource representing an open virtual file or directory inside [`VfsInstance`].
#[derive(Debug, Clone)]
pub struct VfsDescriptor {
    fd: VfsFd,
    kind: FileKind,
    writable: bool,
    path: String,
}

/// Resource representing an in-memory directory listing cursor.
#[derive(Debug)]
pub struct VfsDirStream {
    entries: Vec<types::DirectoryEntry>,
    cursor: usize,
}

/// Marker implementing [`HasData`] for linking our pure in-memory VFS bindings.
pub struct SandboxVfsMarker;

impl HasData for SandboxVfsMarker {
    type Data<'a> = SandboxVfsView<'a>;
}

/// Mutable view passed into every `wasi:filesystem` hostcall.
pub struct SandboxVfsView<'a> {
    pub vfs: &'a Arc<Mutex<VfsInstance>>,
    pub policy: &'a VfsPolicy,
    pub table: &'a mut ResourceTable,
    pub tracer: &'a Arc<HostcallTracer>,
}

/// Links pure in-memory `sandbox-vfs` `wasi:filesystem/{types,preopens}` into a Wasmtime [`Linker`].
pub fn add_vfs_to_linker(linker: &mut Linker<SandboxStoreState>) -> wasmtime::Result<()> {
    types::add_to_linker::<SandboxStoreState, SandboxVfsMarker>(
        linker,
        SandboxStoreState::vfs_view,
    )?;
    preopens::add_to_linker::<SandboxStoreState, SandboxVfsMarker>(
        linker,
        SandboxStoreState::vfs_view,
    )?;
    Ok(())
}

impl SandboxVfsView<'_> {
    fn trace_ok(&self, op: &str, target: &str, detail: serde_json::Value) {
        let rule = match self.policy.mode {
            VfsMode::Disabled => "vfs.mode=disabled",
            VfsMode::ReadOnly => "vfs.mode=read_only",
            VfsMode::CopyOnWrite => "vfs.mode=copy_on_write",
        };
        self.tracer.record(
            TraceCategory::Filesystem,
            op,
            target,
            Decision::Allowed,
            Some(rule.to_string()),
            detail,
        );
    }

    fn trace_err(&self, op: &str, target: &str, err: &VfsError) -> VfsTrappableError {
        let (rule, code) = map_vfs_error(err);
        self.tracer.record(
            TraceCategory::Filesystem,
            op,
            target,
            Decision::Denied,
            Some(rule.to_string()),
            json!({ "error": err.to_string() }),
        );
        code.into()
    }
}

impl preopens::Host for SandboxVfsView<'_> {
    fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<VfsDescriptor>, String)>> {
        if self.policy.mode == VfsMode::Disabled {
            self.tracer.record(
                TraceCategory::Filesystem,
                "preopens.get_directories",
                "/",
                Decision::Denied,
                Some("vfs.mode=disabled".into()),
                json!({ "returned_preopens": 0 }),
            );
            return Ok(Vec::new());
        }

        let root_fd = {
            let mut vfs = self.vfs.lock();
            match vfs.open_root() {
                Ok(fd) => fd,
                Err(err) => {
                    let _ = self.trace_err("preopens.get_directories", "/", &err);
                    return Ok(Vec::new());
                }
            }
        };

        let desc = VfsDescriptor {
            fd: root_fd,
            kind: FileKind::Directory,
            writable: self.policy.mode == VfsMode::CopyOnWrite,
            path: "/".into(),
        };
        let res = self.table.push(desc)?;
        self.trace_ok("preopens.get_directories", "/", json!({ "mount": "/" }));
        Ok(vec![(res, "/".into())])
    }
}

impl types::Host for SandboxVfsView<'_> {
    fn convert_error_code(&mut self, err: VfsTrappableError) -> wasmtime::Result<types::ErrorCode> {
        err.downcast()
    }

    fn filesystem_error_code(
        &mut self,
        _err: Resource<wasmtime_wasi_io::bindings::wasi::io::error::Error>,
    ) -> wasmtime::Result<Option<types::ErrorCode>> {
        Ok(Some(types::ErrorCode::Io))
    }
}

impl types::HostDescriptor for SandboxVfsView<'_> {
    fn read_via_stream(
        &mut self,
        fd: Resource<VfsDescriptor>,
        offset: types::Filesize,
    ) -> FsResult<Resource<DynInputStream>> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        if desc.kind == FileKind::Directory {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let stream: DynInputStream = Box::new(VfsInputStream {
            vfs: Arc::clone(self.vfs),
            fd: desc.fd,
            offset,
            closed: false,
        });
        let handle = self.table.push(stream).map_err(VfsTrappableError::trap)?;
        Ok(handle)
    }

    fn write_via_stream(
        &mut self,
        fd: Resource<VfsDescriptor>,
        offset: types::Filesize,
    ) -> FsResult<Resource<DynOutputStream>> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        if !desc.writable || self.policy.mode != VfsMode::CopyOnWrite {
            return Err(self.trace_err("write_via_stream", &desc.path, &VfsError::ReadOnly));
        }
        if desc.kind == FileKind::Directory {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let stream: DynOutputStream = Box::new(VfsOutputStream {
            vfs: Arc::clone(self.vfs),
            fd: desc.fd,
            offset,
            append: false,
            tracer: Arc::clone(self.tracer),
            path: desc.path,
        });
        let handle = self.table.push(stream).map_err(VfsTrappableError::trap)?;
        Ok(handle)
    }

    fn append_via_stream(
        &mut self,
        fd: Resource<VfsDescriptor>,
    ) -> FsResult<Resource<DynOutputStream>> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        if !desc.writable || self.policy.mode != VfsMode::CopyOnWrite {
            return Err(self.trace_err("append_via_stream", &desc.path, &VfsError::ReadOnly));
        }
        if desc.kind == FileKind::Directory {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let stream: DynOutputStream = Box::new(VfsOutputStream {
            vfs: Arc::clone(self.vfs),
            fd: desc.fd,
            offset: 0,
            append: true,
            tracer: Arc::clone(self.tracer),
            path: desc.path,
        });
        let handle = self.table.push(stream).map_err(VfsTrappableError::trap)?;
        Ok(handle)
    }

    fn advise(
        &mut self,
        _fd: Resource<VfsDescriptor>,
        _offset: types::Filesize,
        _len: types::Filesize,
        _advice: types::Advice,
    ) -> FsResult<()> {
        Ok(())
    }

    fn sync_data(&mut self, _fd: Resource<VfsDescriptor>) -> FsResult<()> {
        Ok(())
    }

    fn get_flags(&mut self, fd: Resource<VfsDescriptor>) -> FsResult<types::DescriptorFlags> {
        let desc = self.table.get(&fd).map_err(VfsTrappableError::trap)?;
        let mut flags = types::DescriptorFlags::READ;
        if desc.writable {
            flags |= types::DescriptorFlags::WRITE | types::DescriptorFlags::MUTATE_DIRECTORY;
        }
        Ok(flags)
    }

    fn get_type(&mut self, fd: Resource<VfsDescriptor>) -> FsResult<types::DescriptorType> {
        let desc = self.table.get(&fd).map_err(VfsTrappableError::trap)?;
        Ok(map_file_kind(desc.kind))
    }

    fn set_size(&mut self, fd: Resource<VfsDescriptor>, size: types::Filesize) -> FsResult<()> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().truncate_fd(desc.fd, size);
        match res {
            Ok(()) => {
                self.trace_ok("set_size", &desc.path, json!({ "size": size }));
                Ok(())
            }
            Err(err) => Err(self.trace_err("set_size", &desc.path, &err)),
        }
    }

    fn set_times(
        &mut self,
        _fd: Resource<VfsDescriptor>,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> FsResult<()> {
        Ok(())
    }

    fn read(
        &mut self,
        fd: Resource<VfsDescriptor>,
        len: types::Filesize,
        offset: types::Filesize,
    ) -> FsResult<(Vec<u8>, bool)> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let max_len = usize::try_from(len).unwrap_or(usize::MAX).min(1024 * 1024);
        let res = self.vfs.lock().pread_fd(desc.fd, offset, max_len);
        match res {
            Ok(bytes) => {
                let eof = bytes.is_empty();
                self.trace_ok(
                    "read",
                    &desc.path,
                    json!({ "offset": offset, "bytes": bytes.len(), "eof": eof }),
                );
                Ok((bytes, eof))
            }
            Err(err) => Err(self.trace_err("read", &desc.path, &err)),
        }
    }

    fn write(
        &mut self,
        fd: Resource<VfsDescriptor>,
        buf: Vec<u8>,
        offset: types::Filesize,
    ) -> FsResult<types::Filesize> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().pwrite_fd(desc.fd, offset, &buf);
        match res {
            Ok(n) => {
                self.trace_ok("write", &desc.path, json!({ "offset": offset, "bytes": n }));
                Ok(n as u64)
            }
            Err(err) => Err(self.trace_err("write", &desc.path, &err)),
        }
    }

    fn read_directory(&mut self, fd: Resource<VfsDescriptor>) -> FsResult<Resource<VfsDirStream>> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().readdir_fd(desc.fd);
        match res {
            Ok(items) => {
                self.trace_ok(
                    "read_directory",
                    &desc.path,
                    json!({ "entries": items.len() }),
                );
                let entries = items
                    .into_iter()
                    .map(|e| types::DirectoryEntry {
                        type_: map_file_kind(e.kind),
                        name: e.name,
                    })
                    .collect();
                let stream = self
                    .table
                    .push(VfsDirStream { entries, cursor: 0 })
                    .map_err(VfsTrappableError::trap)?;
                Ok(stream)
            }
            Err(err) => Err(self.trace_err("read_directory", &desc.path, &err)),
        }
    }

    fn sync(&mut self, _fd: Resource<VfsDescriptor>) -> FsResult<()> {
        Ok(())
    }

    fn create_directory_at(&mut self, fd: Resource<VfsDescriptor>, path: String) -> FsResult<()> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().mkdir_at(Some(desc.fd), &path);
        match res {
            Ok(()) => {
                self.trace_ok("create_directory_at", &path, json!({ "base": desc.path }));
                Ok(())
            }
            Err(err) => Err(self.trace_err("create_directory_at", &path, &err)),
        }
    }

    fn stat(&mut self, fd: Resource<VfsDescriptor>) -> FsResult<types::DescriptorStat> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().stat_fd(desc.fd);
        match res {
            Ok(meta) => Ok(map_metadata(&meta)),
            Err(err) => Err(self.trace_err("stat", &desc.path, &err)),
        }
    }

    fn stat_at(
        &mut self,
        fd: Resource<VfsDescriptor>,
        path_flags: types::PathFlags,
        path: String,
    ) -> FsResult<types::DescriptorStat> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let res = self.vfs.lock().stat_at(Some(desc.fd), &path, follow);
        match res {
            Ok(meta) => {
                self.trace_ok("stat_at", &path, json!({ "size": meta.size_bytes }));
                Ok(map_metadata(&meta))
            }
            Err(err) => Err(self.trace_err("stat_at", &path, &err)),
        }
    }

    fn set_times_at(
        &mut self,
        _fd: Resource<VfsDescriptor>,
        _path_flags: types::PathFlags,
        _path: String,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> FsResult<()> {
        Ok(())
    }

    fn link_at(
        &mut self,
        _fd: Resource<VfsDescriptor>,
        _old_path_flags: types::PathFlags,
        old_path: String,
        _new_descriptor: Resource<VfsDescriptor>,
        _new_path: String,
    ) -> FsResult<()> {
        Err(self.trace_err(
            "link_at",
            &old_path,
            &VfsError::PermissionDenied("hard links are disabled in sandbox VFS".into()),
        ))
    }

    fn open_at(
        &mut self,
        fd: Resource<VfsDescriptor>,
        path_flags: types::PathFlags,
        path: String,
        oflags: types::OpenFlags,
        flags: types::DescriptorFlags,
    ) -> FsResult<Resource<VfsDescriptor>> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        let open_flags = VfsOpenFlags {
            read: flags.contains(types::DescriptorFlags::READ),
            write: flags.contains(types::DescriptorFlags::WRITE),
            create: oflags.contains(types::OpenFlags::CREATE),
            exclusive: oflags.contains(types::OpenFlags::EXCLUSIVE),
            truncate: oflags.contains(types::OpenFlags::TRUNCATE),
            append: false,
        };

        let opened = {
            let mut vfs = self.vfs.lock();
            match vfs.open_at(Some(desc.fd), &path, open_flags, follow) {
                Ok(new_fd) => {
                    let meta = vfs.stat_fd(new_fd).ok();
                    let kind = meta.map_or(FileKind::RegularFile, |m| m.kind);
                    Ok((new_fd, kind))
                }
                Err(err) => Err(err),
            }
        };

        match opened {
            Ok((new_fd, kind)) => {
                self.trace_ok(
                    "open_at",
                    &path,
                    json!({ "create": open_flags.create, "write": open_flags.write }),
                );
                let child = VfsDescriptor {
                    fd: new_fd,
                    kind,
                    writable: open_flags.write || open_flags.create,
                    path,
                };
                let res = self.table.push(child).map_err(VfsTrappableError::trap)?;
                Ok(res)
            }
            Err(err) => Err(self.trace_err("open_at", &path, &err)),
        }
    }

    fn readlink_at(&mut self, fd: Resource<VfsDescriptor>, path: String) -> FsResult<String> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().readlink_at(Some(desc.fd), &path);
        match res {
            Ok(target) => {
                self.trace_ok("readlink_at", &path, json!({ "target": target }));
                Ok(target)
            }
            Err(err) => Err(self.trace_err("readlink_at", &path, &err)),
        }
    }

    fn remove_directory_at(&mut self, fd: Resource<VfsDescriptor>, path: String) -> FsResult<()> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().rmdir_at(Some(desc.fd), &path);
        match res {
            Ok(()) => {
                self.trace_ok("remove_directory_at", &path, json!({}));
                Ok(())
            }
            Err(err) => Err(self.trace_err("remove_directory_at", &path, &err)),
        }
    }

    fn rename_at(
        &mut self,
        fd: Resource<VfsDescriptor>,
        old_path: String,
        new_fd: Resource<VfsDescriptor>,
        new_path: String,
    ) -> FsResult<()> {
        let old_desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let new_desc = self
            .table
            .get(&new_fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res =
            self.vfs
                .lock()
                .rename_at(Some(old_desc.fd), &old_path, Some(new_desc.fd), &new_path);
        match res {
            Ok(()) => {
                self.trace_ok("rename_at", &old_path, json!({ "new_path": new_path }));
                Ok(())
            }
            Err(err) => Err(self.trace_err("rename_at", &old_path, &err)),
        }
    }

    fn symlink_at(
        &mut self,
        fd: Resource<VfsDescriptor>,
        old_path: String,
        new_path: String,
    ) -> FsResult<()> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self
            .vfs
            .lock()
            .symlink_at(Some(desc.fd), &old_path, &new_path);
        match res {
            Ok(()) => {
                self.trace_ok("symlink_at", &new_path, json!({ "target": old_path }));
                Ok(())
            }
            Err(err) => Err(self.trace_err("symlink_at", &new_path, &err)),
        }
    }

    fn unlink_file_at(&mut self, fd: Resource<VfsDescriptor>, path: String) -> FsResult<()> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let res = self.vfs.lock().unlink_at(Some(desc.fd), &path);
        match res {
            Ok(()) => {
                self.trace_ok("unlink_file_at", &path, json!({}));
                Ok(())
            }
            Err(err) => Err(self.trace_err("unlink_file_at", &path, &err)),
        }
    }

    fn is_same_object(
        &mut self,
        a: Resource<VfsDescriptor>,
        b: Resource<VfsDescriptor>,
    ) -> wasmtime::Result<bool> {
        let da = self.table.get(&a)?;
        let db = self.table.get(&b)?;
        Ok(da.fd == db.fd)
    }

    fn metadata_hash(&mut self, fd: Resource<VfsDescriptor>) -> FsResult<types::MetadataHashValue> {
        let desc = self.table.get(&fd).map_err(VfsTrappableError::trap)?;
        Ok(types::MetadataHashValue {
            lower: u64::from(desc.fd.0),
            upper: 0,
        })
    }

    fn metadata_hash_at(
        &mut self,
        fd: Resource<VfsDescriptor>,
        path_flags: types::PathFlags,
        path: String,
    ) -> FsResult<types::MetadataHashValue> {
        let desc = self
            .table
            .get(&fd)
            .map_err(VfsTrappableError::trap)?
            .clone();
        let follow = path_flags.contains(types::PathFlags::SYMLINK_FOLLOW);
        match self.vfs.lock().stat_at(Some(desc.fd), &path, follow) {
            Ok(meta) => Ok(types::MetadataHashValue {
                lower: meta.size_bytes,
                upper: meta.modified_ns,
            }),
            Err(err) => Err(self.trace_err("metadata_hash_at", &path, &err)),
        }
    }

    fn drop(&mut self, rep: Resource<VfsDescriptor>) -> wasmtime::Result<()> {
        if let Ok(desc) = self.table.delete(rep) {
            let _ = self.vfs.lock().close_fd(desc.fd);
        }
        Ok(())
    }
}

impl types::HostDirectoryEntryStream for SandboxVfsView<'_> {
    fn read_directory_entry(
        &mut self,
        stream: Resource<VfsDirStream>,
    ) -> FsResult<Option<types::DirectoryEntry>> {
        let dir = self
            .table
            .get_mut(&stream)
            .map_err(VfsTrappableError::trap)?;
        if dir.cursor >= dir.entries.len() {
            return Ok(None);
        }
        let item = dir.entries[dir.cursor].clone();
        dir.cursor += 1;
        Ok(Some(item))
    }

    fn drop(&mut self, rep: Resource<VfsDirStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep);
        Ok(())
    }
}

struct VfsInputStream {
    vfs: Arc<Mutex<VfsInstance>>,
    fd: VfsFd,
    offset: u64,
    closed: bool,
}

#[async_trait::async_trait]
impl Pollable for VfsInputStream {
    async fn ready(&mut self) {}
}

impl InputStream for VfsInputStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if size == 0 {
            return Ok(Bytes::new());
        }
        let chunk = self
            .vfs
            .lock()
            .pread_fd(self.fd, self.offset, size.min(64 * 1024))
            .map_err(|err| StreamError::LastOperationFailed(wasmtime::format_err!("{err}")))?;
        if chunk.is_empty() {
            self.closed = true;
            return Err(StreamError::Closed);
        }
        self.offset = self.offset.saturating_add(chunk.len() as u64);
        Ok(Bytes::from(chunk))
    }
}

struct VfsOutputStream {
    vfs: Arc<Mutex<VfsInstance>>,
    fd: VfsFd,
    offset: u64,
    append: bool,
    tracer: Arc<HostcallTracer>,
    path: String,
}

#[async_trait::async_trait]
impl Pollable for VfsOutputStream {
    async fn ready(&mut self) {}
}

impl OutputStream for VfsOutputStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let mut vfs = self.vfs.lock();
        let write_offset = if self.append {
            vfs.stat_fd(self.fd)
                .map(|m| m.size_bytes)
                .map_err(|err| StreamError::LastOperationFailed(wasmtime::format_err!("{err}")))?
        } else {
            self.offset
        };
        match vfs.pwrite_fd(self.fd, write_offset, &bytes) {
            Ok(n) => {
                self.offset = write_offset.saturating_add(n as u64);
                self.tracer.record(
                    TraceCategory::Filesystem,
                    if self.append {
                        "append_stream"
                    } else {
                        "write_stream"
                    },
                    &self.path,
                    Decision::Allowed,
                    Some("vfs.mode=copy_on_write".into()),
                    json!({ "bytes": n }),
                );
                Ok(())
            }
            Err(err) => {
                let (rule, _) = map_vfs_error(&err);
                self.tracer.record(
                    TraceCategory::Filesystem,
                    if self.append {
                        "append_stream"
                    } else {
                        "write_stream"
                    },
                    &self.path,
                    Decision::Denied,
                    Some(rule.to_string()),
                    json!({ "error": err.to_string() }),
                );
                Err(StreamError::LastOperationFailed(wasmtime::format_err!(
                    "{err}"
                )))
            }
        }
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

fn map_file_kind(kind: FileKind) -> types::DescriptorType {
    match kind {
        FileKind::Directory => types::DescriptorType::Directory,
        FileKind::RegularFile => types::DescriptorType::RegularFile,
        FileKind::Symlink => types::DescriptorType::SymbolicLink,
    }
}

fn map_metadata(meta: &Metadata) -> types::DescriptorStat {
    let ts = wall_clock::Datetime {
        seconds: meta.modified_ns / 1_000_000_000,
        nanoseconds: (meta.modified_ns % 1_000_000_000) as u32,
    };
    types::DescriptorStat {
        type_: map_file_kind(meta.kind),
        link_count: 1,
        size: meta.size_bytes,
        data_access_timestamp: Some(ts),
        data_modification_timestamp: Some(ts),
        status_change_timestamp: Some(ts),
    }
}

fn map_vfs_error(err: &VfsError) -> (&'static str, types::ErrorCode) {
    match err {
        VfsError::Disabled => ("vfs.mode=disabled", types::ErrorCode::NotPermitted),
        VfsError::ReadOnly => ("vfs.mode=read_only", types::ErrorCode::ReadOnly),
        VfsError::PathEscape(_) => ("vfs.root_confinement", types::ErrorCode::NotPermitted),
        VfsError::SymlinkLoop(_) => ("vfs.max_symlink_hops", types::ErrorCode::Loop),
        VfsError::QuotaExceeded { .. } => ("vfs.quota_bytes", types::ErrorCode::InsufficientSpace),
        VfsError::InodeLimitExceeded { .. } => {
            ("vfs.max_inodes", types::ErrorCode::InsufficientSpace)
        }
        VfsError::TooManyOpenFiles { .. } => {
            ("vfs.max_open_fds", types::ErrorCode::InsufficientMemory)
        }
        VfsError::PermissionDenied(_) => ("vfs.policy_denied", types::ErrorCode::Access),
        VfsError::NotFound(_) => ("vfs.lookup", types::ErrorCode::NoEntry),
        VfsError::AlreadyExists(_) => ("vfs.create", types::ErrorCode::Exist),
        VfsError::NotADirectory(_) => ("vfs.type", types::ErrorCode::NotDirectory),
        VfsError::IsADirectory(_) => ("vfs.type", types::ErrorCode::IsDirectory),
        VfsError::DirectoryNotEmpty(_) => ("vfs.rmdir", types::ErrorCode::NotEmpty),
        VfsError::NameTooLong { .. } => ("vfs.max_path_len", types::ErrorCode::NameTooLong),
        VfsError::InvalidPath(_) | VfsError::InvalidRename(_) => {
            ("vfs.path_syntax", types::ErrorCode::Invalid)
        }
        VfsError::BadDescriptor(_) => ("vfs.fd", types::ErrorCode::BadDescriptor),
    }
}
