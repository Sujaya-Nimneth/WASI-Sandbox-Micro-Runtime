use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmparser::{Parser, Payload, Validator, WasmFeatures};

use crate::error::SandboxError;
use crate::report::{GuestWorld, WasiStandard};

/// Hard maximum WebAssembly component binary size accepted for uploads (5 MiB).
pub const MAX_UPLOAD_WASM_BYTES: usize = 5 * 1024 * 1024;
const MAX_COMPONENT_SECTIONS: usize = 4_096;
const MAX_COMPONENT_FUNCTIONS: usize = 50_000;

/// Metadata extracted during pre-flight structural validation of a WebAssembly component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentInspect {
    /// Lowercase hex SHA-256 digest of the raw `.wasm` bytes.
    pub sha256: String,
    /// Binary byte length.
    pub size_bytes: usize,
    /// Detected WASI version (`preview2` or `preview3`).
    pub wasi_standard: WasiStandard,
    /// Detected guest export world.
    pub world: GuestWorld,
    /// Component-level import interface names.
    pub imports: Vec<String>,
    /// Component-level export interface names.
    pub exports: Vec<String>,
    /// Total defined core functions across embedded modules.
    pub function_count: usize,
}

/// Validates raw WebAssembly component bytes prior to Cranelift compilation.
pub fn validate_wasm_bytes(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(ComponentInspect, [u8; 32]), SandboxError> {
    if bytes.is_empty() {
        return Err(SandboxError::InvalidWasm(
            "empty WebAssembly payload".into(),
        ));
    }
    if bytes.len() > max_bytes {
        return Err(SandboxError::InvalidWasm(format!(
            "component size {} bytes exceeds maximum {} bytes",
            bytes.len(),
            max_bytes
        )));
    }
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(SandboxError::InvalidWasm(
            "missing WebAssembly magic header `\\0asm`".into(),
        ));
    }

    let features = WasmFeatures::all();
    let mut validator = Validator::new_with_features(features);
    let parser = Parser::new(0);

    let mut is_component = false;
    let mut section_count = 0usize;
    let mut function_count = 0usize;
    let mut imports = Vec::new();
    let mut exports = Vec::new();

    for payload in parser.parse_all(bytes) {
        let payload = payload.map_err(|err| SandboxError::InvalidWasm(err.to_string()))?;
        section_count += 1;
        if section_count > MAX_COMPONENT_SECTIONS {
            return Err(SandboxError::InvalidWasm(
                "component exceeds maximum section limit".into(),
            ));
        }

        validator
            .payload(&payload)
            .map_err(|err| SandboxError::InvalidWasm(err.to_string()))?;

        match payload {
            Payload::Version { encoding, .. } => {
                if encoding == wasmparser::Encoding::Component {
                    is_component = true;
                }
            }
            Payload::FunctionSection(reader) => {
                function_count = function_count.saturating_add(reader.count() as usize);
                if function_count > MAX_COMPONENT_FUNCTIONS {
                    return Err(SandboxError::InvalidWasm(
                        "component exceeds maximum function count".into(),
                    ));
                }
            }
            Payload::ComponentImportSection(reader) => {
                for import in reader {
                    let import =
                        import.map_err(|err| SandboxError::InvalidWasm(err.to_string()))?;
                    imports.push(import.name.name.to_string());
                }
            }
            Payload::ComponentExportSection(reader) => {
                for export in reader {
                    let export =
                        export.map_err(|err| SandboxError::InvalidWasm(err.to_string()))?;
                    exports.push(export.name.name.to_string());
                }
            }
            _ => {}
        }
    }

    if !is_component {
        return Err(SandboxError::InvalidWasm(
            "core WebAssembly module detected; expected a WASI 0.2/0.3 Component Model binary"
                .into(),
        ));
    }

    let wasi_standard = detect_wasi_standard(&imports, &exports);
    let world = detect_guest_world(&exports);

    let digest_arr: [u8; 32] = Sha256::digest(bytes).into();
    let mut sha256 = String::with_capacity(64);
    for byte in digest_arr {
        use std::fmt::Write as _;
        let _ = write!(sha256, "{byte:02x}");
    }

    Ok((
        ComponentInspect {
            sha256,
            size_bytes: bytes.len(),
            wasi_standard,
            world,
            imports,
            exports,
            function_count,
        },
        digest_arr,
    ))
}

fn detect_wasi_standard(imports: &[String], exports: &[String]) -> WasiStandard {
    let is_p3 = imports
        .iter()
        .chain(exports.iter())
        .any(|name| name.contains("@0.3."));
    if is_p3 {
        WasiStandard::Preview3
    } else {
        WasiStandard::Preview2
    }
}

fn detect_guest_world(exports: &[String]) -> GuestWorld {
    if exports.iter().any(|e| e.starts_with("wasi:cli/run")) {
        GuestWorld::CliCommand
    } else if exports
        .iter()
        .any(|e| e.starts_with("wasi:http/handler") || e.starts_with("wasi:http/incoming-handler"))
    {
        GuestWorld::HttpService
    } else {
        GuestWorld::Unknown
    }
}
