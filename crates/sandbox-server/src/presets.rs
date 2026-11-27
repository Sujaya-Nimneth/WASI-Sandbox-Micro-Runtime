use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use sandbox_core::{MAX_UPLOAD_WASM_BYTES, validate_wasm_bytes};
use sandbox_policy::PolicySpec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
struct ManifestFile {
    presets: Vec<ManifestPresetEntry>,
}

#[derive(Debug, Deserialize)]
struct ManifestPresetEntry {
    id: String,
    name: String,
    category: String,
    wasi_version: String,
    file: String,
    sha256: String,
    size_bytes: usize,
    description: String,
    default_policy: PolicySpec,
}

/// Public preset metadata returned by `GET /api/v1/presets`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetMetadata {
    /// Unique preset identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// `workload` or `redteam`.
    pub category: String,
    /// `0.2` or `0.3`.
    pub wasi_version: String,
    /// SHA-256 hex digest of the compiled `.wasm` component.
    pub sha256: String,
    /// Binary byte length.
    pub size_bytes: usize,
    /// Human-readable description.
    pub description: String,
    /// Recommended default capability policy.
    pub default_policy: PolicySpec,
}

/// Loaded preset containing verified component bytes ready for execution.
#[derive(Debug, Clone)]
pub struct LoadedPreset {
    /// Public preset metadata.
    pub meta: PresetMetadata,
    /// Pre-validated WebAssembly component binary bytes.
    pub wasm_bytes: Arc<Vec<u8>>,
}

/// Registry of built-in pre-compiled presets loaded from `guests/manifest.json`.
#[derive(Debug, Default)]
pub struct PresetRegistry {
    order: Vec<String>,
    by_id: HashMap<String, LoadedPreset>,
}

impl PresetRegistry {
    /// Loads and verifies all presets from `guests_dir/manifest.json`.
    pub fn load_from_dir(guests_dir: &Path) -> Result<Self> {
        let manifest_path = guests_dir.join("manifest.json");
        let raw = std::fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed to read {}", manifest_path.display()))?;
        let manifest: ManifestFile = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

        let mut order = Vec::with_capacity(manifest.presets.len());
        let mut by_id = HashMap::with_capacity(manifest.presets.len());

        for entry in manifest.presets {
            entry
                .default_policy
                .validate()
                .with_context(|| format!("invalid default_policy for preset `{}`", entry.id))?;

            let wasm_path = guests_dir.join(&entry.file);
            let bytes = std::fs::read(&wasm_path)
                .with_context(|| format!("failed to read {}", wasm_path.display()))?;

            if bytes.len() != entry.size_bytes {
                bail!(
                    "size mismatch for `{}`: manifest={} actual={}",
                    entry.id,
                    entry.size_bytes,
                    bytes.len()
                );
            }

            let actual_sha = sha256_hex(&bytes);
            if actual_sha != entry.sha256 {
                bail!(
                    "sha256 mismatch for `{}`: manifest={} actual={actual_sha}",
                    entry.id,
                    entry.sha256
                );
            }

            validate_wasm_bytes(&bytes, MAX_UPLOAD_WASM_BYTES)
                .with_context(|| format!("preset `{}` failed Wasm validation", entry.id))?;

            let meta = PresetMetadata {
                id: entry.id.clone(),
                name: entry.name,
                category: entry.category,
                wasi_version: entry.wasi_version,
                sha256: entry.sha256,
                size_bytes: entry.size_bytes,
                description: entry.description,
                default_policy: entry.default_policy,
            };

            order.push(entry.id.clone());
            by_id.insert(
                entry.id,
                LoadedPreset {
                    meta,
                    wasm_bytes: Arc::new(bytes),
                },
            );
        }

        Ok(Self { order, by_id })
    }

    /// Returns all presets in manifest order.
    #[must_use]
    pub fn list(&self) -> Vec<PresetMetadata> {
        self.order
            .iter()
            .filter_map(|id| self.by_id.get(id).map(|p| p.meta.clone()))
            .collect()
    }

    /// Looks up a loaded preset by identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&LoadedPreset> {
        self.by_id.get(id)
    }

    /// Returns total loaded presets count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` when zero presets are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}
