use crate::exec_gate::hash_file_pinned;
use crate::types::{
    DefenseLayer, HostContext, PreSignEnvelope, PresignError, SubjectKind, TrustedKey,
    VerifyOptions, SCHEMA_VERSION_V1,
};
use crate::verify::verify_envelope;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeManifest {
    pub schema_version: u32,
    pub entries: Vec<TreeManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeManifestEntry {
    pub name: String,
    pub subject_path: PathBuf,
    pub envelope_path: PathBuf,
    pub expected_kind: Option<SubjectKind>,
    pub required_layer: Option<DefenseLayer>,
    #[serde(default)]
    pub min_monotonic_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeAuditEntryReport {
    pub name: String,
    pub passed: bool,
    pub error: Option<String>,
    pub subject_sha256: Option<String>,
    pub monotonic_epoch: Option<u64>,
    pub signer_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeAuditReport {
    pub all_passed: bool,
    pub verified_count: usize,
    pub failed_count: usize,
    pub entries: Vec<TreeAuditEntryReport>,
}

fn resolve_entry_path(base_dir: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    }
}

pub fn verify_tree_manifest(
    manifest_path: &Path,
    trusted_keys: &[TrustedKey],
    now_unix: u64,
    global_min_epoch: u64,
) -> Result<TreeAuditReport, PresignError> {
    let raw = fs::read_to_string(manifest_path)?;
    let manifest: TreeManifest = serde_json::from_str(&raw)?;
    if manifest.schema_version != SCHEMA_VERSION_V1 {
        return Err(PresignError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION_V1,
            actual: manifest.schema_version,
        });
    }
    if manifest.entries.is_empty() {
        return Err(PresignError::InvalidField(
            "tree manifest entries must not be empty".to_string(),
        ));
    }

    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut reports = Vec::with_capacity(manifest.entries.len());
    let mut verified_count = 0usize;
    let mut failed_count = 0usize;

    for entry in &manifest.entries {
        let subject_abs = resolve_entry_path(base_dir, &entry.subject_path);
        let envelope_abs = resolve_entry_path(base_dir, &entry.envelope_path);

        let result = (|| -> Result<_, PresignError> {
            let pinned = hash_file_pinned(&subject_abs)?;
            let env_raw = fs::read_to_string(&envelope_abs)?;
            let envelope: PreSignEnvelope = serde_json::from_str(&env_raw)?;
            let mut host_ctx = HostContext::current_platform();
            host_ctx.linux_dev = pinned.linux_dev;
            host_ctx.linux_ino = pinned.linux_ino;
            let opts = VerifyOptions {
                now_unix,
                min_monotonic_epoch: entry
                    .min_monotonic_epoch
                    .unwrap_or(global_min_epoch)
                    .max(global_min_epoch),
                expected_subject_kind: entry.expected_kind,
                required_layer: entry.required_layer,
                host_context: Some(host_ctx),
                expected_cosign_bundle_sha256: None,
                trusted_keys: trusted_keys.to_vec(),
            };
            verify_envelope(&envelope, &pinned.sha256, &opts)
        })();

        match result {
            Ok(report) => {
                verified_count += 1;
                reports.push(TreeAuditEntryReport {
                    name: entry.name.clone(),
                    passed: true,
                    error: None,
                    subject_sha256: Some(report.subject_sha256),
                    monotonic_epoch: Some(report.monotonic_epoch),
                    signer_key_id: Some(report.signer_key_id),
                });
            }
            Err(err) => {
                failed_count += 1;
                reports.push(TreeAuditEntryReport {
                    name: entry.name.clone(),
                    passed: false,
                    error: Some(err.to_string()),
                    subject_sha256: None,
                    monotonic_epoch: None,
                    signer_key_id: None,
                });
            }
        }
    }

    Ok(TreeAuditReport {
        all_passed: failed_count == 0,
        verified_count,
        failed_count,
        entries: reports,
    })
}
