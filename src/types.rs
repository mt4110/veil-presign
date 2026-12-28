use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

pub const SCHEMA_VERSION_V1: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    Binary,
    Policy,
    McpManifest,
    Script,
    Migration,
    DecoyPack,
    IncidentSpec,
}

impl SubjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Policy => "policy",
            Self::McpManifest => "mcp_manifest",
            Self::Script => "script",
            Self::Migration => "migration",
            Self::DecoyPack => "decoy_pack",
            Self::IncidentSpec => "incident_spec",
        }
    }
}

impl fmt::Display for SubjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SubjectKind {
    type Err = PresignError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "binary" => Ok(Self::Binary),
            "policy" => Ok(Self::Policy),
            "mcp_manifest" => Ok(Self::McpManifest),
            "script" => Ok(Self::Script),
            "migration" => Ok(Self::Migration),
            "decoy_pack" => Ok(Self::DecoyPack),
            "incident_spec" => Ok(Self::IncidentSpec),
            other => Err(PresignError::InvalidField(format!(
                "unknown subject_kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DefenseLayer {
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
    L5 = 5,
    L6 = 6,
    L7 = 7,
}

impl DefenseLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L5 => "L5",
            Self::L6 => "L6",
            Self::L7 => "L7",
        }
    }
}

impl fmt::Display for DefenseLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DefenseLayer {
    type Err = PresignError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "L1" | "l1" => Ok(Self::L1),
            "L2" | "l2" => Ok(Self::L2),
            "L3" | "l3" => Ok(Self::L3),
            "L4" | "l4" => Ok(Self::L4),
            "L5" | "l5" => Ok(Self::L5),
            "L6" | "l6" => Ok(Self::L6),
            "L7" | "l7" => Ok(Self::L7),
            other => Err(PresignError::InvalidField(format!(
                "unknown defense layer: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_ino: Option<u64>,
}

impl HostBinding {
    pub fn is_empty(&self) -> bool {
        self.os.is_none()
            && self.arch.is_none()
            && self.workload_id.is_none()
            && self.linux_dev.is_none()
            && self.linux_ino.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostContext {
    pub os: Option<String>,
    pub arch: Option<String>,
    pub workload_id: Option<String>,
    pub linux_dev: Option<u64>,
    pub linux_ino: Option<u64>,
}

impl HostContext {
    pub fn current_platform() -> Self {
        Self {
            os: Some(std::env::consts::OS.to_string()),
            arch: Some(std::env::consts::ARCH.to_string()),
            workload_id: None,
            linux_dev: None,
            linux_ino: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreSignPayload {
    pub schema_version: u32,
    pub subject_kind: SubjectKind,
    pub subject_sha256: String,
    pub target_layers: Vec<DefenseLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_binding: Option<HostBinding>,
    pub monotonic_epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosign_bundle_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreSignEnvelope {
    pub schema_version: u32,
    pub subject_kind: SubjectKind,
    pub subject_sha256: String,
    pub target_layers: Vec<DefenseLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_binding: Option<HostBinding>,
    pub monotonic_epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosign_bundle_sha256: Option<String>,
    pub signature_hex: String,
}

impl PreSignEnvelope {
    pub fn payload(&self) -> PreSignPayload {
        PreSignPayload {
            schema_version: self.schema_version,
            subject_kind: self.subject_kind,
            subject_sha256: self.subject_sha256.clone(),
            target_layers: self.target_layers.clone(),
            host_binding: self.host_binding.clone(),
            monotonic_epoch: self.monotonic_epoch,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_key_id: self.signer_key_id.clone(),
            cosign_bundle_sha256: self.cosign_bundle_sha256.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub now_unix: u64,
    pub min_monotonic_epoch: u64,
    pub expected_subject_kind: Option<SubjectKind>,
    pub required_layer: Option<DefenseLayer>,
    pub host_context: Option<HostContext>,
    pub expected_cosign_bundle_sha256: Option<String>,
    pub trusted_keys: Vec<TrustedKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub verified: bool,
    pub schema_version: u32,
    pub subject_kind: SubjectKind,
    pub subject_sha256: String,
    pub target_layers: Vec<DefenseLayer>,
    pub monotonic_epoch: u64,
    pub signer_key_id: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Error)]
pub enum PresignError {
    #[error("unsupported schema_version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    #[error("invalid field: {0}")]
    InvalidField(String),
    #[error("invalid hex encoding for {field}: {reason}")]
    InvalidHex {
        field: &'static str,
        reason: &'static str,
    },
    #[error("invalid temporal window: issued_at={issued_at_unix}, expires_at={expires_at_unix}")]
    InvalidTemporalWindow {
        issued_at_unix: u64,
        expires_at_unix: u64,
    },
    #[error("envelope not yet valid: now={now_unix} < issued_at={issued_at_unix}")]
    NotYetValid { now_unix: u64, issued_at_unix: u64 },
    #[error("envelope expired: now={now_unix} >= expires_at={expires_at_unix}")]
    Expired { now_unix: u64, expires_at_unix: u64 },
    #[error("monotonic_epoch rollback rejected: actual={actual} < required_min={required_min}")]
    MonotonicEpochRollback { actual: u64, required_min: u64 },
    #[error("subject_kind mismatch: expected {expected}, got {actual}")]
    SubjectKindMismatch {
        expected: SubjectKind,
        actual: SubjectKind,
    },
    #[error("required defense layer {0} is not covered by envelope")]
    MissingRequiredLayer(DefenseLayer),
    #[error("subject SHA-256 mismatch")]
    SubjectDigestMismatch,
    #[error("cosign bundle SHA-256 mismatch")]
    CosignBundleDigestMismatch,
    #[error("host binding mismatch on field {field}")]
    HostBindingMismatch { field: &'static str },
    #[error("untrusted signer_key_id: {0}")]
    UntrustedSigner(String),
    #[error("invalid cryptographic key: {0}")]
    InvalidKey(String),
    #[error("Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("unsafe executable or target path: {0}")]
    UnsafeTarget(String),
    #[error("external signer error: {0}")]
    ExternalSigner(String),
    #[error("external signer timed out after {timeout_ms} ms")]
    ExternalSignerTimeout { timeout_ms: u64 },
    #[error("attestation policy violation: {0}")]
    AttestationPolicyViolation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
