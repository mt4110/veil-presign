#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod audit_tree;
pub mod canonical;
pub mod exec_gate;
pub mod sign;
pub mod types;
pub mod verify;

#[cfg(kani)]
mod kani_proofs;

pub use audit_tree::{
    verify_tree_manifest, TreeAuditEntryReport, TreeAuditReport, TreeManifest, TreeManifestEntry,
};
pub use canonical::{
    canonical_signing_bytes, ct_eq_32, decode_hex_fixed, encode_hex, normalize_layers,
    sha256_bytes, sha256_file, validate_key_id, validate_layers, DOMAIN_PREFIX,
};
pub use exec_gate::{
    exec_verified_command, hash_file_pinned, ExecGateOutcome, ExecGateRequest, PinnedFileInfo,
};
pub use sign::{
    generate_keypair, load_public_key_file, load_secret_key_file, save_public_key_file,
    save_secret_key_file, sign_payload, KeypairMaterial, PublicKeyFile, SecretKeyFile, SignRequest,
};
pub use types::{
    DefenseLayer, HostBinding, HostContext, PreSignEnvelope, PreSignPayload, PresignError,
    SubjectKind, TrustedKey, VerifyOptions, VerifyReport, SCHEMA_VERSION_V1,
};
pub use verify::{verify_envelope, verify_host_binding, verify_temporal_and_epoch};
