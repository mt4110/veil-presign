#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod audit_tree;
pub mod canonical;
pub mod exec_gate;
pub mod external_signer;
pub mod linux_hw_rot;
pub mod rotation;
pub mod se_attestation;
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
pub use external_signer::{
    decode_base64_strict, encode_base64_standard, handle_stdio_signer_request, read_bounded,
    sign_payload_external, sign_payload_external_with_verifier, validate_external_signer_response,
    validate_external_signer_response_with_verifier, validate_signer_timeout_ms, AttestationTier,
    ExternalSignOptions, ExternalSignOutcome, ExternalSignerAttestationReport,
    ExternalSignerRequest, ExternalSignerResponse, ExternalSignerTransport,
    HardwareAttestationVerifier, DEFAULT_SIGNER_TIMEOUT_MS, MAX_SIGNER_RESPONSE_BYTES,
    MAX_SIGNER_TIMEOUT_MS, MIN_HW_ATTESTATION_BLOB_BYTES, MIN_SIGNER_TIMEOUT_MS,
    SIGNER_ATTESTATION_REPORT_SCHEMA_V1, SIGNER_DOMAIN_V1, SIGNER_REQ_SCHEMA_V1,
    SIGNER_RES_SCHEMA_V1,
};
pub use linux_hw_rot::{
    linux_hw_attestation_binding_message, load_linux_hw_public_key_file, probe_linux_hw_rot,
    probe_linux_hw_rot_in_dir, save_linux_hw_public_key_file, LinuxHwAttestationBlobV1,
    LinuxHwAttestationVerifier, LinuxHwPublicKeyFile, LinuxHwRotProbeReport, PinnedLinuxHwKey,
    SwLinuxHwSignerEmulator, LINUX_HW_ATTESTATION_SCHEMA_V1, LINUX_HW_BINDING_DOMAIN_V1,
    LINUX_HW_PUBLIC_KEY_SCHEMA_V1, PROBE_MODE_READ_ONLY,
};
pub use se_attestation::{
    load_se_public_key_file, se_attestation_binding_message, AppleSecureEnclaveVerifier,
    PinnedSeKey, SeAttestationBlobV1, SePublicKeyFile, APPLE_SE_TOKEN_ID, SE_ATTESTATION_SCHEMA_V1,
    SE_BINDING_DOMAIN_V1, SE_PUBLIC_KEY_SCHEMA_V1,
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
