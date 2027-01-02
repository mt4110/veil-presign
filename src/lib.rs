#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod audit_tree;
pub mod canonical;
pub mod exec_gate;
pub mod external_signer;
pub mod fido2_piv;
pub mod heterogeneous_rot;
pub mod linux_hw_rot;
pub mod rotation;
pub mod se_attestation;
pub mod sign;
pub mod tpm2_protocol;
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
pub use fido2_piv::{
    build_fido2_authenticator_data, load_fido2_assertion_file, load_fido2_public_key_file,
    piv_assertion_signing_bytes, save_fido2_assertion_file, save_fido2_public_key_file,
    validate_rp_id, verify_fido2_assertion, verify_piv_assertion, Fido2AssertionV1,
    Fido2PublicKeyFileV1, Fido2VerificationReport, PinnedFido2Key, PinnedPivKey, PivAssertionV1,
    PivSlot, PivVerificationReport, SoftwareFido2Authenticator, SoftwarePivReferenceCard,
    FIDO2_ASSERTION_SCHEMA_V1, FIDO2_FLAG_AT, FIDO2_FLAG_ED, FIDO2_FLAG_UP, FIDO2_FLAG_UV,
    FIDO2_MIN_AUTH_DATA_BYTES, FIDO2_PUBLIC_KEY_SCHEMA_V1, PIV_ASSERTION_SCHEMA_V1,
    PIV_BINDING_DOMAIN_V1,
};
pub use heterogeneous_rot::{
    fido2_envelope_client_data_hash, piv_envelope_binding_digest,
    sign_envelope_with_fido2_assertion, sign_envelope_with_piv_assertion,
    sign_envelope_with_tpm2_quote, tpm2_quote_envelope_extra_data, HeterogeneousDevicePin,
    HeterogeneousRoTEvidence, HeterogeneousTrustVerifier, HeterogeneousVerifyReport,
    KeyTrustBundleV2, FIDO2_ENVELOPE_BINDING_DOMAIN_V1, PIV_ENVELOPE_BINDING_DOMAIN_V1,
    TPM2_QUOTE_ENVELOPE_BINDING_DOMAIN_V1,
};
pub use linux_hw_rot::{
    linux_hw_attestation_binding_message, load_linux_hw_public_key_file, probe_linux_hw_rot,
    probe_linux_hw_rot_in_dir, probe_linux_hw_rot_with_tpm2_cap, save_linux_hw_public_key_file,
    LinuxHwAttestationBlobV1, LinuxHwAttestationVerifier, LinuxHwPublicKeyFile,
    LinuxHwRotProbeReport, PinnedLinuxHwKey, SwLinuxHwSignerEmulator,
    LINUX_HW_ATTESTATION_SCHEMA_V1, LINUX_HW_BINDING_DOMAIN_V1, LINUX_HW_PUBLIC_KEY_SCHEMA_V1,
    PROBE_MODE_READ_ONLY,
};
pub use rotation::{
    check_fleet_node_convergence_gate, check_multinode_convergence_step,
    evaluate_fleet_bundle_convergence, reject_symlink_ancestors_and_parent_traversal,
    FleetConvergenceReport, FleetNodeBundleInput, FleetNodeConvergenceReport,
    FLEET_CONVERGENCE_SCHEMA_V1, MAX_FLEET_CONVERGENCE_NODES,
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
pub use tpm2_protocol::{
    build_tpm2_create_primary_p256_ak_command, build_tpm2_flush_context_command,
    build_tpm2_get_capability_command, build_tpm2_pcr_read_command, build_tpm2_quote_command,
    build_tpm2_quote_command_for_handle, build_tpm2_read_public_command,
    canonical_tpm2_pcr_planned_update_bytes, check_pcr_baseline_or_signed_transition,
    compute_pcr_composite_sha256, evaluate_tpm2_pcr_check, execute_transient_attestation_quote,
    is_nv_safe_tpm2_command, load_tpm2_pcr_baseline_file, load_tpm2_pcr_planned_update_file,
    load_tpm2_public_key_file, load_tpm2_quote_attestation_file,
    parse_tpm2_create_primary_response, parse_tpm2_flush_context_response,
    parse_tpm2_get_capability_response, parse_tpm2_pcr_read_response, parse_tpm2_quote_response,
    parse_tpm2_read_public_response, probe_capabilities_on_transport, save_tpm2_pcr_baseline_file,
    save_tpm2_pcr_planned_update_file, save_tpm2_public_key_file, save_tpm2_quote_attestation_file,
    sign_tpm2_pcr_planned_update, tpm2_create_primary_p256_ak, tpm2_flush_context,
    tpm2_get_capability, tpm2_pcr_read, tpm2_quote, tpm2_quote_for_handle, tpm2_read_public,
    validate_pcr_selection_mask, validate_persistent_handle, validate_sign_handle,
    validate_tpm2_pcr_baseline, validate_tpm2_socket_timeout_ms, validate_transient_handle,
    verify_tpm2_pcr_planned_update, verify_tpm2_quote_attestation,
    verify_tpm2_quote_attestation_struct, verify_transient_quote_result_for_baseline, EvidenceTier,
    NvSafeDeviceTpm2Transport, PcrBaselineVerdict, PcrPlannedTransitionCheck, PcrSelectionSha256,
    PinnedTpm2Ak, PinnedTpm2AkKey, ReadOnlyDeviceTpm2Probe, SocketTpm2Transport,
    SoftwareTpm2ReferenceDevice, TPM2_CC_CreatePrimary, TPM2_CC_FlushContext,
    TPM2_CC_GetCapability, TPM2_CC_PCR_Read, TPM2_CC_Quote, TPM2_CC_ReadPublic, Tpm2CapabilityData,
    Tpm2CapabilityProbeReport, Tpm2CapabilityResponse, Tpm2CreatePrimaryResponse, Tpm2Header,
    Tpm2PcrBaselineV1, Tpm2PcrCheckReport, Tpm2PcrPlannedUpdateV1, Tpm2PcrReadResponse,
    Tpm2PublicKeyFileV1, Tpm2QuoteAttestationFileV1, Tpm2QuoteResponse,
    Tpm2QuoteVerificationReport, Tpm2ReadPublicResponse, Tpm2TransientHierarchy,
    Tpm2TransientQuoteResult, Tpm2Transport, TpmTaggedProperty, TpmsAttestQuote, TpmsClockInfo,
    TpmsQuoteInfo, DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES, DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
    DEFAULT_TPM2_SOCKET_TIMEOUT_MS, MANDATORY_TPM2_AK_OBJECT_ATTRIBUTES, MAX_PCR_UPDATE_REASON_LEN,
    MAX_PCR_UPDATE_TTL_SECS, MAX_TPM2_FRAME_BYTES, TPM2_CC_CREATE_PRIMARY, TPM2_CC_FLUSH_CONTEXT,
    TPM2_CC_GET_CAPABILITY, TPM2_CC_PCR_READ, TPM2_CC_QUOTE, TPM2_CC_READ_PUBLIC,
    TPM2_PCR_BASELINE_SCHEMA_V1, TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1, TPM2_PCR_UPDATE_DOMAIN_V1,
    TPM2_PUBLIC_KEY_SCHEMA_V1, TPM2_QUOTE_ATTESTATION_SCHEMA_V1, TPMA_OBJECT_DECRYPT,
    TPMA_OBJECT_FIXED_PARENT, TPMA_OBJECT_FIXED_TPM, TPMA_OBJECT_RESTRICTED,
    TPMA_OBJECT_SENSITIVE_DATA_ORIGIN, TPMA_OBJECT_SIGN_ENCRYPT, TPMA_OBJECT_USER_WITH_AUTH,
    TPM_ALG_ECC, TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CAP_HANDLES, TPM_CAP_PCRS,
    TPM_CAP_TPM_PROPERTIES, TPM_ECC_NIST_P256, TPM_GENERATED_VALUE, TPM_HT_PERSISTENT_MAX,
    TPM_HT_PERSISTENT_MIN, TPM_HT_TRANSIENT_MAX, TPM_HT_TRANSIENT_MIN, TPM_PT_FAMILY_INDICATOR,
    TPM_PT_FIRMWARE_VERSION_1, TPM_PT_FIRMWARE_VERSION_2, TPM_PT_FIXED, TPM_PT_MANUFACTURER,
    TPM_RC_SUCCESS, TPM_RH_NULL, TPM_RH_OWNER, TPM_RS_PW, TPM_ST_ATTEST_QUOTE, TPM_ST_CREATION,
    TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
};
pub use types::{
    DefenseLayer, HostBinding, HostContext, PreSignEnvelope, PreSignPayload, PresignError,
    SubjectKind, TrustedKey, VerifyOptions, VerifyReport, SCHEMA_VERSION_V1,
};
pub use verify::{verify_envelope, verify_host_binding, verify_temporal_and_epoch};
