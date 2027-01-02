//! Automated device key rotation with overlapping grace periods and cross-device revocation
//! (Kill-Switch) with offline fail-closed sync enforcement (`Lv 44`, `#![forbid(unsafe_code)]`).

use crate::canonical::{decode_hex_fixed, encode_hex, sha256_bytes, validate_key_id};
use crate::types::{PreSignEnvelope, PresignError, TrustedKey, VerifyOptions, VerifyReport};
use crate::verify::verify_envelope;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[cfg(target_os = "macos")]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(target_os = "linux")]
const O_NOFOLLOW_FLAG: i32 = libc::O_NOFOLLOW;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(target_os = "macos")]
const O_NONBLOCK_FLAG: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK_FLAG: i32 = libc::O_NONBLOCK;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const O_NONBLOCK_FLAG: i32 = 0;

pub const TRUST_BUNDLE_SCHEMA_V1: &str = "veil-presign.trust-bundle.v1";
pub const TRUST_BUNDLE_SCHEMA_V2: &str = "veil-presign.trust-bundle.v2";
pub const TRUST_BUNDLE_DOMAIN_V1: &[u8] = b"VEIL_PRESIGN_TRUST_BUNDLE_V1\0";
pub const TRUST_BUNDLE_DOMAIN_V2: &[u8] = b"VEIL_PRESIGN_TRUST_BUNDLE_V2\0";
pub const FLEET_CONVERGENCE_SCHEMA_V1: &str = "veil-presign.fleet-convergence.v1";
pub const MAX_TRUST_BUNDLE_BYTES: u64 = 1024 * 1024;
pub const MAX_FLEET_CONVERGENCE_NODES: usize = 16;
pub const MAX_PURPOSE_SCOPE_LEN: usize = 64;
pub const MAX_PURPOSE_SCOPES_PER_KEY: usize = 32;

/// Pure byte-slice equality helper avoiding `memcmp` indirection in formal verification.
#[inline]
pub fn scope_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Pure lexicographical strict-less-than check (`prev < next`) on raw ASCII/byte slices.
#[inline]
pub fn is_strictly_ascending_scope_bytes(prev: &[u8], next: &[u8]) -> bool {
    let min_len = if prev.len() < next.len() {
        prev.len()
    } else {
        next.len()
    };
    let mut i = 0;
    while i < min_len {
        if prev[i] != next[i] {
            return prev[i] < next[i];
        }
        i += 1;
    }
    prev.len() < next.len()
}

/// Allowed byte class `[a-z0-9._-]` for a key purpose scope (no wildcards `*`/`?`, no uppercase).
#[inline]
pub const fn is_valid_purpose_scope_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurposeScopeValidationError {
    EmptyOrTooLong,
    ReservedAll,
    DisallowedCharacter,
}

/// Pure byte-level validator for a single `purpose_scope` identifier (`1..=64` bytes,
/// strict `[a-z0-9._-]`, rejecting wildcards `*`/`?` and reserved blanket name `all`).
pub fn validate_purpose_scope_bytes(scope: &[u8]) -> Result<(), PurposeScopeValidationError> {
    if scope.is_empty() || scope.len() > MAX_PURPOSE_SCOPE_LEN {
        return Err(PurposeScopeValidationError::EmptyOrTooLong);
    }
    if scope.len() == 3 && scope[0] == b'a' && scope[1] == b'l' && scope[2] == b'l' {
        return Err(PurposeScopeValidationError::ReservedAll);
    }
    let mut i = 0;
    while i < scope.len() {
        if !is_valid_purpose_scope_byte(scope[i]) {
            return Err(PurposeScopeValidationError::DisallowedCharacter);
        }
        i += 1;
    }
    Ok(())
}

/// Validate a single key purpose scope identifier (strict ASCII `[a-z0-9._-]`, 1..=64 bytes,
/// rejecting wildcards `*`/`?` and reserved blanket name `all`).
pub fn validate_purpose_scope(scope: &str) -> Result<(), PresignError> {
    match validate_purpose_scope_bytes(scope.as_bytes()) {
        Ok(()) => Ok(()),
        Err(PurposeScopeValidationError::EmptyOrTooLong) => Err(PresignError::InvalidField(
            format!("purpose_scope must be 1..={MAX_PURPOSE_SCOPE_LEN} bytes"),
        )),
        Err(PurposeScopeValidationError::ReservedAll) => Err(PresignError::InvalidField(
            "purpose_scope must not be wildcard/blanket 'all'".to_owned(),
        )),
        Err(PurposeScopeValidationError::DisallowedCharacter) => Err(PresignError::InvalidField(
            format!(
                "purpose_scope '{scope}' contains disallowed characters (allowed: [a-z0-9._-], no wildcards)"
            ),
        )),
    }
}

/// Validate, sort, and deduplicate a list of purpose scopes into canonical order.
pub fn normalize_purpose_scopes(scopes: &[String]) -> Result<Vec<String>, PresignError> {
    let mut normalized = Vec::with_capacity(scopes.len());
    for s in scopes {
        validate_purpose_scope(s)?;
        normalized.push(s.clone());
    }
    normalized.sort();
    normalized.dedup();
    if normalized.len() > MAX_PURPOSE_SCOPES_PER_KEY {
        return Err(PresignError::InvalidField(format!(
            "purpose_scopes count exceeds maximum of {MAX_PURPOSE_SCOPES_PER_KEY}"
        )));
    }
    Ok(normalized)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalPurposeScopesError {
    TooManyScopes,
    InvalidScope(PurposeScopeValidationError),
    NotStrictlySortedAndDeduplicated,
}

/// Pure byte-slice check that `purpose_scopes` are all valid, bounded, strictly sorted, and deduplicated.
pub fn validate_canonical_purpose_scopes_bytes<S: AsRef<[u8]>>(
    scopes: &[S],
) -> Result<(), CanonicalPurposeScopesError> {
    if scopes.len() > MAX_PURPOSE_SCOPES_PER_KEY {
        return Err(CanonicalPurposeScopesError::TooManyScopes);
    }
    let mut i = 0;
    while i < scopes.len() {
        let cur = scopes[i].as_ref();
        if let Err(e) = validate_purpose_scope_bytes(cur) {
            return Err(CanonicalPurposeScopesError::InvalidScope(e));
        }
        if i > 0 {
            let prev = scopes[i - 1].as_ref();
            if !is_strictly_ascending_scope_bytes(prev, cur) {
                return Err(CanonicalPurposeScopesError::NotStrictlySortedAndDeduplicated);
            }
        }
        i += 1;
    }
    Ok(())
}

/// Fail-closed check that `purpose_scopes` are all valid, bounded, strictly sorted, and deduplicated.
pub fn validate_canonical_purpose_scopes(scopes: &[String]) -> Result<(), PresignError> {
    match validate_canonical_purpose_scopes_bytes(scopes) {
        Ok(()) => Ok(()),
        Err(CanonicalPurposeScopesError::TooManyScopes) => Err(PresignError::InvalidField(
            format!("purpose_scopes count exceeds maximum of {MAX_PURPOSE_SCOPES_PER_KEY}"),
        )),
        Err(CanonicalPurposeScopesError::InvalidScope(_)) => {
            for s in scopes {
                validate_purpose_scope(s)?;
            }
            Err(PresignError::InvalidField(
                "invalid purpose_scope".to_owned(),
            ))
        }
        Err(CanonicalPurposeScopesError::NotStrictlySortedAndDeduplicated) => {
            Err(PresignError::InvalidField(
                "purpose_scopes must be strictly sorted and deduplicated".to_owned(),
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustBundleSchemaVersion {
    V1,
    V2,
}

impl TrustBundleSchemaVersion {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => TRUST_BUNDLE_SCHEMA_V1,
            Self::V2 => TRUST_BUNDLE_SCHEMA_V2,
        }
    }

    #[inline]
    pub const fn domain_prefix(self) -> &'static [u8] {
        match self {
            Self::V1 => TRUST_BUNDLE_DOMAIN_V1,
            Self::V2 => TRUST_BUNDLE_DOMAIN_V2,
        }
    }
}

/// Parse trust bundle `schema_version` bytes without heap allocation.
pub fn parse_trust_bundle_schema_bytes(schema_bytes: &[u8]) -> Option<TrustBundleSchemaVersion> {
    if scope_bytes_eq(schema_bytes, TRUST_BUNDLE_SCHEMA_V1.as_bytes()) {
        Some(TrustBundleSchemaVersion::V1)
    } else if scope_bytes_eq(schema_bytes, TRUST_BUNDLE_SCHEMA_V2.as_bytes()) {
        Some(TrustBundleSchemaVersion::V2)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaScopeCompatError {
    V1ForbidsPurposeScopes,
    InvalidCanonicalScopes(CanonicalPurposeScopesError),
}

/// Enforce schema v1 vs v2 compatibility on a key's `purpose_scopes`:
/// - Schema v1 forbids any non-empty `purpose_scopes`.
/// - Schema v2 requires strictly canonical (valid, bounded, sorted, deduplicated) `purpose_scopes`.
pub fn validate_schema_purpose_scopes_bytes<S: AsRef<[u8]>>(
    schema: TrustBundleSchemaVersion,
    key_purpose_scopes: &[S],
) -> Result<(), SchemaScopeCompatError> {
    match schema {
        TrustBundleSchemaVersion::V1 => {
            if !key_purpose_scopes.is_empty() {
                return Err(SchemaScopeCompatError::V1ForbidsPurposeScopes);
            }
            Ok(())
        }
        TrustBundleSchemaVersion::V2 => validate_canonical_purpose_scopes_bytes(key_purpose_scopes)
            .map_err(SchemaScopeCompatError::InvalidCanonicalScopes),
    }
}

/// Monotonic trust-bundle schema selector across `init`, `rotate`, and `revoke`:
/// - Never downgrades an existing `V2` bundle back to `V1`, even if all scoped keys are retired.
/// - Upgrades `None` / `V1` to `V2` whenever any active key carries non-empty `purpose_scopes`.
#[inline]
pub const fn select_next_trust_bundle_schema(
    prev_schema: Option<TrustBundleSchemaVersion>,
    any_key_has_purpose_scopes: bool,
) -> TrustBundleSchemaVersion {
    match prev_schema {
        Some(TrustBundleSchemaVersion::V2) => TrustBundleSchemaVersion::V2,
        Some(TrustBundleSchemaVersion::V1) | None => {
            if any_key_has_purpose_scopes {
                TrustBundleSchemaVersion::V2
            } else {
                TrustBundleSchemaVersion::V1
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurposeScopeGateDenial {
    InvalidRequiredScope(PurposeScopeValidationError),
    TooManyKeyScopes,
    InvalidKeyScope(PurposeScopeValidationError),
    PurposeScopeRequiredForScopedKey,
    UnscopedKeyCannotSatisfyRequiredScope,
    PurposeScopeNotGranted,
}

/// Pure fail-closed scoped-key admission gate:
/// - Rejects any invalid `required_purpose_scope` (`""`, `"all"`, wildcards `*`/`?`, uppercase, >64B)
///   and any invalid/excessive scope entry on the key itself.
/// - When `required_purpose_scope` is `None`, any scoped key (`!key_purpose_scopes.is_empty()`)
///   MUST fail closed (`PurposeScopeRequiredForScopedKey`).
/// - When `required_purpose_scope` is `Some(req)`, unscoped keys (`key_purpose_scopes.is_empty()`)
///   and keys missing `req` MUST fail closed.
pub fn verify_purpose_scope_gate_bytes<S: AsRef<[u8]>>(
    key_purpose_scopes: &[S],
    required_purpose_scope: Option<&[u8]>,
) -> Result<(), PurposeScopeGateDenial> {
    if let Some(req) = required_purpose_scope {
        if let Err(e) = validate_purpose_scope_bytes(req) {
            return Err(PurposeScopeGateDenial::InvalidRequiredScope(e));
        }
    }
    if key_purpose_scopes.len() > MAX_PURPOSE_SCOPES_PER_KEY {
        return Err(PurposeScopeGateDenial::TooManyKeyScopes);
    }
    let mut k = 0;
    while k < key_purpose_scopes.len() {
        if let Err(e) = validate_purpose_scope_bytes(key_purpose_scopes[k].as_ref()) {
            return Err(PurposeScopeGateDenial::InvalidKeyScope(e));
        }
        k += 1;
    }
    match required_purpose_scope {
        None => {
            if !key_purpose_scopes.is_empty() {
                return Err(PurposeScopeGateDenial::PurposeScopeRequiredForScopedKey);
            }
            Ok(())
        }
        Some(req) => {
            if key_purpose_scopes.is_empty() {
                return Err(PurposeScopeGateDenial::UnscopedKeyCannotSatisfyRequiredScope);
            }
            let mut i = 0;
            while i < key_purpose_scopes.len() {
                if scope_bytes_eq(key_purpose_scopes[i].as_ref(), req) {
                    return Ok(());
                }
                i += 1;
            }
            Err(PurposeScopeGateDenial::PurposeScopeNotGranted)
        }
    }
}

/// Effective expiry timestamp (`min(not_after_unix, grace_until_unix)` when grace is set).
#[inline]
pub fn compute_effective_expiry_unix(not_after_unix: u64, grace_until_unix: Option<u64>) -> u64 {
    match grace_until_unix {
        Some(grace) => not_after_unix.min(grace),
        None => not_after_unix,
    }
}

/// Compute the bounded grace expiry assigned to a previously active key on the same device during
/// rotation. Never extends expiry beyond `not_after_unix` or any existing `grace_until_unix`, and
/// returns `None` when `grace_secs == 0` or the key has already reached expiry at `rotate_now_unix`.
pub fn compute_rotated_grace_until_unix(
    not_after_unix: u64,
    existing_grace_until_unix: Option<u64>,
    rotate_now_unix: u64,
    grace_secs: u64,
) -> Option<u64> {
    if grace_secs == 0 {
        return None;
    }
    if compute_effective_expiry_unix(not_after_unix, existing_grace_until_unix) <= rotate_now_unix {
        return None;
    }
    let grace_deadline = rotate_now_unix.saturating_add(grace_secs);
    let bounded_grace = match existing_grace_until_unix {
        Some(g) => g.min(grace_deadline),
        None => grace_deadline,
    }
    .min(not_after_unix);
    if bounded_grace > rotate_now_unix {
        Some(bounded_grace)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTemporalDenial {
    InvalidWindow {
        not_before_unix: u64,
        not_after_unix: u64,
    },
    NotYetValid {
        now_unix: u64,
        not_before_unix: u64,
    },
    Expired {
        now_unix: u64,
        effective_expiry_unix: u64,
    },
}

/// Pure fail-closed temporal & grace-period validity gate for a managed device key.
pub fn check_managed_key_temporal_window(
    now_unix: u64,
    not_before_unix: u64,
    not_after_unix: u64,
    grace_until_unix: Option<u64>,
) -> Result<u64, KeyTemporalDenial> {
    if not_after_unix <= not_before_unix {
        return Err(KeyTemporalDenial::InvalidWindow {
            not_before_unix,
            not_after_unix,
        });
    }
    if now_unix < not_before_unix {
        return Err(KeyTemporalDenial::NotYetValid {
            now_unix,
            not_before_unix,
        });
    }
    let effective_exp = compute_effective_expiry_unix(not_after_unix, grace_until_unix);
    if now_unix >= effective_exp {
        return Err(KeyTemporalDenial::Expired {
            now_unix,
            effective_expiry_unix: effective_exp,
        });
    }
    Ok(effective_exp)
}

/// Strictly advance `bundle_epoch` by 1 without wrapping (`prev_epoch >= 1`, fails closed on `0` or `u64::MAX`).
#[inline]
pub fn advance_bundle_epoch(prev_epoch: u64) -> Result<u64, &'static str> {
    if prev_epoch == 0 {
        return Err("bundle_epoch must be >= 1");
    }
    prev_epoch.checked_add(1).ok_or("bundle_epoch overflow")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationScope {
    Key,
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDeviceKey {
    pub key_id: String,
    pub device_id: String,
    pub public_key_hex: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_until_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_from_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose_scopes: Vec<String>,
}

impl ManagedDeviceKey {
    pub fn effective_expiry_unix(&self) -> u64 {
        compute_effective_expiry_unix(self.not_after_unix, self.grace_until_unix)
    }

    pub fn allows_purpose_scope(&self, required_scope: &str) -> bool {
        verify_purpose_scope_gate_bytes(&self.purpose_scopes, Some(required_scope.as_bytes()))
            .is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevocationEntry {
    pub scope: RevocationScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_public_key_hex: Option<String>,
    pub revoked_at_unix: u64,
    pub revocation_epoch: u64,
    pub reason: String,
    pub issuer_authority_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyTrustBundleV1 {
    pub schema_version: String,
    pub authority_key_id: String,
    pub bundle_epoch: u64,
    pub updated_at_unix: u64,
    pub active_keys: Vec<ManagedDeviceKey>,
    pub revocations: Vec<DeviceRevocationEntry>,
    pub signature_hex: String,
}

/// Scoped v2 alias (`veil-presign.trust-bundle.v2`) for `KeyTrustBundleV1`.
pub type KeyTrustBundleV2 = KeyTrustBundleV1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSyncPolicy {
    pub max_offline_staleness_secs: Option<u64>,
    pub last_sync_unix: Option<u64>,
    pub last_verified_bundle_epoch: u64,
    pub sync_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleEpochDenial {
    Rollback { actual: u64, required_min: u64 },
    ZeroEpoch,
}

/// Effective minimum bundle epoch combining caller `min_bundle_epoch` and pinned offline state.
#[inline]
pub fn effective_min_bundle_epoch(
    min_bundle_epoch: u64,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> u64 {
    match offline_sync {
        Some(sync) => min_bundle_epoch.max(sync.last_verified_bundle_epoch),
        None => min_bundle_epoch,
    }
}

/// Pure fail-closed bundle epoch monotonicity gate (`bundle_epoch >= 1` and `>= max(min, last_verified)`).
pub fn check_bundle_epoch_monotonic(
    bundle_epoch: u64,
    min_bundle_epoch: u64,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> Result<u64, BundleEpochDenial> {
    let required_min = effective_min_bundle_epoch(min_bundle_epoch, offline_sync);
    if bundle_epoch < required_min {
        return Err(BundleEpochDenial::Rollback {
            actual: bundle_epoch,
            required_min,
        });
    }
    if bundle_epoch == 0 {
        return Err(BundleEpochDenial::ZeroEpoch);
    }
    Ok(required_min)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineSyncGateDenial {
    BundleClockRollback {
        now_unix: u64,
        bundle_updated_at_unix: u64,
    },
    SyncRequired,
    ZeroLastSyncUnix,
    OfflineClockRollback {
        last_sync_unix: u64,
        now_unix: u64,
    },
    MissingLastSyncUnix,
    Stale {
        elapsed_secs: u64,
        max_staleness_secs: u64,
    },
}

/// Pure fail-closed clock-rollback and offline-staleness verification gate.
pub fn check_offline_sync_gate(
    now_unix: u64,
    bundle_updated_at_unix: u64,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> Result<(), OfflineSyncGateDenial> {
    if now_unix < bundle_updated_at_unix {
        return Err(OfflineSyncGateDenial::BundleClockRollback {
            now_unix,
            bundle_updated_at_unix,
        });
    }
    if let Some(sync) = offline_sync {
        if sync.sync_required {
            return Err(OfflineSyncGateDenial::SyncRequired);
        }
        if let Some(last_sync) = sync.last_sync_unix {
            if last_sync == 0 {
                return Err(OfflineSyncGateDenial::ZeroLastSyncUnix);
            }
            if last_sync > now_unix {
                return Err(OfflineSyncGateDenial::OfflineClockRollback {
                    last_sync_unix: last_sync,
                    now_unix,
                });
            }
        }
        if let Some(max_stale) = sync.max_offline_staleness_secs {
            let Some(last_sync) = sync.last_sync_unix else {
                return Err(OfflineSyncGateDenial::MissingLastSyncUnix);
            };
            let elapsed = now_unix - last_sync;
            if elapsed > max_stale {
                return Err(OfflineSyncGateDenial::Stale {
                    elapsed_secs: elapsed,
                    max_staleness_secs: max_stale,
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationEntryBytes<'a> {
    pub scope: RevocationScope,
    pub key_id: Option<&'a [u8]>,
    pub device_id: &'a [u8],
}

pub trait RevocationRecordView {
    fn scope(&self) -> RevocationScope;
    fn key_id_bytes(&self) -> Option<&[u8]>;
    fn device_id_bytes(&self) -> &[u8];
}

impl RevocationRecordView for DeviceRevocationEntry {
    fn scope(&self) -> RevocationScope {
        self.scope
    }
    fn key_id_bytes(&self) -> Option<&[u8]> {
        self.key_id.as_deref().map(str::as_bytes)
    }
    fn device_id_bytes(&self) -> &[u8] {
        self.device_id.as_bytes()
    }
}

impl RevocationRecordView for RevocationEntryBytes<'_> {
    fn scope(&self) -> RevocationScope {
        self.scope
    }
    fn key_id_bytes(&self) -> Option<&[u8]> {
        self.key_id
    }
    fn device_id_bytes(&self) -> &[u8] {
        self.device_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationPrecedenceDenial {
    KeyRevoked { index: usize },
    DeviceRevoked { index: usize },
}

/// Pure fail-closed revocation precedence check:
/// 1. Key-level match (`entry.key_id == Some(signer_key_id)`) always takes highest precedence,
///    even before active-key lookup (`matched_device_id == None`).
/// 2. Device-level match (`entry.scope == RevocationScope::Device && entry.device_id == dev`)
///    rejects every key belonging to that device regardless of remaining grace/expiry.
pub fn check_revocation_precedence_bytes<R: RevocationRecordView>(
    revocations: &[R],
    signer_key_id: &[u8],
    matched_device_id: Option<&[u8]>,
) -> Result<(), RevocationPrecedenceDenial> {
    let mut i = 0;
    while i < revocations.len() {
        if let Some(rkid) = revocations[i].key_id_bytes() {
            if scope_bytes_eq(rkid, signer_key_id) {
                return Err(RevocationPrecedenceDenial::KeyRevoked { index: i });
            }
        }
        i += 1;
    }
    if let Some(dev_id) = matched_device_id {
        let mut j = 0;
        while j < revocations.len() {
            if revocations[j].scope() == RevocationScope::Device
                && scope_bytes_eq(revocations[j].device_id_bytes(), dev_id)
            {
                return Err(RevocationPrecedenceDenial::DeviceRevoked { index: j });
            }
            j += 1;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundleVerificationReport {
    pub verified: bool,
    pub bundle_epoch: u64,
    pub authority_key_id: String,
    pub bundle_sha256: String,
    pub active_key_count: usize,
    pub revocation_count: usize,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresignError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| PresignError::InvalidField("field exceeds u32 length".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) -> Result<(), PresignError> {
    match opt {
        Some(s) => {
            buf.push(1);
            push_len_prefixed(buf, s.as_bytes())
        }
        None => {
            buf.push(0);
            Ok(())
        }
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, opt: Option<u64>) {
    match opt {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
}

/// Length-prefixed deterministic canonical signing bytes for `KeyTrustBundleV1` (schema v1 and v2).
///
/// - Schema v1 (`veil-presign.trust-bundle.v1`): forbids non-empty `purpose_scopes` and emits the
///   exact historical v1 byte layout for 100% backward compatibility with existing v1 signatures.
/// - Schema v2 (`veil-presign.trust-bundle.v2`): uses distinct domain `TRUST_BUNDLE_DOMAIN_V2` and
///   unconditionally commits each active key's sorted/deduplicated `purpose_scopes`, preventing
///   scope-stripping and v2-to-v1 downgrade attacks.
pub fn canonical_trust_bundle_bytes(bundle: &KeyTrustBundleV1) -> Result<Vec<u8>, PresignError> {
    let schema =
        parse_trust_bundle_schema_bytes(bundle.schema_version.as_bytes()).ok_or_else(|| {
            PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {}",
                bundle.schema_version
            ))
        })?;
    validate_key_id(&bundle.authority_key_id)?;
    if bundle.bundle_epoch == 0 {
        return Err(PresignError::InvalidField(
            "bundle_epoch must be >= 1".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(schema.domain_prefix());
    push_len_prefixed(&mut out, bundle.schema_version.as_bytes())?;
    push_len_prefixed(&mut out, bundle.authority_key_id.as_bytes())?;
    out.extend_from_slice(&bundle.bundle_epoch.to_be_bytes());
    out.extend_from_slice(&bundle.updated_at_unix.to_be_bytes());

    let active_len = u32::try_from(bundle.active_keys.len())
        .map_err(|_| PresignError::InvalidField("active_keys count exceeds u32".to_owned()))?;
    out.extend_from_slice(&active_len.to_be_bytes());
    for k in &bundle.active_keys {
        validate_key_id(&k.key_id)?;
        validate_key_id(&k.device_id)?;
        if let Some(prev_id) = &k.rotated_from_key_id {
            validate_key_id(prev_id)?;
        }
        match validate_schema_purpose_scopes_bytes(schema, &k.purpose_scopes) {
            Ok(()) => {}
            Err(SchemaScopeCompatError::V1ForbidsPurposeScopes) => {
                return Err(PresignError::InvalidField(format!(
                    "schema {TRUST_BUNDLE_SCHEMA_V1} forbids non-empty purpose_scopes on key_id={}; use {TRUST_BUNDLE_SCHEMA_V2}",
                    k.key_id
                )));
            }
            Err(SchemaScopeCompatError::InvalidCanonicalScopes(_)) => {
                validate_canonical_purpose_scopes(&k.purpose_scopes)?;
            }
        }
        let pk_bytes = decode_hex_fixed::<32>(&k.public_key_hex, "public_key_hex")?;
        push_len_prefixed(&mut out, k.key_id.as_bytes())?;
        push_len_prefixed(&mut out, k.device_id.as_bytes())?;
        out.extend_from_slice(&pk_bytes);
        out.extend_from_slice(&k.not_before_unix.to_be_bytes());
        out.extend_from_slice(&k.not_after_unix.to_be_bytes());
        push_opt_u64(&mut out, k.grace_until_unix);
        push_opt_str(&mut out, k.rotated_from_key_id.as_deref())?;
        if schema == TrustBundleSchemaVersion::V2 {
            let scope_len = u32::try_from(k.purpose_scopes.len()).map_err(|_| {
                PresignError::InvalidField("purpose_scopes count exceeds u32".to_owned())
            })?;
            out.extend_from_slice(&scope_len.to_be_bytes());
            for scope in &k.purpose_scopes {
                push_len_prefixed(&mut out, scope.as_bytes())?;
            }
        }
    }

    let rev_len = u32::try_from(bundle.revocations.len())
        .map_err(|_| PresignError::InvalidField("revocations count exceeds u32".to_owned()))?;
    out.extend_from_slice(&rev_len.to_be_bytes());
    for r in &bundle.revocations {
        out.push(match r.scope {
            RevocationScope::Key => 1,
            RevocationScope::Device => 2,
        });
        if let Some(kid) = &r.key_id {
            validate_key_id(kid)?;
        }
        validate_key_id(&r.device_id)?;
        validate_key_id(&r.issuer_authority_key_id)?;
        push_opt_str(&mut out, r.key_id.as_deref())?;
        push_len_prefixed(&mut out, r.device_id.as_bytes())?;
        if let Some(pk_hex) = &r.revoked_public_key_hex {
            let pk = decode_hex_fixed::<32>(pk_hex, "revoked_public_key_hex")?;
            out.push(1);
            out.extend_from_slice(&pk);
        } else {
            out.push(0);
        }
        out.extend_from_slice(&r.revoked_at_unix.to_be_bytes());
        out.extend_from_slice(&r.revocation_epoch.to_be_bytes());
        push_len_prefixed(&mut out, r.reason.as_bytes())?;
        push_len_prefixed(&mut out, r.issuer_authority_key_id.as_bytes())?;
    }
    Ok(out)
}

fn validate_bundle_invariants(bundle: &KeyTrustBundleV1) -> Result<(), PresignError> {
    let schema =
        parse_trust_bundle_schema_bytes(bundle.schema_version.as_bytes()).ok_or_else(|| {
            PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {}",
                bundle.schema_version
            ))
        })?;
    let mut seen_key_ids = HashSet::new();
    let mut seen_pubkeys = HashSet::new();
    let mut revoked_key_ids = HashSet::new();
    let mut revoked_devices = HashSet::new();
    let mut revoked_pubkeys = HashSet::new();

    for r in &bundle.revocations {
        match r.scope {
            RevocationScope::Key => {
                let kid = r.key_id.as_deref().ok_or_else(|| {
                    PresignError::InvalidField("Key revocation entry missing key_id".to_owned())
                })?;
                validate_key_id(kid)?;
                revoked_key_ids.insert(kid);
            }
            RevocationScope::Device => {
                validate_key_id(&r.device_id)?;
                revoked_devices.insert(r.device_id.as_str());
                if let Some(kid) = r.key_id.as_deref() {
                    validate_key_id(kid)?;
                    revoked_key_ids.insert(kid);
                }
            }
        }
        if let Some(pk_hex) = r.revoked_public_key_hex.as_deref() {
            let pk = decode_hex_fixed::<32>(pk_hex, "revoked_public_key_hex")?;
            revoked_pubkeys.insert(pk);
        }
    }

    for k in &bundle.active_keys {
        validate_key_id(&k.key_id)?;
        validate_key_id(&k.device_id)?;
        if let Some(prev_id) = &k.rotated_from_key_id {
            validate_key_id(prev_id)?;
        }
        match validate_schema_purpose_scopes_bytes(schema, &k.purpose_scopes) {
            Ok(()) => {}
            Err(SchemaScopeCompatError::V1ForbidsPurposeScopes) => {
                return Err(PresignError::InvalidField(format!(
                    "schema {TRUST_BUNDLE_SCHEMA_V1} forbids non-empty purpose_scopes on key_id={}",
                    k.key_id
                )));
            }
            Err(SchemaScopeCompatError::InvalidCanonicalScopes(_)) => {
                validate_canonical_purpose_scopes(&k.purpose_scopes)?;
            }
        }
        if k.not_after_unix <= k.not_before_unix {
            return Err(PresignError::InvalidTemporalWindow {
                issued_at_unix: k.not_before_unix,
                expires_at_unix: k.not_after_unix,
            });
        }
        if !seen_key_ids.insert(k.key_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "duplicate active key_id in trust bundle: {}",
                k.key_id
            )));
        }
        let pk_bytes = decode_hex_fixed::<32>(&k.public_key_hex, "public_key_hex")?;
        VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| PresignError::InvalidField("invalid Ed25519 public key".to_owned()))?;
        if !seen_pubkeys.insert(pk_bytes) {
            return Err(PresignError::InvalidField(format!(
                "duplicate active public_key_hex in trust bundle under key_id: {}",
                k.key_id
            )));
        }
        if revoked_key_ids.contains(k.key_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked key_id {} present in active_keys",
                k.key_id
            )));
        }
        if revoked_devices.contains(k.device_id.as_str()) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked device {} has active key {}",
                k.device_id, k.key_id
            )));
        }
        if revoked_pubkeys.contains(&pk_bytes) {
            return Err(PresignError::InvalidField(format!(
                "inconsistent trust bundle: revoked public key reused under key_id {}",
                k.key_id
            )));
        }
    }
    Ok(())
}

fn sign_bundle_with_key(
    bundle: &mut KeyTrustBundleV1,
    authority_key_id: &str,
    signing_key: &SigningKey,
) -> Result<(), PresignError> {
    if authority_key_id != bundle.authority_key_id {
        return Err(PresignError::InvalidField(format!(
            "authority key_id {authority_key_id} does not match bundle authority {}",
            bundle.authority_key_id
        )));
    }
    validate_bundle_invariants(bundle)?;
    let canonical = canonical_trust_bundle_bytes(bundle)?;
    let sig = signing_key.sign(&canonical);
    bundle.signature_hex = encode_hex(&sig.to_bytes());
    Ok(())
}

fn verify_prev_signed_by_authority(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
) -> Result<(), PresignError> {
    let trusted = [TrustedKey {
        key_id: authority_key_id.to_owned(),
        verifying_key: authority_sk.verifying_key(),
    }];
    verify_trust_bundle(prev, &trusted, 1)?;
    Ok(())
}

/// Create and sign an initial trust bundle (`bundle_epoch = 1`).
/// Emits `TRUST_BUNDLE_SCHEMA_V2` whenever any key specifies non-empty `purpose_scopes`,
/// and `TRUST_BUNDLE_SCHEMA_V1` otherwise for 100% backward compatibility.
pub fn init_trust_bundle(
    authority_key_id: &str,
    authority_sk: &SigningKey,
    mut initial_keys: Vec<ManagedDeviceKey>,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    validate_key_id(authority_key_id)?;
    for k in &mut initial_keys {
        k.purpose_scopes = normalize_purpose_scopes(&k.purpose_scopes)?;
    }
    let schema = select_next_trust_bundle_schema(
        None,
        initial_keys.iter().any(|k| !k.purpose_scopes.is_empty()),
    );
    let mut bundle = KeyTrustBundleV1 {
        schema_version: schema.as_str().to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: 1,
        updated_at_unix: now_unix,
        active_keys: initial_keys,
        revocations: Vec::new(),
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut bundle, authority_key_id, authority_sk)?;
    Ok(bundle)
}

/// Rotate a device's active signing key with an overlapping grace window so in-flight sessions
/// experience zero disruption while expired/rotated-out keys fail closed once grace elapses.
/// Verifies `prev`'s authority signature first to prevent silent resurrection of revoked keys (R1-05).
pub fn rotate_device_key(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
    mut new_key: ManagedDeviceKey,
    grace_secs: u64,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    verify_prev_signed_by_authority(prev, authority_key_id, authority_sk)?;
    validate_key_id(&new_key.key_id)?;
    validate_key_id(&new_key.device_id)?;
    new_key.purpose_scopes = normalize_purpose_scopes(&new_key.purpose_scopes)?;
    if new_key.not_after_unix <= new_key.not_before_unix {
        return Err(PresignError::InvalidTemporalWindow {
            issued_at_unix: new_key.not_before_unix,
            expires_at_unix: new_key.not_after_unix,
        });
    }
    let pk_bytes = decode_hex_fixed::<32>(&new_key.public_key_hex, "public_key_hex")?;
    VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| PresignError::InvalidField("invalid Ed25519 public key".to_owned()))?;

    // Reject re-registration of revoked key_id, revoked device_id, or revoked public key (R1-05).
    match check_revocation_precedence_bytes(
        &prev.revocations,
        new_key.key_id.as_bytes(),
        Some(new_key.device_id.as_bytes()),
    ) {
        Ok(()) => {}
        Err(RevocationPrecedenceDenial::KeyRevoked { .. }) => {
            return Err(PresignError::InvalidField(format!(
                "cannot re-register revoked key_id: {}",
                new_key.key_id
            )));
        }
        Err(RevocationPrecedenceDenial::DeviceRevoked { .. }) => {
            return Err(PresignError::InvalidField(format!(
                "cannot rotate key for revoked device_id: {}",
                new_key.device_id
            )));
        }
    }
    for r in &prev.revocations {
        if let Some(rev_pk) = r.revoked_public_key_hex.as_deref() {
            if let Ok(rev_bytes) = decode_hex_fixed::<32>(rev_pk, "revoked_public_key_hex") {
                if rev_bytes == pk_bytes {
                    return Err(PresignError::InvalidField(
                        "cannot re-register previously revoked public key".to_owned(),
                    ));
                }
            }
        }
    }
    if prev.active_keys.iter().any(|k| k.key_id == new_key.key_id) {
        return Err(PresignError::InvalidField(format!(
            "key_id already exists in active_keys: {}",
            new_key.key_id
        )));
    }
    for existing in &prev.active_keys {
        if let Ok(existing_pk) = decode_hex_fixed::<32>(&existing.public_key_hex, "public_key_hex")
        {
            if existing_pk == pk_bytes {
                return Err(PresignError::InvalidField(format!(
                    "public key already exists in active_keys under key_id: {}",
                    existing.key_id
                )));
            }
        }
    }

    let next_epoch = advance_bundle_epoch(prev.bundle_epoch)
        .map_err(|msg| PresignError::InvalidField(msg.to_owned()))?;
    let prev_schema =
        parse_trust_bundle_schema_bytes(prev.schema_version.as_bytes()).ok_or_else(|| {
            PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {}",
                prev.schema_version
            ))
        })?;

    let mut active_keys = Vec::with_capacity(prev.active_keys.len() + 1);
    let mut previous_id: Option<String> = None;
    for mut existing in prev.active_keys.iter().cloned() {
        if existing.device_id == new_key.device_id {
            if existing.effective_expiry_unix() > now_unix {
                if previous_id.is_none() {
                    previous_id = Some(existing.key_id.clone());
                }
                if let Some(bounded_grace) = compute_rotated_grace_until_unix(
                    existing.not_after_unix,
                    existing.grace_until_unix,
                    now_unix,
                    grace_secs,
                ) {
                    existing.grace_until_unix = Some(bounded_grace);
                    active_keys.push(existing);
                }
            }
        } else {
            active_keys.push(existing);
        }
    }

    if new_key.rotated_from_key_id.is_none() {
        new_key.rotated_from_key_id = previous_id;
    }
    active_keys.push(new_key);

    let schema = select_next_trust_bundle_schema(
        Some(prev_schema),
        active_keys.iter().any(|k| !k.purpose_scopes.is_empty()),
    );

    let mut next = KeyTrustBundleV1 {
        schema_version: schema.as_str().to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: next_epoch,
        updated_at_unix: now_unix,
        active_keys,
        revocations: prev.revocations.clone(),
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut next, authority_key_id, authority_sk)?;
    Ok(next)
}

/// Immediately revoke a compromised or lost key/device (Kill-Switch, zero grace period).
/// Always verifies `prev`'s authority signature first and records an explicit `RevocationScope::Device`
/// tombstone whenever `target_device_id` is provided (R1-05).
pub fn revoke_device_key(
    prev: &KeyTrustBundleV1,
    authority_key_id: &str,
    authority_sk: &SigningKey,
    target_key_id: Option<&str>,
    target_device_id: Option<&str>,
    reason: &str,
    now_unix: u64,
) -> Result<KeyTrustBundleV1, PresignError> {
    verify_prev_signed_by_authority(prev, authority_key_id, authority_sk)?;
    if target_key_id.is_none() && target_device_id.is_none() {
        return Err(PresignError::InvalidField(
            "revoke requires target_key_id or target_device_id".to_owned(),
        ));
    }
    if reason.trim().is_empty() || reason.len() > 256 {
        return Err(PresignError::InvalidField(
            "revocation reason must be 1..=256 non-empty chars".to_owned(),
        ));
    }
    if let Some(kid) = target_key_id {
        validate_key_id(kid)?;
    }
    if let Some(did) = target_device_id {
        validate_key_id(did)?;
    }

    let next_epoch = advance_bundle_epoch(prev.bundle_epoch)
        .map_err(|msg| PresignError::InvalidField(msg.to_owned()))?;
    let prev_schema =
        parse_trust_bundle_schema_bytes(prev.schema_version.as_bytes()).ok_or_else(|| {
            PresignError::InvalidField(format!(
                "unsupported trust bundle schema_version: {}",
                prev.schema_version
            ))
        })?;

    let mut remaining = Vec::new();
    let mut revocations = prev.revocations.clone();

    for k in &prev.active_keys {
        let matches_key = target_key_id.is_some_and(|kid| k.key_id == kid);
        let matches_dev = target_device_id.is_some_and(|did| k.device_id == did);
        if matches_key || matches_dev {
            if !revocations
                .iter()
                .any(|r| r.scope == RevocationScope::Key && r.key_id.as_deref() == Some(&k.key_id))
            {
                revocations.push(DeviceRevocationEntry {
                    scope: RevocationScope::Key,
                    key_id: Some(k.key_id.clone()),
                    device_id: k.device_id.clone(),
                    revoked_public_key_hex: Some(k.public_key_hex.clone()),
                    revoked_at_unix: now_unix,
                    revocation_epoch: next_epoch,
                    reason: reason.to_owned(),
                    issuer_authority_key_id: authority_key_id.to_owned(),
                });
            }
        } else {
            remaining.push(k.clone());
        }
    }

    // Always record an explicit device-wide revocation tombstone when target_device_id is given,
    // and independently record a key-level tombstone when target_key_id is also specified (R2A-09).
    if let Some(did) = target_device_id {
        if !revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == did)
        {
            revocations.push(DeviceRevocationEntry {
                scope: RevocationScope::Device,
                key_id: None,
                device_id: did.to_owned(),
                revoked_public_key_hex: None,
                revoked_at_unix: now_unix,
                revocation_epoch: next_epoch,
                reason: reason.to_owned(),
                issuer_authority_key_id: authority_key_id.to_owned(),
            });
        }
    }
    if let Some(kid) = target_key_id {
        if !revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Key && r.key_id.as_deref() == Some(kid))
        {
            revocations.push(DeviceRevocationEntry {
                scope: RevocationScope::Key,
                key_id: Some(kid.to_owned()),
                device_id: target_device_id.unwrap_or("unknown-device").to_owned(),
                revoked_public_key_hex: None,
                revoked_at_unix: now_unix,
                revocation_epoch: next_epoch,
                reason: reason.to_owned(),
                issuer_authority_key_id: authority_key_id.to_owned(),
            });
        }
    }

    let schema = select_next_trust_bundle_schema(
        Some(prev_schema),
        remaining.iter().any(|k| !k.purpose_scopes.is_empty()),
    );

    let mut next = KeyTrustBundleV1 {
        schema_version: schema.as_str().to_owned(),
        authority_key_id: authority_key_id.to_owned(),
        bundle_epoch: next_epoch,
        updated_at_unix: now_unix,
        active_keys: remaining,
        revocations,
        signature_hex: String::new(),
    };
    sign_bundle_with_key(&mut next, authority_key_id, authority_sk)?;
    Ok(next)
}

/// Fail-closed cryptographic verification of `KeyTrustBundleV1` against pinned root authority keys.
pub fn verify_trust_bundle(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
) -> Result<TrustBundleVerificationReport, PresignError> {
    match check_bundle_epoch_monotonic(bundle.bundle_epoch, min_bundle_epoch, None) {
        Ok(_) => {}
        Err(BundleEpochDenial::Rollback {
            actual,
            required_min,
        }) => {
            return Err(PresignError::MonotonicEpochRollback {
                actual,
                required_min,
            });
        }
        Err(BundleEpochDenial::ZeroEpoch) => {
            return Err(PresignError::InvalidField(
                "bundle_epoch must be >= 1".to_owned(),
            ));
        }
    }
    validate_bundle_invariants(bundle)?;
    let canonical = canonical_trust_bundle_bytes(bundle)?;
    let authority = authority_keys
        .iter()
        .find(|k| k.key_id == bundle.authority_key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(bundle.authority_key_id.clone()))?;

    let sig_bytes = decode_hex_fixed::<64>(&bundle.signature_hex, "signature_hex")?;
    let sig = Signature::from_bytes(&sig_bytes);
    authority
        .verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|_| PresignError::SignatureInvalid)?;

    Ok(TrustBundleVerificationReport {
        verified: true,
        bundle_epoch: bundle.bundle_epoch,
        authority_key_id: bundle.authority_key_id.clone(),
        bundle_sha256: encode_hex(&sha256_bytes(&canonical)),
        active_key_count: bundle.active_keys.len(),
        revocation_count: bundle.revocations.len(),
    })
}

/// Verify a `PreSignEnvelope` against a root-signed `KeyTrustBundleV1` (v1 or v2), enforcing:
/// 1. Root authority Ed25519 signature, bundle invariants & monotonic bundle epoch
/// 2. Offline device sync-freshness & clock-rollback Fail-Closed gate (`R1-06`)
/// 3. Immediate rejection of revoked keys or revoked devices (`R1-05`)
/// 4. Overlapping grace-period window enforcement for rotated keys
/// 5. Fail-closed rejection of scoped v2 keys (`!purpose_scopes.is_empty()`), which require
///    explicit scope verification via `verify_envelope_with_trust_bundle_scoped`
pub fn verify_envelope_with_trust_bundle(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    base_options: &VerifyOptions,
    offline_sync: Option<&OfflineSyncPolicy>,
) -> Result<VerifyReport, PresignError> {
    verify_envelope_with_trust_bundle_scoped(
        bundle,
        authority_keys,
        min_bundle_epoch,
        envelope,
        subject_sha256,
        base_options,
        offline_sync,
        None,
    )
}

/// Verify a `PreSignEnvelope` against a root-signed `KeyTrustBundleV1` (v1 or v2) with
/// fail-closed `required_purpose_scope` enforcement:
/// - When `required_purpose_scope` is `Some(req)`:
///   - `req` itself is validated against strict ASCII `[a-z0-9._-]` (no wildcards).
///   - If the matched key has empty `purpose_scopes` (legacy unscoped key), admission is rejected.
///   - If `req` is not present in the matched key's `purpose_scopes`, admission is rejected.
/// - When `required_purpose_scope` is `None`:
///   - If the matched key has non-empty `purpose_scopes` (v2 scoped key), admission fails closed.
///   - Only legacy unscoped keys (`purpose_scopes.is_empty()`) are accepted without a scope.
#[allow(clippy::too_many_arguments)]
pub fn verify_envelope_with_trust_bundle_scoped(
    bundle: &KeyTrustBundleV1,
    authority_keys: &[TrustedKey],
    min_bundle_epoch: u64,
    envelope: &PreSignEnvelope,
    subject_sha256: &[u8; 32],
    base_options: &VerifyOptions,
    offline_sync: Option<&OfflineSyncPolicy>,
    required_purpose_scope: Option<&str>,
) -> Result<VerifyReport, PresignError> {
    if let Some(req_scope) = required_purpose_scope {
        validate_purpose_scope(req_scope)?;
    }

    let required_epoch = effective_min_bundle_epoch(min_bundle_epoch, offline_sync);
    verify_trust_bundle(bundle, authority_keys, required_epoch)?;

    if let Err(denial) =
        check_offline_sync_gate(base_options.now_unix, bundle.updated_at_unix, offline_sync)
    {
        return Err(match denial {
            OfflineSyncGateDenial::BundleClockRollback {
                now_unix,
                bundle_updated_at_unix,
            } => PresignError::InvalidField(format!(
                "trust_bundle_clock_rollback_detected: now_unix={now_unix} < bundle.updated_at_unix={bundle_updated_at_unix}"
            )),
            OfflineSyncGateDenial::SyncRequired => PresignError::InvalidField(
                "offline_sync_required: device must resync trust bundle before admission"
                    .to_owned(),
            ),
            OfflineSyncGateDenial::ZeroLastSyncUnix => PresignError::InvalidField(
                "offline_sync_invalid_last_sync_unix: must be > 0".to_owned(),
            ),
            OfflineSyncGateDenial::OfflineClockRollback {
                last_sync_unix,
                now_unix,
            } => PresignError::InvalidField(format!(
                "offline_clock_rollback_detected: last_sync_unix={last_sync_unix} > now_unix={now_unix}"
            )),
            OfflineSyncGateDenial::MissingLastSyncUnix => PresignError::InvalidField(
                "offline_sync_missing_last_sync_unix (fail-closed)".to_owned(),
            ),
            OfflineSyncGateDenial::Stale {
                elapsed_secs,
                max_staleness_secs,
            } => PresignError::InvalidField(format!(
                "offline_trust_bundle_stale: elapsed={elapsed_secs}s > max={max_staleness_secs}s (fail-closed until resync)"
            )),
        });
    }

    if let Err(RevocationPrecedenceDenial::KeyRevoked { index }) = check_revocation_precedence_bytes(
        &bundle.revocations,
        envelope.signer_key_id.as_bytes(),
        None,
    ) {
        let rev = &bundle.revocations[index];
        return Err(PresignError::InvalidField(format!(
            "key_revoked: key_id={} device={} epoch={} reason={}",
            envelope.signer_key_id, rev.device_id, rev.revocation_epoch, rev.reason
        )));
    }

    let managed = bundle
        .active_keys
        .iter()
        .find(|k| k.key_id == envelope.signer_key_id)
        .ok_or_else(|| PresignError::UntrustedSigner(envelope.signer_key_id.clone()))?;

    if let Err(denial) = check_revocation_precedence_bytes(
        &bundle.revocations,
        managed.key_id.as_bytes(),
        Some(managed.device_id.as_bytes()),
    ) {
        return Err(match denial {
            RevocationPrecedenceDenial::KeyRevoked { index } => {
                let rev = &bundle.revocations[index];
                PresignError::InvalidField(format!(
                    "key_revoked: key_id={} device={} epoch={} reason={}",
                    managed.key_id, rev.device_id, rev.revocation_epoch, rev.reason
                ))
            }
            RevocationPrecedenceDenial::DeviceRevoked { index } => {
                let dev_rev = &bundle.revocations[index];
                PresignError::InvalidField(format!(
                    "device_revoked: device={} epoch={} reason={}",
                    dev_rev.device_id, dev_rev.revocation_epoch, dev_rev.reason
                ))
            }
        });
    }

    if let Err(denial) = check_managed_key_temporal_window(
        base_options.now_unix,
        managed.not_before_unix,
        managed.not_after_unix,
        managed.grace_until_unix,
    ) {
        return Err(match denial {
            KeyTemporalDenial::InvalidWindow {
                not_before_unix,
                not_after_unix,
            } => PresignError::InvalidTemporalWindow {
                issued_at_unix: not_before_unix,
                expires_at_unix: not_after_unix,
            },
            KeyTemporalDenial::NotYetValid {
                now_unix,
                not_before_unix,
            } => PresignError::NotYetValid {
                now_unix,
                issued_at_unix: not_before_unix,
            },
            KeyTemporalDenial::Expired {
                now_unix,
                effective_expiry_unix,
            } => PresignError::Expired {
                now_unix,
                expires_at_unix: effective_expiry_unix,
            },
        });
    }

    if let Err(denial) = verify_purpose_scope_gate_bytes(
        &managed.purpose_scopes,
        required_purpose_scope.map(str::as_bytes),
    ) {
        return Err(match denial {
            PurposeScopeGateDenial::InvalidRequiredScope(_) => {
                PresignError::InvalidField("invalid required_purpose_scope".to_owned())
            }
            PurposeScopeGateDenial::TooManyKeyScopes
            | PurposeScopeGateDenial::InvalidKeyScope(_) => {
                PresignError::InvalidField(format!(
                    "purpose_scope_invalid: key_id={} carries invalid purpose_scopes",
                    managed.key_id
                ))
            }
            PurposeScopeGateDenial::PurposeScopeRequiredForScopedKey => {
                PresignError::InvalidField(format!(
                    "purpose_scope_required: key_id={} has purpose_scopes={:?} and key requires explicit purpose_scope verification",
                    managed.key_id, managed.purpose_scopes
                ))
            }
            PurposeScopeGateDenial::UnscopedKeyCannotSatisfyRequiredScope => {
                let req_scope = required_purpose_scope.unwrap_or_default();
                PresignError::InvalidField(format!(
                    "purpose_scope_denied: key_id={} is unscoped and cannot satisfy required_purpose_scope={req_scope}",
                    managed.key_id
                ))
            }
            PurposeScopeGateDenial::PurposeScopeNotGranted => {
                let req_scope = required_purpose_scope.unwrap_or_default();
                PresignError::InvalidField(format!(
                    "purpose_scope_denied: key_id={} scopes={:?} does not include required_purpose_scope={req_scope}",
                    managed.key_id, managed.purpose_scopes
                ))
            }
        });
    }

    let pk_bytes = decode_hex_fixed::<32>(&managed.public_key_hex, "public_key_hex")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| PresignError::InvalidField("invalid managed public key".to_owned()))?;

    let mut effective_opts = base_options.clone();
    effective_opts.trusted_keys = vec![TrustedKey {
        key_id: managed.key_id.clone(),
        verifying_key: vk,
    }];
    verify_envelope(envelope, subject_sha256, &effective_opts)
}

#[cfg(target_os = "macos")]
fn is_macos_standard_root_symlink(prefix: &Path) -> bool {
    let expected_target = match prefix.to_str() {
        Some("/tmp") => Path::new("private/tmp"),
        Some("/var") => Path::new("private/var"),
        Some("/etc") => Path::new("private/etc"),
        _ => return false,
    };
    fs::read_link(prefix)
        .map(|target| target == expected_target)
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn is_macos_standard_root_symlink(_prefix: &Path) -> bool {
    false
}

/// Pure-Rust fail-closed path guard rejecting parent directory traversal (`..`) and any
/// symlink component along the path prefix (except macOS's standard root system symlinks
/// `/tmp -> private/tmp`, `/var -> private/var`, `/etc -> private/etc`).
pub fn reject_symlink_ancestors_and_parent_traversal(path: &Path) -> Result<(), PresignError> {
    if path.as_os_str().is_empty() {
        return Err(PresignError::UnsafeTarget(
            "target path must not be empty".to_owned(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PresignError::UnsafeTarget(format!(
                "parent directory traversal ('..') rejected in path: {}",
                path.display()
            )));
        }
    }
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        prefix.push(comp.as_os_str());
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_standard_root_symlink(&prefix) {
                    return Err(PresignError::UnsafeTarget(format!(
                        "symlink component rejected in path {}: {}",
                        path.display(),
                        prefix.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Canonicalize the deepest existing ancestor of `path` and re-append any remaining
/// non-existent components so duplicate path aliasing can be detected even before creation.
fn canonical_parent_and_filename(path: &Path) -> Result<PathBuf, PresignError> {
    let file_name = path.file_name().ok_or_else(|| {
        PresignError::UnsafeTarget(format!(
            "target path has no valid file name: {}",
            path.display()
        ))
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(canon_parent) = fs::canonicalize(parent) {
        return Ok(canon_parent.join(file_name));
    }
    let mut tail = vec![file_name.to_os_string()];
    let mut cursor = parent;
    loop {
        if let Ok(canon) = fs::canonicalize(cursor) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Ok(out);
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(p), Some(seg)) => {
                tail.push(seg.to_os_string());
                cursor = if p.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    p
                };
            }
            _ => {
                let mut out = PathBuf::from(cursor);
                for seg in tail.into_iter().rev() {
                    out.push(seg);
                }
                return Ok(out);
            }
        }
    }
}

/// Open a regular non-symlink file with ancestor symlink/traversal rejection, preflight
/// `symlink_metadata`, `O_NOFOLLOW | O_NONBLOCK`, and bounded byte limit so FIFOs and
/// symlinks fail closed without blocking (R1-07, R1-11, R2A-11).
pub fn read_bounded_regular_string(path: &Path, max_bytes: u64) -> Result<String, PresignError> {
    reject_symlink_ancestors_and_parent_traversal(path)?;
    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "expected regular non-symlink file: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(PresignError::InvalidField(format!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(raw)
}

pub fn load_trust_bundle_file(path: &Path) -> Result<KeyTrustBundleV1, PresignError> {
    let raw = read_bounded_regular_string(path, MAX_TRUST_BUNDLE_BYTES)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Atomically persist bytes to a regular non-symlink target using ancestor symlink/traversal
/// rejection, a CSPRNG sibling temp file, `create_new(true)`, `O_NOFOLLOW`, explicit Unix
/// mode (`0o600`/`0o644`), parent/target non-symlink checks, `sync_all`, and `fs::rename`.
pub fn write_atomic_regular_file(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), PresignError> {
    #[cfg(not(unix))]
    let _ = unix_mode;

    reject_symlink_ancestors_and_parent_traversal(path)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PresignError::UnsafeTarget(format!(
                "parent directory must be a non-symlink directory: {}",
                parent.display()
            )));
        }
    } else {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PresignError::UnsafeTarget(format!(
                "refusing to overwrite symlink or non-regular file: {}",
                path.display()
            )));
        }
    }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        PresignError::UnsafeTarget(format!(
            "target path has no valid file name: {}",
            path.display()
        ))
    })?;
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|e| PresignError::InvalidKey(format!("CSPRNG failure: {e}")))?;
    let tmp = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        encode_hex(&nonce)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(unix_mode).custom_flags(O_NOFOLLOW_FLAG);
    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        if (unix_mode & 0o077) == 0 {
            f.set_permissions(fs::Permissions::from_mode(unix_mode))?;
        }
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Atomically persist a trust bundle using CSPRNG sibling temp file + `create_new` + `O_NOFOLLOW` + `0600` (R1-11).
pub fn save_trust_bundle_file(path: &Path, bundle: &KeyTrustBundleV1) -> Result<(), PresignError> {
    let mut bytes = serde_json::to_vec_pretty(bundle)?;
    bytes.push(b'\n');
    write_atomic_regular_file(path, &bytes, 0o600)
}

// ============================================================================
// 4-Node Key Rotation & Revocation Convergence Automation (Lv 83)
// ============================================================================

/// Shared pure Kani-verifiable production decision gate for per-node fleet convergence.
///
/// Called directly by BOTH `evaluate_fleet_bundle_convergence` and
/// `check_multinode_convergence_step` (zero dead/shadow verification code):
/// - `authority_epoch >= 1`
/// - `node_epoch == authority_epoch` (no stale or ahead/divergent node)
/// - `bundle_updated_at_unix > 0 && bundle_updated_at_unix <= now_unix` (no zero/future bundle clock)
/// - `node_last_sync_unix > 0 && node_last_sync_unix <= now_unix` (no zero/future sync clock)
/// - When `max_offline_staleness_secs` is `Some(max_s)`:
///   `now_unix - node_last_sync_unix <= max_s` AND `now_unix - bundle_updated_at_unix <= max_s`
/// - `!revoked_device_still_active` (Kill-Switch revocation converged)
pub fn check_fleet_node_convergence_gate(
    authority_epoch: u64,
    node_epoch: u64,
    node_last_sync_unix: u64,
    now_unix: u64,
    max_offline_staleness_secs: Option<u64>,
    bundle_updated_at_unix: u64,
    revoked_device_still_active: bool,
) -> Result<(), &'static str> {
    if authority_epoch < 1 {
        return Err("authority_epoch must be >= 1");
    }
    if node_epoch != authority_epoch {
        return Err("node_epoch diverges from authority_epoch");
    }
    if bundle_updated_at_unix == 0 || bundle_updated_at_unix > now_unix {
        return Err("bundle_updated_at_unix is zero or ahead of now_unix");
    }
    if node_last_sync_unix == 0 || node_last_sync_unix > now_unix {
        return Err("node_last_sync_unix is zero or ahead of now_unix");
    }
    if let Some(max_s) = max_offline_staleness_secs {
        if now_unix - node_last_sync_unix > max_s {
            return Err("node offline bundle exceeds max_offline_staleness_secs");
        }
        if now_unix - bundle_updated_at_unix > max_s {
            return Err("bundle updated_at_unix exceeds max_offline_staleness_secs");
        }
    }
    if revoked_device_still_active {
        return Err("revoked device still present in active_keys");
    }
    Ok(())
}

/// Pure Kani-verifiable 4-node convergence check delegating each node directly to
/// `check_fleet_node_convergence_gate`.
pub fn check_multinode_convergence_step(
    authority_epoch: u64,
    node_epochs: &[u64; 4],
    node_last_sync_unix: &[u64; 4],
    now_unix: u64,
    max_offline_staleness_secs: u64,
    revoked_device_present_in_active: &[bool; 4],
) -> Result<(), &'static str> {
    let mut i = 0;
    while i < 4 {
        check_fleet_node_convergence_gate(
            authority_epoch,
            node_epochs[i],
            node_last_sync_unix[i],
            now_unix,
            Some(max_offline_staleness_secs),
            node_last_sync_unix[i],
            revoked_device_present_in_active[i],
        )?;
        i += 1;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetNodeBundleInput {
    pub node_id: String,
    pub bundle_path: PathBuf,
    pub last_sync_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetNodeConvergenceReport {
    pub node_id: String,
    pub bundle_path: String,
    pub verified: bool,
    pub epoch_before: Option<u64>,
    pub epoch_after: Option<u64>,
    pub sha256_before: Option<String>,
    pub sha256_after: Option<String>,
    pub sha256_matches_authority: bool,
    pub stale_secs: Option<u64>,
    pub staleness_ok: bool,
    pub revocations_converged: bool,
    pub synced: bool,
    pub rollback_rejected: bool,
    pub converged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConvergenceReport {
    pub schema: String,
    pub authority_epoch: u64,
    pub authority_bundle_sha256: String,
    pub now_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_staleness_secs: Option<u64>,
    pub required_revoked_devices: Vec<String>,
    pub node_count: usize,
    pub synced_count: usize,
    pub converged_count: usize,
    pub converged: bool,
    pub nodes: Vec<FleetNodeConvergenceReport>,
}

fn bundle_satisfies_required_revocations(
    bundle: &KeyTrustBundleV1,
    required_revoked_devices: &[String],
) -> bool {
    // General invariant: no device-level revoked device may remain in active_keys.
    for rev in &bundle.revocations {
        if rev.scope == RevocationScope::Device
            && bundle
                .active_keys
                .iter()
                .any(|k| k.device_id == rev.device_id)
        {
            return false;
        }
    }
    // Required revocations must be explicitly recorded at Device scope and absent from active_keys.
    for req_dev in required_revoked_devices {
        let recorded = bundle
            .revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == *req_dev);
        let active_present = bundle.active_keys.iter().any(|k| k.device_id == *req_dev);
        if !recorded || active_present {
            return false;
        }
    }
    true
}

/// Evaluate (and optionally atomically converge) trust bundles across a fleet of `1..=16` nodes
/// against a cryptographically verified root authority bundle.
///
/// Pre-validates `auth_bundle` against `max_offline_staleness_secs` and `required_revoked_devices`,
/// rejects symlink ancestors / `..` traversal and duplicate node bundle paths (canonical path +
/// Unix `(dev, ino)`), and verifies every node input BEFORE mutating any file on disk. If any
/// pre-validation gate fails, ZERO files are written and `converged` is `false`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fleet_bundle_convergence(
    authority_bundle_path: &Path,
    authority_keys: &[TrustedKey],
    nodes: &[FleetNodeBundleInput],
    now_unix: u64,
    max_offline_staleness_secs: Option<u64>,
    required_revoked_devices: &[String],
    sync_to_latest: bool,
) -> Result<FleetConvergenceReport, PresignError> {
    if nodes.is_empty() || nodes.len() > MAX_FLEET_CONVERGENCE_NODES {
        return Err(PresignError::InvalidField(format!(
            "fleet convergence node count must be 1..={MAX_FLEET_CONVERGENCE_NODES}, got {}",
            nodes.len()
        )));
    }
    reject_symlink_ancestors_and_parent_traversal(authority_bundle_path)?;
    let auth_meta = fs::symlink_metadata(authority_bundle_path)?;
    if auth_meta.file_type().is_symlink() || !auth_meta.file_type().is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "authority trust bundle must be a regular non-symlink file: {}",
            authority_bundle_path.display()
        )));
    }
    let auth_canon_path = canonical_parent_and_filename(authority_bundle_path)?;

    let mut seen_nodes = HashSet::with_capacity(nodes.len());
    let mut seen_canon_paths = HashSet::with_capacity(nodes.len() + 1);
    seen_canon_paths.insert(auth_canon_path);
    #[cfg(unix)]
    let mut seen_dev_inos: HashSet<(u64, u64)> = HashSet::with_capacity(nodes.len() + 1);
    #[cfg(unix)]
    seen_dev_inos.insert((auth_meta.dev(), auth_meta.ino()));

    for node in nodes {
        validate_key_id(&node.node_id)?;
        if !seen_nodes.insert(node.node_id.clone()) {
            return Err(PresignError::InvalidField(format!(
                "duplicate fleet node_id: {}",
                node.node_id
            )));
        }
        reject_symlink_ancestors_and_parent_traversal(&node.bundle_path)?;
        let canon_path = canonical_parent_and_filename(&node.bundle_path)?;
        if !seen_canon_paths.insert(canon_path) {
            return Err(PresignError::UnsafeTarget(format!(
                "duplicate or authority-aliased fleet node bundle path: {}",
                node.bundle_path.display()
            )));
        }
        match fs::symlink_metadata(&node.bundle_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(PresignError::UnsafeTarget(format!(
                        "fleet node bundle must be a regular non-symlink file: {}",
                        node.bundle_path.display()
                    )));
                }
                #[cfg(unix)]
                if !seen_dev_inos.insert((meta.dev(), meta.ino())) {
                    return Err(PresignError::UnsafeTarget(format!(
                        "duplicate or authority-aliased fleet node bundle inode (dev={}, ino={}): {}",
                        meta.dev(),
                        meta.ino(),
                        node.bundle_path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    for dev_id in required_revoked_devices {
        validate_key_id(dev_id)?;
    }

    let auth_bundle = load_trust_bundle_file(authority_bundle_path)?;
    let auth_rep = verify_trust_bundle(&auth_bundle, authority_keys, 1)?;
    if auth_bundle.updated_at_unix == 0 || now_unix < auth_bundle.updated_at_unix {
        return Err(PresignError::InvalidField(format!(
            "authority trust bundle clock invalid or rollback: now_unix={now_unix}, authority.updated_at_unix={}",
            auth_bundle.updated_at_unix
        )));
    }

    // Phase 1: Pre-load & verify every node bundle and pre-validate authority freshness &
    // required revocations BEFORE mutating any node bundle file on disk (R1-07).
    let auth_revocations_ok =
        bundle_satisfies_required_revocations(&auth_bundle, required_revoked_devices);
    let auth_gate_ok = check_fleet_node_convergence_gate(
        auth_bundle.bundle_epoch,
        auth_bundle.bundle_epoch,
        auth_bundle.updated_at_unix,
        now_unix,
        max_offline_staleness_secs,
        auth_bundle.updated_at_unix,
        !auth_revocations_ok,
    )
    .is_ok();

    let mut preloaded = Vec::with_capacity(nodes.len());
    let mut all_nodes_sync_eligible = true;
    for node in nodes {
        let loaded_res = load_trust_bundle_file(&node.bundle_path)
            .and_then(|b| verify_trust_bundle(&b, authority_keys, 1).map(|r| (b, r)));
        match &loaded_res {
            Ok((nb, nr)) => {
                if nb.bundle_epoch > auth_bundle.bundle_epoch {
                    all_nodes_sync_eligible = false;
                } else if nb.bundle_epoch == auth_bundle.bundle_epoch {
                    if nr.bundle_sha256 != auth_rep.bundle_sha256 {
                        all_nodes_sync_eligible = false;
                    } else {
                        let effective_last_sync_unix =
                            node.last_sync_unix.unwrap_or(nb.updated_at_unix);
                        let node_revocations_ok =
                            bundle_satisfies_required_revocations(nb, required_revoked_devices);
                        if check_fleet_node_convergence_gate(
                            auth_bundle.bundle_epoch,
                            nb.bundle_epoch,
                            effective_last_sync_unix,
                            now_unix,
                            max_offline_staleness_secs,
                            nb.updated_at_unix,
                            !node_revocations_ok,
                        )
                        .is_err()
                        {
                            all_nodes_sync_eligible = false;
                        }
                    }
                }
                if let Some(ts) = node.last_sync_unix {
                    if ts == 0 || ts > now_unix {
                        all_nodes_sync_eligible = false;
                    }
                }
            }
            Err(_) => {
                all_nodes_sync_eligible = false;
            }
        }
        preloaded.push(loaded_res);
    }

    let allow_writes = sync_to_latest && auth_gate_ok && all_nodes_sync_eligible;

    let mut node_reports = Vec::with_capacity(nodes.len());
    let mut synced_count = 0usize;
    let mut converged_count = 0usize;

    for (node, loaded_res) in nodes.iter().zip(preloaded) {
        let bundle_path_str = node.bundle_path.display().to_string();
        let (node_bundle, node_rep) = match loaded_res {
            Ok(pair) => pair,
            Err(err) => {
                node_reports.push(FleetNodeConvergenceReport {
                    node_id: node.node_id.clone(),
                    bundle_path: bundle_path_str,
                    verified: false,
                    epoch_before: None,
                    epoch_after: None,
                    sha256_before: None,
                    sha256_after: None,
                    sha256_matches_authority: false,
                    stale_secs: None,
                    staleness_ok: false,
                    revocations_converged: false,
                    synced: false,
                    rollback_rejected: false,
                    converged: false,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };

        let epoch_before = node_bundle.bundle_epoch;
        let sha256_before = node_rep.bundle_sha256.clone();

        let mut effective_bundle = node_bundle;
        let mut effective_sha256 = node_rep.bundle_sha256;
        let mut synced = false;
        let mut rollback_rejected = false;
        let mut error_msg: Option<String> = None;

        if effective_bundle.bundle_epoch > auth_bundle.bundle_epoch {
            rollback_rejected = true;
            error_msg = Some(format!(
                "rollback rejected: node epoch {} > authority epoch {}",
                effective_bundle.bundle_epoch, auth_bundle.bundle_epoch
            ));
        } else if effective_bundle.bundle_epoch < auth_bundle.bundle_epoch {
            if allow_writes {
                save_trust_bundle_file(&node.bundle_path, &auth_bundle)?;
                effective_bundle = auth_bundle.clone();
                effective_sha256 = auth_rep.bundle_sha256.clone();
                synced = true;
                synced_count += 1;
            } else if sync_to_latest {
                error_msg = Some(if !auth_revocations_ok {
                    "sync aborted before writes: authority bundle does not satisfy required_revoked_devices".to_owned()
                } else if !auth_gate_ok {
                    "sync aborted before writes: authority bundle failed offline staleness pre-validation".to_owned()
                } else {
                    "sync aborted before writes: fleet pre-validation failed on one or more nodes"
                        .to_owned()
                });
            } else {
                error_msg = Some(format!(
                    "stale node bundle: node epoch {} < authority epoch {}",
                    effective_bundle.bundle_epoch, auth_bundle.bundle_epoch
                ));
            }
        } else if effective_sha256 != auth_rep.bundle_sha256 {
            error_msg = Some(format!(
                "bundle digest equivocation at epoch {}: node sha256={} != authority sha256={}",
                effective_bundle.bundle_epoch, effective_sha256, auth_rep.bundle_sha256
            ));
        }

        let sha256_matches_authority = effective_sha256 == auth_rep.bundle_sha256;
        let effective_last_sync_unix = if synced {
            effective_bundle.updated_at_unix
        } else {
            node.last_sync_unix
                .unwrap_or(effective_bundle.updated_at_unix)
        };

        let revocations_converged =
            bundle_satisfies_required_revocations(&effective_bundle, required_revoked_devices);

        let gate_res = check_fleet_node_convergence_gate(
            auth_bundle.bundle_epoch,
            effective_bundle.bundle_epoch,
            effective_last_sync_unix,
            now_unix,
            max_offline_staleness_secs,
            effective_bundle.updated_at_unix,
            !revocations_converged,
        );

        let (stale_secs, staleness_ok) = if effective_bundle.updated_at_unix > 0
            && effective_bundle.updated_at_unix <= now_unix
            && effective_last_sync_unix > 0
            && effective_last_sync_unix <= now_unix
        {
            let elapsed = (now_unix - effective_last_sync_unix)
                .max(now_unix - effective_bundle.updated_at_unix);
            let ok = match max_offline_staleness_secs {
                Some(max_s) => elapsed <= max_s,
                None => true,
            };
            (Some(elapsed), ok)
        } else {
            (None, false)
        };

        if let Err(gate_err) = gate_res {
            if error_msg.is_none() {
                error_msg = Some(gate_err.to_owned());
            }
        }

        let node_converged = !rollback_rejected && sha256_matches_authority && gate_res.is_ok();

        if node_converged {
            converged_count += 1;
        }

        node_reports.push(FleetNodeConvergenceReport {
            node_id: node.node_id.clone(),
            bundle_path: bundle_path_str,
            verified: true,
            epoch_before: Some(epoch_before),
            epoch_after: Some(effective_bundle.bundle_epoch),
            sha256_before: Some(sha256_before),
            sha256_after: Some(effective_sha256),
            sha256_matches_authority,
            stale_secs,
            staleness_ok,
            revocations_converged,
            synced,
            rollback_rejected,
            converged: node_converged,
            error: error_msg,
        });
    }

    let all_converged = converged_count == nodes.len();

    Ok(FleetConvergenceReport {
        schema: FLEET_CONVERGENCE_SCHEMA_V1.to_owned(),
        authority_epoch: auth_bundle.bundle_epoch,
        authority_bundle_sha256: auth_rep.bundle_sha256,
        now_unix,
        max_offline_staleness_secs,
        required_revoked_devices: required_revoked_devices.to_vec(),
        node_count: nodes.len(),
        synced_count,
        converged_count,
        converged: all_converged,
        nodes: node_reports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{generate_keypair, sign_payload, SignRequest};
    use crate::types::{DefenseLayer, SubjectKind};

    fn make_trusted_authority(kp: &crate::sign::KeypairMaterial) -> TrustedKey {
        TrustedKey {
            key_id: kp.key_id.clone(),
            verifying_key: kp.verifying_key,
        }
    }

    #[test]
    fn rotation_grace_window_zero_disruption_and_immediate_cross_device_kill_switch() {
        let now = 1_800_000_000u64;
        let hub_root = generate_keypair("mac-mini-root").unwrap();
        let rogue_root = generate_keypair("rogue-attacker").unwrap();
        let mb_k1 = generate_keypair("macbook-k1").unwrap();
        let mb_k2 = generate_keypair("macbook-k2").unwrap();
        let mb_k3 = generate_keypair("macbook-k3").unwrap();
        let pi_k1 = generate_keypair("pi-node-k1").unwrap();

        let authorities = vec![make_trusted_authority(&hub_root)];

        let b1 = init_trust_bundle(
            &hub_root.key_id,
            &hub_root.signing_key,
            vec![
                ManagedDeviceKey {
                    key_id: mb_k1.key_id.clone(),
                    device_id: "macbook".to_owned(),
                    public_key_hex: encode_hex(mb_k1.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: vec![],
                },
                ManagedDeviceKey {
                    key_id: pi_k1.key_id.clone(),
                    device_id: "pi-node".to_owned(),
                    public_key_hex: encode_hex(pi_k1.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: vec![],
                },
            ],
            now,
        )
        .unwrap();

        let b2 = rotate_device_key(
            &b1,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k2.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k2.verifying_key.as_bytes()),
                not_before_unix: now,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            },
            300,
            now + 10,
        )
        .unwrap();
        assert_eq!(b2.bundle_epoch, 2);

        let subject = sha256_bytes(b"policy-payload-v1");
        let env_k1 = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1, DefenseLayer::L6],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: mb_k1.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &mb_k1.signing_key,
        )
        .unwrap();
        let env_k2 = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1, DefenseLayer::L6],
                host_binding: None,
                monotonic_epoch: 2,
                issued_at_unix: now + 10,
                expires_at_unix: now + 3610,
                signer_key_id: mb_k2.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &mb_k2.signing_key,
        )
        .unwrap();

        // Grace window: both old k1 and new k2 succeed (0 disruption).
        let opts_grace = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 100,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k1,
            &subject,
            &opts_grace,
            None
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k2,
            &subject,
            &opts_grace,
            None
        )
        .is_ok());

        // Post-grace: old k1 rejected, new k2 passes.
        let mut opts_post_grace = opts_grace.clone();
        opts_post_grace.now_unix = now + 350;
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k1,
            &subject,
            &opts_post_grace,
            None
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            1,
            &env_k2,
            &subject,
            &opts_post_grace,
            None
        )
        .is_ok());

        // R1-06: Offline staleness AND clock rollback (`last_sync_unix > now_unix`) both fail closed.
        let stale_sync = OfflineSyncPolicy {
            max_offline_staleness_secs: Some(300),
            last_sync_unix: Some(now),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&stale_sync)
        )
        .is_err());
        let future_clock_sync = OfflineSyncPolicy {
            max_offline_staleness_secs: Some(300),
            last_sync_unix: Some(now + 9999),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&future_clock_sync)
        )
        .is_err());
        let sync_req_only = OfflineSyncPolicy {
            max_offline_staleness_secs: None,
            last_sync_unix: None,
            last_verified_bundle_epoch: 2,
            sync_required: true,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&sync_req_only)
        )
        .is_err());

        // R1-05: Revoke MacBook device -> explicit Device tombstone recorded & re-rotation forbidden.
        let b3 = revoke_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            None,
            Some("macbook"),
            "lost_device_killswitch",
            now + 400,
        )
        .unwrap();
        assert_eq!(b3.bundle_epoch, 3);
        assert!(b3
            .revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == "macbook"));

        // Attempting to rotate a new key onto revoked device `macbook` MUST fail closed.
        assert!(rotate_device_key(
            &b3,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k3.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k3.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            },
            300,
            now + 410,
        )
        .is_err());

        // Attempting to reuse revoked public key under another device/key_id MUST fail closed.
        assert!(rotate_device_key(
            &b3,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: "reused-pk-key".to_owned(),
                device_id: "pi-node".to_owned(),
                public_key_hex: encode_hex(mb_k2.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            },
            300,
            now + 410,
        )
        .is_err());

        // Tampering `prev` on disk (dropping revocation entry) MUST be rejected before re-signing.
        let mut tampered_prev = b3.clone();
        tampered_prev.revocations.clear();
        assert!(rotate_device_key(
            &tampered_prev,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: mb_k3.key_id.clone(),
                device_id: "macbook".to_owned(),
                public_key_hex: encode_hex(mb_k3.verifying_key.as_bytes()),
                not_before_unix: now + 410,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            },
            300,
            now + 410,
        )
        .is_err());

        // Forged revocation with rogue key MUST fail (cannot even verify prev signed by hub_root).
        assert!(revoke_device_key(
            &b2,
            &rogue_root.key_id,
            &rogue_root.signing_key,
            None,
            Some("pi-node"),
            "forged_dos",
            now + 405,
        )
        .is_err());

        // Verify revoked envelope & epoch rollback are rejected.
        let mut opts_revoked = opts_grace.clone();
        opts_revoked.now_unix = now + 410;
        assert!(verify_envelope_with_trust_bundle(
            &b3,
            &authorities,
            3,
            &env_k2,
            &subject,
            &opts_revoked,
            None
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            3,
            &env_k2,
            &subject,
            &opts_revoked,
            None
        )
        .is_err());

        // R2A-08: Clock rollback (`now_unix < bundle.updated_at_unix`) MUST fail closed even without OfflineSyncPolicy.
        let mut opts_rollback = opts_grace.clone();
        opts_rollback.now_unix = b2.updated_at_unix - 1;
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_rollback,
            None
        )
        .is_err());

        // R2A-08: Standalone `last_sync_unix > now_unix` MUST fail closed even if `max_offline_staleness_secs` is None.
        let last_sync_only_rollback = OfflineSyncPolicy {
            max_offline_staleness_secs: None,
            last_sync_unix: Some(opts_post_grace.now_unix + 60),
            last_verified_bundle_epoch: 2,
            sync_required: false,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b2,
            &authorities,
            2,
            &env_k2,
            &subject,
            &opts_post_grace,
            Some(&last_sync_only_rollback)
        )
        .is_err());

        // R2A-09: Duplicate active public_key_hex under a different key_id MUST be rejected.
        assert!(rotate_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            ManagedDeviceKey {
                key_id: "alias-of-pi".to_owned(),
                device_id: "other-device".to_owned(),
                public_key_hex: encode_hex(pi_k1.verifying_key.as_bytes()),
                not_before_unix: now + 20,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            },
            300,
            now + 20,
        )
        .is_err());

        // R2A-09: Revoking with BOTH target_device_id AND a rotated-out target_key_id MUST record BOTH tombstones.
        let b_dual_rev = revoke_device_key(
            &b2,
            &hub_root.key_id,
            &hub_root.signing_key,
            Some("macbook-retired-k0"),
            Some("macbook"),
            "dual_revocation_test",
            now + 400,
        )
        .unwrap();
        assert!(b_dual_rev
            .revocations
            .iter()
            .any(|r| r.scope == RevocationScope::Device && r.device_id == "macbook"));
        assert!(b_dual_rev.revocations.iter().any(|r| {
            r.scope == RevocationScope::Key
                && r.key_id.as_deref() == Some("macbook-retired-k0")
                && r.device_id == "macbook"
        }));
    }

    #[test]
    fn purpose_scope_validation_rejects_wildcards_uppercase_and_unsorted() {
        for valid in [
            "backup",
            "log_ship",
            "admin",
            "proxy_mesh",
            "exec_admission",
            "a.b-c_0",
        ] {
            assert!(
                validate_purpose_scope(valid).is_ok(),
                "should allow {valid}"
            );
        }
        for invalid in [
            "",
            "*",
            "?",
            "backup*",
            "admin?",
            "all",
            "Admin",
            "backup admin",
            "backup/admin",
            "backup:admin",
            &"a".repeat(65),
        ] {
            assert!(
                validate_purpose_scope(invalid).is_err(),
                "must reject {invalid}"
            );
        }

        let norm = normalize_purpose_scopes(&[
            "proxy_mesh".to_owned(),
            "backup".to_owned(),
            "backup".to_owned(),
            "admin".to_owned(),
        ])
        .unwrap();
        assert_eq!(norm, vec!["admin", "backup", "proxy_mesh"]);
        assert!(validate_canonical_purpose_scopes(&norm).is_ok());

        // Unsorted and duplicate canonical slices must be rejected.
        assert!(
            validate_canonical_purpose_scopes(&["backup".to_owned(), "admin".to_owned()]).is_err()
        );
        assert!(
            validate_canonical_purpose_scopes(&["backup".to_owned(), "backup".to_owned()]).is_err()
        );
    }

    #[test]
    fn v1_backward_compat_exact_canonical_bytes_and_legacy_json_deserialization() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let dev = generate_keypair("dev-k1").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: dev.key_id.clone(),
                device_id: "node-1".to_owned(),
                public_key_hex: encode_hex(dev.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();

        assert_eq!(b1.schema_version, TRUST_BUNDLE_SCHEMA_V1);

        // Serialized JSON must omit `purpose_scopes` when empty (100% v1 wire compatibility).
        let json = serde_json::to_string(&b1).unwrap();
        assert!(
            !json.contains("purpose_scopes"),
            "empty purpose_scopes must be omitted from v1 JSON: {json}"
        );

        // Deserializing legacy v1 JSON without `purpose_scopes` verifies identically.
        let reloaded: KeyTrustBundleV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded, b1);
        verify_trust_bundle(&reloaded, &authorities, 1).unwrap();

        // Exact v1 canonical bytes check: starts with TRUST_BUNDLE_DOMAIN_V1 and contains no trailing scope fields.
        let canonical = canonical_trust_bundle_bytes(&reloaded).unwrap();
        assert!(canonical.starts_with(TRUST_BUNDLE_DOMAIN_V1));
        let mut expected = Vec::new();
        expected.extend_from_slice(TRUST_BUNDLE_DOMAIN_V1);
        push_len_prefixed(&mut expected, TRUST_BUNDLE_SCHEMA_V1.as_bytes()).unwrap();
        push_len_prefixed(&mut expected, root.key_id.as_bytes()).unwrap();
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&now.to_be_bytes());
        expected.extend_from_slice(&1u32.to_be_bytes());
        push_len_prefixed(&mut expected, dev.key_id.as_bytes()).unwrap();
        push_len_prefixed(&mut expected, b"node-1").unwrap();
        expected.extend_from_slice(dev.verifying_key.as_bytes());
        expected.extend_from_slice(&(now - 60).to_be_bytes());
        expected.extend_from_slice(&(now + 86_400).to_be_bytes());
        expected.push(0); // grace_until_unix: None
        expected.push(0); // rotated_from_key_id: None
        expected.extend_from_slice(&0u32.to_be_bytes()); // revocations: 0
        assert_eq!(canonical, expected);

        // Legacy unscoped v1 key passes unscoped verify, MUST fail closed when a scope is required.
        let subject = sha256_bytes(b"backup-archive");
        let env = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: dev.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &dev.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };
        assert!(verify_envelope_with_trust_bundle(
            &b1,
            &authorities,
            1,
            &env,
            &subject,
            &opts,
            None
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b1,
            &authorities,
            1,
            &env,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_err());
    }

    #[test]
    fn purpose_scope_isolation_and_downgrade_stripping_attacks_rejected() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let backup_kp = generate_keypair("k-backup").unwrap();
        let admin_kp = generate_keypair("k-admin").unwrap();
        let backup_kp2 = generate_keypair("k-backup-v2").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b_v2 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![
                ManagedDeviceKey {
                    key_id: backup_kp.key_id.clone(),
                    device_id: "storage-node".to_owned(),
                    public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    // Unsorted + duplicate input is normalized canonically on init.
                    purpose_scopes: vec![
                        "log_ship".to_owned(),
                        "backup".to_owned(),
                        "backup".to_owned(),
                    ],
                },
                ManagedDeviceKey {
                    key_id: admin_kp.key_id.clone(),
                    device_id: "control-node".to_owned(),
                    public_key_hex: encode_hex(admin_kp.verifying_key.as_bytes()),
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: vec!["admin".to_owned()],
                },
            ],
            now,
        )
        .unwrap();

        assert_eq!(b_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);
        assert_eq!(
            b_v2.active_keys[0].purpose_scopes,
            vec!["backup", "log_ship"]
        );
        verify_trust_bundle(&b_v2, &authorities, 1).unwrap();

        let subject = sha256_bytes(b"op-payload");
        let env_backup = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: backup_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &backup_kp.signing_key,
        )
        .unwrap();
        let env_admin = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: admin_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &admin_kp.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };

        // Scope isolation: backup key allowed for backup & log_ship, rejected for admin.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("log_ship")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_backup,
            &subject,
            &opts,
            None,
            Some("admin")
        )
        .is_err());

        // Admin key allowed for admin, rejected for backup or wildcard.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("admin")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_admin,
            &subject,
            &opts,
            None,
            Some("*")
        )
        .is_err());

        // Attack 1: Strip purpose_scopes while keeping v2 -> signature MUST fail.
        let mut stripped_v2 = b_v2.clone();
        stripped_v2.active_keys[0].purpose_scopes.clear();
        assert!(matches!(
            verify_trust_bundle(&stripped_v2, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 2: Strip purpose_scopes AND downgrade schema_version v2 -> v1 -> signature MUST fail.
        let mut downgraded_v1 = b_v2.clone();
        downgraded_v1.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
        for k in &mut downgraded_v1.active_keys {
            k.purpose_scopes.clear();
        }
        assert!(matches!(
            verify_trust_bundle(&downgraded_v1, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 3: Expand backup key's scopes to include admin -> signature MUST fail.
        let mut escalated = b_v2.clone();
        escalated.active_keys[0].purpose_scopes = vec![
            "admin".to_owned(),
            "backup".to_owned(),
            "log_ship".to_owned(),
        ];
        assert!(matches!(
            verify_trust_bundle(&escalated, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Attack 4: Inject scopes into a v1 bundle without upgrading schema -> invariant MUST fail.
        let mut bad_v1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: backup_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        bad_v1.active_keys[0].purpose_scopes = vec!["backup".to_owned()];
        assert!(verify_trust_bundle(&bad_v1, &authorities, 1).is_err());

        // Attack 5: Upgrade v1 bundle schema_version to v2 without re-signing -> signature MUST fail.
        let mut forged_upgrade = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: backup_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        forged_upgrade.schema_version = TRUST_BUNDLE_SCHEMA_V2.to_owned();
        assert!(matches!(
            verify_trust_bundle(&forged_upgrade, &authorities, 1),
            Err(PresignError::SignatureInvalid)
        ));

        // Rotation preserves v2 schema and enforces new scopes cleanly.
        let b_rot = rotate_device_key(
            &b_v2,
            &root.key_id,
            &root.signing_key,
            ManagedDeviceKey {
                key_id: backup_kp2.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(backup_kp2.verifying_key.as_bytes()),
                not_before_unix: now + 5,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec!["exec_admission".to_owned()],
            },
            300,
            now + 5,
        )
        .unwrap();
        assert_eq!(b_rot.schema_version, TRUST_BUNDLE_SCHEMA_V2);
        let env_rot = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 2,
                issued_at_unix: now + 5,
                expires_at_unix: now + 3605,
                signer_key_id: backup_kp2.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &backup_kp2.signing_key,
        )
        .unwrap();
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_rot,
            &authorities,
            2,
            &env_rot,
            &subject,
            &opts,
            None,
            Some("exec_admission")
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_rot,
            &authorities,
            2,
            &env_rot,
            &subject,
            &opts,
            None,
            Some("backup")
        )
        .is_err());
    }

    #[test]
    fn scoped_v2_key_fails_closed_when_required_purpose_scope_is_none() {
        let now = 1_800_000_000u64;
        let root = generate_keypair("root-auth").unwrap();
        let scoped_kp = generate_keypair("k-backup-only").unwrap();
        let legacy_kp = generate_keypair("k-legacy-v1").unwrap();
        let authorities = vec![make_trusted_authority(&root)];

        let b_v2 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: scoped_kp.key_id.clone(),
                device_id: "storage-node".to_owned(),
                public_key_hex: encode_hex(scoped_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec!["backup".to_owned()],
            }],
            now,
        )
        .unwrap();
        assert_eq!(b_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);

        let b_v1 = init_trust_bundle(
            &root.key_id,
            &root.signing_key,
            vec![ManagedDeviceKey {
                key_id: legacy_kp.key_id.clone(),
                device_id: "legacy-node".to_owned(),
                public_key_hex: encode_hex(legacy_kp.verifying_key.as_bytes()),
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: vec![],
            }],
            now,
        )
        .unwrap();
        assert_eq!(b_v1.schema_version, TRUST_BUNDLE_SCHEMA_V1);

        let subject = sha256_bytes(b"backup-payload-r1-01");
        let env_scoped = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: scoped_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &scoped_kp.signing_key,
        )
        .unwrap();
        let env_legacy = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                signer_key_id: legacy_kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &legacy_kp.signing_key,
        )
        .unwrap();
        let opts = VerifyOptions {
            trusted_keys: vec![],
            now_unix: now + 10,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
        };

        // R1-01: Calling verify_envelope_with_trust_bundle (required_purpose_scope = None)
        // MUST reject an envelope signed by a v2 scoped key.
        let err = verify_envelope_with_trust_bundle(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
        )
        .unwrap_err();
        match err {
            PresignError::InvalidField(msg) => {
                assert!(
                    msg.contains("requires explicit purpose_scope verification"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected InvalidField for omitted purpose_scope, got {other:?}"),
        }

        // Direct scoped call with None also fails closed; explicit matching scope passes.
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
            None,
        )
        .is_err());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v2,
            &authorities,
            1,
            &env_scoped,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_ok());

        // Legacy unscoped v1 key still passes when required_purpose_scope is None,
        // and still fails closed when required_purpose_scope is Some(_).
        assert!(verify_envelope_with_trust_bundle(
            &b_v1,
            &authorities,
            1,
            &env_legacy,
            &subject,
            &opts,
            None,
        )
        .is_ok());
        assert!(verify_envelope_with_trust_bundle_scoped(
            &b_v1,
            &authorities,
            1,
            &env_legacy,
            &subject,
            &opts,
            None,
            Some("backup"),
        )
        .is_err());
    }
}
