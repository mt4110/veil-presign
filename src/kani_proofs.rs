//! Direct production-code Kani verification harnesses for `veil-presign`.
//!
//! Every harness here invokes the actual production functions exported by
//! `crate::canonical`, `crate::rotation`, and `crate::verify` (zero boolean shadow models).

use crate::canonical::{
    ct_eq_32, decode_hex_bytes_fixed, encode_hex_into, is_valid_key_id_byte, validate_key_id_bytes,
    validate_layers, write_canonical_header_fixed, write_canonical_header_fixed_bytes,
    CanonicalHeaderBuf, CANONICAL_HEADER_CAPACITY, DOMAIN_PREFIX, MAX_KEY_ID_LEN,
};
use crate::rotation::{
    advance_bundle_epoch, check_bundle_epoch_monotonic, check_fleet_node_convergence_gate,
    check_managed_key_temporal_window, check_multinode_convergence_step, check_offline_sync_gate,
    check_revocation_precedence_bytes, compute_effective_expiry_unix,
    compute_rotated_grace_until_unix, is_strictly_ascending_scope_bytes,
    is_valid_purpose_scope_byte, parse_trust_bundle_schema_bytes, scope_bytes_eq,
    select_next_trust_bundle_schema, validate_canonical_purpose_scopes_bytes,
    validate_purpose_scope_bytes, validate_schema_purpose_scopes_bytes,
    verify_purpose_scope_gate_bytes, ManagedDeviceKey, OfflineSyncPolicy, PurposeScopeGateDenial,
    PurposeScopeValidationError, RevocationEntryBytes, RevocationPrecedenceDenial, RevocationScope,
    SchemaScopeCompatError, TrustBundleSchemaVersion, MAX_PURPOSE_SCOPES_PER_KEY,
    MAX_PURPOSE_SCOPE_LEN, TRUST_BUNDLE_SCHEMA_V1, TRUST_BUNDLE_SCHEMA_V2,
};
use crate::tpm2_protocol::{
    check_pcr_baseline_or_signed_transition, is_nv_safe_tpm2_command, validate_pcr_selection_mask,
    validate_sign_handle, validate_transient_handle, PcrBaselineVerdict, PcrPlannedTransitionCheck,
    DEFAULT_TPM2_PERSISTENT_AK_HANDLE, TPM2_CC_CREATE_PRIMARY, TPM2_CC_FLUSH_CONTEXT,
    TPM2_CC_GET_CAPABILITY, TPM2_CC_PCR_READ, TPM2_CC_QUOTE, TPM2_CC_READ_PUBLIC,
    TPM_HT_PERSISTENT_MAX, TPM_HT_PERSISTENT_MIN, TPM_HT_TRANSIENT_MAX, TPM_HT_TRANSIENT_MIN,
    TPM_RH_NULL, TPM_RH_OWNER,
};
use crate::types::{DefenseLayer, HostBinding, HostContext, SubjectKind, SCHEMA_VERSION_V1};
use crate::verify::{verify_host_binding, verify_temporal_and_epoch};

fn layer_from_index(idx: u8) -> DefenseLayer {
    match idx % 7 {
        0 => DefenseLayer::L1,
        1 => DefenseLayer::L2,
        2 => DefenseLayer::L3,
        3 => DefenseLayer::L4,
        4 => DefenseLayer::L5,
        5 => DefenseLayer::L6,
        _ => DefenseLayer::L7,
    }
}

fn subject_kind_from_index(idx: u8) -> SubjectKind {
    match idx % 7 {
        0 => SubjectKind::Binary,
        1 => SubjectKind::Policy,
        2 => SubjectKind::McpManifest,
        3 => SubjectKind::Script,
        4 => SubjectKind::Migration,
        5 => SubjectKind::DecoyPack,
        _ => SubjectKind::IncidentSpec,
    }
}

/// Proof 1: Production `verify_temporal_and_epoch` is strictly fail-closed on schema version,
/// zero epoch, rollback (`epoch < min_epoch`), inverted TTL (`expires <= issued`), pre-issue,
/// and expiry (`now >= expires`).
#[kani::proof]
fn proof_prod_temporal_and_epoch_fail_closed() {
    let schema_version: u32 = kani::any();
    let monotonic_epoch: u64 = kani::any();
    let issued_at: u64 = kani::any();
    let expires_at: u64 = kani::any();
    let now: u64 = kani::any();
    let min_epoch: u64 = kani::any();

    let res = verify_temporal_and_epoch(
        schema_version,
        monotonic_epoch,
        issued_at,
        expires_at,
        now,
        min_epoch,
    );

    let should_pass = schema_version == SCHEMA_VERSION_V1
        && monotonic_epoch >= 1
        && monotonic_epoch >= min_epoch
        && expires_at > issued_at
        && now >= issued_at
        && now < expires_at;

    assert!(res.is_ok() == should_pass);
}

/// Proof 2: Production `verify_host_binding` rejects any missing host context or any
/// `(linux_dev, linux_ino)` mismatch whenever those fields are bound.
#[kani::proof]
fn proof_prod_host_binding_dev_ino_fail_closed() {
    let bind_dev: Option<u64> = kani::any();
    let bind_ino: Option<u64> = kani::any();
    let has_ctx: bool = kani::any();
    let actual_dev: Option<u64> = kani::any();
    let actual_ino: Option<u64> = kani::any();

    let binding = HostBinding {
        os: None,
        arch: None,
        workload_id: None,
        linux_dev: bind_dev,
        linux_ino: bind_ino,
    };
    let ctx = if has_ctx {
        Some(HostContext {
            os: None,
            arch: None,
            workload_id: None,
            linux_dev: actual_dev,
            linux_ino: actual_ino,
        })
    } else {
        None
    };

    let res = verify_host_binding(Some(&binding), ctx.as_ref());
    let expected_ok = if binding.is_empty() {
        true
    } else if !has_ctx {
        false
    } else {
        let dev_ok = match bind_dev {
            Some(d) => actual_dev == Some(d),
            None => true,
        };
        let ino_ok = match bind_ino {
            Some(i) => actual_ino == Some(i),
            None => true,
        };
        dev_ok && ino_ok
    };

    assert!(res.is_ok() == expected_ok);
}

/// Proof 3: Production `ct_eq_32` constant-time digest comparator is exact bytewise equality.
#[kani::proof]
fn proof_prod_ct_eq_32_exact() {
    let a: [u8; 32] = kani::any();
    let b: [u8; 32] = kani::any();
    assert!(ct_eq_32(&a, &b) == (a == b));
}

/// Proof 4: Production `encode_hex_into` and `decode_hex_bytes_fixed::<4>` round-trip losslessly
/// and reject uppercase or invalid characters.
#[kani::proof]
fn proof_prod_hex_codec_roundtrip_and_strict_lower() {
    let raw: [u8; 4] = kani::any();
    let mut encoded = [0u8; 8];
    let written = encode_hex_into(&raw, &mut encoded);
    assert!(written == 8);
    let decoded = match decode_hex_bytes_fixed::<4>(&encoded, "test") {
        Ok(v) => v,
        Err(_) => panic!("encoded hex must decode"),
    };
    assert!(decoded == raw);

    // Any uppercase hex char in a 4-byte hex string must be rejected.
    let mut bad = encoded;
    let pos: usize = kani::any();
    kani::assume(pos < 8);
    bad[pos] = b'A';
    assert!(decode_hex_bytes_fixed::<4>(&bad, "test").is_err());
}

/// Proof 5: Production `validate_layers` accepts 2-element slices iff strictly ascending.
#[kani::proof]
fn proof_prod_validate_layers_strict_order() {
    let a_idx: u8 = kani::any();
    let b_idx: u8 = kani::any();
    kani::assume(a_idx < 7 && b_idx < 7);
    let a = layer_from_index(a_idx);
    let b = layer_from_index(b_idx);

    assert!(validate_layers(&[]).is_err());
    assert!(validate_layers(&[a]).is_ok());
    assert!(validate_layers(&[a, b]).is_ok() == (a < b));
}

fn must_header(
    hdr: Option<crate::canonical::CanonicalHeaderBuf>,
) -> crate::canonical::CanonicalHeaderBuf {
    match hdr {
        Some(h) => h,
        None => panic!("canonical header buffer overflow"),
    }
}

/// Proof 6: Production `write_canonical_header_fixed` always begins with `VEIL_PRESIGN_V1\n`
/// and never collides across distinct `monotonic_epoch` (single-digit, multi-digit, `u64::MAX`)
/// or across any distinct pair of `SubjectKind` variants.
#[kani::proof]
fn proof_prod_canonical_domain_separation_and_injectivity() {
    // Verify epoch injectivity across single-digit, multi-digit, and max-width boundaries
    // (exercises both fast-path and multi-digit decimal encoding in production code).
    let epochs: [u64; 4] = [1, 2, 10, u64::MAX];
    let mut hdrs = [
        must_header(write_canonical_header_fixed(
            SCHEMA_VERSION_V1,
            SubjectKind::Binary,
            epochs[0],
            1,
            2,
            "k1",
        )),
        must_header(write_canonical_header_fixed(
            SCHEMA_VERSION_V1,
            SubjectKind::Binary,
            epochs[1],
            1,
            2,
            "k1",
        )),
        must_header(write_canonical_header_fixed(
            SCHEMA_VERSION_V1,
            SubjectKind::Binary,
            epochs[2],
            1,
            2,
            "k1",
        )),
        must_header(write_canonical_header_fixed(
            SCHEMA_VERSION_V1,
            SubjectKind::Binary,
            epochs[3],
            1,
            2,
            "k1",
        )),
    ];
    let _ = &mut hdrs;
    let mut a = 0;
    while a < 4 {
        assert!(hdrs[a].len >= DOMAIN_PREFIX.len() && hdrs[a].len <= 180);
        let mut p = 0;
        while p < 16 {
            assert!(hdrs[a].data[p] == DOMAIN_PREFIX[p]);
            p += 1;
        }
        let mut b = a + 1;
        while b < 4 {
            let mut differs = hdrs[a].len != hdrs[b].len;
            if !differs {
                // `VEIL_PRESIGN_V1\n{"expires_at_unix":2,"issued_at_unix":1,"monotonic_epoch":` = 74 bytes.
                if hdrs[a].data[74] != hdrs[b].data[74] {
                    differs = true;
                }
            }
            assert!(differs);
            b += 1;
        }
        a += 1;
    }

    // Distinct subject kinds (symbolic across all 7x7 pairs) produce distinct canonical frames.
    let k1: u8 = kani::any();
    let k2: u8 = kani::any();
    kani::assume(k1 < 7 && k2 < 7 && k1 != k2);
    let s1 = must_header(write_canonical_header_fixed(
        SCHEMA_VERSION_V1,
        subject_kind_from_index(k1),
        1,
        1,
        2,
        "k1",
    ));
    let s2 = must_header(write_canonical_header_fixed(
        SCHEMA_VERSION_V1,
        subject_kind_from_index(k2),
        1,
        1,
        2,
        "k1",
    ));
    let mut differs = s1.len != s2.len;
    if !differs {
        let mut i = 100;
        while i < 135 {
            if i < s1.len && s1.data[i] != s2.data[i] {
                differs = true;
            }
            i += 1;
        }
    }
    assert!(differs);
}

/// Proof 7: Production `validate_purpose_scope_bytes` strictly enforces `1..=64` byte bounds,
/// `[a-z0-9._-]` character class, and unconditionally rejects empty strings, wildcards (`*`, `?`),
/// uppercase ASCII, control/non-ASCII bytes, and the reserved blanket token `"all"`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_prod_purpose_scope_bytes_rejects_wildcards_all_and_invalid_chars() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    let slice = &raw[..len];

    let res = validate_purpose_scope_bytes(slice);

    let is_all = len == 3 && raw[0] == b'a' && raw[1] == b'l' && raw[2] == b'l';
    let mut chars_ok = true;
    let mut i = 0;
    while i < len {
        if !is_valid_purpose_scope_byte(raw[i]) {
            chars_ok = false;
        }
        i += 1;
    }
    let expected_ok = !slice.is_empty() && !is_all && chars_ok;
    assert!(res.is_ok() == expected_ok);

    if is_all {
        assert!(matches!(res, Err(PurposeScopeValidationError::ReservedAll)));
    }
    if slice.len() == 1 && (raw[0] == b'*' || raw[0] == b'?' || raw[0] == b'A' || raw[0] == b'/') {
        assert!(res.is_err());
    }
}

/// Proof 7b: Exact 64 B / 65 B upper-length boundary of `validate_purpose_scope_bytes`.
#[kani::proof]
#[kani::unwind(66)]
fn proof_prod_purpose_scope_bytes_max_len_boundary() {
    let max_valid = [b'a'; MAX_PURPOSE_SCOPE_LEN];
    let over_max = [b'a'; MAX_PURPOSE_SCOPE_LEN + 1];
    assert!(validate_purpose_scope_bytes(&max_valid).is_ok());
    assert!(matches!(
        validate_purpose_scope_bytes(&over_max),
        Err(PurposeScopeValidationError::EmptyOrTooLong)
    ));
}

/// Proof 8: Production `validate_canonical_purpose_scopes_bytes` accepts scope lists iff
/// count `<= MAX_PURPOSE_SCOPES_PER_KEY` (32), every element passes `validate_purpose_scope_bytes`,
/// and adjacent elements are strictly ascending (`prev < next`, rejecting duplicates and inversions).
#[kani::proof]
#[kani::unwind(6)]
fn proof_prod_canonical_purpose_scopes_strict_order_and_bounds() {
    let a_raw: [u8; 2] = kani::any();
    let b_raw: [u8; 2] = kani::any();
    let a_len: usize = kani::any();
    let b_len: usize = kani::any();
    kani::assume(a_len <= 2 && b_len <= 2);

    let a = &a_raw[..a_len];
    let b = &b_raw[..b_len];
    let pair = [a, b];

    let res = validate_canonical_purpose_scopes_bytes(&pair);
    let expected_ok = validate_purpose_scope_bytes(a).is_ok()
        && validate_purpose_scope_bytes(b).is_ok()
        && is_strictly_ascending_scope_bytes(a, b);
    assert!(res.is_ok() == expected_ok);

    // Duplicate adjacent valid scopes must always be rejected.
    if validate_purpose_scope_bytes(a).is_ok() {
        let dup = [a, a];
        assert!(validate_canonical_purpose_scopes_bytes(&dup).is_err());
    }

    // Exceeding MAX_PURPOSE_SCOPES_PER_KEY (33 items) must always fail closed.
    let too_many = [&b"a"[..]; MAX_PURPOSE_SCOPES_PER_KEY + 1];
    assert!(validate_canonical_purpose_scopes_bytes(&too_many).is_err());
}

/// Proof 9a: Production `parse_trust_bundle_schema_bytes` and `TrustBundleSchemaVersion::domain_prefix`
/// exact schema parsing and domain separation (concrete 28-29 B constants separated from symbolic scope loops).
#[kani::proof]
#[kani::unwind(32)]
fn proof_prod_trust_bundle_schema_parsing_and_domain_separation() {
    assert!(
        parse_trust_bundle_schema_bytes(TRUST_BUNDLE_SCHEMA_V1.as_bytes())
            == Some(TrustBundleSchemaVersion::V1)
    );
    assert!(
        parse_trust_bundle_schema_bytes(TRUST_BUNDLE_SCHEMA_V2.as_bytes())
            == Some(TrustBundleSchemaVersion::V2)
    );

    // Arbitrary 4-byte strings never accidentally parse as a valid trust bundle schema.
    let arbitrary_schema: [u8; 4] = kani::any();
    assert!(parse_trust_bundle_schema_bytes(&arbitrary_schema).is_none());

    // Domain separation: V1 and V2 prefixes have identical fixed framing length and differ before payload.
    let d1 = TrustBundleSchemaVersion::V1.domain_prefix();
    let d2 = TrustBundleSchemaVersion::V2.domain_prefix();
    assert!(d1.len() == d2.len());
    assert!(!scope_bytes_eq(d1, d2));
}

/// Proof 9b: Production `select_next_trust_bundle_schema` and `validate_schema_purpose_scopes_bytes`
/// non-downgrade transitions and v1/v2 scope compatibility over symbolic inputs:
/// - Schema v1 strictly forbids any non-empty `purpose_scopes`.
/// - Once a bundle reaches v2, `select_next_trust_bundle_schema` NEVER downgrades back to v1.
/// - Any key with non-empty `purpose_scopes` forces v2 on `init`/`rotate`/`revoke`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_prod_trust_bundle_v2_non_downgrade_and_schema_compat() {
    // Symbolic transition proof across all (prev_schema, any_key_has_purpose_scopes) combinations.
    let prev_tag: u8 = kani::any();
    kani::assume(prev_tag < 3);
    let prev_schema = match prev_tag {
        0 => None,
        1 => Some(TrustBundleSchemaVersion::V1),
        _ => Some(TrustBundleSchemaVersion::V2),
    };
    let any_scoped: bool = kani::any();
    let next_schema = select_next_trust_bundle_schema(prev_schema, any_scoped);

    // Invariant 1: V2 -> V1 downgrade is impossible regardless of whether scoped keys remain.
    if prev_schema == Some(TrustBundleSchemaVersion::V2) {
        assert!(next_schema == TrustBundleSchemaVersion::V2);
    }
    // Invariant 2: Presence of any scoped key always forces V2.
    if any_scoped {
        assert!(next_schema == TrustBundleSchemaVersion::V2);
    }
    // Invariant 3: V1 only selected when prev was None/V1 AND zero keys carry purpose_scopes.
    assert!(
        (next_schema == TrustBundleSchemaVersion::V1)
            == (prev_schema != Some(TrustBundleSchemaVersion::V2) && !any_scoped)
    );

    // Schema v1 vs v2 key scope compatibility check on 0 or 1 symbolic scope.
    let has_scope: bool = kani::any();
    let s_raw: [u8; 2] = kani::any();
    let s_len: usize = kani::any();
    kani::assume(s_len <= 2);
    let one_scope = [&s_raw[..s_len]];
    let empty_scopes: [&[u8]; 0] = [];
    let scopes: &[&[u8]] = if has_scope { &one_scope } else { &empty_scopes };

    let v1_compat = validate_schema_purpose_scopes_bytes(TrustBundleSchemaVersion::V1, scopes);
    let v2_compat = validate_schema_purpose_scopes_bytes(TrustBundleSchemaVersion::V2, scopes);

    if has_scope {
        assert!(matches!(
            v1_compat,
            Err(SchemaScopeCompatError::V1ForbidsPurposeScopes)
        ));
        assert!(v2_compat.is_ok() == validate_purpose_scope_bytes(&s_raw[..s_len]).is_ok());
    } else {
        assert!(v1_compat.is_ok());
        assert!(v2_compat.is_ok());
    }
}

/// Proof 10: Production `verify_purpose_scope_gate_bytes` enforces fail-closed admission:
/// - `required_purpose_scope == None` MUST fail closed whenever a key has non-empty `purpose_scopes`.
/// - `required_purpose_scope == Some(_)` MUST fail closed whenever a key is unscoped (`is_empty()`).
/// - Invalid/wildcard/`"all"` scopes in either `required_purpose_scope` or `key_purpose_scopes`
///   MUST fail closed even if both sides carry identical invalid bytes.
#[kani::proof]
#[kani::unwind(6)]
fn proof_prod_purpose_scope_verification_gate_fail_closed() {
    let key_count: usize = kani::any();
    kani::assume(key_count <= 2);

    let k0_raw: [u8; 3] = kani::any();
    let k1_raw: [u8; 3] = kani::any();
    let k0_len: usize = kani::any();
    let k1_len: usize = kani::any();
    kani::assume(k0_len <= 3 && k1_len <= 3);

    let key_arr = [&k0_raw[..k0_len], &k1_raw[..k1_len]];
    let key_scopes = &key_arr[..key_count];

    let has_req: bool = kani::any();
    let req_raw: [u8; 3] = kani::any();
    let req_len: usize = kani::any();
    kani::assume(req_len <= 3);
    let req_opt: Option<&[u8]> = if has_req {
        Some(&req_raw[..req_len])
    } else {
        None
    };

    let res = verify_purpose_scope_gate_bytes(key_scopes, req_opt);

    // Critical Lv 54/61 invariant: omitted required_purpose_scope on a scoped key MUST fail closed.
    if !has_req && key_count > 0 {
        assert!(res.is_err());
        if validate_purpose_scope_bytes(key_arr[0]).is_ok()
            && (key_count == 1 || validate_purpose_scope_bytes(key_arr[1]).is_ok())
        {
            assert!(matches!(
                res,
                Err(PurposeScopeGateDenial::PurposeScopeRequiredForScopedKey)
            ));
        }
    }

    // Critical invariant: requesting a scope on a legacy unscoped key MUST fail closed.
    if has_req && key_count == 0 {
        assert!(res.is_err());
    }

    let mut all_key_scopes_valid = true;
    let mut matched = false;
    let mut i = 0;
    while i < key_count {
        if validate_purpose_scope_bytes(key_scopes[i]).is_err() {
            all_key_scopes_valid = false;
        }
        if has_req && scope_bytes_eq(key_scopes[i], &req_raw[..req_len]) {
            matched = true;
        }
        i += 1;
    }

    let expected_ok = if !all_key_scopes_valid {
        false
    } else if !has_req {
        key_count == 0
    } else {
        validate_purpose_scope_bytes(&req_raw[..req_len]).is_ok() && key_count > 0 && matched
    };

    assert!(res.is_ok() == expected_ok);
}

/// Proof 11: Production `ManagedDeviceKey::effective_expiry_unix`, `compute_rotated_grace_until_unix`,
/// and `check_managed_key_temporal_window` strictly satisfy `effective == min(not_after, grace)`,
/// never extend key lifetime across repeated rotations, and fail closed outside `[not_before, effective)`.
#[kani::proof]
fn proof_prod_effective_expiry_and_rotated_grace_monotonic_bounds() {
    let not_before: u64 = kani::any();
    let not_after: u64 = kani::any();
    let grace_until: Option<u64> = kani::any();
    let now: u64 = kani::any();

    let key = ManagedDeviceKey {
        key_id: String::new(),
        device_id: String::new(),
        public_key_hex: String::new(),
        not_before_unix: not_before,
        not_after_unix: not_after,
        grace_until_unix: grace_until,
        rotated_from_key_id: None,
        purpose_scopes: Vec::new(),
    };
    let eff = key.effective_expiry_unix();
    assert!(eff == compute_effective_expiry_unix(not_after, grace_until));
    assert!(eff <= not_after);
    if let Some(g) = grace_until {
        assert!(eff <= g);
        assert!(eff == if not_after < g { not_after } else { g });
    } else {
        assert!(eff == not_after);
    }

    let win_res = check_managed_key_temporal_window(now, not_before, not_after, grace_until);
    let expected_win_ok = not_after > not_before && now >= not_before && now < eff;
    assert!(win_res.is_ok() == expected_win_ok);

    // Rotation grace bounding: rotating at `rotate_now` with `grace_secs` never extends expiry.
    let rotate_now: u64 = kani::any();
    let grace_secs: u64 = kani::any();
    let next_grace =
        compute_rotated_grace_until_unix(not_after, grace_until, rotate_now, grace_secs);
    match next_grace {
        None => {
            if grace_secs > 0 && eff > rotate_now {
                // Only possible if saturating_add + min collapsed <= rotate_now, which cannot happen when eff > rotate_now and grace_secs > 0.
                unreachable!(
                    "active key with positive grace_secs must receive bounded grace > rotate_now"
                );
            }
        }
        Some(g_new) => {
            assert!(grace_secs > 0);
            assert!(g_new > rotate_now);
            assert!(g_new <= not_after);
            assert!(g_new <= eff);
            assert!(g_new <= rotate_now.saturating_add(grace_secs));
        }
    }
}

/// Proof 12: Production `check_revocation_precedence_bytes` and `advance_bundle_epoch` enforce
/// key-revocation precedence, device-wide Kill-Switch revocation over all keys of that device,
/// and overflow-safe strictly monotonic epoch increments (`next == prev + 1`, `0` and `u64::MAX` rejected).
#[kani::proof]
fn proof_prod_revocation_precedence_and_epoch_advance() {
    let prev_epoch: u64 = kani::any();
    let adv = advance_bundle_epoch(prev_epoch);
    if prev_epoch == 0 || prev_epoch == u64::MAX {
        assert!(adv.is_err());
    } else {
        let next = match adv {
            Ok(v) => v,
            Err(_) => panic!("valid epoch must advance"),
        };
        assert!(next == prev_epoch + 1 && next > prev_epoch && next >= 2);
    }

    let r0_is_dev: bool = kani::any();
    let r0_has_kid: bool = kani::any();
    let r0_kid: [u8; 2] = kani::any();
    let r0_dev: [u8; 2] = kani::any();

    let r1_is_dev: bool = kani::any();
    let r1_has_kid: bool = kani::any();
    let r1_kid: [u8; 2] = kani::any();
    let r1_dev: [u8; 2] = kani::any();

    let entries = [
        RevocationEntryBytes {
            scope: if r0_is_dev {
                RevocationScope::Device
            } else {
                RevocationScope::Key
            },
            key_id: if r0_has_kid { Some(&r0_kid[..]) } else { None },
            device_id: &r0_dev[..],
        },
        RevocationEntryBytes {
            scope: if r1_is_dev {
                RevocationScope::Device
            } else {
                RevocationScope::Key
            },
            key_id: if r1_has_kid { Some(&r1_kid[..]) } else { None },
            device_id: &r1_dev[..],
        },
    ];

    let signer_kid: [u8; 2] = kani::any();
    let has_matched_dev: bool = kani::any();
    let matched_dev: [u8; 2] = kani::any();
    let dev_opt: Option<&[u8]> = if has_matched_dev {
        Some(&matched_dev[..])
    } else {
        None
    };

    let res = check_revocation_precedence_bytes(&entries, &signer_kid[..], dev_opt);

    let key_hit = (r0_has_kid && r0_kid == signer_kid) || (r1_has_kid && r1_kid == signer_kid);
    let dev_hit = has_matched_dev
        && ((r0_is_dev && r0_dev == matched_dev) || (r1_is_dev && r1_dev == matched_dev));

    assert!(res.is_err() == (key_hit || dev_hit));
    if key_hit {
        // Key revocation always takes precedence even when device revocation is also present.
        assert!(matches!(
            res,
            Err(RevocationPrecedenceDenial::KeyRevoked { .. })
        ));
    } else if dev_hit {
        assert!(matches!(
            res,
            Err(RevocationPrecedenceDenial::DeviceRevoked { .. })
        ));
    }
}

/// Proof 13: Production `check_bundle_epoch_monotonic` and `check_offline_sync_gate` strictly
/// reject zero epoch, epoch rollback below `max(min_bundle_epoch, last_verified_bundle_epoch)`,
/// bundle clock rollback, `sync_required`, zero/future `last_sync_unix`, missing `last_sync_unix`
/// under a staleness cap, and stale offline bundles (`now_unix - last_sync_unix > max_stale`).
#[kani::proof]
fn proof_prod_bundle_epoch_monotonic_and_offline_staleness_fail_closed() {
    let bundle_epoch: u64 = kani::any();
    let min_bundle_epoch: u64 = kani::any();
    let now_unix: u64 = kani::any();
    let bundle_updated_at_unix: u64 = kani::any();
    let has_sync: bool = kani::any();
    let sync = OfflineSyncPolicy {
        max_offline_staleness_secs: kani::any(),
        last_sync_unix: kani::any(),
        last_verified_bundle_epoch: kani::any(),
        sync_required: kani::any(),
    };
    let sync_opt = if has_sync { Some(&sync) } else { None };

    let epoch_res = check_bundle_epoch_monotonic(bundle_epoch, min_bundle_epoch, sync_opt);
    let expected_epoch_ok = bundle_epoch >= 1
        && bundle_epoch >= min_bundle_epoch
        && (!has_sync || bundle_epoch >= sync.last_verified_bundle_epoch);
    assert!(epoch_res.is_ok() == expected_epoch_ok);

    let sync_res = check_offline_sync_gate(now_unix, bundle_updated_at_unix, sync_opt);
    let expected_sync_ok = if now_unix < bundle_updated_at_unix {
        false
    } else if !has_sync {
        true
    } else if sync.sync_required {
        false
    } else {
        let last_sync_ok = match sync.last_sync_unix {
            Some(ls) => ls > 0 && ls <= now_unix,
            None => true,
        };
        let staleness_ok = match sync.max_offline_staleness_secs {
            Some(max_s) => match sync.last_sync_unix {
                Some(ls) if ls > 0 && ls <= now_unix => (now_unix - ls) <= max_s,
                _ => false,
            },
            None => true,
        };
        last_sync_ok && staleness_ok
    };
    assert!(sync_res.is_ok() == expected_sync_ok);
}

/// Proof 14: Production `CanonicalHeaderBuf` (`CANONICAL_HEADER_CAPACITY = 384`),
/// `validate_key_id_bytes`, and `write_canonical_header_fixed_bytes` never panic or silently
/// truncate for any `signer_key_id` up to max valid length 128 B with `u32::MAX`/`u64::MAX`
/// fields across all `SubjectKind` variants, and strictly return `None` when overflowing 384 B.
#[kani::proof]
#[kani::unwind(12)]
fn proof_prod_canonical_header_capacity_and_overflow_fail_closed() {
    // 1. Validate `validate_key_id_bytes` exact byte/length contract on symbolic 0..=3 B.
    let kid_small: [u8; 3] = kani::any();
    let kid_small_len: usize = kani::any();
    kani::assume(kid_small_len <= 3);
    let mut small_chars_ok = kid_small_len >= 1;
    let mut c = 0;
    while c < kid_small_len {
        if !is_valid_key_id_byte(kid_small[c]) {
            small_chars_ok = false;
        }
        c += 1;
    }
    assert!(validate_key_id_bytes(&kid_small[..kid_small_len]).is_ok() == small_chars_ok);

    // 2. Atomic fail-closed `CanonicalHeaderBuf::push_byte` / `push_slice` across ALL 0..=384 start positions.
    let start_len: usize = kani::any();
    kani::assume(start_len <= CANONICAL_HEADER_CAPACITY);
    let chunk: [u8; 8] = kani::any();
    let chunk_len: usize = kani::any();
    kani::assume(chunk_len <= 8);

    let mut buf = CanonicalHeaderBuf::new();
    buf.len = start_len;
    let push_res = buf.push_slice(&chunk[..chunk_len]);
    if start_len + chunk_len <= CANONICAL_HEADER_CAPACITY {
        assert!(push_res.is_some());
        assert!(buf.len == start_len + chunk_len);
    } else {
        assert!(push_res.is_none());
        assert!(buf.len == start_len);
    }

    let mut byte_buf = CanonicalHeaderBuf::new();
    byte_buf.len = start_len;
    let single_byte: u8 = kani::any();
    let byte_res = byte_buf.push_byte(single_byte);
    if start_len < CANONICAL_HEADER_CAPACITY {
        assert!(byte_res.is_some());
        assert!(byte_buf.len == start_len + 1);
        assert!(byte_buf.data[start_len] == single_byte);
    } else {
        assert!(byte_res.is_none());
        assert!(byte_buf.len == start_len);
    }
}

/// Proof 14b: Exact worst-case `MAX_KEY_ID_LEN` (128 B) + `u32::MAX`/`u64::MAX` capacity safety
/// across all 7 `SubjectKind` variants and exact overflow boundary (`> 384 B` returns `None`).
#[kani::proof]
#[kani::unwind(200)]
fn proof_prod_canonical_header_worst_case_max_key_id_and_overflow() {
    assert!(validate_key_id_bytes(&[b'k'; MAX_KEY_ID_LEN]).is_ok());
    assert!(validate_key_id_bytes(&[b'k'; MAX_KEY_ID_LEN + 1]).is_err());

    let kind_idx: u8 = kani::any();
    kani::assume(kind_idx < 7);
    let kind = subject_kind_from_index(kind_idx);
    let kind_bytes = kind.as_str().as_bytes();

    // Worst-case valid signer_key_id (128 B) with u32::MAX / u64::MAX numeric widths fits in 384 B.
    let max_key = [b'k'; MAX_KEY_ID_LEN];
    let worst_hdr = must_header(write_canonical_header_fixed_bytes(
        u32::MAX,
        kind,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        &max_key,
    ));
    let expected_worst_len = 178 + MAX_KEY_ID_LEN + 18 + kind_bytes.len() + 1;
    assert!(worst_hdr.len == expected_worst_len);
    assert!(worst_hdr.len <= CANONICAL_HEADER_CAPACITY);
    assert!(worst_hdr.data[worst_hdr.len - 1] == b'"');

    // Minimum-width numeric boundary (0 / 0 / 0 / 0) with 128 B signer_key_id also fits without truncation.
    let min_hdr = must_header(write_canonical_header_fixed_bytes(
        0, kind, 0, 0, 0, &max_key,
    ));
    let expected_min_len = 112 + MAX_KEY_ID_LEN + 18 + kind_bytes.len() + 1;
    assert!(min_hdr.len == expected_min_len);
    assert!(min_hdr.data[min_hdr.len - 1] == b'"');

    // Exact capacity boundary: key_len = 190 overflows 384 B (178 + 190 + 18 + >=6 + 1 >= 393 > 384) -> None.
    let over_key = [b'k'; 190];
    assert!(write_canonical_header_fixed_bytes(
        u32::MAX,
        kind,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        &over_key,
    )
    .is_none());
}

/// Proof 15: Production `is_nv_safe_tpm2_command` strictly allows ONLY the 6 NV-safe TPM 2.0
/// commands (`GetCapability`, `PCR_Read`, `ReadPublic`, `CreatePrimary`, `Quote`, `FlushContext`)
/// and unconditionally rejects all NV mutation, `EvictControl`, `Clear`, `HierarchyChangeAuth`,
/// `Shutdown`, and `PCR_Extend` command codes across the entire `u32` domain.
#[kani::proof]
fn proof_prod_tpm2_nv_safe_command_allowlist() {
    let cc: u32 = kani::any();
    let allowed = is_nv_safe_tpm2_command(cc);

    let expected = cc == TPM2_CC_GET_CAPABILITY
        || cc == TPM2_CC_PCR_READ
        || cc == TPM2_CC_READ_PUBLIC
        || cc == TPM2_CC_CREATE_PRIMARY
        || cc == TPM2_CC_QUOTE
        || cc == TPM2_CC_FLUSH_CONTEXT;
    assert!(allowed == expected);

    // Explicit rejection assertions for NV-writing / persistent / destructive TPM2 command codes.
    const TPM2_CC_EVICT_CONTROL: u32 = 0x0000_0120;
    const TPM2_CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
    const TPM2_CC_CLEAR: u32 = 0x0000_0126;
    const TPM2_CC_CLEAR_CONTROL: u32 = 0x0000_0127;
    const TPM2_CC_HIERARCHY_CHANGE_AUTH: u32 = 0x0000_0129;
    const TPM2_CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
    const TPM2_CC_NV_INCREMENT: u32 = 0x0000_0134;
    const TPM2_CC_NV_SET_BITS: u32 = 0x0000_0135;
    const TPM2_CC_NV_EXTEND: u32 = 0x0000_0136;
    const TPM2_CC_NV_WRITE: u32 = 0x0000_0137;
    const TPM2_CC_NV_WRITE_LOCK: u32 = 0x0000_0138;
    const TPM2_CC_SHUTDOWN: u32 = 0x0000_0145;
    const TPM2_CC_PCR_EXTEND: u32 = 0x0000_0182;

    assert!(!is_nv_safe_tpm2_command(TPM2_CC_EVICT_CONTROL));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_UNDEFINE_SPACE));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_CLEAR));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_CLEAR_CONTROL));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_HIERARCHY_CHANGE_AUTH));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_DEFINE_SPACE));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_INCREMENT));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_SET_BITS));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_EXTEND));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_WRITE));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_NV_WRITE_LOCK));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_SHUTDOWN));
    assert!(!is_nv_safe_tpm2_command(TPM2_CC_PCR_EXTEND));
}

/// Proof 16: Production `validate_transient_handle` accepts strictly `0x8000_0000..=0x80FF_FFFF`
/// and rejects persistent, NV index, hierarchy, and out-of-range handles; `validate_sign_handle`
/// accepts strictly transient or persistent handle ranges.
#[kani::proof]
fn proof_prod_tpm2_validate_transient_handle_strict_range() {
    let handle: u32 = kani::any();
    let res = validate_transient_handle(handle);

    let in_transient = handle >= TPM_HT_TRANSIENT_MIN && handle <= TPM_HT_TRANSIENT_MAX;
    assert!(res.is_ok() == in_transient);
    if in_transient {
        assert!(matches!(res, Ok(h) if h == handle));
    }

    // Explicit rejections for persistent, NV index, and hierarchy handles.
    assert!(validate_transient_handle(TPM_HT_TRANSIENT_MIN - 1).is_err());
    assert!(validate_transient_handle(TPM_HT_PERSISTENT_MIN).is_err());
    assert!(validate_transient_handle(DEFAULT_TPM2_PERSISTENT_AK_HANDLE).is_err());
    assert!(validate_transient_handle(TPM_HT_PERSISTENT_MAX).is_err());
    assert!(validate_transient_handle(0x0100_0000).is_err()); // NV index handle
    assert!(validate_transient_handle(TPM_RH_OWNER).is_err());
    assert!(validate_transient_handle(TPM_RH_NULL).is_err());

    // `validate_sign_handle` accepts strictly transient OR persistent handles.
    let in_persistent = handle >= TPM_HT_PERSISTENT_MIN && handle <= TPM_HT_PERSISTENT_MAX;
    assert!(validate_sign_handle(handle).is_ok() == (in_transient || in_persistent));
}

/// Proof 17: Production `check_pcr_baseline_or_signed_transition` is strictly fail-closed on
/// unsafe TPM2 transient state (`nv_written`, unflushed transient handle, or residual handles),
/// evidence-tier downgrade or invalid rank (`!(1..=3)`), empty/mismatched PCR masks,
/// wall-clock rollback (`now_unix < baseline_updated_at_unix`), host-binding mismatch,
/// unsigned PCR drift, and any invalid planned transition (including tampered/expired/no-op
/// planned updates even when `baseline_digest == live_digest`).
#[kani::proof]
fn proof_prod_tpm2_pcr_baseline_and_signed_transition_fail_closed() {
    let baseline_mask: [u8; 3] = kani::any();
    let live_mask: [u8; 3] = kani::any();
    let baseline_digest: [u8; 32] = kani::any();
    let live_digest: [u8; 32] = kani::any();
    let baseline_epoch: u64 = kani::any();
    let baseline_tier_rank: u8 = kani::any();
    let live_tier_rank: u8 = kani::any();
    let host_binding_matches: bool = kani::any();
    let baseline_updated_at_unix: u64 = kani::any();
    let now_unix: u64 = kani::any();
    let nv_written: bool = kani::any();
    let transient_flushed: bool = kani::any();
    let residual_handles: u32 = kani::any();

    let has_update: bool = kani::any();
    let from_digest: [u8; 32] = kani::any();
    let to_digest: [u8; 32] = kani::any();
    let update_mask: [u8; 3] = kani::any();
    let update_tier_rank: u8 = kani::any();
    let target_epoch: u64 = kani::any();
    let expires_at_unix: u64 = kani::any();
    let signature_valid: bool = kani::any();

    let planned = if has_update {
        Some(PcrPlannedTransitionCheck {
            from_digest: &from_digest,
            to_digest: &to_digest,
            update_mask,
            update_tier_rank,
            target_epoch,
            expires_at_unix,
            signature_valid,
        })
    } else {
        None
    };

    let verdict = check_pcr_baseline_or_signed_transition(
        baseline_mask,
        live_mask,
        &baseline_digest,
        &live_digest,
        baseline_epoch,
        baseline_tier_rank,
        live_tier_rank,
        host_binding_matches,
        baseline_updated_at_unix,
        now_unix,
        nv_written,
        transient_flushed,
        residual_handles,
        planned,
    );

    let expected = if nv_written || !transient_flushed || residual_handles != 0 {
        PcrBaselineVerdict::RejectedUnsafeTpmState
    } else if !(1..=3).contains(&baseline_tier_rank)
        || !(1..=3).contains(&live_tier_rank)
        || live_tier_rank > baseline_tier_rank
    {
        PcrBaselineVerdict::RejectedTierDowngrade
    } else if live_mask != baseline_mask || live_mask == [0, 0, 0] {
        PcrBaselineVerdict::RejectedMaskMismatch
    } else if now_unix < baseline_updated_at_unix {
        PcrBaselineVerdict::RejectedClockRollback
    } else if !host_binding_matches {
        PcrBaselineVerdict::RejectedHostMismatch
    } else if !has_update {
        if baseline_epoch == 0 {
            PcrBaselineVerdict::RejectedInvalidTransition
        } else if baseline_digest == live_digest {
            PcrBaselineVerdict::Matched
        } else {
            PcrBaselineVerdict::RejectedUnsignedDrift
        }
    } else if !(1..=3).contains(&update_tier_rank) || update_tier_rank > baseline_tier_rank {
        PcrBaselineVerdict::RejectedTierDowngrade
    } else if signature_valid
        && baseline_epoch > 0
        && update_tier_rank == live_tier_rank
        && update_tier_rank <= baseline_tier_rank
        && update_mask == baseline_mask
        && from_digest != to_digest
        && from_digest == baseline_digest
        && to_digest == live_digest
        && target_epoch > baseline_epoch
        && now_unix < expires_at_unix
    {
        PcrBaselineVerdict::PlannedTransitionApproved
    } else {
        PcrBaselineVerdict::RejectedInvalidTransition
    };

    assert!(verdict == expected);

    // Core safety guarantees: tier downgrade, clock rollback, host mismatch, and tampered/no-op
    // planned updates are mathematically unreachable for any accepted verdict.
    if verdict.is_accepted() {
        assert!(!nv_written && transient_flushed && residual_handles == 0);
        assert!((1..=3).contains(&baseline_tier_rank));
        assert!((1..=3).contains(&live_tier_rank));
        assert!(live_tier_rank <= baseline_tier_rank);
        assert!(live_mask == baseline_mask && live_mask != [0, 0, 0]);
        assert!(now_unix >= baseline_updated_at_unix);
        assert!(host_binding_matches);
        assert!(baseline_epoch > 0);
        if has_update {
            assert!(verdict == PcrBaselineVerdict::PlannedTransitionApproved);
            assert!(signature_valid);
            assert!(update_tier_rank == live_tier_rank && update_tier_rank <= baseline_tier_rank);
            assert!(from_digest != to_digest);
            assert!(from_digest == baseline_digest && to_digest == live_digest);
            assert!(baseline_digest != live_digest);
            assert!(update_mask == baseline_mask);
            assert!(target_epoch > baseline_epoch);
            assert!(now_unix < expires_at_unix);
        } else {
            assert!(verdict == PcrBaselineVerdict::Matched);
            assert!(baseline_digest == live_digest);
        }
    }
}

/// Proof 18: Production `check_fleet_node_convergence_gate` and `check_multinode_convergence_step`
/// strictly enforce monotonic epoch equality (`>= 1`), non-zero bounded offline sync and bundle
/// freshness (`<= max_offline_staleness_secs`), no clock rollback (`last_sync <= now_unix` and
/// `bundle_updated_at_unix <= now_unix`), and zero active revoked devices (zero dead/shadow code).
#[kani::proof]
fn proof_prod_multinode_convergence_monotonic_and_revocation() {
    // 1. Direct verification of the shared per-node production decision gate used by
    //    `evaluate_fleet_bundle_convergence` (with optional staleness bound and distinct
    //    `node_last_sync_unix` vs `bundle_updated_at_unix`).
    let g_auth_epoch: u64 = kani::any();
    let g_node_epoch: u64 = kani::any();
    let g_last_sync: u64 = kani::any();
    let g_now: u64 = kani::any();
    let g_has_max: bool = kani::any();
    let g_max_val: u64 = kani::any();
    let g_max_opt = if g_has_max { Some(g_max_val) } else { None };
    let g_bundle_updated: u64 = kani::any();
    let g_revoked_active: bool = kani::any();

    let gate_res = check_fleet_node_convergence_gate(
        g_auth_epoch,
        g_node_epoch,
        g_last_sync,
        g_now,
        g_max_opt,
        g_bundle_updated,
        g_revoked_active,
    );

    let gate_expected_ok = g_auth_epoch >= 1
        && g_node_epoch == g_auth_epoch
        && g_bundle_updated > 0
        && g_bundle_updated <= g_now
        && g_last_sync > 0
        && g_last_sync <= g_now
        && (!g_has_max
            || ((g_now - g_last_sync) <= g_max_val && (g_now - g_bundle_updated) <= g_max_val))
        && !g_revoked_active;
    assert!(gate_res.is_ok() == gate_expected_ok);

    // 2. 4-node fleet convergence step delegating through `check_fleet_node_convergence_gate`.
    let authority_epoch: u64 = kani::any();
    let node_epochs: [u64; 4] = kani::any();
    let node_last_sync_unix: [u64; 4] = kani::any();
    let now_unix: u64 = kani::any();
    let max_offline_staleness_secs: u64 = kani::any();
    let revoked_device_present_in_active: [bool; 4] = kani::any();

    let res = check_multinode_convergence_step(
        authority_epoch,
        &node_epochs,
        &node_last_sync_unix,
        now_unix,
        max_offline_staleness_secs,
        &revoked_device_present_in_active,
    );

    let mut expected_ok = authority_epoch >= 1;
    let mut i = 0;
    while i < 4 {
        let node_ok = node_epochs[i] == authority_epoch
            && node_last_sync_unix[i] > 0
            && node_last_sync_unix[i] <= now_unix
            && (now_unix - node_last_sync_unix[i]) <= max_offline_staleness_secs
            && !revoked_device_present_in_active[i];
        if !node_ok {
            expected_ok = false;
        }
        i += 1;
    }

    assert!(res.is_ok() == expected_ok);
}

/// Proof 19: Production `validate_pcr_selection_mask` strictly rejects `[0, 0, 0]` and returns
/// the exact count of selected SHA-256 PCRs (`1..=24`) for every non-empty 3-byte mask.
#[kani::proof]
fn proof_prod_tpm2_pcr_selection_mask_bounds() {
    let mask: [u8; 3] = kani::any();
    let res = validate_pcr_selection_mask(mask);

    if mask == [0, 0, 0] {
        assert!(res.is_err());
    } else {
        let expected_count =
            (mask[0].count_ones() + mask[1].count_ones() + mask[2].count_ones()) as u8;
        assert!(matches!(res, Ok(c) if c == expected_count && (1..=24).contains(&c)));
    }

    assert!(validate_pcr_selection_mask([0, 0, 0]).is_err());
    assert!(validate_pcr_selection_mask([0x01, 0x00, 0x00]) == Ok(1));
    assert!(validate_pcr_selection_mask([0xFF, 0xFF, 0xFF]) == Ok(24));
}
