#![forbid(unsafe_code)]
//! Deterministic zero-dependency Property & Differential Fuzzing suite (`Lv 61`).
//!
//! Uses a pure-Rust deterministic `SplitMix64` PRNG across 7,500 generated cases exercising:
//! - `validate_purpose_scope`, `normalize_purpose_scopes`, `validate_canonical_purpose_scopes`
//! - `write_canonical_header_fixed` (`CanonicalHeaderBuf` 384 B exactness & fail-closed overflow)
//! - `canonical_trust_bundle_bytes` (v1 vs v2 domain separation, scope invariant, perturbation injectivity)
//! - `verify_envelope_with_trust_bundle` & `verify_envelope_with_trust_bundle_scoped`
//!   (0 panics, 0 scope bypasses, 0 v2->v1 downgrades, 0 revocation/grace/staleness bypasses)

use std::collections::BTreeSet;
use veil_presign::canonical::{
    write_canonical_header_fixed, write_canonical_header_fixed_bytes, CANONICAL_HEADER_CAPACITY,
    DOMAIN_PREFIX, MAX_KEY_ID_LEN,
};
use veil_presign::rotation::{
    canonical_trust_bundle_bytes, init_trust_bundle, normalize_purpose_scopes, revoke_device_key,
    rotate_device_key, validate_canonical_purpose_scopes, validate_purpose_scope,
    validate_purpose_scope_bytes, verify_envelope_with_trust_bundle,
    verify_envelope_with_trust_bundle_scoped, verify_trust_bundle, DeviceRevocationEntry,
    KeyTrustBundleV1, ManagedDeviceKey, OfflineSyncPolicy, RevocationScope,
    MAX_PURPOSE_SCOPES_PER_KEY, MAX_PURPOSE_SCOPE_LEN, TRUST_BUNDLE_DOMAIN_V1,
    TRUST_BUNDLE_DOMAIN_V2, TRUST_BUNDLE_SCHEMA_V1, TRUST_BUNDLE_SCHEMA_V2,
};
use veil_presign::{
    encode_hex, generate_keypair, sha256_bytes, sign_payload, validate_key_id, DefenseLayer,
    KeypairMaterial, SignRequest, SubjectKind, TrustedKey, VerifyOptions, SCHEMA_VERSION_V1,
};

const SEED_PURPOSE_SCOPES: u64 = 0x61_5C_09_E5_20_26_00_01;
const SEED_CANONICAL_HEADER: u64 = 0x61_CA_40_41_20_26_00_02;
const SEED_BUNDLE_CANONICAL: u64 = 0x61_B0_4D_1E_20_26_00_03;
const SEED_ADMISSION_E2E: u64 = 0x61_AD_41_55_20_26_00_04;

const SCOPE_CASES: usize = 2_000;
const HEADER_CASES: usize = 2_000;
const BUNDLE_BYTES_CASES: usize = 2_000;
const E2E_BUNDLE_VERIFY_CASES: usize = 1_500;
const TOTAL_GENERATED_CASES: usize =
    SCOPE_CASES + HEADER_CASES + BUNDLE_BYTES_CASES + E2E_BUNDLE_VERIFY_CASES;

/// Simple deterministic zero-dependency SplitMix64 PRNG.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn gen_boundary_u64(&mut self) -> u64 {
        match self.next_usize(10) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 9,
            4 => 10,
            5 => u64::from(u32::MAX),
            6 => u64::MAX - 1,
            7 => u64::MAX,
            _ => self.next_u64(),
        }
    }

    fn gen_boundary_u32(&mut self) -> u32 {
        match self.next_usize(8) {
            0 => 0,
            1 => SCHEMA_VERSION_V1,
            2 => 9,
            3 => 10,
            4 => u32::MAX - 1,
            5 => u32::MAX,
            _ => self.next_u32(),
        }
    }

    fn gen_valid_scope(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
        let cap = max_len.clamp(1, MAX_PURPOSE_SCOPE_LEN);
        loop {
            let len = 1 + self.next_usize(cap);
            let mut out = String::with_capacity(len);
            for _ in 0..len {
                let b = ALPHABET[self.next_usize(ALPHABET.len())];
                out.push(b as char);
            }
            if out != "all" {
                return out;
            }
        }
    }

    fn gen_arbitrary_scope_candidate(&mut self) -> String {
        match self.next_usize(12) {
            0 => String::new(),
            1 => "all".to_owned(),
            2 => "*".to_owned(),
            3 => "?".to_owned(),
            4 => format!("{}*", self.gen_valid_scope(12)),
            5 => format!("{}?", self.gen_valid_scope(12)),
            6 => "Admin".to_owned(),
            7 => "a".repeat(MAX_PURPOSE_SCOPE_LEN),
            8 => "a".repeat(MAX_PURPOSE_SCOPE_LEN + 1 + self.next_usize(16)),
            9 => {
                // Arbitrary UTF-8 / control / separator injection
                let nasty = [
                    "backup\0admin",
                    "backup/admin",
                    "backup:admin",
                    "backup admin",
                    "backup\nadmin",
                    "\u{200B}backup",
                    "\u{202E}admin",
                ];
                nasty[self.next_usize(nasty.len())].to_owned()
            }
            _ => self.gen_valid_scope(MAX_PURPOSE_SCOPE_LEN),
        }
    }

    fn gen_valid_key_id(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-";
        let cap = max_len.clamp(1, MAX_KEY_ID_LEN);
        let len = 1 + self.next_usize(cap);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            out.push(ALPHABET[self.next_usize(ALPHABET.len())] as char);
        }
        out
    }

    fn gen_subject_kind(&mut self) -> SubjectKind {
        match self.next_usize(7) {
            0 => SubjectKind::Binary,
            1 => SubjectKind::Policy,
            2 => SubjectKind::McpManifest,
            3 => SubjectKind::Script,
            4 => SubjectKind::Migration,
            5 => SubjectKind::DecoyPack,
            _ => SubjectKind::IncidentSpec,
        }
    }
}

/// Independent reference specification for `validate_purpose_scope`.
fn oracle_valid_purpose_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PURPOSE_SCOPE_LEN
        && s != "all"
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[test]
fn lv61_property_fuzz_purpose_scope_validation_and_canonical_normalization() {
    const { assert!(TOTAL_GENERATED_CASES >= 5_000) };
    let mut rng = SplitMix64::new(SEED_PURPOSE_SCOPES);

    for case_idx in 0..SCOPE_CASES {
        let candidate = rng.gen_arbitrary_scope_candidate();
        let expected_valid = oracle_valid_purpose_scope(&candidate);
        let prod_str = validate_purpose_scope(&candidate);
        let prod_bytes = validate_purpose_scope_bytes(candidate.as_bytes());

        assert_eq!(
            prod_str.is_ok(),
            expected_valid,
            "scope oracle mismatch at case {case_idx}: {candidate:?}"
        );
        assert_eq!(
            prod_bytes.is_ok(),
            expected_valid,
            "byte-level scope oracle mismatch at case {case_idx}: {candidate:?}"
        );

        // Multi-element vector normalization & canonical validation differential check.
        let list_len = match case_idx % 8 {
            0 => 0,
            1 => MAX_PURPOSE_SCOPES_PER_KEY,
            2 => MAX_PURPOSE_SCOPES_PER_KEY + 1 + rng.next_usize(6),
            _ => rng.next_usize(10),
        };
        let mut raw_list = Vec::with_capacity(list_len);
        for _ in 0..list_len {
            if rng.next_usize(6) == 0 {
                raw_list.push(rng.gen_arbitrary_scope_candidate());
            } else {
                raw_list.push(rng.gen_valid_scope(16));
            }
            // Inject occasional duplicates to exercise dedup vs strict canonical check.
            if !raw_list.is_empty() && rng.next_usize(5) == 0 {
                let dup = raw_list[rng.next_usize(raw_list.len())].clone();
                raw_list.push(dup);
            }
        }

        let all_items_valid = raw_list.iter().all(|s| oracle_valid_purpose_scope(s));
        let unique_sorted: Vec<String> = raw_list
            .iter()
            .cloned()
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        let expected_norm_ok = all_items_valid && unique_sorted.len() <= MAX_PURPOSE_SCOPES_PER_KEY;

        let norm_res = normalize_purpose_scopes(&raw_list);
        assert_eq!(
            norm_res.is_ok(),
            expected_norm_ok,
            "normalize_purpose_scopes oracle mismatch at case {case_idx}"
        );

        if let Ok(norm) = norm_res {
            assert_eq!(norm, unique_sorted);
            // Normalized output MUST always pass canonical validation and be idempotent.
            assert!(
                validate_canonical_purpose_scopes(&norm).is_ok(),
                "normalized scopes failed canonical check at case {case_idx}"
            );
            assert_eq!(
                normalize_purpose_scopes(&norm).expect("idempotent normalize"),
                norm
            );

            if norm.len() >= 2 {
                // Reversing or duplicating any element MUST fail canonical validation.
                let mut inverted = norm.clone();
                inverted.swap(0, 1);
                assert!(validate_canonical_purpose_scopes(&inverted).is_err());

                let mut duplicated = norm.clone();
                let first = duplicated[0].clone();
                duplicated.insert(1, first);
                assert!(validate_canonical_purpose_scopes(&duplicated).is_err());
            }
        }

        // Direct canonical validation oracle on `raw_list`.
        let strictly_sorted = raw_list.windows(2).all(|w| w[0] < w[1]);
        let expected_canon_ok =
            all_items_valid && raw_list.len() <= MAX_PURPOSE_SCOPES_PER_KEY && strictly_sorted;
        assert_eq!(
            validate_canonical_purpose_scopes(&raw_list).is_ok(),
            expected_canon_ok,
            "validate_canonical_purpose_scopes oracle mismatch at case {case_idx}"
        );
    }
}

#[test]
fn lv61_differential_fuzz_canonical_header_fixed_capacity_and_no_truncation() {
    let mut rng = SplitMix64::new(SEED_CANONICAL_HEADER);

    for case_idx in 0..HEADER_CASES {
        let schema_version = rng.gen_boundary_u32();
        let subject_kind = rng.gen_subject_kind();
        let monotonic_epoch = rng.gen_boundary_u64();
        let issued_at_unix = rng.gen_boundary_u64();
        let expires_at_unix = rng.gen_boundary_u64();

        let signer_key_id = match case_idx % 6 {
            0 => String::new(),
            1 => rng.gen_valid_key_id(MAX_KEY_ID_LEN),
            2 => "k".repeat(MAX_KEY_ID_LEN),
            3 => "k".repeat(129 + rng.next_usize(140)),
            4 => "k".repeat(CANONICAL_HEADER_CAPACITY + rng.next_usize(64)),
            _ => {
                // Exact boundary probing around 384-byte capacity
                let len = 160 + rng.next_usize(120);
                "x".repeat(len)
            }
        };

        let expected = format!(
            "VEIL_PRESIGN_V1\n{{\"expires_at_unix\":{expires_at_unix},\"issued_at_unix\":{issued_at_unix},\"monotonic_epoch\":{monotonic_epoch},\"schema_version\":{schema_version},\"signer_key_id\":\"{signer_key_id}\",\"subject_kind\":\"{}\"",
            subject_kind.as_str()
        );

        let actual_str = write_canonical_header_fixed(
            schema_version,
            subject_kind,
            monotonic_epoch,
            issued_at_unix,
            expires_at_unix,
            &signer_key_id,
        );
        let actual_bytes = write_canonical_header_fixed_bytes(
            schema_version,
            subject_kind,
            monotonic_epoch,
            issued_at_unix,
            expires_at_unix,
            signer_key_id.as_bytes(),
        );

        let actual_str_is_some = actual_str.is_some();

        if expected.len() <= CANONICAL_HEADER_CAPACITY {
            let hdr = actual_str.unwrap_or_else(|| {
                panic!(
                    "header within capacity ({}) unexpectedly returned None at case {case_idx}",
                    expected.len()
                )
            });
            let hdr_b = actual_bytes.expect("byte API matches str API");
            assert_eq!(hdr.as_slice(), expected.as_bytes());
            assert_eq!(hdr_b.as_slice(), expected.as_bytes());
            assert!(hdr.as_slice().starts_with(DOMAIN_PREFIX));
        } else {
            assert!(
                !actual_str_is_some && actual_bytes.is_none(),
                "header exceeding 384 B ({}) must fail closed (None) at case {case_idx}",
                expected.len()
            );
        }

        // Every valid `signer_key_id` (`1..=128` B) MUST fit even at max integer widths.
        if validate_key_id(&signer_key_id).is_ok() {
            assert!(
                actual_str_is_some,
                "valid signer_key_id (len={}) overflowed header at case {case_idx}",
                signer_key_id.len()
            );
        }
    }
}

#[test]
fn lv61_property_fuzz_canonical_trust_bundle_bytes_domain_and_perturbation_injectivity() {
    let mut rng = SplitMix64::new(SEED_BUNDLE_CANONICAL);
    let pk_pool: Vec<String> = (0..8)
        .map(|i| {
            let kp = generate_keypair(&format!("pool-k{i}")).expect("pool keypair");
            encode_hex(kp.verifying_key.as_bytes())
        })
        .collect();

    for case_idx in 0..BUNDLE_BYTES_CASES {
        let use_v2 = rng.next_bool();
        let active_count = rng.next_usize(4);
        let rev_count = rng.next_usize(4);
        let mut active_keys = Vec::with_capacity(active_count);

        for k_idx in 0..active_count {
            let scopes = if use_v2 && rng.next_bool() {
                let n = 1 + rng.next_usize(4);
                let raw: Vec<String> = (0..n).map(|_| rng.gen_valid_scope(14)).collect();
                normalize_purpose_scopes(&raw).expect("valid normalized scopes")
            } else {
                Vec::new()
            };
            let nb = 1_700_000_000 + (k_idx as u64) * 100 + (rng.next_u64() % 10_000);
            let na = nb + 60 + (rng.next_u64() % 86_400);
            let grace = if rng.next_bool() {
                Some(nb + 10 + (rng.next_u64() % 3_600))
            } else {
                None
            };
            let rot_from = if rng.next_bool() {
                Some(rng.gen_valid_key_id(24))
            } else {
                None
            };
            active_keys.push(ManagedDeviceKey {
                key_id: format!("k{k_idx}-{}", rng.gen_valid_key_id(16)),
                device_id: format!("dev-{}", rng.gen_valid_key_id(12)),
                public_key_hex: pk_pool[(case_idx + k_idx) % pk_pool.len()].clone(),
                not_before_unix: nb,
                not_after_unix: na,
                grace_until_unix: grace,
                rotated_from_key_id: rot_from,
                purpose_scopes: scopes,
            });
        }

        let mut revocations = Vec::with_capacity(rev_count);
        for r_idx in 0..rev_count {
            let scope = if rng.next_bool() {
                RevocationScope::Key
            } else {
                RevocationScope::Device
            };
            let key_id = if scope == RevocationScope::Key || rng.next_bool() {
                Some(format!("rev-k{r_idx}-{}", rng.gen_valid_key_id(12)))
            } else {
                None
            };
            let revoked_pk = if rng.next_bool() {
                Some(pk_pool[(case_idx + r_idx + 3) % pk_pool.len()].clone())
            } else {
                None
            };
            revocations.push(DeviceRevocationEntry {
                scope,
                key_id,
                device_id: format!("rev-dev-{}", rng.gen_valid_key_id(12)),
                revoked_public_key_hex: revoked_pk,
                revoked_at_unix: 1_700_000_000 + (rng.next_u64() % 50_000),
                revocation_epoch: 1 + (rng.next_u64() % 100),
                reason: format!("reason-{r_idx}-{}", rng.next_u32()),
                issuer_authority_key_id: rng.gen_valid_key_id(20),
            });
        }

        let bundle = KeyTrustBundleV1 {
            schema_version: if use_v2 {
                TRUST_BUNDLE_SCHEMA_V2.to_owned()
            } else {
                TRUST_BUNDLE_SCHEMA_V1.to_owned()
            },
            authority_key_id: rng.gen_valid_key_id(24),
            bundle_epoch: 1 + (rng.next_u64() % 1_000_000),
            updated_at_unix: 1_700_000_000 + (rng.next_u64() % 100_000),
            active_keys,
            revocations,
            signature_hex: "00".repeat(64),
        };

        let base_bytes = canonical_trust_bundle_bytes(&bundle)
            .unwrap_or_else(|e| panic!("valid bundle failed canonicalization at {case_idx}: {e}"));

        if use_v2 {
            assert!(base_bytes.starts_with(TRUST_BUNDLE_DOMAIN_V2));
        } else {
            assert!(base_bytes.starts_with(TRUST_BUNDLE_DOMAIN_V1));
        }

        // Zero-epoch must always fail closed.
        let mut zero_epoch = bundle.clone();
        zero_epoch.bundle_epoch = 0;
        assert!(canonical_trust_bundle_bytes(&zero_epoch).is_err());

        // Unsupported schema must always fail closed.
        let mut bad_schema = bundle.clone();
        bad_schema.schema_version = "veil-presign.trust-bundle.v0".to_owned();
        assert!(canonical_trust_bundle_bytes(&bad_schema).is_err());

        // Schema v1 with any non-empty purpose_scopes MUST fail closed.
        if !bundle.active_keys.is_empty() {
            let mut v1_with_scopes = bundle.clone();
            v1_with_scopes.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
            v1_with_scopes.active_keys[0].purpose_scopes = vec!["backup".to_owned()];
            assert!(canonical_trust_bundle_bytes(&v1_with_scopes).is_err());
        }

        // V1 vs V2 domain separation: even with empty scopes on all keys, v1 != v2 canonical bytes.
        let mut unscoped_v1 = bundle.clone();
        unscoped_v1.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
        for k in &mut unscoped_v1.active_keys {
            k.purpose_scopes.clear();
        }
        let mut unscoped_v2 = unscoped_v1.clone();
        unscoped_v2.schema_version = TRUST_BUNDLE_SCHEMA_V2.to_owned();
        let b1 = canonical_trust_bundle_bytes(&unscoped_v1).expect("unscoped v1");
        let b2 = canonical_trust_bundle_bytes(&unscoped_v2).expect("unscoped v2");
        assert_ne!(b1, b2, "v1 and v2 canonical bytes must never collide");

        // Perturbation injectivity: mutating any committed header, key, scope, or revocation field changes canonical bytes.
        let mut mutated = bundle.clone();
        match case_idx % 5 {
            0 => mutated.bundle_epoch = mutated.bundle_epoch.saturating_add(1),
            1 => mutated.updated_at_unix = mutated.updated_at_unix.wrapping_add(1),
            2 if !mutated.active_keys.is_empty() => {
                if use_v2 {
                    mutated.active_keys[0].purpose_scopes = vec!["zz_mutated_scope".to_owned()];
                } else {
                    mutated.active_keys[0].grace_until_unix = Some(1_999_999_999);
                    if bundle.active_keys[0].grace_until_unix == Some(1_999_999_999) {
                        mutated.active_keys[0].grace_until_unix = None;
                    }
                }
            }
            3 if !mutated.revocations.is_empty() => {
                mutated.revocations[0].reason.push('!');
            }
            _ => {
                mutated.authority_key_id.push('x');
                if mutated.authority_key_id.len() > MAX_KEY_ID_LEN {
                    mutated.authority_key_id.truncate(16);
                    mutated.authority_key_id.push('z');
                }
            }
        }
        if mutated != bundle {
            let mut_bytes =
                canonical_trust_bundle_bytes(&mutated).expect("perturbed bundle canonical bytes");
            assert_ne!(
                base_bytes, mut_bytes,
                "canonical_trust_bundle_bytes collision on perturbed field at case {case_idx}"
            );
        }
    }
}

#[test]
fn lv61_property_fuzz_verify_envelope_with_bundle_zero_scope_downgrade_or_revocation_bypass() {
    const SCOPE_VOCAB: [&str; 6] = [
        "admin",
        "backup",
        "exec_admission",
        "log_ship",
        "policy_sync",
        "proxy_mesh",
    ];

    let mut rng = SplitMix64::new(SEED_ADMISSION_E2E);
    let authority = generate_keypair("fuzz-root-authority").expect("authority keypair");
    let rogue_authority = generate_keypair("fuzz-rogue-authority").expect("rogue keypair");
    let authorities = vec![TrustedKey {
        key_id: authority.key_id.clone(),
        verifying_key: authority.verifying_key,
    }];

    // Pre-generate deterministic device keypair pool so 1,500 cryptographic E2E admission scenarios run fast.
    let dev_keys: Vec<KeypairMaterial> = (0..12)
        .map(|i| generate_keypair(&format!("fuzz-dev-k{i}")).expect("device keypair"))
        .collect();

    let mut valid_admissions = 0usize;

    for case_idx in 0..E2E_BUNDLE_VERIFY_CASES {
        let base_now = 1_800_000_000u64 + (case_idx as u64) * 100;
        let k_primary = &dev_keys[case_idx % 6];
        let k_rotated = &dev_keys[6 + (case_idx % 6)];
        let is_scoped = rng.next_bool();

        let granted_scopes: Vec<String> = if is_scoped {
            let s1 = SCOPE_VOCAB[rng.next_usize(SCOPE_VOCAB.len())].to_owned();
            let s2 = SCOPE_VOCAB[rng.next_usize(SCOPE_VOCAB.len())].to_owned();
            normalize_purpose_scopes(&[s1, s2]).expect("normalize vocab scopes")
        } else {
            Vec::new()
        };

        let key_ttl = 600 + (rng.next_u64() % 7_200);
        let initial_key = ManagedDeviceKey {
            key_id: k_primary.key_id.clone(),
            device_id: "node-alpha".to_owned(),
            public_key_hex: encode_hex(k_primary.verifying_key.as_bytes()),
            not_before_unix: base_now - 30,
            not_after_unix: base_now + key_ttl,
            grace_until_unix: None,
            rotated_from_key_id: None,
            purpose_scopes: granted_scopes.clone(),
        };

        let mut bundle = init_trust_bundle(
            &authority.key_id,
            &authority.signing_key,
            vec![initial_key],
            base_now,
        )
        .expect("init_trust_bundle");

        assert_eq!(
            bundle.schema_version,
            if is_scoped {
                TRUST_BUNDLE_SCHEMA_V2
            } else {
                TRUST_BUNDLE_SCHEMA_V1
            }
        );

        // Optional rotation step (exercises overlapping grace window & v2 non-downgrade even if new key is unscoped).
        let did_rotate = rng.next_bool();
        let grace_secs = if rng.next_usize(4) == 0 {
            0
        } else {
            120 + (rng.next_u64() % 300)
        };
        let rotate_at = base_now + 10;
        if did_rotate {
            let rot_scopes = if is_scoped && rng.next_usize(3) != 0 {
                vec![SCOPE_VOCAB[rng.next_usize(SCOPE_VOCAB.len())].to_owned()]
            } else {
                Vec::new()
            };
            bundle = rotate_device_key(
                &bundle,
                &authority.key_id,
                &authority.signing_key,
                ManagedDeviceKey {
                    key_id: k_rotated.key_id.clone(),
                    device_id: "node-alpha".to_owned(),
                    public_key_hex: encode_hex(k_rotated.verifying_key.as_bytes()),
                    not_before_unix: rotate_at,
                    not_after_unix: rotate_at + key_ttl,
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: rot_scopes,
                },
                grace_secs,
                rotate_at,
            )
            .expect("rotate_device_key");

            // Critical non-downgrade check: once v2, rotation NEVER downgrades schema_version to v1.
            if is_scoped {
                assert_eq!(bundle.schema_version, TRUST_BUNDLE_SCHEMA_V2);
            }
        }

        let subject = sha256_bytes(format!("lv61-subject-{case_idx}").as_bytes());
        let env_primary = sign_payload(
            &SignRequest {
                subject_kind: SubjectKind::Policy,
                subject_sha256: subject,
                target_layers: vec![DefenseLayer::L1, DefenseLayer::L5],
                host_binding: None,
                monotonic_epoch: 1,
                issued_at_unix: base_now,
                expires_at_unix: base_now + 3_600,
                signer_key_id: k_primary.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &k_primary.signing_key,
        )
        .expect("sign envelope");

        let eval_now = if did_rotate {
            rotate_at + 5
        } else {
            base_now + 5
        };
        let opts = VerifyOptions {
            now_unix: eval_now,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L1),
            host_context: None,
            expected_cosign_bundle_sha256: None,
            trusted_keys: Vec::new(),
        };

        let fresh_sync = OfflineSyncPolicy {
            max_offline_staleness_secs: Some(300),
            last_sync_unix: Some(eval_now - 2),
            last_verified_bundle_epoch: bundle.bundle_epoch,
            sync_required: false,
        };

        let primary_still_active = !did_rotate || grace_secs > 5;

        if primary_still_active {
            if is_scoped {
                // Invariant A: Scoped v2 key MUST fail closed when required_purpose_scope is None!
                assert!(
                    verify_envelope_with_trust_bundle(
                        &bundle,
                        &authorities,
                        bundle.bundle_epoch,
                        &env_primary,
                        &subject,
                        &opts,
                        Some(&fresh_sync),
                    )
                    .is_err(),
                    "scoped v2 key bypassed None scope gate at case {case_idx}"
                );

                // Matching granted scope MUST succeed.
                let allowed_scope = &granted_scopes[rng.next_usize(granted_scopes.len())];
                assert!(
                    verify_envelope_with_trust_bundle_scoped(
                        &bundle,
                        &authorities,
                        bundle.bundle_epoch,
                        &env_primary,
                        &subject,
                        &opts,
                        Some(&fresh_sync),
                        Some(allowed_scope),
                    )
                    .is_ok(),
                    "valid scoped admission failed at case {case_idx}"
                );
                valid_admissions += 1;

                // Non-granted valid scope & wildcard/"all" scopes MUST fail closed.
                for ungranted in SCOPE_VOCAB {
                    if !granted_scopes.iter().any(|g| g == ungranted) {
                        assert!(
                            verify_envelope_with_trust_bundle_scoped(
                                &bundle,
                                &authorities,
                                bundle.bundle_epoch,
                                &env_primary,
                                &subject,
                                &opts,
                                Some(&fresh_sync),
                                Some(ungranted),
                            )
                            .is_err(),
                            "unauthorized scope {ungranted} bypassed v2 check at case {case_idx}"
                        );
                        break;
                    }
                }
                for wildcard in ["*", "?", "all", "", "ADMIN"] {
                    assert!(
                        verify_envelope_with_trust_bundle_scoped(
                            &bundle,
                            &authorities,
                            bundle.bundle_epoch,
                            &env_primary,
                            &subject,
                            &opts,
                            Some(&fresh_sync),
                            Some(wildcard),
                        )
                        .is_err(),
                        "wildcard/invalid scope {wildcard:?} accepted at case {case_idx}"
                    );
                }
            } else {
                // Unscoped legacy key: passes with None, MUST fail closed when any scope is required.
                assert!(
                    verify_envelope_with_trust_bundle(
                        &bundle,
                        &authorities,
                        bundle.bundle_epoch,
                        &env_primary,
                        &subject,
                        &opts,
                        Some(&fresh_sync),
                    )
                    .is_ok(),
                    "valid unscoped admission failed at case {case_idx}"
                );
                valid_admissions += 1;

                let req = SCOPE_VOCAB[rng.next_usize(SCOPE_VOCAB.len())];
                assert!(
                    verify_envelope_with_trust_bundle_scoped(
                        &bundle,
                        &authorities,
                        bundle.bundle_epoch,
                        &env_primary,
                        &subject,
                        &opts,
                        Some(&fresh_sync),
                        Some(req),
                    )
                    .is_err(),
                    "unscoped key satisfied required scope {req} at case {case_idx}"
                );
            }
        } else {
            // grace_secs == 0 after rotation -> old primary key retired immediately!
            assert!(
                verify_envelope_with_trust_bundle_scoped(
                    &bundle,
                    &authorities,
                    bundle.bundle_epoch,
                    &env_primary,
                    &subject,
                    &opts,
                    Some(&fresh_sync),
                    granted_scopes.first().map(String::as_str),
                )
                .is_err(),
                "zero-grace rotated-out key bypassed admission at case {case_idx}"
            );
        }

        // Invariant B: v2 -> v1 downgrade / scope-stripping / scope-escalation attack on bundle MUST fail closed.
        if is_scoped {
            let mut downgraded = bundle.clone();
            downgraded.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
            for k in &mut downgraded.active_keys {
                k.purpose_scopes.clear();
            }
            assert!(verify_trust_bundle(&downgraded, &authorities, 1).is_err());
            assert!(
                verify_envelope_with_trust_bundle(
                    &downgraded,
                    &authorities,
                    1,
                    &env_primary,
                    &subject,
                    &opts,
                    None,
                )
                .is_err(),
                "v2->v1 downgrade bypassed verification at case {case_idx}"
            );

            let mut stripped_v2 = bundle.clone();
            if !stripped_v2.active_keys.is_empty()
                && !stripped_v2.active_keys[0].purpose_scopes.is_empty()
            {
                stripped_v2.active_keys[0].purpose_scopes.clear();
                assert!(verify_trust_bundle(&stripped_v2, &authorities, 1).is_err());
            }
        }

        // Invariant C: Post-grace / post-expiry enforcement (`now_unix >= effective_expiry_unix`).
        if let Some(managed_primary) = bundle
            .active_keys
            .iter()
            .find(|k| k.key_id == k_primary.key_id)
        {
            let mut expired_opts = opts.clone();
            expired_opts.now_unix = managed_primary.effective_expiry_unix();
            assert!(
                verify_envelope_with_trust_bundle_scoped(
                    &bundle,
                    &authorities,
                    bundle.bundle_epoch,
                    &env_primary,
                    &subject,
                    &expired_opts,
                    None,
                    granted_scopes.first().map(String::as_str),
                )
                .is_err(),
                "key admitted at effective_expiry_unix boundary at case {case_idx}"
            );
        }

        // Invariant D: Offline staleness, epoch rollback, and clock rollback fail-closed gates.
        let bad_sync = match case_idx % 4 {
            0 => OfflineSyncPolicy {
                max_offline_staleness_secs: Some(10),
                last_sync_unix: Some(eval_now - 11),
                last_verified_bundle_epoch: bundle.bundle_epoch,
                sync_required: false,
            },
            1 => OfflineSyncPolicy {
                max_offline_staleness_secs: None,
                last_sync_unix: Some(eval_now + 1),
                last_verified_bundle_epoch: bundle.bundle_epoch,
                sync_required: false,
            },
            2 => OfflineSyncPolicy {
                max_offline_staleness_secs: None,
                last_sync_unix: None,
                last_verified_bundle_epoch: bundle.bundle_epoch + 1,
                sync_required: false,
            },
            _ => OfflineSyncPolicy {
                max_offline_staleness_secs: Some(300),
                last_sync_unix: Some(eval_now),
                last_verified_bundle_epoch: bundle.bundle_epoch,
                sync_required: true,
            },
        };
        assert!(
            verify_envelope_with_trust_bundle_scoped(
                &bundle,
                &authorities,
                1,
                &env_primary,
                &subject,
                &opts,
                Some(&bad_sync),
                granted_scopes.first().map(String::as_str),
            )
            .is_err(),
            "stale/rollback offline policy accepted at case {case_idx}"
        );

        // Invariant E: Key & Device Kill-Switch revocation (0 bypasses, 0 rogue revocations, 0 v2->v1 downgrades).
        assert!(revoke_device_key(
            &bundle,
            &rogue_authority.key_id,
            &rogue_authority.signing_key,
            Some(&k_primary.key_id),
            None,
            "forged_rogue_revocation",
            eval_now,
        )
        .is_err());

        let revoke_by_device = rng.next_bool();
        let revoked_bundle = if revoke_by_device {
            revoke_device_key(
                &bundle,
                &authority.key_id,
                &authority.signing_key,
                None,
                Some("node-alpha"),
                "compromised_device_killswitch",
                eval_now,
            )
            .expect("device revoke")
        } else {
            revoke_device_key(
                &bundle,
                &authority.key_id,
                &authority.signing_key,
                Some(&k_primary.key_id),
                None,
                "compromised_key_killswitch",
                eval_now,
            )
            .expect("key revoke")
        };

        assert!(revoked_bundle.bundle_epoch > bundle.bundle_epoch);
        if is_scoped {
            assert_eq!(revoked_bundle.schema_version, TRUST_BUNDLE_SCHEMA_V2);
        }

        let mut post_rev_opts = opts.clone();
        post_rev_opts.now_unix = eval_now + 1;
        assert!(
            verify_envelope_with_trust_bundle_scoped(
                &revoked_bundle,
                &authorities,
                revoked_bundle.bundle_epoch,
                &env_primary,
                &subject,
                &post_rev_opts,
                None,
                granted_scopes.first().map(String::as_str),
            )
            .is_err(),
            "revoked key/device bypassed admission at case {case_idx}"
        );
    }

    assert!(
        valid_admissions > 1_000,
        "expected majority of fuzz iterations to exercise full valid admission baseline, got {valid_admissions}"
    );
}
