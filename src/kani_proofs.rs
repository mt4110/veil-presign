//! Direct production-code Kani verification harnesses for `veil-presign`.
//!
//! Every harness here invokes the actual production functions exported by
//! `crate::canonical` and `crate::verify` (zero boolean shadow models).

use crate::canonical::{
    ct_eq_32, decode_hex_bytes_fixed, encode_hex_into, validate_layers,
    write_canonical_header_fixed, DOMAIN_PREFIX,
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
