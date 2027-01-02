#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use veil_presign::rotation::{
    check_fleet_node_convergence_gate, check_multinode_convergence_step,
    evaluate_fleet_bundle_convergence, init_trust_bundle, load_trust_bundle_file,
    read_bounded_regular_string, reject_symlink_ancestors_and_parent_traversal, revoke_device_key,
    rotate_device_key, save_trust_bundle_file, verify_envelope_with_trust_bundle,
    write_atomic_regular_file, FleetConvergenceReport, FleetNodeBundleInput, ManagedDeviceKey,
};
use veil_presign::{
    canonical_tpm2_pcr_planned_update_bytes, check_pcr_baseline_or_signed_transition,
    decode_hex_fixed, encode_hex, evaluate_tpm2_pcr_check, execute_transient_attestation_quote,
    generate_keypair, load_tpm2_pcr_baseline_file, save_public_key_file, save_secret_key_file,
    save_tpm2_pcr_baseline_file, save_tpm2_pcr_planned_update_file, sha256_bytes, sign_payload,
    sign_tpm2_pcr_planned_update, validate_pcr_selection_mask, verify_tpm2_pcr_planned_update,
    verify_transient_quote_result_for_baseline, DefenseLayer, EvidenceTier, PcrBaselineVerdict,
    PcrPlannedTransitionCheck, PcrSelectionSha256, SignRequest, SoftwareTpm2ReferenceDevice,
    SubjectKind, Tpm2Header, Tpm2PcrBaselineV1, Tpm2PcrCheckReport, Tpm2PcrPlannedUpdateV1,
    Tpm2TransientHierarchy, Tpm2Transport, TrustedKey, VerifyOptions,
    DEFAULT_TPM2_PERSISTENT_AK_HANDLE, TPM2_PCR_BASELINE_SCHEMA_V1,
    TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_veil-presign")
}

fn sample_pcrs() -> [[u8; 32]; 24] {
    let mut pcrs = [[0u8; 32]; 24];
    for (idx, slot) in pcrs.iter_mut().enumerate() {
        *slot = sha256_bytes(&[b'L', b'8', b'3', idx as u8]);
    }
    pcrs
}

fn trusted_from_kp(kp: &veil_presign::KeypairMaterial) -> TrustedKey {
    TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    }
}

/// Spawn a multi-connection mock TPM 2.0 TCP simulator backed by a shared mutable
/// `SoftwareTpm2ReferenceDevice` so CLI tests can mutate PCR values between invocations.
fn spawn_multi_conn_mock_tpm2_server(
    dev: Arc<Mutex<SoftwareTpm2ReferenceDevice>>,
    expected_connections: usize,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock tpm2");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..expected_connections {
            let (mut stream, _) = listener.accept().expect("accept tpm2 client");
            loop {
                let mut hdr_buf = [0u8; 10];
                match stream.read_exact(&mut hdr_buf) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => panic!("read TPM2 header failed: {e}"),
                }
                let hdr = Tpm2Header::parse_prefix(&hdr_buf).expect("valid command header");
                let total = hdr.size as usize;
                let mut cmd = vec![0u8; total];
                cmd[..10].copy_from_slice(&hdr_buf);
                if total > 10 {
                    stream
                        .read_exact(&mut cmd[10..])
                        .expect("read TPM2 command body");
                }
                let resp = dev
                    .lock()
                    .unwrap()
                    .transmit(&cmd)
                    .expect("process TPM2 command");
                stream.write_all(&resp).expect("write TPM2 response");
                stream.flush().unwrap();
            }
        }
    });
    (addr, handle)
}

#[test]
fn lv83_validate_pcr_selection_mask_and_decision_invariants() {
    assert!(validate_pcr_selection_mask([0, 0, 0]).is_err());
    assert_eq!(validate_pcr_selection_mask([0x01, 0x00, 0x00]), Ok(1));
    assert_eq!(validate_pcr_selection_mask([0x81, 0x00, 0x00]), Ok(2));
    assert_eq!(validate_pcr_selection_mask([0xFF, 0xFF, 0xFF]), Ok(24));

    let mask = [0x81, 0x00, 0x00]; // PCR 0, 7
    let base = sha256_bytes(b"pcr-baseline-v1");
    let mut drifted = base;
    drifted[0] ^= 0x01;

    // Unsafe TPM state always fails closed first.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 1, 1, true, 1000, 1000, true, true, 0, None
        ),
        PcrBaselineVerdict::RejectedUnsafeTpmState
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 1, 1, true, 1000, 1000, false, false, 0, None
        ),
        PcrBaselineVerdict::RejectedUnsafeTpmState
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 1, 1, true, 1000, 1000, false, true, 1, None
        ),
        PcrBaselineVerdict::RejectedUnsafeTpmState
    );

    // Tier downgrade or invalid tier rank rejected fail-closed (R1-06).
    assert_eq!(EvidenceTier::Tier1PhysicalHardware.rank(), 1);
    assert_eq!(EvidenceTier::Tier2IsolatedEmulator.rank(), 2);
    assert_eq!(EvidenceTier::Tier3SoftwareReference.rank(), 3);
    assert!(EvidenceTier::Tier1PhysicalHardware < EvidenceTier::Tier2IsolatedEmulator);
    assert!(EvidenceTier::Tier2IsolatedEmulator < EvidenceTier::Tier3SoftwareReference);
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 1, 2, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedTierDowngrade
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 1, 3, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedTierDowngrade
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 0, 1, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedTierDowngrade
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 2, 4, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedTierDowngrade
    );
    // Tier upgrade (baseline Tier 2 -> live Tier 1) is permitted.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 2, 1, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::Matched
    );

    // Mask mismatch or empty mask rejected.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            [0x91, 0x00, 0x00],
            &base,
            &base,
            1,
            2,
            2,
            true,
            1000,
            1000,
            false,
            true,
            0,
            None,
        ),
        PcrBaselineVerdict::RejectedMaskMismatch
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            [0, 0, 0],
            [0, 0, 0],
            &base,
            &base,
            1,
            2,
            2,
            true,
            1000,
            1000,
            false,
            true,
            0,
            None,
        ),
        PcrBaselineVerdict::RejectedMaskMismatch
    );

    // Wall-clock rollback rejected fail-closed (R1-10).
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 2, 2, true, 1000, 999, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedClockRollback
    );

    // Host mismatch rejected fail-closed (R1-06).
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 2, 2, false, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedHostMismatch
    );

    // Exact match passes.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 1, 2, 2, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::Matched
    );

    // Drift without signed update fails closed.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &drifted, 1, 2, 2, true, 1000, 1000, false, true, 0, None
        ),
        PcrBaselineVerdict::RejectedUnsignedDrift
    );

    // Valid planned transition approved.
    let valid_plan = PcrPlannedTransitionCheck {
        from_digest: &base,
        to_digest: &drifted,
        update_mask: mask,
        update_tier_rank: 2,
        target_epoch: 2,
        expires_at_unix: 2000,
        signature_valid: true,
    };
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            mask,
            &base,
            &drifted,
            1,
            2,
            2,
            true,
            1000,
            1999,
            false,
            true,
            0,
            Some(valid_plan),
        ),
        PcrBaselineVerdict::PlannedTransitionApproved
    );

    // R1-10: Planned update MUST NOT be silently bypassed when live_digest == baseline_digest!
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            mask,
            &base,
            &base,
            1,
            2,
            2,
            true,
            1000,
            1999,
            false,
            true,
            0,
            Some(PcrPlannedTransitionCheck {
                from_digest: &base,
                to_digest: &base, // no-op update
                ..valid_plan
            }),
        ),
        PcrBaselineVerdict::RejectedInvalidTransition
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            mask,
            &base,
            &base,
            1,
            2,
            2,
            true,
            1000,
            1999,
            false,
            true,
            0,
            Some(PcrPlannedTransitionCheck {
                signature_valid: false,
                ..valid_plan
            }),
        ),
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // Update tier downgrade fails closed with RejectedTierDowngrade.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            mask,
            &base,
            &drifted,
            1,
            2,
            2,
            true,
            1000,
            1999,
            false,
            true,
            0,
            Some(PcrPlannedTransitionCheck {
                update_tier_rank: 3,
                ..valid_plan
            }),
        ),
        PcrBaselineVerdict::RejectedTierDowngrade
    );

    // Every single failure mode of planned transition fails closed.
    let invalid_cases = [
        (
            1999u64,
            PcrPlannedTransitionCheck {
                signature_valid: false,
                ..valid_plan
            },
        ),
        (
            1999u64,
            PcrPlannedTransitionCheck {
                update_mask: [0x91, 0, 0],
                ..valid_plan
            },
        ),
        (
            1999u64,
            PcrPlannedTransitionCheck {
                update_tier_rank: 1, // != live_tier_rank (2)
                ..valid_plan
            },
        ),
        (
            1999u64,
            PcrPlannedTransitionCheck {
                from_digest: &drifted,
                ..valid_plan
            },
        ),
        (
            1999u64,
            PcrPlannedTransitionCheck {
                to_digest: &base,
                ..valid_plan
            },
        ),
        (
            1999u64,
            PcrPlannedTransitionCheck {
                target_epoch: 1, // equal -> not strictly monotonic
                ..valid_plan
            },
        ),
        (
            2000u64, // expired (now >= expires)
            valid_plan,
        ),
    ];
    for (now_ts, bad) in invalid_cases {
        assert_eq!(
            check_pcr_baseline_or_signed_transition(
                mask,
                mask,
                &base,
                &drifted,
                1,
                2,
                2,
                true,
                1000,
                now_ts,
                false,
                true,
                0,
                Some(bad),
            ),
            PcrBaselineVerdict::RejectedInvalidTransition
        );
    }
    // baseline_epoch == 0 rejected on transition and match.
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask,
            mask,
            &base,
            &drifted,
            0,
            2,
            2,
            true,
            1000,
            1999,
            false,
            true,
            0,
            Some(valid_plan),
        ),
        PcrBaselineVerdict::RejectedInvalidTransition
    );
    assert_eq!(
        check_pcr_baseline_or_signed_transition(
            mask, mask, &base, &base, 0, 2, 2, true, 1000, 1999, false, true, 0, None,
        ),
        PcrBaselineVerdict::RejectedInvalidTransition
    );
}

#[test]
fn lv83_check_multinode_convergence_step_boundaries() {
    assert!(check_multinode_convergence_step(
        3,
        &[3, 3, 3, 3],
        &[900, 950, 1000, 800],
        1000,
        200,
        &[false; 4]
    )
    .is_ok());
    // authority_epoch == 0 rejected.
    assert!(
        check_multinode_convergence_step(0, &[0, 0, 0, 0], &[1000; 4], 1000, 200, &[false; 4])
            .is_err()
    );
    // Stale node epoch rejected.
    assert!(
        check_multinode_convergence_step(3, &[3, 3, 2, 3], &[1000; 4], 1000, 200, &[false; 4])
            .is_err()
    );
    // Ahead/divergent node epoch rejected.
    assert!(
        check_multinode_convergence_step(3, &[3, 4, 3, 3], &[1000; 4], 1000, 200, &[false; 4])
            .is_err()
    );
    // Zero last_sync rejected.
    assert!(check_multinode_convergence_step(
        3,
        &[3; 4],
        &[1000, 0, 1000, 1000],
        1000,
        2000,
        &[false; 4]
    )
    .is_err());
    // Clock rollback (last_sync > now) rejected.
    assert!(check_multinode_convergence_step(
        3,
        &[3; 4],
        &[1000, 1001, 1000, 1000],
        1000,
        200,
        &[false; 4]
    )
    .is_err());
    // Offline staleness exceeded rejected (elapsed 201 > max 200).
    assert!(check_multinode_convergence_step(
        3,
        &[3; 4],
        &[1000, 799, 1000, 1000],
        1000,
        200,
        &[false; 4]
    )
    .is_err());
    // Revoked device still active on any node rejected.
    assert!(check_multinode_convergence_step(
        3,
        &[3; 4],
        &[1000; 4],
        1000,
        200,
        &[false, false, false, true],
    )
    .is_err());
}

#[test]
fn lv83_tpm2_software_ref_baseline_drift_forged_and_signed_transition() {
    let dir = tempfile::tempdir().unwrap();
    let baseline_path = dir.path().join("pcr-baseline.json");
    let now = 1_800_000_000u64;

    let authority = generate_keypair("root-pcr-authority").unwrap();
    let rogue = generate_keypair("rogue-attacker").unwrap();
    let authorities = vec![trusted_from_kp(&authority)];

    let mut pcrs = sample_pcrs();
    let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        sha256_bytes(b"lv83-tpm2-pcr-ref"),
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();

    // 1. Capture initial baseline & persist atomically (0600).
    let init_quote = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"init-nonce"),
        sel,
    )
    .unwrap();
    assert!(!init_quote.nv_written);
    assert_eq!(init_quote.residual_handles, 0);

    let baseline = Tpm2PcrBaselineV1::from_transient_quote(&init_quote, 1, now).unwrap();
    assert_eq!(baseline.schema, TPM2_PCR_BASELINE_SCHEMA_V1);
    save_tpm2_pcr_baseline_file(&baseline_path, &baseline).unwrap();
    let reloaded = load_tpm2_pcr_baseline_file(&baseline_path).unwrap();
    assert_eq!(reloaded, baseline);

    // Verify serde(deny_unknown_fields) on baseline and planned update structs.
    let mut raw_baseline_val = serde_json::to_value(&baseline).unwrap();
    raw_baseline_val
        .as_object_mut()
        .unwrap()
        .insert("injected_field".to_owned(), serde_json::json!(true));
    assert!(serde_json::from_value::<Tpm2PcrBaselineV1>(raw_baseline_val).is_err());

    // 2. Live check matches baseline.
    let match_rep = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-match"),
        sel,
        &reloaded,
        None,
        &authorities,
        None,
        now + 10,
    )
    .unwrap();
    assert_eq!(match_rep.verdict, PcrBaselineVerdict::Matched);
    assert!(match_rep.matched);
    assert!(!match_rep.drift_detected);
    assert!(!match_rep.planned_transition_applied);
    assert!(!match_rep.nv_written);
    assert_eq!(match_rep.residual_handles, 0);
    assert_eq!(match_rep.baseline_epoch_before, 1);
    assert_eq!(match_rep.baseline_epoch_after, 1);
    assert!(match_rep.updated_baseline.is_none());

    // 3. Mask mismatch fails closed.
    let wrong_sel = PcrSelectionSha256::from_pcr_indices(&[0, 4, 7]).unwrap();
    let mask_rep = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-mask-mismatch"),
        wrong_sel,
        &reloaded,
        None,
        &authorities,
        None,
        now + 15,
    )
    .unwrap();
    assert_eq!(mask_rep.verdict, PcrBaselineVerdict::RejectedMaskMismatch);
    assert!(!mask_rep.verdict.is_accepted());

    // 4. Flip 1 bit in PCR 7 -> unsigned drift MUST fail closed.
    pcrs[7][0] ^= 0x01;
    dev.set_pcr(7, pcrs[7]).unwrap();

    let drift_rep = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-unsigned-drift"),
        sel,
        &reloaded,
        None,
        &authorities,
        None,
        now + 20,
    )
    .unwrap();
    assert_eq!(drift_rep.verdict, PcrBaselineVerdict::RejectedUnsignedDrift);
    assert!(!drift_rep.matched);
    assert!(drift_rep.drift_detected);
    assert!(!drift_rep.planned_transition_applied);
    assert!(!drift_rep.nv_written);
    assert_eq!(drift_rep.residual_handles, 0);
    assert!(drift_rep.updated_baseline.is_none());

    let from_digest = decode_hex_fixed::<32>(&reloaded.expected_pcr_digest_sha256, "from").unwrap();
    let to_digest = dev.pcr_digest(&sel);

    // 5a. Forged signature (rogue key) -> RejectedInvalidTransition.
    let rogue_update = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        None,
        &from_digest,
        &to_digest,
        2,
        now + 25,
        now + 625,
        "rogue firmware attempt",
        &rogue.key_id,
        &rogue.signing_key,
    )
    .unwrap();
    assert_eq!(rogue_update.schema, TPM2_PCR_PLANNED_UPDATE_SCHEMA_V1);
    assert!(verify_tpm2_pcr_planned_update(&rogue_update, &authorities, now + 30).is_err());
    let rep_rogue = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-rogue"),
        sel,
        &reloaded,
        Some(&rogue_update),
        &authorities,
        None,
        now + 30,
    )
    .unwrap();
    assert_eq!(
        rep_rogue.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );
    assert!(rep_rogue.updated_baseline.is_none());

    // 5b. Wrong `from_digest` -> RejectedInvalidTransition.
    let mut wrong_from = from_digest;
    wrong_from[31] ^= 0x80;
    let bad_from_upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        None,
        &wrong_from,
        &to_digest,
        2,
        now + 25,
        now + 625,
        "wrong from digest",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    let rep_bad_from = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-bad-from"),
        sel,
        &reloaded,
        Some(&bad_from_upd),
        &authorities,
        None,
        now + 30,
    )
    .unwrap();
    assert_eq!(
        rep_bad_from.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // 5c. Epoch rollback (`target_epoch == 1 <= baseline_epoch == 1`) -> RejectedInvalidTransition.
    let rollback_upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        None,
        &from_digest,
        &to_digest,
        1,
        now + 25,
        now + 625,
        "epoch rollback",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    let rep_rollback = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-rollback"),
        sel,
        &reloaded,
        Some(&rollback_upd),
        &authorities,
        None,
        now + 30,
    )
    .unwrap();
    assert_eq!(
        rep_rollback.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // 5d. Valid signed update evaluated after expiry -> RejectedInvalidTransition.
    let valid_upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        None,
        &from_digest,
        &to_digest,
        2,
        now + 25,
        now + 625,
        "planned kernel update 6.8.1",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    let mut raw_upd_val = serde_json::to_value(&valid_upd).unwrap();
    raw_upd_val
        .as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), serde_json::json!(123));
    assert!(serde_json::from_value::<Tpm2PcrPlannedUpdateV1>(raw_upd_val).is_err());

    let rep_expired = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-expired"),
        sel,
        &reloaded,
        Some(&valid_upd),
        &authorities,
        None,
        now + 625, // now == expires -> expired!
    )
    .unwrap();
    assert_eq!(
        rep_expired.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // 5e. Tampered signature byte on valid update -> RejectedInvalidTransition.
    let mut tampered_sig_upd = valid_upd.clone();
    let mut sig_bytes = decode_hex_fixed::<64>(&tampered_sig_upd.signature_hex, "sig").unwrap();
    sig_bytes[0] ^= 0x01;
    tampered_sig_upd.signature_hex = encode_hex(&sig_bytes);
    let rep_tampered_sig = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-tampered-sig"),
        sel,
        &reloaded,
        Some(&tampered_sig_upd),
        &authorities,
        None,
        now + 30,
    )
    .unwrap();
    assert_eq!(
        rep_tampered_sig.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // 6. Valid authority-signed planned update within TTL -> PlannedTransitionApproved.
    let rep_approved = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-approved"),
        sel,
        &reloaded,
        Some(&valid_upd),
        &authorities,
        None,
        now + 30,
    )
    .unwrap();
    assert_eq!(
        rep_approved.verdict,
        PcrBaselineVerdict::PlannedTransitionApproved
    );
    assert!(!rep_approved.matched);
    assert!(rep_approved.drift_detected);
    assert!(rep_approved.planned_transition_applied);
    assert!(!rep_approved.nv_written);
    assert_eq!(rep_approved.residual_handles, 0);
    assert_eq!(rep_approved.baseline_epoch_before, 1);
    assert_eq!(rep_approved.baseline_epoch_after, 2);
    let next_baseline = rep_approved
        .updated_baseline
        .expect("approved transition must yield updated_baseline");
    assert_eq!(next_baseline.baseline_epoch, 2);
    save_tpm2_pcr_baseline_file(&baseline_path, &next_baseline).unwrap();

    // 7. Subsequent live quote matches new epoch-2 baseline cleanly.
    let rep_post = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"check-post-transition"),
        sel,
        &next_baseline,
        None,
        &authorities,
        None,
        now + 40,
    )
    .unwrap();
    assert_eq!(rep_post.verdict, PcrBaselineVerdict::Matched);
    assert!(rep_post.matched);
    assert!(!rep_post.drift_detected);
    assert!(!rep_post.nv_written);
    assert_eq!(rep_post.residual_handles, 0);
    assert_eq!(rep_post.baseline_epoch_before, 2);
    assert_eq!(rep_post.baseline_epoch_after, 2);
    assert_eq!(dev.active_transient_handle_count(), 0);
}

#[test]
fn lv83_cli_tpm2_pcr_check_and_sign_update_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let baseline_path = dir.path().join("baseline.json");
    let quote_path = dir.path().join("next-quote.json");
    let update_path = dir.path().join("planned-update.json");
    let auth_sk_path = dir.path().join("auth.sec.json");
    let auth_pk_path = dir.path().join("auth.pub.json");
    let rogue_pk_path = dir.path().join("rogue.pub.json");

    let authority = generate_keypair("cli-pcr-auth").unwrap();
    let rogue = generate_keypair("cli-pcr-rogue").unwrap();
    save_secret_key_file(&auth_sk_path, &authority).unwrap();
    save_public_key_file(&auth_pk_path, &authority).unwrap();
    save_public_key_file(&rogue_pk_path, &rogue).unwrap();

    // Quick `--software-ref` smoke check: save baseline -> match PASS -> mask mismatch FAIL.
    let sw_baseline = dir.path().join("sw-baseline.json");
    let out_sw_save = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--software-ref",
            "--pcrs",
            "0,7",
            "--baseline",
            sw_baseline.to_str().unwrap(),
            "--save-baseline",
            "--now-unix",
            "1800000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_sw_save.status.success(),
        "software-ref save failed: {}",
        String::from_utf8_lossy(&out_sw_save.stderr)
    );
    let out_sw_match = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--software-ref",
            "--baseline",
            sw_baseline.to_str().unwrap(),
            "--now-unix",
            "1800000010",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_sw_match.status.success());
    let sw_rep: Tpm2PcrCheckReport = serde_json::from_slice(&out_sw_match.stdout).unwrap();
    assert_eq!(sw_rep.verdict, PcrBaselineVerdict::Matched);

    // Full mutable-PCR lifecycle over loopback TCP simulator (9 connections).
    let mut pcrs = sample_pcrs();
    let dev = Arc::new(Mutex::new(
        SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            sha256_bytes(b"lv83-cli-mock-tpm2"),
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            pcrs,
        )
        .unwrap(),
    ));
    let (addr, server_handle) = spawn_multi_conn_mock_tpm2_server(Arc::clone(&dev), 9);
    let addr_str = addr.to_string();

    // Conn 1: Save initial baseline.
    let c1 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--pcrs",
            "0,7",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--save-baseline",
            "--now-unix",
            "1800000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(c1.status.success());
    let b1 = load_tpm2_pcr_baseline_file(&baseline_path).unwrap();
    assert_eq!(b1.baseline_epoch, 1);

    // Conn 2: Live check matches baseline.
    let c2 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--now-unix",
            "1800000010",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(c2.status.success());
    let r2: Tpm2PcrCheckReport = serde_json::from_slice(&c2.stdout).unwrap();
    assert_eq!(r2.verdict, PcrBaselineVerdict::Matched);
    assert!(!r2.nv_written);
    assert_eq!(r2.residual_handles, 0);

    // Mutate PCR 7 by 1 bit -> simulate kernel/UEFI update drift.
    pcrs[7][3] ^= 0x04;
    dev.lock().unwrap().set_pcr(7, pcrs[7]).unwrap();

    // Conn 3: Unsigned drift MUST exit non-zero and leave baseline at epoch 1.
    let c3 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--now-unix",
            "1800000020",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!c3.status.success());
    let r3: Tpm2PcrCheckReport = serde_json::from_slice(&c3.stdout).unwrap();
    assert_eq!(r3.verdict, PcrBaselineVerdict::RejectedUnsignedDrift);
    assert_eq!(
        load_tpm2_pcr_baseline_file(&baseline_path)
            .unwrap()
            .baseline_epoch,
        1
    );

    // Conn 4: Capture target transient quote JSON and sign planned update via CLI.
    let c4 = Command::new(bin())
        .args([
            "trust",
            "tpm2-transient-quote",
            "--socket-tcp",
            &addr_str,
            "--pcrs",
            "0,7",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(c4.status.success());
    std::fs::write(&quote_path, &c4.stdout).unwrap();

    let sign_out = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            quote_path.to_str().unwrap(),
            "--pcrs",
            "0,7",
            "--target-epoch",
            "2",
            "--ttl-secs",
            "600",
            "--reason",
            "planned kernel upgrade 6.8.1",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            "1800000030",
            "--out",
            update_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "sign-pcr-update failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // Conn 5: Wrong authority public key -> exit non-zero, baseline unchanged.
    let c5 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--planned-update",
            update_path.to_str().unwrap(),
            "--authority-public",
            rogue_pk_path.to_str().unwrap(),
            "--now-unix",
            "1800000040",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!c5.status.success());
    let r5: Tpm2PcrCheckReport = serde_json::from_slice(&c5.stdout).unwrap();
    assert_eq!(r5.verdict, PcrBaselineVerdict::RejectedInvalidTransition);
    assert_eq!(
        load_tpm2_pcr_baseline_file(&baseline_path)
            .unwrap()
            .baseline_epoch,
        1
    );

    // Conn 6: Expired planned update (`now == issued + ttl`) -> exit non-zero, baseline unchanged.
    let c6 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--planned-update",
            update_path.to_str().unwrap(),
            "--authority-public",
            auth_pk_path.to_str().unwrap(),
            "--now-unix",
            "1800000630",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!c6.status.success());
    let r6: Tpm2PcrCheckReport = serde_json::from_slice(&c6.stdout).unwrap();
    assert_eq!(r6.verdict, PcrBaselineVerdict::RejectedInvalidTransition);

    // Conn 7: Valid authority-signed planned update -> exit 0, baseline atomically advances to epoch 2!
    let c7 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--planned-update",
            update_path.to_str().unwrap(),
            "--authority-public",
            auth_pk_path.to_str().unwrap(),
            "--now-unix",
            "1800000050",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        c7.status.success(),
        "approved transition failed: {}",
        String::from_utf8_lossy(&c7.stderr)
    );
    let r7: Tpm2PcrCheckReport = serde_json::from_slice(&c7.stdout).unwrap();
    assert_eq!(r7.verdict, PcrBaselineVerdict::PlannedTransitionApproved);
    assert!(r7.planned_transition_applied);
    assert_eq!(r7.baseline_epoch_before, 1);
    assert_eq!(r7.baseline_epoch_after, 2);
    assert!(!r7.nv_written);
    assert_eq!(r7.residual_handles, 0);
    assert_eq!(
        load_tpm2_pcr_baseline_file(&baseline_path)
            .unwrap()
            .baseline_epoch,
        2
    );

    // Conn 8: Subsequent live check without planned update matches epoch 2 cleanly.
    let c8 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--now-unix",
            "1800000060",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(c8.status.success());
    let r8: Tpm2PcrCheckReport = serde_json::from_slice(&c8.stdout).unwrap();
    assert_eq!(r8.verdict, PcrBaselineVerdict::Matched);
    assert_eq!(r8.baseline_epoch_before, 2);
    assert_eq!(r8.baseline_epoch_after, 2);

    // Conn 9: Second drift + replay of old epoch-2 update -> exit non-zero (`rejected_invalid_transition`).
    pcrs[7][3] ^= 0x08;
    dev.lock().unwrap().set_pcr(7, pcrs[7]).unwrap();
    let c9 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--socket-tcp",
            &addr_str,
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--planned-update",
            update_path.to_str().unwrap(),
            "--authority-public",
            auth_pk_path.to_str().unwrap(),
            "--now-unix",
            "1800000070",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!c9.status.success());
    let r9: Tpm2PcrCheckReport = serde_json::from_slice(&c9.stdout).unwrap();
    assert_eq!(r9.verdict, PcrBaselineVerdict::RejectedInvalidTransition);

    server_handle.join().unwrap();
    assert_eq!(dev.lock().unwrap().active_transient_handle_count(), 0);
}

#[test]
fn lv83_four_node_rotation_grace_kill_switch_and_convergence_cli() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_800_000_000u64;

    let authority = generate_keypair("mac-mini-root-auth").unwrap();
    let rogue_auth = generate_keypair("rogue-root-auth").unwrap();
    let auth_pub_path = dir.path().join("authority.pub.json");
    save_public_key_file(&auth_pub_path, &authority).unwrap();
    let authorities = vec![trusted_from_kp(&authority)];

    // 4-node fleet device keys.
    let hub_k1 = generate_keypair("mac-mini-k1").unwrap();
    let mb_k1 = generate_keypair("macbook-k1").unwrap();
    let mb_k2 = generate_keypair("macbook-k2").unwrap();
    let hp_k1 = generate_keypair("hp-ubuntu-k1").unwrap();
    let pi_k1 = generate_keypair("pi-edge-k1").unwrap();

    let make_managed =
        |kp: &veil_presign::KeypairMaterial, dev: &str, start: u64| ManagedDeviceKey {
            key_id: kp.key_id.clone(),
            device_id: dev.to_owned(),
            public_key_hex: encode_hex(kp.verifying_key.as_bytes()),
            not_before_unix: start,
            not_after_unix: start + 86_400 * 30,
            grace_until_unix: None,
            rotated_from_key_id: None,
            purpose_scopes: Vec::new(),
        };

    // Epoch 1: All 4 nodes initialized and converged.
    let b1 = init_trust_bundle(
        &authority.key_id,
        &authority.signing_key,
        vec![
            make_managed(&hub_k1, "mac-mini-hub", t0),
            make_managed(&mb_k1, "macbook-pro", t0),
            make_managed(&hp_k1, "hp-ubuntu", t0),
            make_managed(&pi_k1, "pi-edge", t0),
        ],
        t0,
    )
    .unwrap();

    let auth_bundle_path = dir.path().join("authority.bundle.json");
    let auth_epoch2_backup = dir.path().join("authority-epoch2.bundle.json");
    let n1_path = dir.path().join("node-mac-mini-hub.bundle.json");
    let n2_path = dir.path().join("node-macbook-pro.bundle.json");
    let n3_path = dir.path().join("node-hp-ubuntu.bundle.json");
    let n4_path = dir.path().join("node-pi-edge.bundle.json");

    save_trust_bundle_file(&auth_bundle_path, &b1).unwrap();
    for p in [&n1_path, &n2_path, &n3_path, &n4_path] {
        save_trust_bundle_file(p, &b1).unwrap();
    }

    let node_arg = |id: &str, p: &Path| format!("{id}={}", p.display());

    // Step 1: All 4 nodes converged at epoch 1 via CLI.
    let out1 = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_bundle_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t0 + 60).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out1.status.success());
    let rep1: FleetConvergenceReport = serde_json::from_slice(&out1.stdout).unwrap();
    assert!(rep1.converged);
    assert_eq!(rep1.authority_epoch, 1);
    assert_eq!(rep1.converged_count, 4);
    assert_eq!(rep1.synced_count, 0);

    // Step 2: Rotate `macbook-pro` key (`mb_k1` -> `mb_k2`, grace = 600s) -> epoch 2 at t0 + 100.
    let t_rot = t0 + 100;
    let b2 = rotate_device_key(
        &b1,
        &authority.key_id,
        &authority.signing_key,
        make_managed(&mb_k2, "macbook-pro", t_rot),
        600,
        t_rot,
    )
    .unwrap();
    assert_eq!(b2.bundle_epoch, 2);
    save_trust_bundle_file(&auth_bundle_path, &b2).unwrap();
    save_trust_bundle_file(&auth_epoch2_backup, &b2).unwrap();

    // Verify grace window accepts BOTH `mb_k1` and `mb_k2`, and post-grace rejects `mb_k1`.
    let subject_digest = sha256_bytes(b"fleet-release-artifact");
    let env_old = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Binary,
            subject_sha256: subject_digest,
            target_layers: vec![DefenseLayer::L2],
            host_binding: None,
            monotonic_epoch: 1,
            issued_at_unix: t0,
            expires_at_unix: t0 + 10_000,
            signer_key_id: mb_k1.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &mb_k1.signing_key,
    )
    .unwrap();
    let env_new = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Binary,
            subject_sha256: subject_digest,
            target_layers: vec![DefenseLayer::L2],
            host_binding: None,
            monotonic_epoch: 2,
            issued_at_unix: t_rot,
            expires_at_unix: t_rot + 10_000,
            signer_key_id: mb_k2.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &mb_k2.signing_key,
    )
    .unwrap();

    let opts_grace = VerifyOptions {
        now_unix: t_rot + 300, // inside 600s grace window
        min_monotonic_epoch: 1,
        expected_subject_kind: Some(SubjectKind::Binary),
        required_layer: Some(DefenseLayer::L2),
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![],
    };
    assert!(verify_envelope_with_trust_bundle(
        &b2,
        &authorities,
        2,
        &env_old,
        &subject_digest,
        &opts_grace,
        None,
    )
    .is_ok());
    assert!(verify_envelope_with_trust_bundle(
        &b2,
        &authorities,
        2,
        &env_new,
        &subject_digest,
        &opts_grace,
        None,
    )
    .is_ok());

    let opts_post_grace = VerifyOptions {
        now_unix: t_rot + 600, // grace expired
        ..opts_grace.clone()
    };
    assert!(verify_envelope_with_trust_bundle(
        &b2,
        &authorities,
        2,
        &env_old,
        &subject_digest,
        &opts_post_grace,
        None,
    )
    .is_err());
    assert!(verify_envelope_with_trust_bundle(
        &b2,
        &authorities,
        2,
        &env_new,
        &subject_digest,
        &opts_post_grace,
        None,
    )
    .is_ok());

    // Step 3: 3 nodes get epoch 2, while `pi-edge` stays offline on epoch 1 (stale).
    for p in [&n1_path, &n2_path, &n3_path] {
        save_trust_bundle_file(p, &b2).unwrap();
    }
    let out_stale = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_bundle_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t0 + 500).to_string(),
            "--max-offline-staleness-secs",
            "450",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out_stale.status.success());
    let rep_stale: FleetConvergenceReport = serde_json::from_slice(&out_stale.stdout).unwrap();
    assert!(!rep_stale.converged);
    assert_eq!(rep_stale.converged_count, 3);
    let pi_node = rep_stale
        .nodes
        .iter()
        .find(|n| n.node_id == "pi-edge")
        .unwrap();
    assert_eq!(pi_node.epoch_before, Some(1));
    assert!(!pi_node.staleness_ok);
    assert!(!pi_node.converged);

    // Step 4: `--sync-to-latest` atomically brings stale `pi-edge` up to epoch 2.
    let out_sync2 = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_bundle_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t0 + 500).to_string(),
            "--max-offline-staleness-secs",
            "450",
            "--sync-to-latest",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_sync2.status.success());
    let rep_sync2: FleetConvergenceReport = serde_json::from_slice(&out_sync2.stdout).unwrap();
    assert!(rep_sync2.converged);
    assert_eq!(rep_sync2.synced_count, 1);
    assert_eq!(rep_sync2.converged_count, 4);
    assert_eq!(load_trust_bundle_file(&n4_path).unwrap().bundle_epoch, 2);

    // Step 5: Kill-Switch revoke `hp-ubuntu` (epoch 3 at t0 + 600).
    let t_rev = t0 + 600;
    let b3 = revoke_device_key(
        &b2,
        &authority.key_id,
        &authority.signing_key,
        None,
        Some("hp-ubuntu"),
        "compromised_node_kill_switch",
        t_rev,
    )
    .unwrap();
    assert_eq!(b3.bundle_epoch, 3);
    save_trust_bundle_file(&auth_bundle_path, &b3).unwrap();

    // Without sync, `--require-revoked-device hp-ubuntu` MUST fail closed.
    let out_rev_pre = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_bundle_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t_rev + 30).to_string(),
            "--require-revoked-device",
            "hp-ubuntu",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out_rev_pre.status.success());
    let rep_rev_pre: FleetConvergenceReport = serde_json::from_slice(&out_rev_pre.stdout).unwrap();
    assert!(!rep_rev_pre.converged);
    assert!(rep_rev_pre.nodes.iter().all(|n| !n.revocations_converged));

    // With `--sync-to-latest`, all 4 nodes atomically converge to epoch 3 & revoke `hp-ubuntu`.
    let out_rev_sync = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_bundle_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t_rev + 30).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--require-revoked-device",
            "hp-ubuntu",
            "--sync-to-latest",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_rev_sync.status.success());
    let rep_rev_sync: FleetConvergenceReport =
        serde_json::from_slice(&out_rev_sync.stdout).unwrap();
    assert!(rep_rev_sync.converged);
    assert_eq!(rep_rev_sync.authority_epoch, 3);
    assert_eq!(rep_rev_sync.synced_count, 4);
    assert_eq!(rep_rev_sync.converged_count, 4);
    assert!(rep_rev_sync.nodes.iter().all(|n| n.revocations_converged));

    // Verify `hp-ubuntu` signed envelope is immediately rejected on every converged node bundle.
    let hp_env = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Binary,
            subject_sha256: subject_digest,
            target_layers: vec![DefenseLayer::L2],
            host_binding: None,
            monotonic_epoch: 1,
            issued_at_unix: t0,
            expires_at_unix: t0 + 10_000,
            signer_key_id: hp_k1.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &hp_k1.signing_key,
    )
    .unwrap();
    let opts_rev = VerifyOptions {
        now_unix: t_rev + 30,
        ..opts_grace
    };
    for p in [&n1_path, &n2_path, &n3_path, &n4_path] {
        let nb = load_trust_bundle_file(p).unwrap();
        assert_eq!(nb.bundle_epoch, 3);
        assert!(verify_envelope_with_trust_bundle(
            &nb,
            &authorities,
            3,
            &hp_env,
            &subject_digest,
            &opts_rev,
            None,
        )
        .is_err());
    }

    // Step 6: Rollback attack — attempt to `--sync-to-latest` with stale epoch-2 authority bundle.
    let out_rollback = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_epoch2_backup.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &node_arg("mac-mini-hub", &n1_path),
            "--node-bundle",
            &node_arg("macbook-pro", &n2_path),
            "--node-bundle",
            &node_arg("hp-ubuntu", &n3_path),
            "--node-bundle",
            &node_arg("pi-edge", &n4_path),
            "--now-unix",
            &(t_rev + 60).to_string(),
            "--sync-to-latest",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out_rollback.status.success());
    let rep_rollback: FleetConvergenceReport =
        serde_json::from_slice(&out_rollback.stdout).unwrap();
    assert!(!rep_rollback.converged);
    assert_eq!(rep_rollback.synced_count, 0);
    assert!(rep_rollback.nodes.iter().all(|n| n.rollback_rejected));
    // Every node file MUST remain untouched at epoch 3.
    for p in [&n1_path, &n2_path, &n3_path, &n4_path] {
        assert_eq!(load_trust_bundle_file(p).unwrap().bundle_epoch, 3);
    }

    // Step 7: Rogue-signed authority bundle MUST be rejected outright before touching any node.
    let rogue_bundle = init_trust_bundle(
        &rogue_auth.key_id,
        &rogue_auth.signing_key,
        vec![make_managed(&hub_k1, "mac-mini-hub", t_rev + 100)],
        t_rev + 100,
    )
    .unwrap();
    let rogue_bundle_path = dir.path().join("rogue-authority.bundle.json");
    save_trust_bundle_file(&rogue_bundle_path, &rogue_bundle).unwrap();
    let rogue_res = evaluate_fleet_bundle_convergence(
        &rogue_bundle_path,
        &authorities,
        &[FleetNodeBundleInput {
            node_id: "mac-mini-hub".to_owned(),
            bundle_path: n1_path.clone(),
            last_sync_unix: None,
        }],
        t_rev + 120,
        Some(300),
        &[],
        true,
    );
    assert!(rogue_res.is_err());
    assert_eq!(load_trust_bundle_file(&n1_path).unwrap().bundle_epoch, 3);

    // Confirm file-saving helper round-trip for planned update too.
    let tmp_upd_path = dir.path().join("sample-pcr-update.json");
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier2IsolatedEmulator,
        Some("hp-ubuntu"),
        &sha256_bytes(b"a"),
        &sha256_bytes(b"b"),
        2,
        t0,
        t0 + 60,
        "test",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    save_tpm2_pcr_planned_update_file(&tmp_upd_path, &upd).unwrap();
}

// ============================================================================
// Round 1 Adversarial Audit Remediation Regression Tests (R1-06 through R1-10)
// ============================================================================

#[test]
fn r1_06_r1_10_tpm2_tier_downgrade_host_binding_clock_rollback_and_no_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000u64;
    let authority = generate_keypair("r1-pcr-authority").unwrap();
    let authorities = vec![trusted_from_kp(&authority)];
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();

    let mut pcrs = sample_pcrs();
    let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        sha256_bytes(b"r1-06-r1-10-tpm2"),
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();

    let init_quote = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-init"),
        sel,
    )
    .unwrap();

    // 1. R1-06: Tier 1 baseline checked against Tier 3 live device MUST fail closed (RejectedTierDowngrade).
    let mut tier1_baseline = Tpm2PcrBaselineV1::from_transient_quote_with_host(
        &init_quote,
        1,
        now,
        Some("hp-ubuntu-01".to_owned()),
    )
    .unwrap();
    tier1_baseline.evidence_tier = EvidenceTier::Tier1PhysicalHardware;

    let rep_downgrade = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-downgrade"),
        sel,
        &tier1_baseline,
        None,
        &authorities,
        Some("hp-ubuntu-01"),
        now + 10,
    )
    .unwrap();
    assert_eq!(
        rep_downgrade.verdict,
        PcrBaselineVerdict::RejectedTierDowngrade
    );
    assert!(!rep_downgrade.verdict.is_accepted());

    // 2. R1-06: Host-bound Tier 3 baseline enforces host_id match, rejects mismatch & omission.
    let bound_baseline = Tpm2PcrBaselineV1::from_transient_quote_with_host(
        &init_quote,
        1,
        now,
        Some("hp-ubuntu-01".to_owned()),
    )
    .unwrap();
    let rep_host_ok = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-host-ok"),
        sel,
        &bound_baseline,
        None,
        &authorities,
        Some("hp-ubuntu-01"),
        now + 10,
    )
    .unwrap();
    assert_eq!(rep_host_ok.verdict, PcrBaselineVerdict::Matched);

    let rep_host_wrong = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-host-wrong"),
        sel,
        &bound_baseline,
        None,
        &authorities,
        Some("hp-ubuntu-02"),
        now + 10,
    )
    .unwrap();
    assert_eq!(
        rep_host_wrong.verdict,
        PcrBaselineVerdict::RejectedHostMismatch
    );

    let rep_host_omitted = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-host-omitted"),
        sel,
        &bound_baseline,
        None,
        &authorities,
        None,
        now + 10,
    )
    .unwrap();
    assert_eq!(
        rep_host_omitted.verdict,
        PcrBaselineVerdict::RejectedHostMismatch
    );

    // 3. R1-10: Wall-clock rollback (`now_unix < baseline.updated_at_unix`) fails closed.
    let rep_clock_rollback = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-clock-rb"),
        sel,
        &bound_baseline,
        None,
        &authorities,
        Some("hp-ubuntu-01"),
        now - 1,
    )
    .unwrap();
    assert_eq!(
        rep_clock_rollback.verdict,
        PcrBaselineVerdict::RejectedClockRollback
    );

    // 4. R1-10: No silent planned-update bypass when live PCR ALREADY matches baseline!
    let from_digest =
        decode_hex_fixed::<32>(&bound_baseline.expected_pcr_digest_sha256, "from").unwrap();
    let mut alt_digest = from_digest;
    alt_digest[0] ^= 0xFF;

    // Signing a no-op update (`from == to`) is rejected by canonicalization too.
    assert!(sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        Some("hp-ubuntu-01"),
        &from_digest,
        &from_digest,
        2,
        now,
        now + 600,
        "noop",
        &authority.key_id,
        &authority.signing_key,
    )
    .is_err());

    let valid_for_other_digest = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        Some("hp-ubuntu-01"),
        &from_digest,
        &alt_digest,
        2,
        now,
        now + 600,
        "planned update",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();

    // Tampered planned update passed while live == baseline MUST fail closed (NOT Matched!).
    let mut tampered_upd = valid_for_other_digest.clone();
    tampered_upd.reason = "tampered reason".to_owned();
    let rep_no_bypass_tampered = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-no-bypass-1"),
        sel,
        &bound_baseline,
        Some(&tampered_upd),
        &authorities,
        Some("hp-ubuntu-01"),
        now + 10,
    )
    .unwrap();
    assert_eq!(
        rep_no_bypass_tampered.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // Valid planned update whose target hasn't taken effect yet (live == baseline) MUST fail closed.
    let rep_no_bypass_pending = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-no-bypass-2"),
        sel,
        &bound_baseline,
        Some(&valid_for_other_digest),
        &authorities,
        Some("hp-ubuntu-01"),
        now + 10,
    )
    .unwrap();
    assert_eq!(
        rep_no_bypass_pending.verdict,
        PcrBaselineVerdict::RejectedInvalidTransition
    );

    // 5. R1-06: Canonical signing bytes bind `evidence_tier` and `host_id` (mutating either breaks sig).
    let mut mutated_tier = valid_for_other_digest.clone();
    mutated_tier.evidence_tier = EvidenceTier::Tier1PhysicalHardware;
    assert_ne!(
        canonical_tpm2_pcr_planned_update_bytes(&valid_for_other_digest).unwrap(),
        canonical_tpm2_pcr_planned_update_bytes(&mutated_tier).unwrap()
    );
    assert!(verify_tpm2_pcr_planned_update(&mutated_tier, &authorities, now + 10).is_err());

    let mut mutated_host = valid_for_other_digest.clone();
    mutated_host.host_id = Some("other-host".to_owned());
    assert_ne!(
        canonical_tpm2_pcr_planned_update_bytes(&valid_for_other_digest).unwrap(),
        canonical_tpm2_pcr_planned_update_bytes(&mutated_host).unwrap()
    );
    assert!(verify_tpm2_pcr_planned_update(&mutated_host, &authorities, now + 10).is_err());

    // 6. R1-06: Drift + cross-host planned update -> RejectedHostMismatch; matching host -> Approved + preserves host_id.
    pcrs[7][0] ^= 0x02;
    dev.set_pcr(7, pcrs[7]).unwrap();
    let drifted_digest = dev.pcr_digest(&sel);

    let wrong_host_upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        Some("hp-ubuntu-02"),
        &from_digest,
        &drifted_digest,
        2,
        now,
        now + 600,
        "other host upgrade",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    let rep_cross_host = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-cross-host"),
        sel,
        &bound_baseline,
        Some(&wrong_host_upd),
        &authorities,
        Some("hp-ubuntu-01"),
        now + 20,
    )
    .unwrap();
    assert_eq!(
        rep_cross_host.verdict,
        PcrBaselineVerdict::RejectedHostMismatch
    );

    let ok_host_upd = sign_tpm2_pcr_planned_update(
        sel,
        EvidenceTier::Tier3SoftwareReference,
        Some("hp-ubuntu-01"),
        &from_digest,
        &drifted_digest,
        2,
        now,
        now + 600,
        "host-bound upgrade",
        &authority.key_id,
        &authority.signing_key,
    )
    .unwrap();
    let rep_ok_host = evaluate_tpm2_pcr_check(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-ok-host"),
        sel,
        &bound_baseline,
        Some(&ok_host_upd),
        &authorities,
        Some("hp-ubuntu-01"),
        now + 20,
    )
    .unwrap();
    assert_eq!(
        rep_ok_host.verdict,
        PcrBaselineVerdict::PlannedTransitionApproved
    );
    assert_eq!(
        rep_ok_host
            .updated_baseline
            .as_ref()
            .and_then(|b| b.host_id.as_deref()),
        Some("hp-ubuntu-01")
    );

    // 7. R1-10: CLI `--save-baseline` refuses overwrite without `--force`, succeeds with `--force`.
    let cli_baseline = dir.path().join("cli-baseline.json");
    let save1 = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--software-ref",
            "--pcrs",
            "0,7",
            "--host-id",
            "hp-ubuntu-01",
            "--baseline",
            cli_baseline.to_str().unwrap(),
            "--save-baseline",
            "--now-unix",
            "1800000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(save1.status.success());

    let save_overwrite_blocked = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--software-ref",
            "--pcrs",
            "0,7",
            "--host-id",
            "hp-ubuntu-01",
            "--baseline",
            cli_baseline.to_str().unwrap(),
            "--save-baseline",
            "--now-unix",
            "1800000010",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!save_overwrite_blocked.status.success());
    assert_eq!(
        load_tpm2_pcr_baseline_file(&cli_baseline)
            .unwrap()
            .updated_at_unix,
        1_800_000_000
    );

    let save_overwrite_forced = Command::new(bin())
        .args([
            "trust",
            "tpm2-pcr-check",
            "--software-ref",
            "--pcrs",
            "0,7",
            "--host-id",
            "hp-ubuntu-01",
            "--baseline",
            cli_baseline.to_str().unwrap(),
            "--save-baseline",
            "--force",
            "--now-unix",
            "1800000020",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(save_overwrite_forced.status.success());
    assert_eq!(
        load_tpm2_pcr_baseline_file(&cli_baseline)
            .unwrap()
            .updated_at_unix,
        1_800_000_020
    );
}

#[test]
fn r1_09_tpm2_sign_pcr_update_verifies_transient_quote_json_cryptographically() {
    let dir = tempfile::tempdir().unwrap();
    let baseline_path = dir.path().join("baseline.json");
    let auth_sk_path = dir.path().join("auth.sec.json");
    let out_path = dir.path().join("upd.json");
    let now = 1_800_000_000u64;

    let authority = generate_keypair("r1-09-auth").unwrap();
    save_secret_key_file(&auth_sk_path, &authority).unwrap();

    let mut pcrs = sample_pcrs();
    let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        sha256_bytes(b"r1-09-tpm2"),
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();

    let q1 = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-09-q1"),
        sel,
    )
    .unwrap();
    let baseline = Tpm2PcrBaselineV1::from_transient_quote(&q1, 1, now).unwrap();
    save_tpm2_pcr_baseline_file(&baseline_path, &baseline).unwrap();

    // Mutate PCR 7 and produce a valid target transient quote.
    pcrs[7][0] ^= 0x55;
    dev.set_pcr(7, pcrs[7]).unwrap();
    let valid_q2 = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-09-q2"),
        sel,
    )
    .unwrap();
    assert!(verify_transient_quote_result_for_baseline(&valid_q2, &baseline).is_ok());

    // (a) Tampered `expected_pcr_digest_sha256` != compute_pcr_composite_sha256(pcr_values_sha256).
    let mut bad_composite = valid_q2.clone();
    bad_composite.expected_pcr_digest_sha256 = encode_hex(&sha256_bytes(b"forged-composite"));
    assert!(verify_transient_quote_result_for_baseline(&bad_composite, &baseline).is_err());

    // (b) Tampered ECDSA signature inside `attestation` fails cryptographic verification.
    let mut bad_sig = valid_q2.clone();
    let mut sig_r = decode_hex_fixed::<32>(&bad_sig.attestation.signature_r_hex, "r").unwrap();
    sig_r[0] ^= 0x01;
    bad_sig.attestation.signature_r_hex = encode_hex(&sig_r);
    assert!(verify_transient_quote_result_for_baseline(&bad_sig, &baseline).is_err());

    // (c) Unsafe TPM2 transient state (`nv_written`, `!flushed`, `residual_handles > 0`).
    let mut bad_nv = valid_q2.clone();
    bad_nv.nv_written = true;
    assert!(verify_transient_quote_result_for_baseline(&bad_nv, &baseline).is_err());

    let mut bad_flush = valid_q2.clone();
    bad_flush.transient_handle_flushed = false;
    assert!(verify_transient_quote_result_for_baseline(&bad_flush, &baseline).is_err());

    let mut bad_residual = valid_q2.clone();
    bad_residual.residual_handles = 1;
    assert!(verify_transient_quote_result_for_baseline(&bad_residual, &baseline).is_err());

    // (d) Evidence tier downgrade (Tier 3 quote against Tier 2 baseline) & PCR index mismatch.
    let mut tier2_baseline = baseline.clone();
    tier2_baseline.evidence_tier = EvidenceTier::Tier2IsolatedEmulator;
    assert!(verify_transient_quote_result_for_baseline(&valid_q2, &tier2_baseline).is_err());

    let other_sel = PcrSelectionSha256::from_pcr_indices(&[0, 4]).unwrap();
    let wrong_pcrs_q = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r1-09-other-pcrs"),
        other_sel,
    )
    .unwrap();
    assert!(verify_transient_quote_result_for_baseline(&wrong_pcrs_q, &baseline).is_err());

    // CLI rejects tampered signature quote JSON and accepts untouched valid quote JSON.
    let bad_quote_path = dir.path().join("bad-quote.json");
    let ok_quote_path = dir.path().join("ok-quote.json");
    std::fs::write(
        &bad_quote_path,
        serde_json::to_vec_pretty(&bad_sig).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &ok_quote_path,
        serde_json::to_vec_pretty(&valid_q2).unwrap(),
    )
    .unwrap();

    let cli_bad = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            bad_quote_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "forged quote attempt",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            "1800000010",
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!cli_bad.status.success());
    assert!(!out_path.exists());

    let cli_ok = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            ok_quote_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "valid quote upgrade",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            "1800000010",
            "--out",
            out_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli_ok.status.success(),
        "valid quote sign failed: {}",
        String::from_utf8_lossy(&cli_ok.stderr)
    );
}

#[test]
fn r1_07_r1_08_convergence_prevalidation_dedup_symlink_guard_and_shared_gate() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_800_000_000u64;

    // 1. R1-08: Direct unit checks on shared Kani-verified gate `check_fleet_node_convergence_gate`.
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, Some(100), 1000, false).is_ok());
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, None, 1000, false).is_ok());
    assert!(check_fleet_node_convergence_gate(0, 0, 1000, 1100, Some(100), 1000, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 1, 1000, 1100, Some(100), 1000, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 0, 1100, Some(100), 1000, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 1101, 1100, Some(100), 1000, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, Some(100), 0, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, Some(100), 1101, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 999, 1100, Some(100), 1000, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, Some(100), 999, false).is_err());
    assert!(check_fleet_node_convergence_gate(2, 2, 1000, 1100, Some(100), 1000, true).is_err());

    // 2. R1-07: `reject_symlink_ancestors_and_parent_traversal` rejects `..` and symlink ancestors.
    let traversal_path = dir.path().join("sub/../escape.json");
    assert!(reject_symlink_ancestors_and_parent_traversal(&traversal_path).is_err());
    assert!(write_atomic_regular_file(&traversal_path, b"x", 0o600).is_err());
    assert!(read_bounded_regular_string(&traversal_path, 1024).is_err());

    #[cfg(unix)]
    {
        let real_sub = dir.path().join("real-sub");
        std::fs::create_dir(&real_sub).unwrap();
        let sym_sub = dir.path().join("sym-sub");
        std::os::unix::fs::symlink(&real_sub, &sym_sub).unwrap();
        let through_sym = sym_sub.join("bundle.json");
        assert!(reject_symlink_ancestors_and_parent_traversal(&through_sym).is_err());
        assert!(write_atomic_regular_file(&through_sym, b"x", 0o600).is_err());
        let real_file = real_sub.join("existing.json");
        std::fs::write(&real_file, b"hello").unwrap();
        assert!(read_bounded_regular_string(&sym_sub.join("existing.json"), 1024).is_err());
    }

    // 3. Setup authority + 2 nodes for pre-validation, duplicate aliasing, and `--node-sync-unix`.
    let authority = generate_keypair("r1-conv-auth").unwrap();
    let authorities = vec![trusted_from_kp(&authority)];
    let auth_pub_path = dir.path().join("auth.pub.json");
    save_public_key_file(&auth_pub_path, &authority).unwrap();

    let n1_k = generate_keypair("node1-k1").unwrap();
    let n2_k = generate_keypair("node2-k1").unwrap();
    let make_mk = |kp: &veil_presign::KeypairMaterial, dev: &str| ManagedDeviceKey {
        key_id: kp.key_id.clone(),
        device_id: dev.to_owned(),
        public_key_hex: encode_hex(kp.verifying_key.as_bytes()),
        not_before_unix: t0,
        not_after_unix: t0 + 86_400,
        grace_until_unix: None,
        rotated_from_key_id: None,
        purpose_scopes: Vec::new(),
    };

    let b1 = init_trust_bundle(
        &authority.key_id,
        &authority.signing_key,
        vec![make_mk(&n1_k, "node-1"), make_mk(&n2_k, "node-2")],
        t0,
    )
    .unwrap();
    let n1_k2 = generate_keypair("node1-k2").unwrap();
    let b2 = rotate_device_key(
        &b1,
        &authority.key_id,
        &authority.signing_key,
        make_mk(&n1_k2, "node-1"),
        300,
        t0 + 100,
    )
    .unwrap();
    let b3 = revoke_device_key(
        &b2,
        &authority.key_id,
        &authority.signing_key,
        None,
        Some("node-2"),
        "revoked",
        t0 + 200,
    )
    .unwrap();

    let auth_path = dir.path().join("auth.bundle.json");
    let n1_path = dir.path().join("n1.bundle.json");
    let n2_path = dir.path().join("n2.bundle.json");
    save_trust_bundle_file(&auth_path, &b2).unwrap();
    save_trust_bundle_file(&n1_path, &b1).unwrap();
    save_trust_bundle_file(&n2_path, &b1).unwrap();

    // 3a. R1-07: Stale `auth_bundle` (`now - updated_at = 500 > max = 300`) + `sync_to_latest=true`
    // MUST perform ZERO writes and return `converged: false`.
    let rep_stale_auth = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: None,
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n2_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 600,
        Some(300),
        &[],
        true,
    )
    .unwrap();
    assert!(!rep_stale_auth.converged);
    assert_eq!(rep_stale_auth.synced_count, 0);
    assert_eq!(load_trust_bundle_file(&n1_path).unwrap().bundle_epoch, 1);
    assert_eq!(load_trust_bundle_file(&n2_path).unwrap().bundle_epoch, 1);

    // 3b. R1-07: `auth_bundle` missing `required_revoked_devices` + `sync_to_latest=true`
    // MUST perform ZERO writes and return `converged: false`.
    let rep_missing_rev = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: None,
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n2_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 200,
        Some(300),
        &["node-2".to_owned()],
        true,
    )
    .unwrap();
    assert!(!rep_missing_rev.converged);
    assert_eq!(rep_missing_rev.synced_count, 0);
    assert_eq!(load_trust_bundle_file(&n1_path).unwrap().bundle_epoch, 1);
    assert_eq!(load_trust_bundle_file(&n2_path).unwrap().bundle_epoch, 1);

    // 3c. R1-07: Mixed fleet where node-1 is stale (epoch 1) and node-2 has rollback (epoch 3 > auth epoch 2)
    // -> ZERO writes on node-1 too!
    save_trust_bundle_file(&n2_path, &b3).unwrap();
    let rep_mixed_rb = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: None,
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n2_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 200,
        Some(300),
        &[],
        true,
    )
    .unwrap();
    assert!(!rep_mixed_rb.converged);
    assert_eq!(rep_mixed_rb.synced_count, 0);
    assert_eq!(load_trust_bundle_file(&n1_path).unwrap().bundle_epoch, 1);
    assert_eq!(load_trust_bundle_file(&n2_path).unwrap().bundle_epoch, 3);

    // 3d. R1-07: Duplicate bundle path aliasing (identical path AND hardlink same (dev, ino)) rejected!
    let dup_res = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: None,
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 200,
        Some(300),
        &[],
        false,
    );
    assert!(dup_res.is_err());

    #[cfg(unix)]
    {
        let hardlink_path = dir.path().join("n1-hardlink.bundle.json");
        std::fs::hard_link(&n1_path, &hardlink_path).unwrap();
        let hl_res = evaluate_fleet_bundle_convergence(
            &auth_path,
            &authorities,
            &[
                FleetNodeBundleInput {
                    node_id: "node-1".to_owned(),
                    bundle_path: n1_path.clone(),
                    last_sync_unix: None,
                },
                FleetNodeBundleInput {
                    node_id: "node-2".to_owned(),
                    bundle_path: hardlink_path,
                    last_sync_unix: None,
                },
            ],
            t0 + 200,
            Some(300),
            &[],
            false,
        );
        assert!(hl_res.is_err());
    }

    // 3e. R1-08: Per-node `--node-sync-unix` enforced via CLI through shared Kani-verified gate.
    save_trust_bundle_file(&n1_path, &b2).unwrap();
    save_trust_bundle_file(&n2_path, &b2).unwrap();

    // Stale per-node last_sync_unix fails closed even though bundle.updated_at_unix is fresh.
    let cli_stale_sync = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &format!("node-1={}", n1_path.display()),
            "--node-bundle",
            &format!("node-2={}", n2_path.display()),
            "--node-sync-unix",
            &format!("node-1={}", t0 + 150),
            "--node-sync-unix",
            &format!("node-2={}", t0 - 200),
            "--now-unix",
            &(t0 + 200).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!cli_stale_sync.status.success());
    let rep_cli_stale: FleetConvergenceReport =
        serde_json::from_slice(&cli_stale_sync.stdout).unwrap();
    assert!(!rep_cli_stale.converged);
    assert_eq!(rep_cli_stale.converged_count, 1);

    // Future per-node last_sync_unix (> now_unix) fails closed.
    let cli_future_sync = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &format!("node-1={}", n1_path.display()),
            "--node-bundle",
            &format!("node-2={}", n2_path.display()),
            "--node-sync-unix",
            &format!("node-1={}", t0 + 999),
            "--now-unix",
            &(t0 + 200).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!cli_future_sync.status.success());

    // Fresh per-node last_sync_unix within bound passes cleanly.
    let cli_fresh_sync = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &format!("node-1={}", n1_path.display()),
            "--node-bundle",
            &format!("node-2={}", n2_path.display()),
            "--node-sync-unix",
            &format!("node-1={}", t0 + 150),
            "--node-sync-unix",
            &format!("node-2={}", t0 + 180),
            "--now-unix",
            &(t0 + 200).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_fresh_sync.status.success());
    let rep_cli_fresh: FleetConvergenceReport =
        serde_json::from_slice(&cli_fresh_sync.stdout).unwrap();
    assert!(rep_cli_fresh.converged);
    assert_eq!(rep_cli_fresh.converged_count, 2);
}

#[test]
fn r2a_03_sign_pcr_update_standalone_quote_requires_verified_pubkey() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_800_000_000u64;
    let authority = generate_keypair("r2a03-auth").unwrap();
    let auth_sk_path = dir.path().join("auth.sk.json");
    save_secret_key_file(&auth_sk_path, &authority).unwrap();

    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let mut pcrs = sample_pcrs();
    let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0x71; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let q1 = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r2a03-base"),
        sel,
    )
    .unwrap();
    let baseline = Tpm2PcrBaselineV1::from_transient_quote(&q1, 1, t0).unwrap();
    let baseline_path = dir.path().join("baseline.json");
    save_tpm2_pcr_baseline_file(&baseline_path, &baseline).unwrap();

    // Advance PCR 7 and obtain a second transient quote.
    pcrs[7][0] ^= 0x5a;
    dev.set_pcr(7, pcrs[7]).unwrap();
    let q2 = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &sha256_bytes(b"r2a03-target"),
        sel,
    )
    .unwrap();

    let standalone_att_path = dir.path().join("standalone-att.json");
    let pubkey_path = dir.path().join("ak.pub.json");
    std::fs::write(
        &standalone_att_path,
        serde_json::to_vec_pretty(&q2.attestation).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &pubkey_path,
        serde_json::to_vec_pretty(&q2.public_key).unwrap(),
    )
    .unwrap();

    // 1. Standalone Tpm2QuoteAttestationFileV1 WITHOUT --to-quote-pubkey MUST fail closed.
    let out_no_pk = dir.path().join("upd-no-pk.json");
    let cli_no_pk = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            standalone_att_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "unverified standalone quote bypass attempt",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            &(t0 + 10).to_string(),
            "--out",
            out_no_pk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!cli_no_pk.status.success());
    assert!(!out_no_pk.exists());

    // 2. Tampered signature in standalone Tpm2QuoteAttestationFileV1 WITH --to-quote-pubkey MUST fail closed.
    let mut forged_att = q2.attestation.clone();
    let mut bad_r = decode_hex_fixed::<32>(&forged_att.signature_r_hex, "sig_r").unwrap();
    bad_r[0] ^= 0xff;
    forged_att.signature_r_hex = encode_hex(&bad_r);
    let forged_att_path = dir.path().join("forged-att.json");
    std::fs::write(
        &forged_att_path,
        serde_json::to_vec_pretty(&forged_att).unwrap(),
    )
    .unwrap();
    let out_forged = dir.path().join("upd-forged.json");
    let cli_forged = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            forged_att_path.to_str().unwrap(),
            "--to-quote-pubkey",
            pubkey_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "tampered signature attempt",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            &(t0 + 10).to_string(),
            "--out",
            out_forged.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!cli_forged.status.success());
    assert!(!out_forged.exists());

    // 3. Wrong schema in standalone Tpm2QuoteAttestationFileV1 WITH --to-quote-pubkey MUST fail closed.
    let mut bad_schema_att = q2.attestation.clone();
    bad_schema_att.schema = "forged-schema-v99".to_owned();
    let bad_schema_path = dir.path().join("bad-schema-att.json");
    std::fs::write(
        &bad_schema_path,
        serde_json::to_vec_pretty(&bad_schema_att).unwrap(),
    )
    .unwrap();
    let out_bad_schema = dir.path().join("upd-bad-schema.json");
    let cli_bad_schema = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            bad_schema_path.to_str().unwrap(),
            "--to-quote-pubkey",
            pubkey_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "wrong schema attempt",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            &(t0 + 10).to_string(),
            "--out",
            out_bad_schema.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!cli_bad_schema.status.success());
    assert!(!out_bad_schema.exists());

    // 4. Evidence-tier downgrade (Tier 3 standalone quote against Tier 2 baseline) MUST fail closed.
    let mut tier2_baseline = baseline.clone();
    tier2_baseline.evidence_tier = EvidenceTier::Tier2IsolatedEmulator;
    let tier2_baseline_path = dir.path().join("tier2-baseline.json");
    save_tpm2_pcr_baseline_file(&tier2_baseline_path, &tier2_baseline).unwrap();
    let out_downgrade = dir.path().join("upd-downgrade.json");
    let cli_downgrade = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            tier2_baseline_path.to_str().unwrap(),
            "--to-quote-json",
            standalone_att_path.to_str().unwrap(),
            "--to-quote-pubkey",
            pubkey_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "tier downgrade attempt",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            &(t0 + 10).to_string(),
            "--out",
            out_downgrade.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!cli_downgrade.status.success());
    assert!(!out_downgrade.exists());

    // 5. Valid standalone Tpm2QuoteAttestationFileV1 WITH matching --to-quote-pubkey SUCCEEDS.
    let out_valid = dir.path().join("upd-valid.json");
    let cli_valid = Command::new(bin())
        .args([
            "trust",
            "tpm2-sign-pcr-update",
            "--from-baseline",
            baseline_path.to_str().unwrap(),
            "--to-quote-json",
            standalone_att_path.to_str().unwrap(),
            "--to-quote-pubkey",
            pubkey_path.to_str().unwrap(),
            "--target-epoch",
            "2",
            "--reason",
            "verified standalone quote upgrade",
            "--authority-secret",
            auth_sk_path.to_str().unwrap(),
            "--now-unix",
            &(t0 + 10).to_string(),
            "--out",
            out_valid.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli_valid.status.success(),
        "verified standalone quote sign failed: {}",
        String::from_utf8_lossy(&cli_valid.stderr)
    );
    let signed_update: Tpm2PcrPlannedUpdateV1 = serde_json::from_slice(&cli_valid.stdout).unwrap();
    assert_eq!(
        signed_update.to_pcr_digest_sha256,
        q2.expected_pcr_digest_sha256
    );
    verify_tpm2_pcr_planned_update(&signed_update, &[trusted_from_kp(&authority)], t0 + 20)
        .unwrap();
}

#[test]
fn r2a_09_convergence_blocks_writes_on_stale_at_epoch_node_and_rejects_authority_aliasing() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 1_800_000_000u64;

    let authority = generate_keypair("r2a09-auth").unwrap();
    let authorities = vec![trusted_from_kp(&authority)];
    let auth_pub_path = dir.path().join("auth.pub.json");
    save_public_key_file(&auth_pub_path, &authority).unwrap();

    let n1_k = generate_keypair("r2a09-n1-k1").unwrap();
    let n2_k = generate_keypair("r2a09-n2-k1").unwrap();
    let n1_k2 = generate_keypair("r2a09-n1-k2").unwrap();
    let make_mk = |kp: &veil_presign::KeypairMaterial, dev: &str| ManagedDeviceKey {
        key_id: kp.key_id.clone(),
        device_id: dev.to_owned(),
        public_key_hex: encode_hex(kp.verifying_key.as_bytes()),
        not_before_unix: t0,
        not_after_unix: t0 + 86_400,
        grace_until_unix: None,
        rotated_from_key_id: None,
        purpose_scopes: Vec::new(),
    };

    let b1 = init_trust_bundle(
        &authority.key_id,
        &authority.signing_key,
        vec![make_mk(&n1_k, "node-1"), make_mk(&n2_k, "node-2")],
        t0,
    )
    .unwrap();
    let b2 = rotate_device_key(
        &b1,
        &authority.key_id,
        &authority.signing_key,
        make_mk(&n1_k2, "node-1"),
        300,
        t0 + 100,
    )
    .unwrap();

    let auth_path = dir.path().join("auth.bundle.json");
    let n1_path = dir.path().join("n1.bundle.json");
    let n2_path = dir.path().join("n2.bundle.json");
    save_trust_bundle_file(&auth_path, &b2).unwrap();
    // node-1 is already at authority epoch 2; node-2 is behind at epoch 1.
    save_trust_bundle_file(&n1_path, &b2).unwrap();
    save_trust_bundle_file(&n2_path, &b1).unwrap();
    let n2_bytes_before = std::fs::read(&n2_path).unwrap();

    // 1. Stale already-at-epoch node-1 (last_sync_unix exceeds max_offline_staleness_secs)
    // MUST abort Phase 1 writes so sibling node-2 receives ZERO writes and stays byte-unchanged.
    let rep = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: n1_path.clone(),
                last_sync_unix: Some(t0 - 200), // elapsed = 400s > max = 300s
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n2_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 200,
        Some(300),
        &[],
        true,
    )
    .unwrap();
    assert!(!rep.converged);
    assert_eq!(rep.synced_count, 0);
    assert_eq!(std::fs::read(&n2_path).unwrap(), n2_bytes_before);
    assert_eq!(load_trust_bundle_file(&n2_path).unwrap().bundle_epoch, 1);

    // 2. Same scenario via CLI `--sync-to-latest`: fails closed with zero disk mutations.
    let cli_stale_block = Command::new(bin())
        .args([
            "trust",
            "converge-check",
            "--authority-bundle",
            auth_path.to_str().unwrap(),
            "--authority-public",
            auth_pub_path.to_str().unwrap(),
            "--node-bundle",
            &format!("node-1={}", n1_path.display()),
            "--node-bundle",
            &format!("node-2={}", n2_path.display()),
            "--node-sync-unix",
            &format!("node-1={}", t0 - 200),
            "--now-unix",
            &(t0 + 200).to_string(),
            "--max-offline-staleness-secs",
            "300",
            "--sync-to-latest",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!cli_stale_block.status.success());
    let rep_cli: FleetConvergenceReport = serde_json::from_slice(&cli_stale_block.stdout).unwrap();
    assert!(!rep_cli.converged);
    assert_eq!(rep_cli.synced_count, 0);
    assert_eq!(std::fs::read(&n2_path).unwrap(), n2_bytes_before);

    // 3. Node aliasing `authority_bundle_path` directly MUST fail closed before any write.
    let alias_direct = evaluate_fleet_bundle_convergence(
        &auth_path,
        &authorities,
        &[
            FleetNodeBundleInput {
                node_id: "node-1".to_owned(),
                bundle_path: auth_path.clone(),
                last_sync_unix: None,
            },
            FleetNodeBundleInput {
                node_id: "node-2".to_owned(),
                bundle_path: n2_path.clone(),
                last_sync_unix: None,
            },
        ],
        t0 + 200,
        Some(300),
        &[],
        true,
    );
    assert!(matches!(
        alias_direct,
        Err(veil_presign::PresignError::UnsafeTarget(_))
    ));
    assert_eq!(std::fs::read(&n2_path).unwrap(), n2_bytes_before);

    // 4. Node aliasing `authority_bundle_path` via Unix hardlink (same dev, ino) MUST fail closed.
    #[cfg(unix)]
    {
        let auth_hl = dir.path().join("auth-hardlink.bundle.json");
        std::fs::hard_link(&auth_path, &auth_hl).unwrap();
        let alias_hl = evaluate_fleet_bundle_convergence(
            &auth_path,
            &authorities,
            &[
                FleetNodeBundleInput {
                    node_id: "node-1".to_owned(),
                    bundle_path: auth_hl,
                    last_sync_unix: None,
                },
                FleetNodeBundleInput {
                    node_id: "node-2".to_owned(),
                    bundle_path: n2_path.clone(),
                    last_sync_unix: None,
                },
            ],
            t0 + 200,
            Some(300),
            &[],
            true,
        );
        assert!(matches!(
            alias_hl,
            Err(veil_presign::PresignError::UnsafeTarget(_))
        ));
        assert_eq!(std::fs::read(&n2_path).unwrap(), n2_bytes_before);
    }
}
