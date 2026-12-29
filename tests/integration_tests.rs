use std::fs;
use std::path::Path;
use tempfile::TempDir;
use veil_presign::{
    canonical_signing_bytes, exec_verified_command, generate_keypair, hash_file_pinned,
    load_public_key_file, load_secret_key_file, save_public_key_file, save_secret_key_file,
    sha256_bytes, sign_payload, verify_envelope, verify_tree_manifest, DefenseLayer,
    ExecGateRequest, HostBinding, HostContext, PresignError, SignRequest, SubjectKind,
    TreeManifest, TreeManifestEntry, TrustedKey, VerifyOptions, SCHEMA_VERSION_V1,
};

fn base_options(trusted: TrustedKey, now_unix: u64, min_epoch: u64) -> VerifyOptions {
    VerifyOptions {
        now_unix,
        min_monotonic_epoch: min_epoch,
        expected_subject_kind: Some(SubjectKind::Policy),
        required_layer: Some(DefenseLayer::L5),
        host_context: Some(HostContext::current_platform()),
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![trusted],
    }
}

#[test]
fn sign_and_verify_roundtrip_and_tamper_rejection() {
    let kp = generate_keypair("prod-root-1").unwrap();
    let trusted = TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    };
    let payload_bytes = b"os-defense-policy-v1-content";
    let digest = sha256_bytes(payload_bytes);

    let env = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: digest,
            target_layers: vec![DefenseLayer::L7, DefenseLayer::L2, DefenseLayer::L5],
            host_binding: Some(HostBinding {
                os: Some(std::env::consts::OS.to_string()),
                arch: Some(std::env::consts::ARCH.to_string()),
                workload_id: None,
                linux_dev: None,
                linux_ino: None,
            }),
            monotonic_epoch: 5,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            signer_key_id: kp.key_id.clone(),
            cosign_bundle_sha256: Some(sha256_bytes(b"sigstore-bundle")),
        },
        &kp.signing_key,
    )
    .unwrap();

    // Layers must be canonicalized (sorted & deduplicated).
    assert_eq!(
        env.target_layers,
        vec![DefenseLayer::L2, DefenseLayer::L5, DefenseLayer::L7]
    );

    let mut opts = base_options(trusted.clone(), 1_700_010_000, 5);
    opts.expected_cosign_bundle_sha256 =
        Some(veil_presign::encode_hex(&sha256_bytes(b"sigstore-bundle")));
    let report = verify_envelope(&env, &digest, &opts).unwrap();
    assert!(report.verified);
    assert_eq!(report.monotonic_epoch, 5);

    // Tampered subject digest fails closed.
    let bad_digest = sha256_bytes(b"tampered-policy");
    assert!(matches!(
        verify_envelope(&env, &bad_digest, &opts),
        Err(PresignError::SubjectDigestMismatch)
    ));

    // Rollback (min_monotonic_epoch > envelope.monotonic_epoch) fails closed.
    let mut rollback_opts = opts.clone();
    rollback_opts.min_monotonic_epoch = 6;
    assert!(matches!(
        verify_envelope(&env, &digest, &rollback_opts),
        Err(PresignError::MonotonicEpochRollback {
            actual: 5,
            required_min: 6
        })
    ));

    // Expired timestamp fails closed (boundary: now == expires_at_unix).
    let mut expired_opts = opts.clone();
    expired_opts.now_unix = 1_700_086_400;
    assert!(matches!(
        verify_envelope(&env, &digest, &expired_opts),
        Err(PresignError::Expired { .. })
    ));

    // Not yet valid fails closed.
    let mut future_opts = opts.clone();
    future_opts.now_unix = 1_699_999_999;
    assert!(matches!(
        verify_envelope(&env, &digest, &future_opts),
        Err(PresignError::NotYetValid { .. })
    ));

    // Wrong required layer fails closed.
    let mut wrong_layer_opts = opts.clone();
    wrong_layer_opts.required_layer = Some(DefenseLayer::L3);
    assert!(matches!(
        verify_envelope(&env, &digest, &wrong_layer_opts),
        Err(PresignError::MissingRequiredLayer(DefenseLayer::L3))
    ));

    // Mutated signature fails closed.
    let mut bad_sig_env = env.clone();
    bad_sig_env.signature_hex = "00".repeat(64);
    assert!(matches!(
        verify_envelope(&bad_sig_env, &digest, &opts),
        Err(PresignError::SignatureInvalid)
    ));

    // Mutated metadata (epoch bumped without re-signing) fails closed.
    let mut bumped_env = env.clone();
    bumped_env.monotonic_epoch = 99;
    assert!(matches!(
        verify_envelope(&bumped_env, &digest, &opts),
        Err(PresignError::SignatureInvalid)
    ));

    // Host binding mismatch fails closed.
    let mut bad_host_opts = opts.clone();
    bad_host_opts.host_context = Some(HostContext {
        os: Some("other-os".to_string()),
        arch: Some(std::env::consts::ARCH.to_string()),
        workload_id: None,
        linux_dev: None,
        linux_ino: None,
    });
    assert!(matches!(
        verify_envelope(&env, &digest, &bad_host_opts),
        Err(PresignError::HostBindingMismatch { field: "os" })
    ));

    // Canonical bytes always start with domain prefix.
    let canonical = canonical_signing_bytes(&env.payload()).unwrap();
    assert!(canonical.starts_with(veil_presign::DOMAIN_PREFIX));
}

#[test]
fn max_len_signer_key_id_includes_subject_kind_and_rejects_kind_tampering() {
    let long_key_id = "k".repeat(128);
    let kp = generate_keypair(&long_key_id).unwrap();
    let trusted = TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    };
    let digest = sha256_bytes(b"policy-artifact-with-128-byte-key-id");

    let env = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: digest,
            target_layers: vec![DefenseLayer::L5],
            host_binding: None,
            monotonic_epoch: u64::MAX,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            signer_key_id: long_key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &kp.signing_key,
    )
    .unwrap();

    // Canonical signed bytes must contain the complete subject_kind field without truncation.
    let canonical = canonical_signing_bytes(&env.payload()).unwrap();
    let canonical_str = std::str::from_utf8(&canonical).unwrap();
    assert!(
        canonical_str.contains(&format!(
            "\"signer_key_id\":\"{long_key_id}\",\"subject_kind\":\"policy\""
        )),
        "canonical bytes must preserve full signer_key_id and subject_kind: {canonical_str}"
    );

    // Valid Policy envelope verifies cleanly.
    let policy_opts = VerifyOptions {
        now_unix: 1_700_010_000,
        min_monotonic_epoch: 1,
        expected_subject_kind: Some(SubjectKind::Policy),
        required_layer: Some(DefenseLayer::L5),
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![trusted.clone()],
    };
    assert!(
        verify_envelope(&env, &digest, &policy_opts)
            .unwrap()
            .verified
    );

    // Editing subject_kind from Policy to Binary without re-signing MUST fail signature verification.
    let mut tampered = env.clone();
    tampered.subject_kind = SubjectKind::Binary;
    let binary_opts = VerifyOptions {
        now_unix: 1_700_010_000,
        min_monotonic_epoch: 1,
        expected_subject_kind: Some(SubjectKind::Binary),
        required_layer: Some(DefenseLayer::L5),
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![trusted],
    };
    assert!(matches!(
        verify_envelope(&tampered, &digest, &binary_opts),
        Err(PresignError::SignatureInvalid)
    ));
}

#[test]
fn keyfile_roundtrip_and_unix_0600_permissions() {
    let dir = TempDir::new().unwrap();
    let sec = dir.path().join("signer.secret.json");
    let pubf = dir.path().join("signer.public.json");

    let kp = generate_keypair("ci-key-2026").unwrap();
    save_secret_key_file(&sec, &kp).unwrap();
    save_public_key_file(&pubf, &kp).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sec).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret key must be written with 0600 mode");
    }

    let (loaded_id, loaded_sk) = load_secret_key_file(&sec).unwrap();
    let loaded_tk = load_public_key_file(&pubf).unwrap();
    assert_eq!(loaded_id, "ci-key-2026");
    assert_eq!(loaded_tk.key_id, "ci-key-2026");
    assert_eq!(
        loaded_sk.verifying_key().as_bytes(),
        loaded_tk.verifying_key.as_bytes()
    );
}

#[test]
fn audit_tree_verifies_valid_entries_and_flags_tampered_file() {
    let dir = TempDir::new().unwrap();
    let kp = generate_keypair("tree-key-1").unwrap();
    let trusted = TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    };

    let f1 = dir.path().join("policy.json");
    let f2 = dir.path().join("mcp.json");
    fs::write(&f1, b"{\"strict\":true}\n").unwrap();
    fs::write(&f2, b"{\"tools\":[]}\n").unwrap();

    let e1 = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: hash_file_pinned(&f1).unwrap().sha256,
            target_layers: vec![DefenseLayer::L5],
            host_binding: None,
            monotonic_epoch: 2,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_100_000,
            signer_key_id: kp.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &kp.signing_key,
    )
    .unwrap();
    let e2 = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::McpManifest,
            subject_sha256: hash_file_pinned(&f2).unwrap().sha256,
            target_layers: vec![DefenseLayer::L5, DefenseLayer::L7],
            host_binding: None,
            monotonic_epoch: 2,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_100_000,
            signer_key_id: kp.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &kp.signing_key,
    )
    .unwrap();

    fs::write(
        dir.path().join("policy.env.json"),
        serde_json::to_string_pretty(&e1).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.path().join("mcp.env.json"),
        serde_json::to_string_pretty(&e2).unwrap(),
    )
    .unwrap();

    let manifest_path = dir.path().join("manifest.json");
    let manifest = TreeManifest {
        schema_version: SCHEMA_VERSION_V1,
        entries: vec![
            TreeManifestEntry {
                name: "policy".to_string(),
                subject_path: Path::new("policy.json").to_path_buf(),
                envelope_path: Path::new("policy.env.json").to_path_buf(),
                expected_kind: Some(SubjectKind::Policy),
                required_layer: Some(DefenseLayer::L5),
                min_monotonic_epoch: Some(2),
            },
            TreeManifestEntry {
                name: "mcp".to_string(),
                subject_path: Path::new("mcp.json").to_path_buf(),
                envelope_path: Path::new("mcp.env.json").to_path_buf(),
                expected_kind: Some(SubjectKind::McpManifest),
                required_layer: Some(DefenseLayer::L7),
                min_monotonic_epoch: Some(2),
            },
        ],
    };
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let pass_report = verify_tree_manifest(
        &manifest_path,
        std::slice::from_ref(&trusted),
        1_700_050_000,
        1,
    )
    .unwrap();
    assert!(pass_report.all_passed);
    assert_eq!(pass_report.verified_count, 2);
    assert_eq!(pass_report.failed_count, 0);

    // Tamper with mcp.json -> fail closed.
    fs::write(&f2, b"{\"tools\":[\"shell_exec\"]}\n").unwrap();
    let fail_report = verify_tree_manifest(&manifest_path, &[trusted], 1_700_050_000, 1).unwrap();
    assert!(!fail_report.all_passed);
    assert_eq!(fail_report.verified_count, 1);
    assert_eq!(fail_report.failed_count, 1);
}

#[cfg(unix)]
#[test]
fn exec_gate_runs_verified_binary_and_rejects_symlinks_and_world_writable() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().unwrap();
    let kp = generate_keypair("exec-key-1").unwrap();
    let trusted = TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    };

    // Copy the current test binary's helper or `/usr/bin/true` (resolved real path) to a
    // regular owned executable inside the temp directory.
    let bin_src = ["/usr/bin/true", "/bin/true"]
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .expect("true binary must exist on unix");
    let real_src = fs::canonicalize(bin_src).unwrap();
    let target_bin = dir.path().join("verified-true");
    fs::copy(&real_src, &target_bin).unwrap();
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let pinned = hash_file_pinned(&target_bin).unwrap();
    let env = sign_payload(
        &SignRequest {
            subject_kind: SubjectKind::Binary,
            subject_sha256: pinned.sha256,
            target_layers: vec![DefenseLayer::L2, DefenseLayer::L5],
            host_binding: Some(HostBinding {
                os: Some(std::env::consts::OS.to_string()),
                arch: Some(std::env::consts::ARCH.to_string()),
                workload_id: None,
                linux_dev: pinned.linux_dev,
                linux_ino: pinned.linux_ino,
            }),
            monotonic_epoch: 1,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_100_000,
            signer_key_id: kp.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &kp.signing_key,
    )
    .unwrap();

    let outcome = exec_verified_command(&ExecGateRequest {
        executable: target_bin.clone(),
        args: vec![],
        envelope: env.clone(),
        verify_options: VerifyOptions {
            now_unix: 1_700_050_000,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Binary),
            required_layer: Some(DefenseLayer::L2),
            host_context: None,
            expected_cosign_bundle_sha256: None,
            trusted_keys: vec![trusted.clone()],
        },
    })
    .unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.verified.verified);

    // Symlink target must be rejected before execution.
    let link_path = dir.path().join("symlink-true");
    symlink(&target_bin, &link_path).unwrap();
    let link_err = exec_verified_command(&ExecGateRequest {
        executable: link_path,
        args: vec![],
        envelope: env.clone(),
        verify_options: VerifyOptions {
            now_unix: 1_700_050_000,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Binary),
            required_layer: Some(DefenseLayer::L2),
            host_context: None,
            expected_cosign_bundle_sha256: None,
            trusted_keys: vec![trusted.clone()],
        },
    })
    .unwrap_err();
    assert!(matches!(link_err, PresignError::UnsafeTarget(_)));

    // World-writable executable must be rejected before execution.
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_err = exec_verified_command(&ExecGateRequest {
        executable: target_bin,
        args: vec![],
        envelope: env,
        verify_options: VerifyOptions {
            now_unix: 1_700_050_000,
            min_monotonic_epoch: 1,
            expected_subject_kind: Some(SubjectKind::Binary),
            required_layer: Some(DefenseLayer::L2),
            host_context: None,
            expected_cosign_bundle_sha256: None,
            trusted_keys: vec![trusted],
        },
    })
    .unwrap_err();
    assert!(matches!(ww_err, PresignError::UnsafeTarget(_)));
}
