use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;
use veil_presign::{
    generate_keypair, handle_stdio_signer_request, save_public_key_file, save_secret_key_file,
    sha256_bytes, sign_payload_external, verify_envelope, AttestationTier, DefenseLayer,
    ExternalSignOptions, ExternalSignerAttestationReport, ExternalSignerTransport, PresignError,
    SignRequest, SubjectKind, TrustedKey, VerifyOptions, MAX_SIGNER_RESPONSE_BYTES,
    SIGNER_ATTESTATION_REPORT_SCHEMA_V1,
};

fn veil_presign_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_veil-presign"))
}

#[test]
fn cli_external_signer_cmd_roundtrip_and_verify() {
    let dir = TempDir::new().unwrap();
    let secret_path = dir.path().join("signer.secret.json");
    let public_path = dir.path().join("signer.public.json");
    let subject_path = dir.path().join("policy.json");
    let envelope_path = dir.path().join("policy.envelope.json");
    let attestation_path = dir.path().join("policy.attestation.json");

    let kp = generate_keypair("ext-cmd-key-1").unwrap();
    save_secret_key_file(&secret_path, &kp).unwrap();
    save_public_key_file(&public_path, &kp).unwrap();
    fs::write(&subject_path, b"{\"policy\":\"strict\"}\n").unwrap();

    let bin = veil_presign_bin();
    let sign_out = Command::new(&bin)
        .args([
            "sign",
            "--subject",
            subject_path.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L2,L5",
            "--epoch",
            "3",
            "--issued-at-unix",
            "1700000000",
            "--ttl-secs",
            "86400",
            "--signer-cmd",
            bin.to_str().unwrap(),
            "--signer-arg",
            "signer-stdio",
            "--signer-arg",
            "--secret-key",
            "--signer-arg",
            secret_path.to_str().unwrap(),
            "--key-id",
            "ext-cmd-key-1",
            "--expected-public-key",
            public_path.to_str().unwrap(),
            "--attestation-out",
            attestation_path.to_str().unwrap(),
            "--out",
            envelope_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "sign failed: stderr={}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let report_raw = fs::read_to_string(&attestation_path).unwrap();
    let report: ExternalSignerAttestationReport = serde_json::from_str(&report_raw).unwrap();
    assert_eq!(report.schema, SIGNER_ATTESTATION_REPORT_SCHEMA_V1);
    assert_eq!(report.key_id, "ext-cmd-key-1");
    assert_eq!(report.attestation_tier, AttestationTier::SwEd25519);
    assert_eq!(report.attestation_blob_sha256, None);
    assert_eq!(report.expected_public_key_matched, Some(true));
    assert!(report.signature_verified);
    assert!(report.attestation_verified);

    let verify_out = Command::new(&bin)
        .args([
            "verify",
            "--envelope",
            envelope_path.to_str().unwrap(),
            "--subject",
            subject_path.to_str().unwrap(),
            "--public-key",
            public_path.to_str().unwrap(),
            "--min-epoch",
            "3",
            "--kind",
            "policy",
            "--require-layer",
            "L5",
            "--now-unix",
            "1700010000",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify failed: stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // NC-C1-2 via CLI: --require-hw-attestation against software signer-stdio must fail closed.
    let hw_out = Command::new(&bin)
        .args([
            "sign",
            "--subject",
            subject_path.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L5",
            "--epoch",
            "3",
            "--issued-at-unix",
            "1700000000",
            "--signer-cmd",
            bin.to_str().unwrap(),
            "--signer-arg",
            "signer-stdio",
            "--signer-arg",
            "--secret-key",
            "--signer-arg",
            secret_path.to_str().unwrap(),
            "--key-id",
            "ext-cmd-key-1",
            "--require-hw-attestation",
            "--out",
            envelope_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !hw_out.status.success(),
        "CLI must reject --require-hw-attestation for sw_ed25519"
    );
}

#[cfg(unix)]
#[test]
fn unix_socket_signer_roundtrip_and_symlink_rejection() {
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::thread;

    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("signer.sock");
    let kp = generate_keypair("sock-key-1").unwrap();
    let trusted = TrustedKey {
        key_id: kp.key_id.clone(),
        verifying_key: kp.verifying_key,
    };

    let listener = UnixListener::bind(&sock_path).unwrap();
    let key_id_srv = kp.key_id.clone();
    let sk_srv = kp.signing_key.clone();
    let srv_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req_bytes = Vec::new();
        stream.read_to_end(&mut req_bytes).unwrap();
        let resp = handle_stdio_signer_request(&req_bytes, &key_id_srv, &sk_srv).unwrap();
        let resp_json = serde_json::to_vec(&resp).unwrap();
        stream.write_all(&resp_json).unwrap();
        stream.flush().unwrap();
    });

    let digest = sha256_bytes(b"unix-socket-signed-policy");
    let outcome = sign_payload_external(
        &SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: digest,
            target_layers: vec![DefenseLayer::L5, DefenseLayer::L7],
            host_binding: None,
            monotonic_epoch: 7,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            signer_key_id: kp.key_id.clone(),
            cosign_bundle_sha256: None,
        },
        &ExternalSignOptions {
            transport: ExternalSignerTransport::UnixSocket {
                path: sock_path.clone(),
            },
            expected_public_key: Some(trusted.clone()),
            require_hw_attestation: false,
            timeout_ms: 2000,
        },
    )
    .unwrap();
    srv_handle.join().unwrap();

    assert!(outcome.attestation_report.signature_verified);
    assert_eq!(
        outcome.attestation_report.expected_public_key_matched,
        Some(true)
    );
    let report = verify_envelope(
        &outcome.envelope,
        &digest,
        &VerifyOptions {
            now_unix: 1_700_010_000,
            min_monotonic_epoch: 7,
            expected_subject_kind: Some(SubjectKind::Policy),
            required_layer: Some(DefenseLayer::L7),
            host_context: None,
            expected_cosign_bundle_sha256: None,
            trusted_keys: vec![trusted.clone()],
        },
    )
    .unwrap();
    assert!(report.verified);

    // Symlink to socket must be rejected fail-closed.
    let link_path = dir.path().join("signer-link.sock");
    symlink(&sock_path, &link_path).unwrap();
    let err = sign_payload_external(
        &SignRequest {
            subject_kind: SubjectKind::Policy,
            subject_sha256: digest,
            target_layers: vec![DefenseLayer::L5],
            host_binding: None,
            monotonic_epoch: 7,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            signer_key_id: kp.key_id,
            cosign_bundle_sha256: None,
        },
        &ExternalSignOptions {
            transport: ExternalSignerTransport::UnixSocket { path: link_path },
            expected_public_key: Some(trusted),
            require_hw_attestation: false,
            timeout_ms: 2000,
        },
    )
    .unwrap_err();
    assert!(matches!(err, PresignError::UnsafeTarget(_)));
}

#[cfg(unix)]
#[test]
fn nc_c1_4_hanging_command_and_hanging_socket_timeout_cleanly() {
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let digest = sha256_bytes(b"timeout-subject");
    let req = SignRequest {
        subject_kind: SubjectKind::Policy,
        subject_sha256: digest,
        target_layers: vec![DefenseLayer::L5],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_086_400,
        signer_key_id: "hang-key-1".to_string(),
        cosign_bundle_sha256: None,
    };

    // 1. Hanging command signer
    let start = Instant::now();
    let cmd_err = sign_payload_external(
        &req,
        &ExternalSignOptions {
            transport: ExternalSignerTransport::Command {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_string(), "sleep 10".to_string()],
            },
            expected_public_key: None,
            require_hw_attestation: false,
            timeout_ms: 200,
        },
    )
    .unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        matches!(
            cmd_err,
            PresignError::ExternalSignerTimeout { timeout_ms: 200 }
        ),
        "expected timeout error, got {cmd_err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "hanging command took too long to kill: {elapsed:?}"
    );

    // 2. Hanging Unix domain socket signer
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("hang.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv_handle = thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let start_sock = Instant::now();
    let sock_err = sign_payload_external(
        &req,
        &ExternalSignOptions {
            transport: ExternalSignerTransport::UnixSocket { path: sock_path },
            expected_public_key: None,
            require_hw_attestation: false,
            timeout_ms: 200,
        },
    )
    .unwrap_err();
    let elapsed_sock = start_sock.elapsed();
    let _ = done_tx.send(());
    srv_handle.join().unwrap();

    assert!(
        matches!(
            sock_err,
            PresignError::ExternalSignerTimeout { timeout_ms: 200 }
        ),
        "expected socket timeout error, got {sock_err:?}"
    );
    assert!(
        elapsed_sock < Duration::from_secs(3),
        "hanging socket took too long to time out: {elapsed_sock:?}"
    );

    // 3. Wrapper shell that spawns a background descendant holding stdout/stderr open and exits immediately
    let start_desc = Instant::now();
    let desc_err = sign_payload_external(
        &req,
        &ExternalSignOptions {
            transport: ExternalSignerTransport::Command {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_string(), "sleep 5 & exit 0".to_string()],
            },
            expected_public_key: None,
            require_hw_attestation: false,
            timeout_ms: 200,
        },
    )
    .unwrap_err();
    let elapsed_desc = start_desc.elapsed();
    assert!(
        matches!(
            desc_err,
            PresignError::ExternalSignerTimeout { timeout_ms: 200 }
        ),
        "expected descendant-pipe timeout error, got {desc_err:?}"
    );
    assert!(
        elapsed_desc < Duration::from_millis(1500),
        "descendant holding stdout open stalled past timeout budget: {elapsed_desc:?}"
    );
}

#[cfg(unix)]
#[test]
fn nc_c1_6_oversized_command_response_rejected() {
    let digest = sha256_bytes(b"oversized-subject");
    let req = SignRequest {
        subject_kind: SubjectKind::Policy,
        subject_sha256: digest,
        target_layers: vec![DefenseLayer::L5],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_086_400,
        signer_key_id: "oversize-key-1".to_string(),
        cosign_bundle_sha256: None,
    };

    // Emit 70 KiB (> MAX_SIGNER_RESPONSE_BYTES = 64 KiB) of zeroes via dd.
    let err = sign_payload_external(
        &req,
        &ExternalSignOptions {
            transport: ExternalSignerTransport::Command {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_string(),
                    format!(
                        "dd if=/dev/zero bs=1024 count={} 2>/dev/null",
                        (MAX_SIGNER_RESPONSE_BYTES / 1024) + 6
                    ),
                ],
            },
            expected_public_key: None,
            require_hw_attestation: false,
            timeout_ms: 2000,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, PresignError::ExternalSigner(_)),
        "expected ExternalSigner oversized error, got {err:?}"
    );
}
