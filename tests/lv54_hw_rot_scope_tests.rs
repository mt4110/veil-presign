use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use veil_presign::rotation::{
    load_trust_bundle_file, TRUST_BUNDLE_SCHEMA_V1, TRUST_BUNDLE_SCHEMA_V2,
};
use veil_presign::{
    save_linux_hw_public_key_file, sha256_bytes, AttestationTier, LinuxHwRotProbeReport,
    SwLinuxHwSignerEmulator, PROBE_MODE_READ_ONLY,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_veil-presign")
}

#[test]
fn cli_trust_probe_hw_json_and_text_are_read_only() {
    let out_json = Command::new(bin())
        .args(["trust", "probe-hw", "--json"])
        .output()
        .expect("run trust probe-hw --json");
    assert!(
        out_json.status.success(),
        "probe-hw --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: LinuxHwRotProbeReport =
        serde_json::from_slice(&out_json.stdout).expect("valid LinuxHwRotProbeReport JSON");
    assert_eq!(parsed.mode, PROBE_MODE_READ_ONLY);
    assert_eq!(parsed.os, std::env::consts::OS);
    assert_eq!(parsed.arch, std::env::consts::ARCH);

    let out_text = Command::new(bin())
        .args(["trust", "probe-hw"])
        .output()
        .expect("run trust probe-hw");
    assert!(out_text.status.success());
    let stdout = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout.contains("HW_ROT_PROBE"));
    assert!(stdout.contains("mode=read_only_probe"));
}

#[test]
fn cli_trust_purpose_scope_init_rotate_verify_and_downgrade_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000u64;

    let auth_sk = dir.path().join("auth.sk.json");
    let auth_pk = dir.path().join("auth.pk.json");
    let backup_sk = dir.path().join("backup.sk.json");
    let backup_pk = dir.path().join("backup.pk.json");
    let rotated_sk = dir.path().join("rotated.sk.json");
    let rotated_pk = dir.path().join("rotated.pk.json");
    let subject = dir.path().join("payload.bin");
    fs::write(&subject, b"critical-backup-snapshot-v1").unwrap();

    for (kid, sk, pk) in [
        ("root-authority", &auth_sk, &auth_pk),
        ("backup-k1", &backup_sk, &backup_pk),
        ("proxy-k2", &rotated_sk, &rotated_pk),
    ] {
        let st = Command::new(bin())
            .args([
                "keygen",
                "--key-id",
                kid,
                "--out-secret",
                sk.to_str().unwrap(),
                "--out-public",
                pk.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st.success());
    }

    // 1. Unscoped init -> v1 bundle; unscoped verify passes, scoped verify fails closed.
    let v1_bundle_path = dir.path().join("bundle-v1.json");
    let st = Command::new(bin())
        .args([
            "trust",
            "init",
            "--authority-secret",
            auth_sk.to_str().unwrap(),
            "--device-key",
            &format!("node-a={}", backup_pk.display()),
            "--now-unix",
            &now.to_string(),
            "--out",
            v1_bundle_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let b_v1 = load_trust_bundle_file(&v1_bundle_path).unwrap();
    assert_eq!(b_v1.schema_version, TRUST_BUNDLE_SCHEMA_V1);

    let env_k1 = dir.path().join("env-k1.json");
    let st = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1",
            "--epoch",
            "1",
            "--issued-at-unix",
            &now.to_string(),
            "--secret-key",
            backup_sk.to_str().unwrap(),
            "--out",
            env_k1.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Unscoped v1 verifies when no --purpose-scope is requested.
    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            v1_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--envelope",
            env_k1.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Unscoped v1 MUST fail closed when --purpose-scope backup is requested.
    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            v1_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--envelope",
            env_k1.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--purpose-scope",
            "backup",
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .status()
        .unwrap();
    assert!(!st.success());

    // 2. Scoped init -> v2 bundle with backup,log_ship.
    let v2_bundle_path = dir.path().join("bundle-v2.json");
    let st = Command::new(bin())
        .args([
            "trust",
            "init",
            "--authority-secret",
            auth_sk.to_str().unwrap(),
            "--device-key",
            &format!("node-a={}", backup_pk.display()),
            "--purpose-scope",
            "log_ship,backup",
            "--now-unix",
            &now.to_string(),
            "--out",
            v2_bundle_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let b_v2 = load_trust_bundle_file(&v2_bundle_path).unwrap();
    assert_eq!(b_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);
    assert_eq!(
        b_v2.active_keys[0].purpose_scopes,
        vec!["backup", "log_ship"]
    );

    // Matches allowed scope "backup".
    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            v2_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--envelope",
            env_k1.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--purpose-scope",
            "backup",
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Rejects unauthorized scope "admin".
    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            v2_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--envelope",
            env_k1.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--purpose-scope",
            "admin",
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .status()
        .unwrap();
    assert!(!st.success());

    // R1-01: Omitting --purpose-scope MUST fail closed for a v2 scoped key.
    let omitted_scope_out = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            v2_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--envelope",
            env_k1.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !omitted_scope_out.status.success(),
        "trust verify-envelope without --purpose-scope must reject scoped v2 key"
    );
    let omitted_stderr = String::from_utf8_lossy(&omitted_scope_out.stderr);
    assert!(
        omitted_stderr.contains("requires explicit purpose_scope verification"),
        "expected explicit purpose_scope error, got: {omitted_stderr}"
    );

    // 3. Scope-stripping + v2->v1 downgrade on disk MUST fail verify-bundle.
    let mut downgraded = b_v2.clone();
    downgraded.schema_version = TRUST_BUNDLE_SCHEMA_V1.to_owned();
    downgraded.active_keys[0].purpose_scopes.clear();
    let downgraded_path = dir.path().join("bundle-downgraded.json");
    fs::write(
        &downgraded_path,
        serde_json::to_vec_pretty(&downgraded).unwrap(),
    )
    .unwrap();
    let st = Command::new(bin())
        .args([
            "trust",
            "verify-bundle",
            "--bundle",
            downgraded_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!st.success());

    // 4. Rotate with new scope proxy_mesh.
    let rot_bundle_path = dir.path().join("bundle-rot.json");
    let st = Command::new(bin())
        .args([
            "trust",
            "rotate",
            "--bundle",
            v2_bundle_path.to_str().unwrap(),
            "--authority-secret",
            auth_sk.to_str().unwrap(),
            "--device-id",
            "node-a",
            "--new-public-key",
            rotated_pk.to_str().unwrap(),
            "--purpose-scope",
            "proxy_mesh",
            "--now-unix",
            &(now + 20).to_string(),
            "--out",
            rot_bundle_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let env_k2 = dir.path().join("env-k2.json");
    let st = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1",
            "--epoch",
            "2",
            "--issued-at-unix",
            &(now + 20).to_string(),
            "--secret-key",
            rotated_sk.to_str().unwrap(),
            "--out",
            env_k2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            rot_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--min-bundle-epoch",
            "2",
            "--envelope",
            env_k2.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--purpose-scope",
            "proxy_mesh",
            "--now-unix",
            &(now + 25).to_string(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let st = Command::new(bin())
        .args([
            "trust",
            "verify-envelope",
            "--bundle",
            rot_bundle_path.to_str().unwrap(),
            "--authority-public-key",
            auth_pk.to_str().unwrap(),
            "--min-bundle-epoch",
            "2",
            "--envelope",
            env_k2.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--purpose-scope",
            "backup",
            "--now-unix",
            &(now + 25).to_string(),
        ])
        .status()
        .unwrap();
    assert!(!st.success());
}

#[test]
fn cli_sign_with_linux_hw_rot_unix_socket_emulator_and_scope_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let pcr = sha256_bytes(b"tpm2-pcr-bank-sha256");
    let emu = Arc::new(
        SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwTpm2,
            "linux-tpm2-backup",
            "linux-box-01",
            [0x5a; 32],
            vec!["backup".to_owned(), "log_ship".to_owned()],
            Some(pcr),
        )
        .unwrap(),
    );

    let hw_pk_path = dir.path().join("linux-hw-pub.json");
    save_linux_hw_public_key_file(&hw_pk_path, &emu.public_key_file()).unwrap();

    let sock_path = dir.path().join("tpm2-signer.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let emu_srv = Arc::clone(&emu);
    let server = thread::spawn(move || {
        // Serve two signing requests (one allowed scope, one denied scope).
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            reader.read_line(&mut line).unwrap();
            let resp = emu_srv.handle_raw_request(line.trim().as_bytes()).unwrap();
            let serialized = serde_json::to_string(&resp).unwrap();
            stream.write_all(serialized.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
            stream.flush().unwrap();
        }
    });

    let subject = dir.path().join("backup.tar");
    fs::write(&subject, b"encrypted-backup-stream").unwrap();
    let out_ok = dir.path().join("env-ok.json");
    let attest_out = dir.path().join("attest.json");
    let out_denied = dir.path().join("env-denied.json");

    // 1. Matching --purpose-scope backup MUST succeed and write verified hw_tpm2 report.
    let ok = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1,L5",
            "--epoch",
            "1",
            "--signer-socket",
            sock_path.to_str().unwrap(),
            "--key-id",
            "linux-tpm2-backup",
            "--linux-hw-public-key",
            hw_pk_path.to_str().unwrap(),
            "--purpose-scope",
            "backup",
            "--attestation-out",
            attest_out.to_str().unwrap(),
            "--out",
            out_ok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "sign with matching Linux HW RoT scope failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let report_raw = fs::read_to_string(&attest_out).unwrap();
    assert!(report_raw.contains("\"hw_tpm2\""));
    assert!(report_raw.contains("\"attestation_verified\": true"));

    // 2. Unauthorized --purpose-scope admin MUST fail closed and NOT write output envelope.
    let denied = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1,L5",
            "--epoch",
            "1",
            "--signer-socket",
            sock_path.to_str().unwrap(),
            "--key-id",
            "linux-tpm2-backup",
            "--linux-hw-public-key",
            hw_pk_path.to_str().unwrap(),
            "--purpose-scope",
            "admin",
            "--out",
            out_denied.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!out_denied.exists());

    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn cli_sign_refuses_symlink_out_and_attestation_out() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let sk = dir.path().join("signer.sk.json");
    let pk = dir.path().join("signer.pk.json");
    let st = Command::new(bin())
        .args([
            "keygen",
            "--key-id",
            "sym-test-k1",
            "--out-secret",
            sk.to_str().unwrap(),
            "--out-public",
            pk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let subject = dir.path().join("subject.bin");
    fs::write(&subject, b"payload-for-symlink-check").unwrap();

    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"do-not-clobber").unwrap();
    let sym_out = dir.path().join("env-symlink.json");
    symlink(&victim, &sym_out).unwrap();

    let res = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1",
            "--epoch",
            "1",
            "--secret-key",
            sk.to_str().unwrap(),
            "--out",
            sym_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert_eq!(fs::read(&victim).unwrap(), b"do-not-clobber");

    // Also verify --attestation-out refuses symlink targets via external signer path.
    let emu = Arc::new(
        SwLinuxHwSignerEmulator::from_deterministic_seed(
            AttestationTier::HwFido2,
            "fido-sym-test",
            "linux-box-02",
            [0x42; 32],
            vec!["backup".to_owned()],
            None,
        )
        .unwrap(),
    );
    let hw_pk_path = dir.path().join("fido-pub.json");
    save_linux_hw_public_key_file(&hw_pk_path, &emu.public_key_file()).unwrap();
    let sock_path = dir.path().join("fido-sym.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let emu_srv = Arc::clone(&emu);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        reader.read_line(&mut line).unwrap();
        let resp = emu_srv.handle_raw_request(line.trim().as_bytes()).unwrap();
        let serialized = serde_json::to_string(&resp).unwrap();
        stream.write_all(serialized.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
    });

    let sym_attest = dir.path().join("attest-symlink.json");
    symlink(&victim, &sym_attest).unwrap();
    let normal_out = dir.path().join("env-normal.json");
    let res_attest = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L1",
            "--epoch",
            "1",
            "--signer-socket",
            sock_path.to_str().unwrap(),
            "--key-id",
            "fido-sym-test",
            "--linux-hw-public-key",
            hw_pk_path.to_str().unwrap(),
            "--purpose-scope",
            "backup",
            "--attestation-out",
            sym_attest.to_str().unwrap(),
            "--out",
            normal_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(!res_attest.status.success());
    assert_eq!(fs::read(&victim).unwrap(), b"do-not-clobber");
    assert!(!normal_out.exists());
}

#[cfg(unix)]
#[test]
fn cli_verify_rejects_symlink_envelope() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000u64;
    let sk = dir.path().join("signer.sk.json");
    let pk = dir.path().join("signer.pk.json");
    let st = Command::new(bin())
        .args([
            "keygen",
            "--key-id",
            "verify-sym-k1",
            "--out-secret",
            sk.to_str().unwrap(),
            "--out-public",
            pk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let subject = dir.path().join("policy.json");
    fs::write(&subject, b"{\"strict\":true}\n").unwrap();

    let real_env = dir.path().join("policy.envelope.json");
    let st = Command::new(bin())
        .args([
            "sign",
            "--subject",
            subject.to_str().unwrap(),
            "--kind",
            "policy",
            "--layers",
            "L5",
            "--epoch",
            "1",
            "--issued-at-unix",
            &now.to_string(),
            "--secret-key",
            sk.to_str().unwrap(),
            "--out",
            real_env.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Sanity check: regular envelope verifies cleanly.
    let ok = Command::new(bin())
        .args([
            "verify",
            "--envelope",
            real_env.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
            "--min-epoch",
            "1",
            "--kind",
            "policy",
            "--require-layer",
            "L5",
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "regular envelope verify failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Symlink envelope MUST be rejected fail-closed.
    let sym_env = dir.path().join("policy.symlink.envelope.json");
    symlink(&real_env, &sym_env).unwrap();
    let rejected = Command::new(bin())
        .args([
            "verify",
            "--envelope",
            sym_env.to_str().unwrap(),
            "--subject",
            subject.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
            "--min-epoch",
            "1",
            "--kind",
            "policy",
            "--require-layer",
            "L5",
            "--now-unix",
            &(now + 10).to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !rejected.status.success(),
        "verify must reject symlink envelope"
    );
}
