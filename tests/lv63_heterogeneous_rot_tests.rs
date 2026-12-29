#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey as EdSigningKey;
use p256::ecdsa::{
    signature::{Signer as P256Signer, Verifier as P256Verifier},
    DerSignature, Signature as P256Signature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use veil_presign::rotation::{
    init_trust_bundle, revoke_device_key, ManagedDeviceKey, TRUST_BUNDLE_SCHEMA_V2,
};
use veil_presign::{
    build_fido2_authenticator_data, build_tpm2_get_capability_command, build_tpm2_pcr_read_command,
    build_tpm2_quote_command, build_tpm2_read_public_command, canonical_signing_bytes,
    compute_pcr_composite_sha256, decode_hex_fixed, encode_hex, generate_keypair,
    probe_capabilities_on_transport, save_fido2_assertion_file, save_fido2_public_key_file,
    save_tpm2_public_key_file, save_tpm2_quote_attestation_file, se_attestation_binding_message,
    sha256_bytes, sign_envelope_with_fido2_assertion, sign_envelope_with_piv_assertion,
    sign_envelope_with_tpm2_quote, sign_payload, tpm2_get_capability, tpm2_pcr_read, tpm2_quote,
    tpm2_read_public, validate_persistent_handle, verify_fido2_assertion, verify_piv_assertion,
    verify_tpm2_quote_attestation, AttestationTier, DefenseLayer, EvidenceTier,
    Fido2VerificationReport, HeterogeneousDevicePin, HeterogeneousRoTEvidence,
    HeterogeneousTrustVerifier, KeyTrustBundleV2, LinuxHwRotProbeReport, PcrSelectionSha256,
    PinnedSeKey, PivSlot, PresignError, ReadOnlyDeviceTpm2Probe, SeAttestationBlobV1, SignRequest,
    SocketTpm2Transport, SoftwareFido2Authenticator, SoftwarePivReferenceCard,
    SoftwareTpm2ReferenceDevice, SubjectKind, Tpm2Header, Tpm2QuoteVerificationReport,
    Tpm2Transport, TpmsAttestQuote, TrustedKey, VerifyOptions, APPLE_SE_TOKEN_ID,
    DEFAULT_TPM2_PERSISTENT_AK_HANDLE, DEFAULT_TPM2_SOCKET_TIMEOUT_MS, FIDO2_FLAG_UP,
    MAX_TPM2_FRAME_BYTES, SE_ATTESTATION_SCHEMA_V1, TPM_ALG_SHA256, TPM_CAP_TPM_PROPERTIES,
    TPM_GENERATED_VALUE, TPM_PT_FIXED, TPM_ST_ATTEST_QUOTE, TPM_ST_NO_SESSIONS,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_veil-presign")
}

fn sample_pcrs() -> [[u8; 32]; 24] {
    let mut pcrs = [[0u8; 32]; 24];
    for (idx, slot) in pcrs.iter_mut().enumerate() {
        *slot = sha256_bytes(&[b'P', b'C', b'R', idx as u8]);
    }
    pcrs
}

fn spawn_mock_swtpm_tcp_server(
    dev: Arc<Mutex<SoftwareTpm2ReferenceDevice>>,
    expected_commands: usize,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock swtpm");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept swtpm client");
        for _ in 0..expected_commands {
            let mut hdr_buf = [0u8; 10];
            stream
                .read_exact(&mut hdr_buf)
                .expect("read 10B TPM2 header");
            let hdr = Tpm2Header::parse_prefix(&hdr_buf).expect("valid command header");
            let total = hdr.size as usize;
            let mut cmd = vec![0u8; total];
            cmd[..10].copy_from_slice(&hdr_buf);
            if total > 10 {
                stream
                    .read_exact(&mut cmd[10..])
                    .expect("read command body");
            }
            let resp = dev
                .lock()
                .unwrap()
                .transmit(&cmd)
                .expect("process TPM2 command");
            stream.write_all(&resp).expect("write TPM2 response");
            stream.flush().unwrap();
        }
    });
    (addr, handle)
}

fn make_se_signer_and_evidence(
    key_id: &str,
    ed_seed: [u8; 32],
    se_p256_seed: [u8; 32],
    se_label: [u8; 20],
    req: &SignRequest,
    evidence_tier: EvidenceTier,
) -> (
    EdSigningKey,
    P256SigningKey,
    PinnedSeKey,
    veil_presign::PreSignEnvelope,
    HeterogeneousRoTEvidence,
) {
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let se_sk = P256SigningKey::from_bytes(&se_p256_seed.into()).unwrap();
    let sec1 = se_sk.verifying_key().to_sec1_point(false);
    let se_pub_x963: [u8; 65] = sec1.as_bytes().try_into().unwrap();

    let envelope = sign_payload(req, &ed_sk).unwrap();
    let ed_pub = ed_sk.verifying_key().to_bytes();
    let ed_sig = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex").unwrap();
    let canonical_msg = canonical_signing_bytes(&envelope.payload()).unwrap();
    let canonical_sha = sha256_bytes(&canonical_msg);

    let binding = se_attestation_binding_message(
        key_id,
        &ed_pub,
        &se_pub_x963,
        &se_label,
        &canonical_sha,
        &ed_sig,
    );
    let raw_sig: P256Signature = se_sk.sign(&binding);
    let der_sig: DerSignature = raw_sig.normalize_s().to_der();

    let pinned = PinnedSeKey {
        key_id: key_id.to_owned(),
        se_public_key_x963: se_pub_x963,
        se_key_label: se_label,
    };
    let blob = SeAttestationBlobV1 {
        schema: SE_ATTESTATION_SCHEMA_V1.to_owned(),
        token_id: APPLE_SE_TOKEN_ID.to_owned(),
        key_id: key_id.to_owned(),
        ed25519_public_key_hex: encode_hex(&ed_pub),
        se_public_key_x963_hex: encode_hex(&se_pub_x963),
        se_key_label_hex: encode_hex(&se_label),
        se_signature_der_hex: encode_hex(der_sig.as_bytes()),
        extractable: false,
        device_model: Some("Mac16,11".to_owned()),
    };
    let evidence = HeterogeneousRoTEvidence::AppleSecureEnclave {
        evidence_tier,
        blob,
    };
    (ed_sk, se_sk, pinned, envelope, evidence)
}

#[test]
fn tpm2_command_framing_software_ref_and_loopback_socket_swtpm_end_to_end() {
    // Persistent handle boundary checks: 0x8100_0000..=0x81FF_FFFF
    assert!(validate_persistent_handle(0x8100_0000).is_ok());
    assert!(validate_persistent_handle(0x81FF_FFFF).is_ok());
    assert!(validate_persistent_handle(0x80FF_FFFF).is_err());
    assert!(validate_persistent_handle(0x8200_0000).is_err());
    assert!(build_tpm2_read_public_command(0x8000_0001).is_err());
    assert!(PcrSelectionSha256::from_mask([0, 0, 0]).is_err());
    assert!(PcrSelectionSha256::from_pcr_indices(&[24]).is_err());

    let pcrs = sample_pcrs();
    let ref_dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0x41; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    assert_eq!(
        ref_dev.evidence_tier(),
        EvidenceTier::Tier3SoftwareReference
    );
    let expected_ak_sec1 = ref_dev.ak_public_key_sec1();

    let shared_dev = Arc::new(Mutex::new(ref_dev));
    // Serve: 2 GetCapability (via probe_capabilities_on_transport) + 1 PCR_Read + 1 ReadPublic + 1 Quote = 5 commands
    let (addr, server_thread) = spawn_mock_swtpm_tcp_server(Arc::clone(&shared_dev), 5);

    let mut sock = SocketTpm2Transport::connect_tcp(addr, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).unwrap();
    assert_eq!(sock.evidence_tier(), EvidenceTier::Tier2IsolatedEmulator);

    // 1. GetCapability (Properties + PCR banks)
    let cap_report = probe_capabilities_on_transport(&mut sock).unwrap();
    assert!(cap_report.accessible);
    assert_eq!(
        cap_report.evidence_tier,
        Some(EvidenceTier::Tier2IsolatedEmulator)
    );
    assert_eq!(cap_report.family_indicator.as_deref(), Some("2.0"));
    assert_eq!(cap_report.manufacturer_id_hex.as_deref(), Some("5645494c"));
    assert_eq!(cap_report.sha256_pcr_bank_present, Some(true));

    // 2. PCR_Read for measured boot PCRs [0, 2, 4, 7]
    let pcr_sel = PcrSelectionSha256::from_pcr_indices(&[0, 2, 4, 7]).unwrap();
    let (pcr_tier, pcr_resp) = tpm2_pcr_read(&mut sock, pcr_sel).unwrap();
    assert_eq!(pcr_tier, EvidenceTier::Tier2IsolatedEmulator);
    assert_eq!(pcr_resp.selection.selected_indices(), vec![0, 2, 4, 7]);
    assert_eq!(pcr_resp.digests.len(), 4);
    assert_eq!(pcr_resp.digests[0], pcrs[0]);
    assert_eq!(pcr_resp.digests[3], pcrs[7]);

    // 3. ReadPublic for persistent AK handle
    let (pub_tier, pub_resp) =
        tpm2_read_public(&mut sock, DEFAULT_TPM2_PERSISTENT_AK_HANDLE).unwrap();
    assert_eq!(pub_tier, EvidenceTier::Tier2IsolatedEmulator);
    assert_eq!(pub_resp.public_key_sec1, expected_ak_sec1);

    // 4. Quote over extraData + PCR [0, 2, 4, 7]
    let extra_data = sha256_bytes(b"envelope-binding-challenge-v1");
    let expected_pcr_digest = compute_pcr_composite_sha256(&pcrs, &pcr_sel);
    let (quote_tier, quote_resp) = tpm2_quote(
        &mut sock,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &extra_data,
        pcr_sel,
    )
    .unwrap();
    assert_eq!(quote_tier, EvidenceTier::Tier2IsolatedEmulator);

    server_thread.join().unwrap();

    // Round-trip TPMS_ATTEST serializer/parser byte-for-byte
    let reparsed = TpmsAttestQuote::from_bytes(&quote_resp.tpms_attest_bytes).unwrap();
    assert_eq!(reparsed, quote_resp.attest);
    assert_eq!(reparsed.to_bytes().unwrap(), quote_resp.tpms_attest_bytes);

    let verified = verify_tpm2_quote_attestation(
        &quote_resp.tpms_attest_bytes,
        &quote_resp.signature_r,
        &quote_resp.signature_s,
        &expected_ak_sec1,
        &extra_data,
        &expected_pcr_digest,
        pcr_sel,
        quote_tier,
    )
    .unwrap();
    assert!(verified.verified);
    assert_eq!(verified.evidence_tier, EvidenceTier::Tier2IsolatedEmulator);
    assert_eq!(verified.pcr_indices, vec![0, 2, 4, 7]);

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;
        let sock_dir = tempfile::tempdir().unwrap();
        let sock_path = sock_dir.path().join("mock-swtpm.sock");
        let u_listener = UnixListener::bind(&sock_path).unwrap();
        let dev_u = Arc::clone(&shared_dev);
        let u_srv = thread::spawn(move || {
            let (mut stream, _) = u_listener.accept().unwrap();
            let mut hdr_buf = [0u8; 10];
            stream.read_exact(&mut hdr_buf).unwrap();
            let hdr = Tpm2Header::parse_prefix(&hdr_buf).unwrap();
            let total = hdr.size as usize;
            let mut cmd = vec![0u8; total];
            cmd[..10].copy_from_slice(&hdr_buf);
            stream.read_exact(&mut cmd[10..]).unwrap();
            let resp = dev_u.lock().unwrap().transmit(&cmd).unwrap();
            stream.write_all(&resp).unwrap();
        });
        let mut usock =
            SocketTpm2Transport::connect_unix(&sock_path, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).unwrap();
        let (utier, uquote) = tpm2_quote(
            &mut usock,
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            &extra_data,
            pcr_sel,
        )
        .unwrap();
        u_srv.join().unwrap();
        assert_eq!(utier, EvidenceTier::Tier2IsolatedEmulator);
        assert!(verify_tpm2_quote_attestation(
            &uquote.tpms_attest_bytes,
            &uquote.signature_r,
            &uquote.signature_s,
            &expected_ak_sec1,
            &extra_data,
            &expected_pcr_digest,
            pcr_sel,
            utier,
        )
        .is_ok());
    }
}

#[test]
fn tpm2_rejects_pcr_1bit_tamper_extradata_mismatch_bad_magic_trailing_bytes_oversize_and_high_s() {
    let pcrs = sample_pcrs();
    let mut ref_dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0x52; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let ak_sec1 = ref_dev.ak_public_key_sec1();
    let pcr_sel = PcrSelectionSha256::from_pcr_indices(&[0, 1, 7, 14]).unwrap();
    let baseline_pcr_digest = compute_pcr_composite_sha256(&pcrs, &pcr_sel);
    let extra_data = sha256_bytes(b"quote-binding-digest");

    let (_, quote) = tpm2_quote(
        &mut ref_dev,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &extra_data,
        pcr_sel,
    )
    .unwrap();

    // 1. 1-bit expected PCR digest mismatch -> fail-closed rejection
    let mut flipped_expected_pcr = baseline_pcr_digest;
    flipped_expected_pcr[17] ^= 0x01;
    assert!(verify_tpm2_quote_attestation(
        &quote.tpms_attest_bytes,
        &quote.signature_r,
        &quote.signature_s,
        &ak_sec1,
        &extra_data,
        &flipped_expected_pcr,
        pcr_sel,
        EvidenceTier::Tier3SoftwareReference,
    )
    .is_err());

    // 2. 1-bit flip inside actual device PCR 7 BEFORE generating a fresh signed Quote -> fail-closed
    let mut mutated_pcr7 = pcrs[7];
    mutated_pcr7[31] ^= 0x01;
    ref_dev.set_pcr(7, mutated_pcr7).unwrap();
    let (_, tampered_pcr_quote) = tpm2_quote(
        &mut ref_dev,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &extra_data,
        pcr_sel,
    )
    .unwrap();
    let pcr_err = verify_tpm2_quote_attestation(
        &tampered_pcr_quote.tpms_attest_bytes,
        &tampered_pcr_quote.signature_r,
        &tampered_pcr_quote.signature_s,
        &ak_sec1,
        &extra_data,
        &baseline_pcr_digest,
        pcr_sel,
        EvidenceTier::Tier3SoftwareReference,
    )
    .unwrap_err();
    assert!(pcr_err.to_string().contains("pcrDigest mismatch"));

    // 3. extraData mismatch -> fail-closed rejection
    let mut wrong_extra = extra_data;
    wrong_extra[0] ^= 0x80;
    assert!(verify_tpm2_quote_attestation(
        &quote.tpms_attest_bytes,
        &quote.signature_r,
        &quote.signature_s,
        &ak_sec1,
        &wrong_extra,
        &baseline_pcr_digest,
        pcr_sel,
        EvidenceTier::Tier3SoftwareReference,
    )
    .is_err());

    // 4. Wrong magic (first 4 bytes != 0xFF54_4347) -> fail-closed
    let mut bad_magic = quote.tpms_attest_bytes.clone();
    bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    assert_ne!(TPM_GENERATED_VALUE, 0xDEAD_BEEF);
    assert!(TpmsAttestQuote::from_bytes(&bad_magic).is_err());

    // 5. Wrong type (bytes 4..6 != TPM_ST_ATTEST_QUOTE 0x8018) -> fail-closed
    let mut bad_type = quote.tpms_attest_bytes.clone();
    bad_type[4..6].copy_from_slice(&0x8017u16.to_be_bytes());
    assert_ne!(TPM_ST_ATTEST_QUOTE, 0x8017);
    assert!(TpmsAttestQuote::from_bytes(&bad_type).is_err());

    // 6. Trailing garbage bytes -> fail-closed
    let mut with_trailing = quote.tpms_attest_bytes.clone();
    with_trailing.push(0x00);
    assert!(TpmsAttestQuote::from_bytes(&with_trailing).is_err());

    // 7. Non-SHA256 bank (e.g. SHA-1 0x0004) and empty PCR mask [0, 0, 0] in TPMS_ATTEST -> fail-closed
    // Locate TPML_PCR_SELECTION at (len - 34 - 10)
    let tpml_offset = quote.tpms_attest_bytes.len() - 34 - 10;
    assert_eq!(
        u16::from_be_bytes([
            quote.tpms_attest_bytes[tpml_offset + 4],
            quote.tpms_attest_bytes[tpml_offset + 5]
        ]),
        TPM_ALG_SHA256
    );
    let mut sha1_bank = quote.tpms_attest_bytes.clone();
    sha1_bank[tpml_offset + 4..tpml_offset + 6].copy_from_slice(&0x0004u16.to_be_bytes());
    assert!(TpmsAttestQuote::from_bytes(&sha1_bank).is_err());

    let mut empty_mask = quote.tpms_attest_bytes.clone();
    empty_mask[tpml_offset + 7..tpml_offset + 10].copy_from_slice(&[0, 0, 0]);
    assert!(TpmsAttestQuote::from_bytes(&empty_mask).is_err());

    // 8. High-S malleable P-256 signature (r, -s mod n) -> fail-closed
    let low_sig = P256Signature::from_scalars(quote.signature_r, quote.signature_s).unwrap();
    let (r_sc, s_sc) = low_sig.split_scalars();
    let high_sig = P256Signature::from_scalars(r_sc, -s_sc).unwrap();
    let high_bytes = high_sig.to_bytes();
    let mut high_r = [0u8; 32];
    let mut high_s = [0u8; 32];
    high_r.copy_from_slice(&high_bytes[0..32]);
    high_s.copy_from_slice(&high_bytes[32..64]);

    // Raw P256VerifyingKey accepts high-S, proving verify_tpm2_quote_attestation enforces low-S.
    let raw_vk = P256VerifyingKey::from_sec1_bytes(&ak_sec1).unwrap();
    assert!(raw_vk.verify(&quote.tpms_attest_bytes, &high_sig).is_ok());

    let high_err = verify_tpm2_quote_attestation(
        &quote.tpms_attest_bytes,
        &high_r,
        &high_s,
        &ak_sec1,
        &extra_data,
        &baseline_pcr_digest,
        pcr_sel,
        EvidenceTier::Tier3SoftwareReference,
    )
    .unwrap_err();
    assert!(high_err.to_string().contains("high-S"));

    // 9. SocketTpm2Transport rejects > 4096 B response frames fail-closed
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rogue_srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut cmd_buf = [0u8; 64];
        let _ = stream.read(&mut cmd_buf);
        let mut bad_hdr = [0u8; 10];
        bad_hdr[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        bad_hdr[2..6].copy_from_slice(&((MAX_TPM2_FRAME_BYTES as u32) + 1).to_be_bytes());
        bad_hdr[6..10].copy_from_slice(&0u32.to_be_bytes());
        let _ = stream.write_all(&bad_hdr);
    });
    let mut sock = SocketTpm2Transport::connect_tcp(addr, 1000).unwrap();
    assert!(tpm2_get_capability(&mut sock, TPM_CAP_TPM_PROPERTIES, TPM_PT_FIXED, 4).is_err());
    rogue_srv.join().unwrap();

    // 10. ReadOnlyDeviceTpm2Probe restricts paths strictly to /dev/tpmrm[0-9]+ and refuses non-GetCapability commands before I/O
    let dir = tempfile::tempdir().unwrap();
    let fake_dev = dir.path().join("fake-tpmrm0");
    fs::write(&fake_dev, b"untouched-sentinel").unwrap();
    assert!(ReadOnlyDeviceTpm2Probe::new(&fake_dev).is_err());
    assert!(ReadOnlyDeviceTpm2Probe::new("/dev/watchdog").is_err());
    assert!(ReadOnlyDeviceTpm2Probe::new("/dev/kmsg").is_err());
    assert!(ReadOnlyDeviceTpm2Probe::new("/dev/tpm0").is_err());
    assert_eq!(fs::read(&fake_dev).unwrap(), b"untouched-sentinel");

    let mut ro_probe = ReadOnlyDeviceTpm2Probe::new("/dev/tpmrm9999").unwrap();
    assert_eq!(
        ro_probe.evidence_tier(),
        EvidenceTier::Tier1PhysicalHardware
    );

    let pcr_cmd = build_tpm2_pcr_read_command(pcr_sel).unwrap();
    let quote_cmd =
        build_tpm2_quote_command(DEFAULT_TPM2_PERSISTENT_AK_HANDLE, &extra_data, pcr_sel).unwrap();
    assert!(ro_probe.transmit(&pcr_cmd).is_err());
    assert!(ro_probe.transmit(&quote_cmd).is_err());

    let getcap_cmd =
        build_tpm2_get_capability_command(TPM_CAP_TPM_PROPERTIES, TPM_PT_FIXED, 4).unwrap();
    assert!(ro_probe.transmit(&getcap_cmd).is_err());
    let cap_rep = ro_probe.probe_capabilities();
    assert!(!cap_rep.accessible);
    assert_eq!(cap_rep.evidence_tier, None);
}

#[test]
fn fido2_ctap2_and_piv_protocol_verifiers_enforce_flags_counters_slots_and_low_s() {
    let fido = SoftwareFido2Authenticator::from_deterministic_seed(
        "yubikey-fido2-k1",
        "ops-token-01",
        "veil.internal",
        [0x73; 32],
        vec!["breakglass".to_owned()],
    )
    .unwrap();
    let client_hash = sha256_bytes(b"fido2-challenge-payload");

    // 1. Valid UV=true assertion passes both require_uv=false and require_uv=true
    let a_uv = fido.sign_assertion(&client_hash, true).unwrap();
    let pinned_fido = fido.pinned_key(1);
    let rep_uv =
        verify_fido2_assertion(&a_uv, &pinned_fido, "veil.internal", &client_hash, true).unwrap();
    assert!(rep_uv.verified);
    assert!(rep_uv.user_present);
    assert!(rep_uv.user_verified);
    assert_eq!(rep_uv.sign_count, 1);
    assert_eq!(rep_uv.evidence_tier, EvidenceTier::Tier3SoftwareReference);

    // 2. UP=true, UV=false passes require_uv=false, REJECTED when require_uv=true
    let a_no_uv = fido.sign_assertion(&client_hash, false).unwrap();
    assert!(
        verify_fido2_assertion(&a_no_uv, &pinned_fido, "veil.internal", &client_hash, false)
            .is_ok()
    );
    let uv_err =
        verify_fido2_assertion(&a_no_uv, &pinned_fido, "veil.internal", &client_hash, true)
            .unwrap_err();
    assert!(uv_err.to_string().contains("UV"));

    // 3. Missing UP (flags = 0x00) -> rejected fail-closed even if signed by real hardware key
    let a_no_up = fido.sign_assertion_with_flags(&client_hash, 0x00).unwrap();
    let up_err =
        verify_fido2_assertion(&a_no_up, &pinned_fido, "veil.internal", &client_hash, false)
            .unwrap_err();
    assert!(up_err.to_string().contains("UP"));

    // 4. rpIdHash mismatch -> rejected fail-closed
    let mut bad_rp_assertion = a_uv.clone();
    bad_rp_assertion.rp_id = "evil.example".to_owned();
    assert!(verify_fido2_assertion(
        &bad_rp_assertion,
        &fido.pinned_key(1),
        "veil.internal",
        &client_hash,
        false
    )
    .is_err());

    let mut wrong_auth_rp = a_uv.clone();
    let forged_auth = build_fido2_authenticator_data("evil.example", FIDO2_FLAG_UP, 5).unwrap();
    wrong_auth_rp.authenticator_data_hex = encode_hex(&forged_auth);
    assert!(verify_fido2_assertion(
        &wrong_auth_rp,
        &pinned_fido,
        "veil.internal",
        &client_hash,
        false
    )
    .is_err());

    // 5. signCount rollback (sign_count=1 < min_counter=3) -> rejected fail-closed
    let pinned_min3 = fido.pinned_key(3);
    let cnt_err = verify_fido2_assertion(&a_uv, &pinned_min3, "veil.internal", &client_hash, false)
        .unwrap_err();
    assert!(cnt_err.to_string().contains("rollback"));

    // 6. High-S DER signature on FIDO2 assertion -> rejected fail-closed
    let der_bytes = (0..a_uv.signature_der_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&a_uv.signature_der_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    let low_fido_sig = P256Signature::from_der(&der_bytes).unwrap();
    let (fr, fs_scalar) = low_fido_sig.split_scalars();
    let high_fido_sig = P256Signature::from_scalars(fr, -fs_scalar).unwrap();
    let mut high_s_fido = a_uv.clone();
    high_s_fido.signature_der_hex = encode_hex(high_fido_sig.to_der().as_bytes());
    let fido_hi_err = verify_fido2_assertion(
        &high_s_fido,
        &pinned_fido,
        "veil.internal",
        &client_hash,
        false,
    )
    .unwrap_err();
    assert!(fido_hi_err.to_string().contains("high-S"));

    // 7. PIV slot validation (0x9a Auth, 0x9c Sign, 0x9d KeyMgmt allowed; others rejected)
    assert_eq!(PivSlot::from_byte(0x9a), Ok(PivSlot::Authentication));
    assert_eq!(PivSlot::from_byte(0x9c), Ok(PivSlot::DigitalSignature));
    assert_eq!(PivSlot::from_byte(0x9d), Ok(PivSlot::KeyManagement));
    assert!(PivSlot::from_byte(0x9e).is_err());
    assert!(PivSlot::from_byte(0x82).is_err());
    assert!(PivSlot::from_byte(0x00).is_err());

    let piv = SoftwarePivReferenceCard::from_deterministic_seed(
        "piv-sign-k1",
        "piv-card-01",
        PivSlot::DigitalSignature,
        [0x84; 32],
        vec!["breakglass".to_owned()],
    )
    .unwrap();
    let piv_digest = sha256_bytes(b"piv-signed-digest");
    let piv_assertion = piv.sign_assertion(&piv_digest).unwrap();
    let piv_pinned = piv.pinned_key(1);
    let piv_rep = verify_piv_assertion(&piv_assertion, &piv_pinned, &piv_digest).unwrap();
    assert!(piv_rep.verified);
    assert_eq!(piv_rep.slot, PivSlot::DigitalSignature);
    assert_eq!(piv_rep.counter, 1);

    // Invalid slot byte in PIV assertion -> rejected fail-closed
    let mut bad_slot_piv = piv_assertion.clone();
    bad_slot_piv.slot_id = 0x9e;
    assert!(verify_piv_assertion(&bad_slot_piv, &piv_pinned, &piv_digest).is_err());

    // Counter rollback on PIV -> rejected fail-closed
    assert!(verify_piv_assertion(&piv_assertion, &piv.pinned_key(2), &piv_digest).is_err());
}

#[test]
fn cross_device_heterogeneous_rot_trust_chain_mutual_verify_scope_isolation_and_kill_switch() {
    let now = 1_850_000_000u64;
    let ttl = 86_400u64;

    // Root authority for the fleet KeyTrustBundleV2
    let authority_kp = generate_keypair("fleet-root-authority").unwrap();
    let authority_trusted = vec![TrustedKey {
        key_id: authority_kp.key_id.clone(),
        verifying_key: authority_kp.verifying_key,
    }];

    // Device 1: Mac mini Apple Secure Enclave v2 key with ["admin", "proxy_mesh"]
    let se_ed_seed = [0x11; 32];
    let se_ed_sk = EdSigningKey::from_bytes(&se_ed_seed);
    let se_scopes = vec!["admin".to_owned(), "proxy_mesh".to_owned()];

    // Device 2: Linux hp-ubuntu TPM 2.0 Quote/PCR-bound key over isolated mock swtpm socket with ["backup"]
    let tpm_ed_sk = EdSigningKey::from_bytes(&[0x22; 32]);
    let tpm_scopes = vec!["backup".to_owned()];
    let pcrs = sample_pcrs();
    let pcr_sel = PcrSelectionSha256::from_pcr_indices(&[0, 2, 4, 7]).unwrap();
    let expected_pcr_digest = compute_pcr_composite_sha256(&pcrs, &pcr_sel);
    let swtpm_dev = Arc::new(Mutex::new(
        SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0x33; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            pcrs,
        )
        .unwrap(),
    ));
    let ak_sec1 = swtpm_dev.lock().unwrap().ak_public_key_sec1();

    // Device 3: Hardware FIDO2 token with ["breakglass"]
    let fido_ed_sk = EdSigningKey::from_bytes(&[0x44; 32]);
    let fido_scopes = vec!["breakglass".to_owned()];
    let fido_auth = SoftwareFido2Authenticator::from_deterministic_seed(
        "yubikey-fido2-bg1",
        "yubikey-ops-01",
        "veil.fleet.local",
        [0x55; 32],
        fido_scopes.clone(),
    )
    .unwrap();

    // Device 4: Hardware PIV card (0x9c Digital Signature) with ["audit_archive"]
    let piv_ed_sk = EdSigningKey::from_bytes(&[0x66; 32]);
    let piv_scopes = vec!["audit_archive".to_owned()];
    let piv_card = SoftwarePivReferenceCard::from_deterministic_seed(
        "piv-card-k1",
        "piv-smartcard-01",
        PivSlot::DigitalSignature,
        [0x77; 32],
        piv_scopes.clone(),
    )
    .unwrap();

    // Register all four heterogeneous devices in ONE KeyTrustBundleV2
    let bundle_v2: KeyTrustBundleV2 = init_trust_bundle(
        &authority_kp.key_id,
        &authority_kp.signing_key,
        vec![
            ManagedDeviceKey {
                key_id: "mac-mini-se-k1".to_owned(),
                device_id: "mac-mini-01".to_owned(),
                public_key_hex: encode_hex(se_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: se_scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "hp-ubuntu-tpm2-k1".to_owned(),
                device_id: "hp-ubuntu-01".to_owned(),
                public_key_hex: encode_hex(tpm_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: tpm_scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "yubikey-fido2-bg1".to_owned(),
                device_id: "yubikey-ops-01".to_owned(),
                public_key_hex: encode_hex(fido_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: fido_scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "piv-card-k1".to_owned(),
                device_id: "piv-smartcard-01".to_owned(),
                public_key_hex: encode_hex(piv_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: piv_scopes.clone(),
            },
        ],
        now,
    )
    .unwrap();
    assert_eq!(bundle_v2.schema_version, TRUST_BUNDLE_SCHEMA_V2);
    assert_eq!(bundle_v2.bundle_epoch, 1);

    let subject_admin = sha256_bytes(b"mesh-routing-policy-v2");
    let subject_backup = sha256_bytes(b"hp-ubuntu-encrypted-zfs-snapshot");
    let subject_breakglass = sha256_bytes(b"emergency-incident-override-spec");
    let subject_audit = sha256_bytes(b"signed-immutable-audit-checkpoint");

    // Sign envelope 1 on Mac mini (Apple SE)
    let req_se = SignRequest {
        subject_kind: SubjectKind::Policy,
        subject_sha256: subject_admin,
        target_layers: vec![DefenseLayer::L1, DefenseLayer::L5],
        host_binding: None,
        monotonic_epoch: 10,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "mac-mini-se-k1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (_se_ed, _se_p256, se_pinned, env_se, evid_se) = make_se_signer_and_evidence(
        "mac-mini-se-k1",
        se_ed_seed,
        [0x91; 32],
        [0xa5; 20],
        &req_se,
        EvidenceTier::Tier1PhysicalHardware,
    );

    // Sign envelope 2 on hp-ubuntu via SocketTpm2Transport (real TCG TPM2_CC_Quote frame!)
    let (swtpm_addr, swtpm_srv) = spawn_mock_swtpm_tcp_server(Arc::clone(&swtpm_dev), 2);
    let mut tpm_sock =
        SocketTpm2Transport::connect_tcp(swtpm_addr, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).unwrap();
    let req_tpm = SignRequest {
        subject_kind: SubjectKind::Migration,
        subject_sha256: subject_backup,
        target_layers: vec![DefenseLayer::L2, DefenseLayer::L6],
        host_binding: None,
        monotonic_epoch: 10,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "hp-ubuntu-tpm2-k1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (env_tpm, evid_tpm) = sign_envelope_with_tpm2_quote(
        &req_tpm,
        &tpm_ed_sk,
        "hp-ubuntu-01",
        &tpm_scopes,
        &mut tpm_sock,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &ak_sec1,
        pcr_sel,
    )
    .unwrap();

    // Sign envelope 3 on FIDO2 token (UV=true)
    let req_fido = SignRequest {
        subject_kind: SubjectKind::IncidentSpec,
        subject_sha256: subject_breakglass,
        target_layers: vec![DefenseLayer::L7],
        host_binding: None,
        monotonic_epoch: 10,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "yubikey-fido2-bg1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (env_fido, evid_fido) =
        sign_envelope_with_fido2_assertion(&req_fido, &fido_ed_sk, &fido_auth, true).unwrap();

    // Sign envelope 4 on PIV smartcard (0x9c)
    let req_piv = SignRequest {
        subject_kind: SubjectKind::Policy,
        subject_sha256: subject_audit,
        target_layers: vec![DefenseLayer::L4],
        host_binding: None,
        monotonic_epoch: 10,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "piv-card-k1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (env_piv, evid_piv) =
        sign_envelope_with_piv_assertion(&req_piv, &piv_ed_sk, &piv_card).unwrap();

    // Build peer verifiers (Mac mini verifier & hp-ubuntu verifier share identical root pins)
    let fleet_verifier = HeterogeneousTrustVerifier::new(vec![
        HeterogeneousDevicePin::AppleSecureEnclave {
            device_id: "mac-mini-01".to_owned(),
            pinned: se_pinned,
            purpose_scopes: se_scopes,
            provisioned_evidence_tier: EvidenceTier::Tier1PhysicalHardware,
        },
        HeterogeneousDevicePin::Tpm2Quote {
            device_id: "hp-ubuntu-01".to_owned(),
            key_id: "hp-ubuntu-tpm2-k1".to_owned(),
            ak_public_key_sec1: ak_sec1,
            expected_pcr_digest_sha256: expected_pcr_digest,
            expected_pcr_selection: pcr_sel,
            purpose_scopes: tpm_scopes.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier2IsolatedEmulator,
        },
        HeterogeneousDevicePin::Fido2 {
            device_id: "yubikey-ops-01".to_owned(),
            pinned: fido_auth.pinned_key(1),
            expected_rp_id: "veil.fleet.local".to_owned(),
            require_uv: true,
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
        HeterogeneousDevicePin::Piv {
            device_id: "piv-smartcard-01".to_owned(),
            pinned: piv_card.pinned_key(1),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
    ])
    .unwrap();

    let base_opts = VerifyOptions {
        now_unix: now + 30,
        min_monotonic_epoch: 10,
        expected_subject_kind: None,
        required_layer: None,
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![],
    };

    // A. Mutual cross-device verification succeeds for each device within its authorized scope!
    let rep_se_admin = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_se,
            &evid_se,
            &subject_admin,
            &base_opts,
            None,
            "admin",
        )
        .unwrap();
    assert_eq!(
        rep_se_admin.attestation_tier,
        AttestationTier::HwSecureEnclave
    );
    assert_eq!(
        rep_se_admin.evidence_tier,
        EvidenceTier::Tier1PhysicalHardware
    );

    let rep_se_mesh = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_se,
            &evid_se,
            &subject_admin,
            &base_opts,
            None,
            "proxy_mesh",
        )
        .unwrap();
    assert_eq!(rep_se_mesh.verified_purpose_scope, "proxy_mesh");

    let rep_tpm = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_tpm,
            &evid_tpm,
            &subject_backup,
            &base_opts,
            None,
            "backup",
        )
        .unwrap();
    assert_eq!(rep_tpm.attestation_tier, AttestationTier::HwTpm2);
    assert_eq!(rep_tpm.evidence_tier, EvidenceTier::Tier2IsolatedEmulator);

    let rep_fido = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_fido,
            &evid_fido,
            &subject_breakglass,
            &base_opts,
            None,
            "breakglass",
        )
        .unwrap();
    assert_eq!(rep_fido.attestation_tier, AttestationTier::HwFido2);

    let rep_piv = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_piv,
            &evid_piv,
            &subject_audit,
            &base_opts,
            None,
            "audit_archive",
        )
        .unwrap();
    assert_eq!(rep_piv.attestation_tier, AttestationTier::HwFido2);

    // B. Strict purpose_scope isolation across heterogeneous devices:
    // - backup TPM2 key MUST be rejected for admin and breakglass
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_tpm,
            &evid_tpm,
            &subject_backup,
            &base_opts,
            None,
            "admin",
        )
        .is_err());
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_tpm,
            &evid_tpm,
            &subject_backup,
            &base_opts,
            None,
            "breakglass",
        )
        .is_err());
    // - breakglass FIDO2 key MUST be rejected for admin and backup
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_fido,
            &evid_fido,
            &subject_breakglass,
            &base_opts,
            None,
            "admin",
        )
        .is_err());
    // - admin SE key MUST be rejected for backup and breakglass
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_se,
            &evid_se,
            &subject_admin,
            &base_opts,
            None,
            "backup",
        )
        .is_err());

    // C. Cross-protocol evidence confusion & EvidenceTier conflation rejected fail-closed
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_tpm,
            &evid_fido,
            &subject_backup,
            &base_opts,
            None,
            "backup",
        )
        .is_err());
    if let HeterogeneousRoTEvidence::AppleSecureEnclave { ref blob, .. } = evid_se {
        let downgraded_tier_se = HeterogeneousRoTEvidence::AppleSecureEnclave {
            evidence_tier: EvidenceTier::Tier3SoftwareReference,
            blob: blob.clone(),
        };
        assert!(fleet_verifier
            .verify_envelope(
                &bundle_v2,
                &authority_trusted,
                1,
                &env_se,
                &downgraded_tier_se,
                &subject_admin,
                &base_opts,
                None,
                "admin",
            )
            .is_err());
    }

    // D. 1-bit PCR tamper on hp-ubuntu TPM2 -> 100% fail-closed rejection on peer verifiers!
    {
        let mut flipped_pcr2 = pcrs[2];
        flipped_pcr2[9] ^= 0x04;
        swtpm_dev.lock().unwrap().set_pcr(2, flipped_pcr2).unwrap();
    }
    let (env_tpm_tampered, evid_tpm_tampered) = sign_envelope_with_tpm2_quote(
        &req_tpm,
        &tpm_ed_sk,
        "hp-ubuntu-01",
        &tpm_scopes,
        &mut tpm_sock,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &ak_sec1,
        pcr_sel,
    )
    .unwrap();
    swtpm_srv.join().unwrap();

    let tamper_err = fleet_verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_tpm_tampered,
            &evid_tpm_tampered,
            &subject_backup,
            &base_opts,
            None,
            "backup",
        )
        .unwrap_err();
    assert!(matches!(
        tamper_err,
        PresignError::AttestationPolicyViolation(_)
    ));

    // E. Cross-Device Kill-Switch Convergence:
    // Revoke hp-ubuntu-01 (TPM2) and yubikey-ops-01 (FIDO2) -> bundle_epoch advances to 2 -> 3.
    let bundle_epoch2 = revoke_device_key(
        &bundle_v2,
        &authority_kp.key_id,
        &authority_kp.signing_key,
        None,
        Some("hp-ubuntu-01"),
        "compromised_measured_boot_host",
        now + 20,
    )
    .unwrap();
    assert_eq!(bundle_epoch2.bundle_epoch, 2);

    // Peer verifiers immediately reject previously valid TPM2 envelope!
    let rev_tpm_err = fleet_verifier
        .verify_envelope(
            &bundle_epoch2,
            &authority_trusted,
            2,
            &env_tpm,
            &evid_tpm,
            &subject_backup,
            &base_opts,
            None,
            "backup",
        )
        .unwrap_err();
    assert!(rev_tpm_err.to_string().contains("revoked"));

    // Meanwhile Mac mini Apple SE and FIDO2/PIV remain operational at epoch 2.
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_epoch2,
            &authority_trusted,
            2,
            &env_se,
            &evid_se,
            &subject_admin,
            &base_opts,
            None,
            "admin",
        )
        .is_ok());
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_epoch2,
            &authority_trusted,
            2,
            &env_fido,
            &evid_fido,
            &subject_breakglass,
            &base_opts,
            None,
            "breakglass",
        )
        .is_ok());

    // Now revoke FIDO2 breakglass key by key_id -> epoch 3 rejects FIDO2 immediately, while SE & PIV still pass!
    let bundle_epoch3 = revoke_device_key(
        &bundle_epoch2,
        &authority_kp.key_id,
        &authority_kp.signing_key,
        Some("yubikey-fido2-bg1"),
        None,
        "lost_fido2_token",
        now + 25,
    )
    .unwrap();
    assert_eq!(bundle_epoch3.bundle_epoch, 3);
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_epoch3,
            &authority_trusted,
            3,
            &env_fido,
            &evid_fido,
            &subject_breakglass,
            &base_opts,
            None,
            "breakglass",
        )
        .is_err());
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_epoch3,
            &authority_trusted,
            3,
            &env_se,
            &evid_se,
            &subject_admin,
            &base_opts,
            None,
            "admin",
        )
        .is_ok());
    assert!(fleet_verifier
        .verify_envelope(
            &bundle_epoch3,
            &authority_trusted,
            3,
            &env_piv,
            &evid_piv,
            &subject_audit,
            &base_opts,
            None,
            "audit_archive",
        )
        .is_ok());
}

#[test]
fn cli_tpm2_quote_verify_fido2_verify_and_probe_hw_tpm2_cap() {
    let dir = tempfile::tempdir().unwrap();

    // 1. CLI trust tpm2-quote-verify (--json and text + 1-bit PCR tamper rejection)
    let pcrs = sample_pcrs();
    let pcr_sel = PcrSelectionSha256::from_pcr_indices(&[0, 4, 7]).unwrap();
    let expected_pcr = compute_pcr_composite_sha256(&pcrs, &pcr_sel);
    let extra_data = sha256_bytes(b"cli-tpm2-extra-data");
    let mut tpm_ref = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0xab; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let (tier, quote_resp) = tpm2_quote(
        &mut tpm_ref,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &extra_data,
        pcr_sel,
    )
    .unwrap();

    let attest_path = dir.path().join("tpm2-quote.json");
    let tpm_pk_path = dir.path().join("tpm2-ak-pub.json");
    save_tpm2_quote_attestation_file(
        &attest_path,
        &quote_resp.to_attestation_file(
            tier,
            Some("hp-tpm2-k1".to_owned()),
            Some("hp-ubuntu-01".to_owned()),
        ),
    )
    .unwrap();
    save_tpm2_public_key_file(
        &tpm_pk_path,
        &tpm_ref.public_key_file("hp-tpm2-k1", "hp-ubuntu-01", Some(&pcr_sel)),
    )
    .unwrap();

    let out_quote = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            tpm_pk_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &encode_hex(&extra_data),
            "--expected-pcr-digest-hex",
            &encode_hex(&expected_pcr),
            "--expected-pcrs",
            "0,4,7",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_quote.status.success(),
        "tpm2-quote-verify failed: {}",
        String::from_utf8_lossy(&out_quote.stderr)
    );
    let parsed_quote: Tpm2QuoteVerificationReport =
        serde_json::from_slice(&out_quote.stdout).unwrap();
    assert!(parsed_quote.verified);
    assert_eq!(
        parsed_quote.evidence_tier,
        EvidenceTier::Tier3SoftwareReference
    );
    assert_eq!(parsed_quote.pcr_indices, vec![0, 4, 7]);

    // Also accepts 0x-prefixed 3-byte mask hex (PCR 0|4|7 -> byte0 = 0x91 -> 0x910000)
    let out_quote_mask = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            tpm_pk_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &encode_hex(&extra_data),
            "--expected-pcr-digest-hex",
            &encode_hex(&expected_pcr),
            "--expected-pcrs",
            "0x910000",
        ])
        .output()
        .unwrap();
    assert!(out_quote_mask.status.success());

    // Missing --expected-pcrs MUST fail closed
    let out_quote_missing_pcrs = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            tpm_pk_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &encode_hex(&extra_data),
            "--expected-pcr-digest-hex",
            &encode_hex(&expected_pcr),
        ])
        .output()
        .unwrap();
    assert!(!out_quote_missing_pcrs.status.success());

    // Mismatched --expected-pcrs MUST fail closed
    let out_quote_wrong_pcrs = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            tpm_pk_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &encode_hex(&extra_data),
            "--expected-pcr-digest-hex",
            &encode_hex(&expected_pcr),
            "--expected-pcrs",
            "0,7",
        ])
        .output()
        .unwrap();
    assert!(!out_quote_wrong_pcrs.status.success());

    let mut wrong_pcr = expected_pcr;
    wrong_pcr[0] ^= 0x01;
    let out_quote_bad = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            tpm_pk_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &encode_hex(&extra_data),
            "--expected-pcr-digest-hex",
            &encode_hex(&wrong_pcr),
            "--expected-pcrs",
            "0,4,7",
        ])
        .output()
        .unwrap();
    assert!(!out_quote_bad.status.success());

    // 2. CLI trust fido2-verify (--require-uv pass & missing UV fail)
    let fido = SoftwareFido2Authenticator::from_deterministic_seed(
        "fido2-cli-k1",
        "token-cli-01",
        "veil.cli.local",
        [0xcd; 32],
        vec!["breakglass".to_owned()],
    )
    .unwrap();
    let client_hash = sha256_bytes(b"cli-fido2-client-data");
    let assertion_uv = fido.sign_assertion(&client_hash, true).unwrap();
    let assertion_no_uv = fido.sign_assertion(&client_hash, false).unwrap();

    let fido_pk_path = dir.path().join("fido2-pub.json");
    let fido_uv_path = dir.path().join("fido2-uv.json");
    let fido_nouv_path = dir.path().join("fido2-nouv.json");
    save_fido2_public_key_file(&fido_pk_path, &fido.public_key_file(1)).unwrap();
    save_fido2_assertion_file(&fido_uv_path, &assertion_uv).unwrap();
    save_fido2_assertion_file(&fido_nouv_path, &assertion_no_uv).unwrap();

    let out_fido = Command::new(bin())
        .args([
            "trust",
            "fido2-verify",
            "--assertion",
            fido_uv_path.to_str().unwrap(),
            "--public-key",
            fido_pk_path.to_str().unwrap(),
            "--rp-id",
            "veil.cli.local",
            "--expected-client-hash-hex",
            &encode_hex(&client_hash),
            "--require-uv",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_fido.status.success(),
        "fido2-verify failed: {}",
        String::from_utf8_lossy(&out_fido.stderr)
    );
    let parsed_fido: Fido2VerificationReport = serde_json::from_slice(&out_fido.stdout).unwrap();
    assert!(parsed_fido.verified);
    assert!(parsed_fido.user_present);
    assert!(parsed_fido.user_verified);

    let out_fido_missing_uv = Command::new(bin())
        .args([
            "trust",
            "fido2-verify",
            "--assertion",
            fido_nouv_path.to_str().unwrap(),
            "--public-key",
            fido_pk_path.to_str().unwrap(),
            "--rp-id",
            "veil.cli.local",
            "--expected-client-hash-hex",
            &encode_hex(&client_hash),
            "--require-uv",
        ])
        .output()
        .unwrap();
    assert!(!out_fido_missing_uv.status.success());

    // 3. CLI trust probe-hw --tpm2-cap (--json and text)
    let out_probe = Command::new(bin())
        .args(["trust", "probe-hw", "--tpm2-cap", "--json"])
        .output()
        .unwrap();
    assert!(
        out_probe.status.success(),
        "probe-hw --tpm2-cap failed: {}",
        String::from_utf8_lossy(&out_probe.stderr)
    );
    let parsed_probe: LinuxHwRotProbeReport = serde_json::from_slice(&out_probe.stdout).unwrap();
    let cap = parsed_probe
        .tpm2_capability_probe
        .expect("tpm2_capability_probe populated when --tpm2-cap is set");
    assert!(cap.attempted);
    if cap.accessible {
        assert_eq!(cap.evidence_tier, Some(EvidenceTier::Tier1PhysicalHardware));
    } else {
        assert_eq!(cap.evidence_tier, None);
        assert!(cap.failure_reason.is_some());
    }
}

#[test]
fn evidence_tier_json_upgrade_spoofing_fails_closed_on_both_pin_and_cryptographic_signature() {
    let now = 1_860_000_000u64;
    let ttl = 86_400u64;
    let authority_kp = generate_keypair("tier-spoof-authority").unwrap();
    let authority_trusted = vec![TrustedKey {
        key_id: authority_kp.key_id.clone(),
        verifying_key: authority_kp.verifying_key,
    }];

    // 1. Tier 2 (SocketTpm2Transport / swtpm) TPM2 Quote JSON rewritten to tier1_physical_hardware
    let tpm2_ed_sk = EdSigningKey::from_bytes(&[0xa1; 32]);
    let tpm3_ed_sk = EdSigningKey::from_bytes(&[0xa2; 32]);
    let fido_ed_sk = EdSigningKey::from_bytes(&[0xa3; 32]);
    let piv_ed_sk = EdSigningKey::from_bytes(&[0xa4; 32]);

    let scopes = vec!["backup".to_owned()];
    let pcrs = sample_pcrs();
    let pcr_sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let expected_pcr = compute_pcr_composite_sha256(&pcrs, &pcr_sel);

    let swtpm_dev = Arc::new(Mutex::new(
        SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            [0xb1; 32],
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            pcrs,
        )
        .unwrap(),
    ));
    let tpm2_ak = swtpm_dev.lock().unwrap().ak_public_key_sec1();

    let mut tpm3_dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0xb2; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let tpm3_ak = tpm3_dev.ak_public_key_sec1();

    let fido_auth = SoftwareFido2Authenticator::from_deterministic_seed(
        "fido-tier3-k1",
        "fido-tier3-dev1",
        "veil.tier.local",
        [0xb3; 32],
        scopes.clone(),
    )
    .unwrap();
    let piv_card = SoftwarePivReferenceCard::from_deterministic_seed(
        "piv-tier3-k1",
        "piv-tier3-dev1",
        PivSlot::DigitalSignature,
        [0xb4; 32],
        scopes.clone(),
    )
    .unwrap();

    let bundle_v2: KeyTrustBundleV2 = init_trust_bundle(
        &authority_kp.key_id,
        &authority_kp.signing_key,
        vec![
            ManagedDeviceKey {
                key_id: "tpm-tier2-k1".to_owned(),
                device_id: "tpm-tier2-dev1".to_owned(),
                public_key_hex: encode_hex(tpm2_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "tpm-tier3-k1".to_owned(),
                device_id: "tpm-tier3-dev1".to_owned(),
                public_key_hex: encode_hex(tpm3_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "fido-tier3-k1".to_owned(),
                device_id: "fido-tier3-dev1".to_owned(),
                public_key_hex: encode_hex(fido_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "piv-tier3-k1".to_owned(),
                device_id: "piv-tier3-dev1".to_owned(),
                public_key_hex: encode_hex(piv_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + ttl,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: scopes.clone(),
            },
        ],
        now,
    )
    .unwrap();

    let subj = sha256_bytes(b"tier-spoof-protected-payload");
    let mk_req = |key_id: &str| SignRequest {
        subject_kind: SubjectKind::Migration,
        subject_sha256: subj,
        target_layers: vec![DefenseLayer::L2],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: key_id.to_owned(),
        cosign_bundle_sha256: None,
    };

    let (addr, srv) = spawn_mock_swtpm_tcp_server(Arc::clone(&swtpm_dev), 1);
    let mut sock = SocketTpm2Transport::connect_tcp(addr, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).unwrap();
    let (env_tpm2, evid_tpm2) = sign_envelope_with_tpm2_quote(
        &mk_req("tpm-tier2-k1"),
        &tpm2_ed_sk,
        "tpm-tier2-dev1",
        &scopes,
        &mut sock,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &tpm2_ak,
        pcr_sel,
    )
    .unwrap();
    srv.join().unwrap();

    let (env_tpm3, evid_tpm3) = sign_envelope_with_tpm2_quote(
        &mk_req("tpm-tier3-k1"),
        &tpm3_ed_sk,
        "tpm-tier3-dev1",
        &scopes,
        &mut tpm3_dev,
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &tpm3_ak,
        pcr_sel,
    )
    .unwrap();
    let (env_fido3, evid_fido3) =
        sign_envelope_with_fido2_assertion(&mk_req("fido-tier3-k1"), &fido_ed_sk, &fido_auth, true)
            .unwrap();
    let (env_piv3, evid_piv3) =
        sign_envelope_with_piv_assertion(&mk_req("piv-tier3-k1"), &piv_ed_sk, &piv_card).unwrap();

    // Rewrite `"evidence_tier"` in serialized JSON to `"tier1_physical_hardware"` for all 4!
    let spoof_to_tier1 =
        |evid: &HeterogeneousRoTEvidence, from: &str| -> HeterogeneousRoTEvidence {
            let raw = serde_json::to_string(evid).unwrap();
            assert!(raw.contains(from), "expected {from} in {raw}");
            let rewritten = raw.replace(from, "tier1_physical_hardware");
            serde_json::from_str(&rewritten).unwrap()
        };
    let spoofed_tpm2 = spoof_to_tier1(&evid_tpm2, "tier2_isolated_emulator");
    let spoofed_tpm3 = spoof_to_tier1(&evid_tpm3, "tier3_software_reference");
    let spoofed_fido3 = spoof_to_tier1(&evid_fido3, "tier3_software_reference");
    let spoofed_piv3 = spoof_to_tier1(&evid_piv3, "tier3_software_reference");

    let base_opts = VerifyOptions {
        now_unix: now + 5,
        min_monotonic_epoch: 1,
        expected_subject_kind: None,
        required_layer: None,
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![],
    };

    // Gate A: Pin tier verification rejects every upgraded JSON claim when pinned at true tier!
    let honest_verifier = HeterogeneousTrustVerifier::new(vec![
        HeterogeneousDevicePin::Tpm2Quote {
            device_id: "tpm-tier2-dev1".to_owned(),
            key_id: "tpm-tier2-k1".to_owned(),
            ak_public_key_sec1: tpm2_ak,
            expected_pcr_digest_sha256: expected_pcr,
            expected_pcr_selection: pcr_sel,
            purpose_scopes: scopes.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier2IsolatedEmulator,
        },
        HeterogeneousDevicePin::Tpm2Quote {
            device_id: "tpm-tier3-dev1".to_owned(),
            key_id: "tpm-tier3-k1".to_owned(),
            ak_public_key_sec1: tpm3_ak,
            expected_pcr_digest_sha256: expected_pcr,
            expected_pcr_selection: pcr_sel,
            purpose_scopes: scopes.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
        HeterogeneousDevicePin::Fido2 {
            device_id: "fido-tier3-dev1".to_owned(),
            pinned: fido_auth.pinned_key(1),
            expected_rp_id: "veil.tier.local".to_owned(),
            require_uv: true,
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
        HeterogeneousDevicePin::Piv {
            device_id: "piv-tier3-dev1".to_owned(),
            pinned: piv_card.pinned_key(1),
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
    ])
    .unwrap();

    for (env, honest_ev, spoof_ev) in [
        (&env_tpm2, &evid_tpm2, &spoofed_tpm2),
        (&env_tpm3, &evid_tpm3, &spoofed_tpm3),
        (&env_fido3, &evid_fido3, &spoofed_fido3),
        (&env_piv3, &evid_piv3, &spoofed_piv3),
    ] {
        assert!(honest_verifier
            .verify_envelope(
                &bundle_v2,
                &authority_trusted,
                1,
                env,
                honest_ev,
                &subj,
                &base_opts,
                None,
                "backup",
            )
            .is_ok());
        let err = honest_verifier
            .verify_envelope(
                &bundle_v2,
                &authority_trusted,
                1,
                env,
                spoof_ev,
                &subj,
                &base_opts,
                None,
                "backup",
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match pinned provisioned_evidence_tier"),
            "expected pin tier rejection, got: {err}"
        );
    }

    // Gate B: Cryptographic commitment of evidence_tier ALSO rejects every upgraded JSON claim
    // EVEN IF the pins themselves were misconfigured with Tier1PhysicalHardware!
    let mut tier1_fido_pin = fido_auth.pinned_key(1);
    tier1_fido_pin.provisioned_evidence_tier = EvidenceTier::Tier1PhysicalHardware;
    let mut tier1_piv_pin = piv_card.pinned_key(1);
    tier1_piv_pin.provisioned_evidence_tier = EvidenceTier::Tier1PhysicalHardware;

    let tier1_pinned_verifier = HeterogeneousTrustVerifier::new(vec![
        HeterogeneousDevicePin::Tpm2Quote {
            device_id: "tpm-tier2-dev1".to_owned(),
            key_id: "tpm-tier2-k1".to_owned(),
            ak_public_key_sec1: tpm2_ak,
            expected_pcr_digest_sha256: expected_pcr,
            expected_pcr_selection: pcr_sel,
            purpose_scopes: scopes.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier1PhysicalHardware,
        },
        HeterogeneousDevicePin::Tpm2Quote {
            device_id: "tpm-tier3-dev1".to_owned(),
            key_id: "tpm-tier3-k1".to_owned(),
            ak_public_key_sec1: tpm3_ak,
            expected_pcr_digest_sha256: expected_pcr,
            expected_pcr_selection: pcr_sel,
            purpose_scopes: scopes.clone(),
            provisioned_evidence_tier: EvidenceTier::Tier1PhysicalHardware,
        },
        HeterogeneousDevicePin::Fido2 {
            device_id: "fido-tier3-dev1".to_owned(),
            pinned: tier1_fido_pin.clone(),
            expected_rp_id: "veil.tier.local".to_owned(),
            require_uv: true,
            provisioned_evidence_tier: EvidenceTier::Tier1PhysicalHardware,
        },
        HeterogeneousDevicePin::Piv {
            device_id: "piv-tier3-dev1".to_owned(),
            pinned: tier1_piv_pin,
            provisioned_evidence_tier: EvidenceTier::Tier1PhysicalHardware,
        },
    ])
    .unwrap();

    for (env, spoof_ev) in [
        (&env_tpm2, &spoofed_tpm2),
        (&env_tpm3, &spoofed_tpm3),
        (&env_fido3, &spoofed_fido3),
        (&env_piv3, &spoofed_piv3),
    ] {
        assert!(tier1_pinned_verifier
            .verify_envelope(
                &bundle_v2,
                &authority_trusted,
                1,
                env,
                spoof_ev,
                &subj,
                &base_opts,
                None,
                "backup",
            )
            .is_err());
    }

    // Even if an attacker ALSO rewrites `extraData` in TPMS_ATTEST (for Tier 2 TPM2) or
    // `client_data_hash_hex` (for Tier 3 FIDO2) to match the Tier 1 binding digest, the
    // underlying hardware P-256 ECDSA signature verification fails closed!
    if let HeterogeneousRoTEvidence::Tpm2Quote { mut attestation } = spoofed_tpm2 {
        let ed_pub = tpm2_ed_sk.verifying_key().to_bytes();
        let ed_sig = decode_hex_fixed::<64>(&env_tpm2.signature_hex, "sig").unwrap();
        let cmsg = canonical_signing_bytes(&env_tpm2.payload()).unwrap();
        let tier1_extra = veil_presign::tpm2_quote_envelope_extra_data(
            EvidenceTier::Tier1PhysicalHardware,
            "tpm-tier2-k1",
            "tpm-tier2-dev1",
            &ed_pub,
            &sha256_bytes(&cmsg),
            &ed_sig,
            &tpm2_ak,
            &scopes,
        )
        .unwrap();
        let raw_tpms = (0..attestation.tpms_attest_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&attestation.tpms_attest_hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        let mut parsed_tpms = TpmsAttestQuote::from_bytes(&raw_tpms).unwrap();
        parsed_tpms.extra_data = tier1_extra.to_vec();
        attestation.tpms_attest_hex = encode_hex(&parsed_tpms.to_bytes().unwrap());
        let sig_err = tier1_pinned_verifier
            .verify_envelope(
                &bundle_v2,
                &authority_trusted,
                1,
                &env_tpm2,
                &HeterogeneousRoTEvidence::Tpm2Quote { attestation },
                &subj,
                &base_opts,
                None,
                "backup",
            )
            .unwrap_err();
        assert!(sig_err
            .to_string()
            .contains("signature verification failed"));
    }

    if let HeterogeneousRoTEvidence::Fido2Assertion { mut assertion } = spoofed_fido3 {
        let ed_pub = fido_ed_sk.verifying_key().to_bytes();
        let ed_sig = decode_hex_fixed::<64>(&env_fido3.signature_hex, "sig").unwrap();
        let cmsg = canonical_signing_bytes(&env_fido3.payload()).unwrap();
        let tier1_chash = veil_presign::fido2_envelope_client_data_hash(
            EvidenceTier::Tier1PhysicalHardware,
            "fido-tier3-k1",
            "fido-tier3-dev1",
            "veil.tier.local",
            &ed_pub,
            &sha256_bytes(&cmsg),
            &ed_sig,
            &fido_auth.public_key_sec1(),
            &scopes,
        )
        .unwrap();
        assertion.client_data_hash_hex = encode_hex(&tier1_chash);
        let sig_err = verify_fido2_assertion(
            &assertion,
            &tier1_fido_pin,
            "veil.tier.local",
            &tier1_chash,
            true,
        )
        .unwrap_err();
        assert!(sig_err
            .to_string()
            .contains("signature verification failed"));
    }
}

#[test]
fn heterogeneous_verifier_enforces_exact_assertion_purpose_scopes_equality_with_bundle() {
    let now = 1_865_000_000u64;
    let authority_kp = generate_keypair("scope-eq-authority").unwrap();
    let authority_trusted = vec![TrustedKey {
        key_id: authority_kp.key_id.clone(),
        verifying_key: authority_kp.verifying_key,
    }];

    // Bundle and pin grant ["admin", "breakglass"], while authenticator only asserts subset ["breakglass"].
    let full_scopes = vec!["admin".to_owned(), "breakglass".to_owned()];
    let subset_scopes = vec!["breakglass".to_owned()];

    let fido_ed_sk = EdSigningKey::from_bytes(&[0xd1; 32]);
    let fido_subset_auth = SoftwareFido2Authenticator::from_deterministic_seed(
        "fido-sub-k1",
        "fido-sub-dev1",
        "veil.scope.local",
        [0xd2; 32],
        subset_scopes.clone(),
    )
    .unwrap();
    let mut fido_full_pin = fido_subset_auth.pinned_key(1);
    fido_full_pin.purpose_scopes = full_scopes.clone();

    let piv_ed_sk = EdSigningKey::from_bytes(&[0xd3; 32]);
    let piv_subset_card = SoftwarePivReferenceCard::from_deterministic_seed(
        "piv-sub-k1",
        "piv-sub-dev1",
        PivSlot::Authentication,
        [0xd4; 32],
        subset_scopes,
    )
    .unwrap();
    let mut piv_full_pin = piv_subset_card.pinned_key(1);
    piv_full_pin.purpose_scopes = full_scopes.clone();

    let bundle_v2: KeyTrustBundleV2 = init_trust_bundle(
        &authority_kp.key_id,
        &authority_kp.signing_key,
        vec![
            ManagedDeviceKey {
                key_id: "fido-sub-k1".to_owned(),
                device_id: "fido-sub-dev1".to_owned(),
                public_key_hex: encode_hex(fido_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + 3600,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: full_scopes.clone(),
            },
            ManagedDeviceKey {
                key_id: "piv-sub-k1".to_owned(),
                device_id: "piv-sub-dev1".to_owned(),
                public_key_hex: encode_hex(piv_ed_sk.verifying_key().as_bytes()),
                not_before_unix: now,
                not_after_unix: now + 3600,
                grace_until_unix: None,
                rotated_from_key_id: None,
                purpose_scopes: full_scopes,
            },
        ],
        now,
    )
    .unwrap();

    let subj = sha256_bytes(b"scope-equality-subject");
    let req_fido = SignRequest {
        subject_kind: SubjectKind::IncidentSpec,
        subject_sha256: subj,
        target_layers: vec![DefenseLayer::L7],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "fido-sub-k1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (env_fido, evid_fido) =
        sign_envelope_with_fido2_assertion(&req_fido, &fido_ed_sk, &fido_subset_auth, true)
            .unwrap();

    let req_piv = SignRequest {
        subject_kind: SubjectKind::IncidentSpec,
        subject_sha256: subj,
        target_layers: vec![DefenseLayer::L7],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: now,
        expires_at_unix: now + 3600,
        signer_key_id: "piv-sub-k1".to_owned(),
        cosign_bundle_sha256: None,
    };
    let (env_piv, evid_piv) =
        sign_envelope_with_piv_assertion(&req_piv, &piv_ed_sk, &piv_subset_card).unwrap();

    let verifier = HeterogeneousTrustVerifier::new(vec![
        HeterogeneousDevicePin::Fido2 {
            device_id: "fido-sub-dev1".to_owned(),
            pinned: fido_full_pin,
            expected_rp_id: "veil.scope.local".to_owned(),
            require_uv: true,
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
        HeterogeneousDevicePin::Piv {
            device_id: "piv-sub-dev1".to_owned(),
            pinned: piv_full_pin,
            provisioned_evidence_tier: EvidenceTier::Tier3SoftwareReference,
        },
    ])
    .unwrap();

    let opts = VerifyOptions {
        now_unix: now + 5,
        min_monotonic_epoch: 1,
        expected_subject_kind: None,
        required_layer: None,
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![],
    };

    let fido_scope_err = verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_fido,
            &evid_fido,
            &subj,
            &opts,
            None,
            "breakglass",
        )
        .unwrap_err();
    assert!(fido_scope_err
        .to_string()
        .contains("purpose_scopes [\"breakglass\"] do not match"));

    let piv_scope_err = verifier
        .verify_envelope(
            &bundle_v2,
            &authority_trusted,
            1,
            &env_piv,
            &evid_piv,
            &subj,
            &opts,
            None,
            "breakglass",
        )
        .unwrap_err();
    assert!(piv_scope_err
        .to_string()
        .contains("purpose_scopes [\"breakglass\"] do not match"));
}
