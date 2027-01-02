#![forbid(unsafe_code)]

use p256::ecdsa::Signature as P256Signature;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use veil_presign::{
    build_tpm2_create_primary_p256_ak_command, build_tpm2_flush_context_command,
    build_tpm2_get_capability_command, build_tpm2_pcr_read_command, build_tpm2_quote_command,
    build_tpm2_quote_command_for_handle, encode_hex, execute_transient_attestation_quote,
    is_nv_safe_tpm2_command, load_tpm2_public_key_file, load_tpm2_quote_attestation_file,
    parse_tpm2_create_primary_response, parse_tpm2_flush_context_response,
    parse_tpm2_quote_response, parse_tpm2_read_public_response, sha256_bytes,
    tpm2_create_primary_p256_ak, tpm2_flush_context, tpm2_quote_for_handle,
    validate_persistent_handle, validate_sign_handle, validate_transient_handle,
    verify_tpm2_quote_attestation, verify_tpm2_quote_attestation_struct, EvidenceTier,
    NvSafeDeviceTpm2Transport, PcrSelectionSha256, PresignError, SocketTpm2Transport,
    SoftwareTpm2ReferenceDevice, Tpm2Header, Tpm2TransientHierarchy, Tpm2TransientQuoteResult,
    Tpm2Transport, DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES, DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
    DEFAULT_TPM2_SOCKET_TIMEOUT_MS, TPM2_CC_CREATE_PRIMARY, TPM2_CC_FLUSH_CONTEXT,
    TPM2_CC_GET_CAPABILITY, TPM2_CC_PCR_READ, TPM2_CC_QUOTE, TPM2_CC_READ_PUBLIC, TPM_ALG_ECC,
    TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CAP_HANDLES, TPM_CAP_TPM_PROPERTIES,
    TPM_ECC_NIST_P256, TPM_HT_PERSISTENT_MAX, TPM_HT_PERSISTENT_MIN, TPM_HT_TRANSIENT_MAX,
    TPM_HT_TRANSIENT_MIN, TPM_PT_FIXED, TPM_RC_SUCCESS, TPM_RH_NULL, TPM_RH_OWNER, TPM_ST_CREATION,
    TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_veil-presign")
}

fn sample_pcrs() -> [[u8; 32]; 24] {
    let mut pcrs = [[0u8; 32]; 24];
    for (idx, slot) in pcrs.iter_mut().enumerate() {
        *slot = sha256_bytes(&[b'L', b'7', b'3', idx as u8]);
    }
    pcrs
}

fn build_raw_tpm2_frame(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let total = (10 + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(body);
    out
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

#[test]
fn lv73_handle_validators_and_nv_safe_allowlist_boundaries() {
    // Transient range: 0x8000_0000..=0x80FF_FFFF
    assert_eq!(
        validate_transient_handle(TPM_HT_TRANSIENT_MIN).unwrap(),
        0x8000_0000
    );
    assert_eq!(
        validate_transient_handle(TPM_HT_TRANSIENT_MAX).unwrap(),
        0x80FF_FFFF
    );
    assert!(validate_transient_handle(TPM_HT_TRANSIENT_MIN - 1).is_err());
    assert!(validate_transient_handle(TPM_HT_PERSISTENT_MIN).is_err());
    assert!(validate_transient_handle(DEFAULT_TPM2_PERSISTENT_AK_HANDLE).is_err());
    assert!(validate_transient_handle(0x0100_0000).is_err());
    assert!(validate_transient_handle(TPM_RH_NULL).is_err());
    assert!(validate_transient_handle(TPM_RH_OWNER).is_err());

    // Persistent range unchanged
    assert!(validate_persistent_handle(TPM_HT_PERSISTENT_MIN).is_ok());
    assert!(validate_persistent_handle(TPM_HT_PERSISTENT_MAX).is_ok());
    assert!(validate_persistent_handle(TPM_HT_TRANSIENT_MIN).is_err());

    // Sign handle accepts both transient and persistent, rejects everything else
    assert!(validate_sign_handle(TPM_HT_TRANSIENT_MIN).is_ok());
    assert!(validate_sign_handle(TPM_HT_TRANSIENT_MAX).is_ok());
    assert!(validate_sign_handle(TPM_HT_PERSISTENT_MIN).is_ok());
    assert!(validate_sign_handle(TPM_HT_PERSISTENT_MAX).is_ok());
    assert!(validate_sign_handle(TPM_HT_TRANSIENT_MIN - 1).is_err());
    assert!(validate_sign_handle(TPM_HT_PERSISTENT_MAX + 1).is_err());
    assert!(validate_sign_handle(TPM_RH_NULL).is_err());
    assert!(validate_sign_handle(0x0140_0001).is_err());

    // NV-safe allowlist permits ONLY the 6 read/transient commands
    for allowed in [
        TPM2_CC_GET_CAPABILITY,
        TPM2_CC_PCR_READ,
        TPM2_CC_READ_PUBLIC,
        TPM2_CC_CREATE_PRIMARY,
        TPM2_CC_QUOTE,
        TPM2_CC_FLUSH_CONTEXT,
    ] {
        assert!(is_nv_safe_tpm2_command(allowed));
    }
    for forbidden in [
        0x0000_0120, // EvictControl
        0x0000_0122, // NV_UndefineSpace
        0x0000_0126, // Clear
        0x0000_0127, // ClearControl
        0x0000_0129, // HierarchyChangeAuth
        0x0000_012A, // NV_DefineSpace
        0x0000_0134, // NV_Increment
        0x0000_0135, // NV_SetBits
        0x0000_0136, // NV_Extend
        0x0000_0137, // NV_Write
        0x0000_0138, // NV_WriteLock
        0x0000_0145, // Shutdown
        0x0000_0182, // PCR_Extend
    ] {
        assert!(!is_nv_safe_tpm2_command(forbidden));
    }
}

#[test]
fn lv73_create_primary_flush_context_wire_layout_and_leading_zero_padding() {
    // 1. Exact CreatePrimary command wire layout (65 bytes)
    let cmd_null = build_tpm2_create_primary_p256_ak_command(TPM_RH_NULL).unwrap();
    assert_eq!(cmd_null.len(), 65);
    let hdr = Tpm2Header::parse_exact_frame(&cmd_null).unwrap();
    assert_eq!(hdr.tag, TPM_ST_SESSIONS);
    assert_eq!(hdr.code, TPM2_CC_CREATE_PRIMARY);
    assert_eq!(&cmd_null[10..14], &TPM_RH_NULL.to_be_bytes());
    // Forbidden hierarchies rejected
    assert!(build_tpm2_create_primary_p256_ak_command(0x4000_000B).is_err()); // Endorsement
    assert!(build_tpm2_create_primary_p256_ak_command(0x4000_000C).is_err()); // Platform
    assert!(build_tpm2_create_primary_p256_ak_command(0x8101_0001).is_err());

    // 2. Exact FlushContext command wire layout (14 bytes, TPM_ST_NO_SESSIONS, flushHandle in parameters)
    let flush_cmd = build_tpm2_flush_context_command(0x8000_0001).unwrap();
    assert_eq!(flush_cmd.len(), 14);
    let fhdr = Tpm2Header::parse_exact_frame(&flush_cmd).unwrap();
    assert_eq!(fhdr.tag, TPM_ST_NO_SESSIONS);
    assert_eq!(fhdr.code, TPM2_CC_FLUSH_CONTEXT);
    assert_eq!(&flush_cmd[10..14], &0x8000_0001u32.to_be_bytes());
    assert!(build_tpm2_flush_context_command(DEFAULT_TPM2_PERSISTENT_AK_HANDLE).is_err());
    assert!(build_tpm2_flush_context_command(TPM_RH_OWNER).is_err());

    // FlushContext response validation (10 bytes exact)
    let ok_flush_resp = build_raw_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[]);
    assert!(parse_tpm2_flush_context_response(&ok_flush_resp).is_ok());
    let trailing_flush_resp = build_raw_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[0x00]);
    assert!(parse_tpm2_flush_context_response(&trailing_flush_resp).is_err());
    let bad_tag_flush_resp = build_raw_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &[]);
    assert!(parse_tpm2_flush_context_response(&bad_tag_flush_resp).is_err());

    // 2b. build_tpm2_quote_command_for_handle accepts both transient and persistent handles
    let sel_07 = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let sample_extra = sha256_bytes(b"quote-handle-check");
    assert!(build_tpm2_quote_command_for_handle(0x8000_0001, &sample_extra, sel_07).is_ok());
    assert!(build_tpm2_quote_command_for_handle(
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        &sample_extra,
        sel_07
    )
    .is_ok());
    assert!(build_tpm2_quote_command_for_handle(TPM_RH_NULL, &sample_extra, sel_07).is_err());
    assert!(build_tpm2_quote_command(0x8000_0001, &sample_extra, sel_07).is_err());

    // 3. Leading-zero-stripped 31-byte ECC x/y coordinates & 31-byte ECDSA r/s scalars
    // Find a deterministic P-256 key whose x or y has a leading 0x00 byte so we can verify real hardware stripping.
    let mut found_leading_zero_key = None;
    for i in 0u32..4096 {
        let seed = sha256_bytes(&i.to_be_bytes());
        let dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
            seed,
            DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
            sample_pcrs(),
        )
        .unwrap();
        let sec1 = dev.ak_public_key_sec1();
        if sec1[1] == 0x00 || sec1[33] == 0x00 {
            found_leading_zero_key = Some((dev, sec1));
            break;
        }
    }
    let (mut dev, sec1) =
        found_leading_zero_key.expect("expected at least one P-256 point with leading 0x00");
    fn strip_be(b: &[u8]) -> &[u8] {
        let first_nz = b.iter().position(|&v| v != 0).unwrap_or(b.len() - 1);
        &b[first_nz..]
    }
    let x_short = strip_be(&sec1[1..33]);
    let y_short = strip_be(&sec1[33..65]);
    assert!(x_short.len() < 32 || y_short.len() < 32);

    // Build a CreatePrimary response with stripped x/y coordinates and verify it parses cleanly to identical SEC1!
    let mut tpmt = Vec::new();
    tpmt.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    tpmt.extend_from_slice(&DEFAULT_TPM2_AK_OBJECT_ATTRIBUTES.to_be_bytes());
    tpmt.extend_from_slice(&0u16.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    tpmt.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    tpmt.extend_from_slice(&(x_short.len() as u16).to_be_bytes());
    tpmt.extend_from_slice(x_short);
    tpmt.extend_from_slice(&(y_short.len() as u16).to_be_bytes());
    tpmt.extend_from_slice(y_short);

    let mut name = Vec::with_capacity(34);
    name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    name.extend_from_slice(&sha256_bytes(&tpmt));

    // Verify ReadPublic also accepts leading-zero-stripped coordinates
    let mut rp_body = Vec::new();
    rp_body.extend_from_slice(&(tpmt.len() as u16).to_be_bytes());
    rp_body.extend_from_slice(&tpmt);
    rp_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    rp_body.extend_from_slice(&name);
    rp_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    rp_body.extend_from_slice(&name);
    let rp_frame = build_raw_tpm2_frame(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &rp_body);
    let rp_parsed = parse_tpm2_read_public_response(&rp_frame).unwrap();
    assert_eq!(rp_parsed.public_key_sec1, sec1);

    // Verify CreatePrimary accepts leading-zero-stripped coordinates
    let mut cp_params = Vec::new();
    cp_params.extend_from_slice(&(tpmt.len() as u16).to_be_bytes());
    cp_params.extend_from_slice(&tpmt);
    cp_params.extend_from_slice(&0u16.to_be_bytes()); // creationData
    cp_params.extend_from_slice(&32u16.to_be_bytes());
    cp_params.extend_from_slice(&sha256_bytes(&[])); // creationHash = SHA-256(creationData)
    cp_params.extend_from_slice(&TPM_ST_CREATION.to_be_bytes());
    cp_params.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cp_params.extend_from_slice(&0u16.to_be_bytes()); // empty ticket digest for NULL
    cp_params.extend_from_slice(&(name.len() as u16).to_be_bytes());
    cp_params.extend_from_slice(&name);

    let mut cp_body = Vec::new();
    cp_body.extend_from_slice(&0x8000_0001u32.to_be_bytes());
    cp_body.extend_from_slice(&(cp_params.len() as u32).to_be_bytes());
    cp_body.extend_from_slice(&cp_params);
    cp_body.extend_from_slice(&0u16.to_be_bytes());
    cp_body.push(0x01);
    cp_body.extend_from_slice(&0u16.to_be_bytes());
    let cp_frame = build_raw_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &cp_body);
    let cp_parsed = parse_tpm2_create_primary_response(&cp_frame).unwrap();
    assert_eq!(cp_parsed.transient_handle, 0x8000_0001);
    assert_eq!(cp_parsed.public_key_sec1, sec1);

    // Verify Quote response parser accepts leading-zero-stripped r/s scalars
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let mut found_stripped_sig = false;
    for nonce_idx in 0u32..4096 {
        let extra = sha256_bytes(&nonce_idx.to_be_bytes());
        let qcmd =
            build_tpm2_quote_command(DEFAULT_TPM2_PERSISTENT_AK_HANDLE, &extra, sel).unwrap();
        let qresp_raw = dev.transmit(&qcmd).unwrap();
        let qparsed = parse_tpm2_quote_response(&qresp_raw).unwrap();
        if qparsed.signature_r[0] == 0x00 || qparsed.signature_s[0] == 0x00 {
            let r_short = strip_be(&qparsed.signature_r);
            let s_short = strip_be(&qparsed.signature_s);
            let mut qparams = Vec::new();
            qparams.extend_from_slice(&(qparsed.tpms_attest_bytes.len() as u16).to_be_bytes());
            qparams.extend_from_slice(&qparsed.tpms_attest_bytes);
            qparams.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
            qparams.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            qparams.extend_from_slice(&(r_short.len() as u16).to_be_bytes());
            qparams.extend_from_slice(r_short);
            qparams.extend_from_slice(&(s_short.len() as u16).to_be_bytes());
            qparams.extend_from_slice(s_short);
            let mut qbody = Vec::new();
            qbody.extend_from_slice(&(qparams.len() as u32).to_be_bytes());
            qbody.extend_from_slice(&qparams);
            qbody.extend_from_slice(&0u16.to_be_bytes());
            qbody.push(0x01);
            qbody.extend_from_slice(&0u16.to_be_bytes());
            let stripped_frame = build_raw_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &qbody);
            let reparsed = parse_tpm2_quote_response(&stripped_frame).unwrap();
            assert_eq!(reparsed.signature_r, qparsed.signature_r);
            assert_eq!(reparsed.signature_s, qparsed.signature_s);
            found_stripped_sig = true;
            break;
        }
    }
    assert!(
        found_stripped_sig,
        "expected at least one ECDSA signature with leading 0x00 in r or s"
    );
}

#[test]
fn lv73_nv_safe_device_transport_rejects_forbidden_commands_and_paths_before_io() {
    // Path validation: strictly /dev/tpmrm[0-9]+
    assert!(NvSafeDeviceTpm2Transport::new("/dev/tpmrm0").is_ok());
    assert!(NvSafeDeviceTpm2Transport::new("/dev/tpmrm12").is_ok());
    for bad_path in [
        "/dev/tpm0",
        "/dev/null",
        "/dev/watchdog",
        "/dev/tpmrm",
        "/dev/tpmrm0a",
        "/tmp/tpmrm0",
    ] {
        assert!(matches!(
            NvSafeDeviceTpm2Transport::new(bad_path).unwrap_err(),
            PresignError::UnsafeTarget(_)
        ));
    }

    let mut dev = NvSafeDeviceTpm2Transport::new("/dev/tpmrm9999").unwrap();
    assert_eq!(dev.evidence_tier(), EvidenceTier::Tier1PhysicalHardware);

    // Forbidden NV / persistent / clear commands rejected BEFORE touching filesystem
    for bad_cc in [
        0x0000_0120u32, // EvictControl
        0x0000_0126,    // Clear
        0x0000_0129,    // HierarchyChangeAuth
        0x0000_012A,    // NV_DefineSpace
        0x0000_0137,    // NV_Write
        0x0000_0182,    // PCR_Extend
    ] {
        let frame = build_raw_tpm2_frame(TPM_ST_NO_SESSIONS, bad_cc, &[0u8; 4]);
        let err = dev.transmit(&frame).unwrap_err();
        assert!(
            matches!(err, PresignError::AttestationPolicyViolation(_)),
            "expected AttestationPolicyViolation for 0x{bad_cc:08x}, got {err:?}"
        );
    }

    // CreatePrimary with forbidden hierarchy (Platform 0x4000_000C) rejected before I/O
    let bad_cp = build_raw_tpm2_frame(
        TPM_ST_SESSIONS,
        TPM2_CC_CREATE_PRIMARY,
        &0x4000_000Cu32.to_be_bytes(),
    );
    assert!(matches!(
        dev.transmit(&bad_cp).unwrap_err(),
        PresignError::InvalidField(_)
    ));

    // FlushContext with persistent handle rejected before I/O
    let bad_flush = build_raw_tpm2_frame(
        TPM_ST_NO_SESSIONS,
        TPM2_CC_FLUSH_CONTEXT,
        &DEFAULT_TPM2_PERSISTENT_AK_HANDLE.to_be_bytes(),
    );
    assert!(matches!(
        dev.transmit(&bad_flush).unwrap_err(),
        PresignError::InvalidField(_)
    ));

    // Valid allowlisted commands pass command validation and fail closed as UnsafeTarget on absent /dev/tpmrm9999
    let getcap =
        build_tpm2_get_capability_command(TPM_CAP_TPM_PROPERTIES, TPM_PT_FIXED, 4).unwrap();
    assert!(matches!(
        dev.transmit(&getcap).unwrap_err(),
        PresignError::UnsafeTarget(_)
    ));
    let getcap_handles =
        build_tpm2_get_capability_command(TPM_CAP_HANDLES, TPM_HT_TRANSIENT_MIN, 16).unwrap();
    assert!(matches!(
        dev.transmit(&getcap_handles).unwrap_err(),
        PresignError::UnsafeTarget(_)
    ));
    let getcap_persistent_handles =
        build_tpm2_get_capability_command(TPM_CAP_HANDLES, TPM_HT_PERSISTENT_MIN, 16).unwrap();
    assert!(matches!(
        dev.transmit(&getcap_persistent_handles).unwrap_err(),
        PresignError::AttestationPolicyViolation(_)
    ));
    let pcr_read =
        build_tpm2_pcr_read_command(PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap())
            .unwrap();
    assert!(matches!(
        dev.transmit(&pcr_read).unwrap_err(),
        PresignError::UnsafeTarget(_)
    ));
    let create_primary = build_tpm2_create_primary_p256_ak_command(TPM_RH_NULL).unwrap();
    assert!(matches!(
        dev.transmit(&create_primary).unwrap_err(),
        PresignError::UnsafeTarget(_)
    ));
    let flush = build_tpm2_flush_context_command(0x8000_0001).unwrap();
    assert!(matches!(
        dev.transmit(&flush).unwrap_err(),
        PresignError::UnsafeTarget(_)
    ));
}

#[test]
fn lv73_transient_quote_lifecycle_raii_flush_on_success_failure_high_s_and_socket() {
    let pcrs = sample_pcrs();
    let mut dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0x73; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        pcrs,
    )
    .unwrap();
    let extra_data = sha256_bytes(b"lv73-transient-quote-nonce");

    // 1. Success path under NULL hierarchy with >8 PCRs (tests chunked <=8 PCR_Read)
    let sel_10 = PcrSelectionSha256::from_pcr_indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).unwrap();
    let res_null = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Null,
        &extra_data,
        sel_10,
    )
    .unwrap();
    assert_eq!(res_null.evidence_tier, EvidenceTier::Tier3SoftwareReference);
    assert_eq!(res_null.hierarchy, Tpm2TransientHierarchy::Null);
    assert_eq!(res_null.pcr_indices, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(res_null.pcr_values_sha256.len(), 10);
    assert!(res_null.transient_handle_flushed);
    assert!(!res_null.nv_written);
    assert_eq!(res_null.residual_handles, 0);
    assert!(res_null.pcr_tamper_rejected);
    assert!(!res_null.signature_normalized_low_s);
    assert!(res_null.verification.verified);
    assert_eq!(dev.active_transient_handle_count(), 0);

    // 2. Success path under OWNER hierarchy
    let sel_07 = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    let res_owner = execute_transient_attestation_quote(
        &mut dev,
        Tpm2TransientHierarchy::Owner,
        &extra_data,
        sel_07,
    )
    .unwrap();
    assert_eq!(res_owner.hierarchy, Tpm2TransientHierarchy::Owner);
    assert!(res_owner.transient_handle_flushed);
    assert!(!res_owner.nv_written);
    assert_eq!(res_owner.residual_handles, 0);
    assert!(res_owner.pcr_tamper_rejected);
    assert_eq!(dev.active_transient_handle_count(), 0);

    // 3. Quoting a flushed transient handle is rejected by SoftwareTpm2ReferenceDevice
    let (_, created) = tpm2_create_primary_p256_ak(&mut dev, Tpm2TransientHierarchy::Null).unwrap();
    assert_eq!(dev.active_transient_handle_count(), 1);
    assert!(tpm2_quote_for_handle(&mut dev, created.transient_handle, &extra_data, sel_07).is_ok());
    tpm2_flush_context(&mut dev, created.transient_handle).unwrap();
    assert_eq!(dev.active_transient_handle_count(), 0);
    assert!(
        tpm2_quote_for_handle(&mut dev, created.transient_handle, &extra_data, sel_07).is_err()
    );

    // 4. Unconditional FlushContext on Quote failure
    struct FailingQuoteTransport<'a> {
        inner: &'a mut SoftwareTpm2ReferenceDevice,
        flushed: bool,
    }
    impl Tpm2Transport for FailingQuoteTransport<'_> {
        fn evidence_tier(&self) -> EvidenceTier {
            self.inner.evidence_tier()
        }
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
            let hdr = Tpm2Header::parse_exact_frame(command)?;
            if hdr.code == TPM2_CC_QUOTE {
                return Err(PresignError::AttestationPolicyViolation(
                    "injected quote failure".to_owned(),
                ));
            }
            if hdr.code == TPM2_CC_FLUSH_CONTEXT {
                self.flushed = true;
            }
            self.inner.transmit(command)
        }
    }
    let mut failing = FailingQuoteTransport {
        inner: &mut dev,
        flushed: false,
    };
    let err = execute_transient_attestation_quote(
        &mut failing,
        Tpm2TransientHierarchy::Null,
        &extra_data,
        sel_07,
    )
    .unwrap_err();
    assert!(err.to_string().contains("injected quote failure"));
    assert!(
        failing.flushed,
        "FlushContext must execute even when Quote fails"
    );
    assert_eq!(dev.active_transient_handle_count(), 0);

    // 5. Hardware high-S signature normalization in execute_transient_attestation_quote
    // while verify_tpm2_quote_attestation still strictly rejects raw high-S!
    struct HighSQuoteTransport<'a> {
        inner: &'a mut SoftwareTpm2ReferenceDevice,
        raw_high_s_sig: Option<(Vec<u8>, [u8; 32], [u8; 32])>,
    }
    impl Tpm2Transport for HighSQuoteTransport<'_> {
        fn evidence_tier(&self) -> EvidenceTier {
            self.inner.evidence_tier()
        }
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, PresignError> {
            let resp = self.inner.transmit(command)?;
            let hdr = Tpm2Header::parse_exact_frame(command)?;
            if hdr.code != TPM2_CC_QUOTE {
                return Ok(resp);
            }
            let parsed = parse_tpm2_quote_response(&resp)?;
            let low_sig =
                P256Signature::from_scalars(parsed.signature_r, parsed.signature_s).unwrap();
            let (r_sc, s_sc) = low_sig.split_scalars();
            let high_sig = P256Signature::from_scalars(r_sc, -s_sc).unwrap();
            let high_bytes = high_sig.to_bytes();
            let mut hr = [0u8; 32];
            let mut hs = [0u8; 32];
            hr.copy_from_slice(&high_bytes[0..32]);
            hs.copy_from_slice(&high_bytes[32..64]);
            self.raw_high_s_sig = Some((parsed.tpms_attest_bytes.clone(), hr, hs));

            let mut params = Vec::new();
            params.extend_from_slice(&(parsed.tpms_attest_bytes.len() as u16).to_be_bytes());
            params.extend_from_slice(&parsed.tpms_attest_bytes);
            params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
            params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            params.extend_from_slice(&32u16.to_be_bytes());
            params.extend_from_slice(&hr);
            params.extend_from_slice(&32u16.to_be_bytes());
            params.extend_from_slice(&hs);

            let mut body = Vec::new();
            body.extend_from_slice(&(params.len() as u32).to_be_bytes());
            body.extend_from_slice(&params);
            body.extend_from_slice(&0u16.to_be_bytes());
            body.push(0x01);
            body.extend_from_slice(&0u16.to_be_bytes());
            Ok(build_raw_tpm2_frame(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body))
        }
    }
    let mut high_s_dev = HighSQuoteTransport {
        inner: &mut dev,
        raw_high_s_sig: None,
    };
    let res_high_s = execute_transient_attestation_quote(
        &mut high_s_dev,
        Tpm2TransientHierarchy::Null,
        &extra_data,
        sel_07,
    )
    .unwrap();
    assert!(res_high_s.signature_normalized_low_s);
    assert!(res_high_s.transient_handle_flushed);
    assert!(res_high_s.pcr_tamper_rejected);
    assert!(res_high_s.verification.verified);
    let (raw_attest, raw_r, raw_s) = high_s_dev.raw_high_s_sig.unwrap();
    let ak_sec1: [u8; 65] = veil_presign::decode_hex_fixed::<65>(
        &res_high_s.ak_public_key_sec1_hex,
        "ak_public_key_sec1_hex",
    )
    .unwrap();
    let exp_pcr: [u8; 32] = veil_presign::decode_hex_fixed::<32>(
        &res_high_s.expected_pcr_digest_sha256,
        "expected_pcr_digest_sha256",
    )
    .unwrap();
    // Policy check: raw high-S is still strictly rejected by verify_tpm2_quote_attestation
    let raw_err = verify_tpm2_quote_attestation(
        &raw_attest,
        &raw_r,
        &raw_s,
        &ak_sec1,
        &extra_data,
        &exp_pcr,
        sel_07,
        EvidenceTier::Tier3SoftwareReference,
    )
    .unwrap_err();
    assert!(raw_err.to_string().contains("high-S"));
    assert_eq!(dev.active_transient_handle_count(), 0);

    // 6. End-to-end loopback TCP SocketTpm2Transport (Tier2IsolatedEmulator)
    // Commands: 2 GetCapability + 1 PCR_Read + 1 CreatePrimary + 1 Quote + 1 FlushContext + 1 GetCapability(TPM_CAP_HANDLES) = 7 commands
    let shared_dev = Arc::new(Mutex::new(dev));
    let (addr, server_thread) = spawn_mock_swtpm_tcp_server(Arc::clone(&shared_dev), 7);
    let mut sock = SocketTpm2Transport::connect_tcp(addr, DEFAULT_TPM2_SOCKET_TIMEOUT_MS).unwrap();
    let res_sock = execute_transient_attestation_quote(
        &mut sock,
        Tpm2TransientHierarchy::Null,
        &extra_data,
        sel_07,
    )
    .unwrap();
    server_thread.join().unwrap();
    assert_eq!(res_sock.evidence_tier, EvidenceTier::Tier2IsolatedEmulator);
    assert!(res_sock.transient_handle_flushed);
    assert!(!res_sock.nv_written);
    assert_eq!(res_sock.residual_handles, 0);
    assert!(res_sock.pcr_tamper_rejected);
    assert_eq!(
        shared_dev.lock().unwrap().active_transient_handle_count(),
        0
    );
}

#[test]
fn lv73_cli_tpm2_transient_quote_software_ref_socket_and_offline_verify() {
    let dir = tempfile::tempdir().unwrap();
    let attest_path = dir.path().join("transient-quote.json");
    let pubkey_path = dir.path().join("transient-ak.pub.json");
    let extra_hex = encode_hex(&sha256_bytes(b"lv73-cli-challenge"));

    // 1. CLI --software-ref with --attestation-out, --pubkey-out, --json
    let out = Command::new(bin())
        .args([
            "trust",
            "tpm2-transient-quote",
            "--software-ref",
            "--hierarchy",
            "null",
            "--pcrs",
            "0,7",
            "--extra-data-hex",
            &extra_hex,
            "--attestation-out",
            attest_path.to_str().unwrap(),
            "--pubkey-out",
            pubkey_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run veil-presign trust tpm2-transient-quote");
    assert!(
        out.status.success(),
        "cli failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Tpm2TransientQuoteResult =
        serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(parsed.evidence_tier, EvidenceTier::Tier3SoftwareReference);
    assert_eq!(parsed.hierarchy, Tpm2TransientHierarchy::Null);
    assert_eq!(parsed.pcr_indices, vec![0, 7]);
    assert_eq!(parsed.extra_data_hex, extra_hex);
    assert!(parsed.transient_handle_flushed);
    assert!(!parsed.nv_written);
    assert_eq!(parsed.residual_handles, 0);
    assert!(parsed.pcr_tamper_rejected);

    // Saved files load cleanly and verify both via library and via `trust tpm2-quote-verify` CLI!
    let loaded_attest = load_tpm2_quote_attestation_file(&attest_path).unwrap();
    let loaded_pub = load_tpm2_public_key_file(&pubkey_path).unwrap();
    let exp_extra = veil_presign::decode_hex_fixed::<32>(&extra_hex, "extra").unwrap();
    let exp_pcr =
        veil_presign::decode_hex_fixed::<32>(&parsed.expected_pcr_digest_sha256, "pcr").unwrap();
    let sel = PcrSelectionSha256::from_pcr_indices(&[0, 7]).unwrap();
    assert!(verify_tpm2_quote_attestation_struct(
        &loaded_attest,
        &loaded_pub,
        &exp_extra,
        &exp_pcr,
        sel
    )
    .is_ok());

    let verify_out = Command::new(bin())
        .args([
            "trust",
            "tpm2-quote-verify",
            "--attestation",
            attest_path.to_str().unwrap(),
            "--public-key",
            pubkey_path.to_str().unwrap(),
            "--expected-extra-data-hex",
            &extra_hex,
            "--expected-pcr-digest-hex",
            &parsed.expected_pcr_digest_sha256,
            "--expected-pcrs",
            "0,7",
            "--json",
        ])
        .output()
        .expect("run veil-presign trust tpm2-quote-verify");
    assert!(
        verify_out.status.success(),
        "tpm2-quote-verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 2. CLI --socket-tcp against loopback mock TPM2 server
    let dev = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        [0x88; 32],
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        sample_pcrs(),
    )
    .unwrap();
    let shared_dev = Arc::new(Mutex::new(dev));
    let (addr, server_thread) = spawn_mock_swtpm_tcp_server(Arc::clone(&shared_dev), 7);
    let sock_out = Command::new(bin())
        .args([
            "trust",
            "tpm2-transient-quote",
            "--socket-tcp",
            &addr.to_string(),
            "--hierarchy",
            "owner",
            "--pcrs",
            "0,4,7",
            "--json",
        ])
        .output()
        .expect("run CLI with --socket-tcp");
    server_thread.join().unwrap();
    assert!(
        sock_out.status.success(),
        "socket-tcp CLI failed: {}",
        String::from_utf8_lossy(&sock_out.stderr)
    );
    let sock_parsed: Tpm2TransientQuoteResult = serde_json::from_slice(&sock_out.stdout).unwrap();
    assert_eq!(
        sock_parsed.evidence_tier,
        EvidenceTier::Tier2IsolatedEmulator
    );
    assert_eq!(sock_parsed.hierarchy, Tpm2TransientHierarchy::Owner);
    assert_eq!(sock_parsed.pcr_indices, vec![0, 4, 7]);
    assert!(sock_parsed.transient_handle_flushed);
    assert_eq!(
        shared_dev.lock().unwrap().active_transient_handle_count(),
        0
    );

    // 3. Mutually exclusive transport flags fail closed
    let missing_transport = Command::new(bin())
        .args(["trust", "tpm2-transient-quote"])
        .output()
        .unwrap();
    assert!(!missing_transport.status.success());

    let double_transport = Command::new(bin())
        .args([
            "trust",
            "tpm2-transient-quote",
            "--software-ref",
            "--device",
            "/dev/tpmrm0",
        ])
        .output()
        .unwrap();
    assert!(!double_transport.status.success());

    // 4. Forbidden non-tpmrm device path fails closed
    let bad_device = Command::new(bin())
        .args(["trust", "tpm2-transient-quote", "--device", "/dev/tpm0"])
        .output()
        .unwrap();
    assert!(!bad_device.status.success());
}
