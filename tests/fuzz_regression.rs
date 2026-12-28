#![forbid(unsafe_code)]

use veil_presign::{
    canonical_signing_bytes, decode_base64_strict, decode_hex_fixed, encode_hex, generate_keypair,
    handle_stdio_signer_request, sha256_bytes, sign_payload, validate_key_id, verify_envelope,
    DefenseLayer, ExternalSignerRequest, PreSignEnvelope, PreSignPayload, SignRequest, SubjectKind,
    TrustedKey, VerifyOptions, MAX_SIGNER_RESPONSE_BYTES, SCHEMA_VERSION_V1, SIGNER_DOMAIN_V1,
    SIGNER_REQ_SCHEMA_V1,
};

const FUZZ_SEED: u64 = 0x5EED_F022_1919_0001;
const DEFAULT_FUZZ_ITERS: usize = 2500;
const MAX_FUZZ_ITERS: usize = 100_000;

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_FUZZ_ITERS))
        .unwrap_or(DEFAULT_FUZZ_ITERS)
}

struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    let bit = 1u8 << self.next_usize(8);
                    buf[idx] ^= bit;
                }
                1 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] = self.next_u64() as u8;
                }
                2 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    buf.insert(idx, self.next_u64() as u8);
                }
                3 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf.remove(idx);
                }
                4 if buf.len() > 1 => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ => {
                    let interesting: &[u8] = match self.next_usize(6) {
                        0 => b"\0",
                        1 => b"\r\n",
                        2 => b"999999999999999999999999999999",
                        3 => "\u{200B}\u{202E}".as_bytes(),
                        4 => &[0xff, 0xfe, 0x80],
                        _ => b"\"\"{{}}[]",
                    };
                    if buf.len() + interesting.len() <= max_len {
                        let idx = self.next_usize(buf.len() + 1);
                        buf.splice(idx..idx, interesting.iter().copied());
                    }
                }
            }
        }
        buf
    }

    fn gen_ascii_or_utf8(&mut self, seed: &str, max_len: usize) -> String {
        let mutated = self.mutate_bytes(seed.as_bytes(), max_len);
        String::from_utf8_lossy(&mutated).into_owned()
    }
}

fn flip_one_hex_nibble(hex: &str, idx: usize) -> String {
    let mut bytes = hex.as_bytes().to_vec();
    if bytes.is_empty() {
        return String::new();
    }
    let pos = idx % bytes.len();
    bytes[pos] = match bytes[pos] {
        b'0' => b'1',
        b'1'..=b'8' => bytes[pos] + 1,
        b'9' => b'a',
        b'a'..=b'e' => bytes[pos] + 1,
        b'f' => b'0',
        _ => b'0',
    };
    String::from_utf8(bytes).expect("valid ascii hex")
}

#[test]
fn fuzz_envelope_json_and_bitflipped_verification() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED);

    let kp = generate_keypair("fuzz-signer-1").expect("keypair generation");
    let subject_hash = [0x42u8; 32];
    let req = SignRequest {
        subject_kind: SubjectKind::Binary,
        subject_sha256: subject_hash,
        target_layers: vec![DefenseLayer::L1, DefenseLayer::L4],
        host_binding: None,
        monotonic_epoch: 7,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        signer_key_id: kp.key_id.clone(),
        cosign_bundle_sha256: None,
    };
    let valid_env = sign_payload(&req, &kp.signing_key).expect("sign valid payload");
    let valid_json = serde_json::to_vec(&valid_env).expect("serialize envelope");

    let opts = VerifyOptions {
        now_unix: 1_700_000_100,
        min_monotonic_epoch: 1,
        expected_subject_kind: Some(SubjectKind::Binary),
        required_layer: Some(DefenseLayer::L1),
        host_context: None,
        expected_cosign_bundle_sha256: None,
        trusted_keys: vec![TrustedKey {
            key_id: kp.key_id.clone(),
            verifying_key: kp.verifying_key,
        }],
    };

    assert!(
        verify_envelope(&valid_env, &subject_hash, &opts).is_ok(),
        "baseline valid envelope must verify"
    );

    let deep_json = format!("{}{}", "[".repeat(256), "]".repeat(256));
    let curated_json_seeds: Vec<&[u8]> = vec![
        b"",
        b"\0\0\0\0",
        b"{",
        b"{}",
        b"null",
        b"{\"schema_version\":18446744073709551615}",
        b"{\"schema_version\":1,\"unknown_field\":true}",
        deep_json.as_bytes(),
        b"\xff\xfe\x80\x81",
        "{\"signer_key_id\":\"\u{200B}\u{202E}admin\"}".as_bytes(),
        &valid_json[..valid_json.len() / 2],
    ];

    for seed in &curated_json_seeds {
        if let Ok(env) = serde_json::from_slice::<PreSignEnvelope>(seed) {
            assert!(verify_envelope(&env, &subject_hash, &opts).is_err());
        }
    }

    for i in 0..iters {
        let base = if i % 2 == 0 {
            valid_json.as_slice()
        } else {
            curated_json_seeds[rng.next_usize(curated_json_seeds.len())]
        };
        let mutated = rng.mutate_bytes(base, 4096);
        if let Ok(env) = serde_json::from_slice::<PreSignEnvelope>(&mutated) {
            if env != valid_env {
                assert!(
                    verify_envelope(&env, &subject_hash, &opts).is_err(),
                    "mutated envelope unexpectedly verified at iter {i}"
                );
            }
        }

        // Targeted bit/field flips on valid signed envelope must ALWAYS fail verification.
        let mut tampered = valid_env.clone();
        match i % 6 {
            0 => tampered.signature_hex = flip_one_hex_nibble(&tampered.signature_hex, i),
            1 => tampered.subject_sha256 = flip_one_hex_nibble(&tampered.subject_sha256, i),
            2 => tampered.monotonic_epoch = tampered.monotonic_epoch.wrapping_add(1),
            3 => tampered.expires_at_unix = tampered.expires_at_unix.wrapping_add(1),
            4 => tampered.signer_key_id = format!("{}-x", tampered.signer_key_id),
            _ => tampered.target_layers.push(DefenseLayer::L7),
        }
        assert!(
            verify_envelope(&tampered, &subject_hash, &opts).is_err(),
            "bit-flipped signed envelope MUST fail verification at iter {i}"
        );
    }
}

#[test]
fn fuzz_hex_base64_and_key_id_decoders() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0xA5A5_5A5A);

    let bad_hex_seeds = [
        "",
        "0",
        "zz",
        "000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000\0",
        "00000000000000000000000000000000000000000000000000000000000000\u{200B}0",
        "00000000000000000000000000000000000000000000000000000000000000g0",
    ];
    for s in bad_hex_seeds {
        assert!(
            decode_hex_fixed::<32>(s, "fuzz").is_err(),
            "malformed hex accepted: {s:?}"
        );
    }

    let bad_b64_seeds = [
        "A",
        "AB",
        "ABC",
        "====",
        "A===",
        "AB=C",
        "AB==CD==",
        "QUJD\n",
        "QUJD\r\n",
        "QUJD\0",
        "QUJD ",
        "QU\u{200B}J",
        "AB==", // non-canonical trailing bits
        "!!!?",
    ];
    for s in bad_b64_seeds {
        assert!(
            decode_base64_strict(s).is_err(),
            "malformed base64 accepted: {s:?}"
        );
    }

    let overlong_key_id = "k".repeat(129);
    let bad_key_ids: Vec<&str> = vec![
        "",
        &overlong_key_id,
        "key\0id",
        "../etc/passwd",
        "key id",
        "key\nid",
        "key\r\nid",
        "key\u{200B}id",
        "key\u{202E}id",
        "key/sub",
    ];
    for k in &bad_key_ids {
        assert!(
            validate_key_id(k).is_err(),
            "malformed key_id accepted: {k:?}"
        );
    }

    let valid_hex = "a".repeat(64);
    let valid_b64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
    for _ in 0..iters {
        let h = rng.gen_ascii_or_utf8(&valid_hex, 160);
        let res_h = decode_hex_fixed::<32>(&h, "fuzz");
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            assert!(res_h.is_err());
        }

        let b = rng.gen_ascii_or_utf8(valid_b64, 256);
        let _ = decode_base64_strict(&b);

        let k = rng.gen_ascii_or_utf8("valid-key_1.0", 200);
        let res_k = validate_key_id(&k);
        if k.is_empty() || k.len() > 128 || k.bytes().any(|c| c < 0x20 || c == 0x7f) {
            assert!(res_k.is_err());
        }
    }
}

#[test]
fn fuzz_stdio_signer_request_handler() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0x1357_9BDF);
    let kp = generate_keypair("stdio-fuzz-key").expect("keypair");

    let payload = PreSignPayload {
        schema_version: SCHEMA_VERSION_V1,
        subject_kind: SubjectKind::Binary,
        subject_sha256: "42".repeat(32),
        target_layers: vec![DefenseLayer::L1, DefenseLayer::L4],
        host_binding: None,
        monotonic_epoch: 1,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        signer_key_id: kp.key_id.clone(),
        cosign_bundle_sha256: None,
    };
    let canonical_msg = canonical_signing_bytes(&payload).expect("canonical signing bytes");
    let valid_req = ExternalSignerRequest {
        schema: SIGNER_REQ_SCHEMA_V1.to_string(),
        key_id: kp.key_id.clone(),
        domain: SIGNER_DOMAIN_V1.to_string(),
        payload_sha256: encode_hex(&sha256_bytes(&canonical_msg)),
        canonical_message_hex: encode_hex(&canonical_msg),
    };
    let valid_req_bytes = serde_json::to_vec(&valid_req).expect("serialize signer request");

    assert!(
        handle_stdio_signer_request(&valid_req_bytes, &kp.key_id, &kp.signing_key).is_ok(),
        "baseline valid stdio signer request must succeed before mutation"
    );

    let oversized = vec![b' '; MAX_SIGNER_RESPONSE_BYTES + 1];
    let curated_bad: Vec<&[u8]> = vec![
        b"",
        b"\0",
        b"{}",
        b"\xff\xfe\xfd",
        &oversized,
        b"{\"schema\":\"wrong\",\"key_id\":\"stdio-fuzz-key\",\"domain\":\"VEIL_PRESIGN_V1\",\"payload_sha256\":\"\",\"canonical_message_hex\":\"\"}",
        b"{\"schema\":\"veil-signer-req-v1\",\"key_id\":\"other-key\",\"domain\":\"VEIL_PRESIGN_V1\",\"payload_sha256\":\"00\",\"canonical_message_hex\":\"aa\"}",
    ];
    for bad in &curated_bad {
        assert!(
            handle_stdio_signer_request(bad, &kp.key_id, &kp.signing_key).is_err(),
            "malformed stdio signer request accepted"
        );
    }

    for i in 0..iters {
        let base = if i % 2 == 0 {
            valid_req_bytes.as_slice()
        } else {
            curated_bad[rng.next_usize(curated_bad.len().min(4))]
        };
        let mutated = rng.mutate_bytes(base, 4096);
        let _ = handle_stdio_signer_request(&mutated, &kp.key_id, &kp.signing_key);
    }
}
