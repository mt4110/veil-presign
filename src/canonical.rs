use crate::types::{DefenseLayer, HostBinding, PreSignPayload, PresignError, SCHEMA_VERSION_V1};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const DOMAIN_PREFIX: &[u8] = b"VEIL_PRESIGN_V1\n";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub fn encode_hex_into(bytes: &[u8], out: &mut [u8]) -> usize {
    let n = bytes.len();
    let mut i = 0;
    while i < n && (i * 2 + 1) < out.len() {
        let b = bytes[i];
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
        i += 1;
    }
    i * 2
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    let written = encode_hex_into(bytes, &mut out);
    out.truncate(written);
    String::from_utf8(out).expect("HEX_LOWER is valid ASCII")
}

#[inline]
fn decode_hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub fn decode_hex_bytes_fixed<const N: usize>(
    bytes: &[u8],
    field: &'static str,
) -> Result<[u8; N], PresignError> {
    if bytes.len() != N * 2 {
        return Err(PresignError::InvalidHex {
            field,
            reason: "unexpected hex length",
        });
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let hi = decode_hex_nibble_lower(bytes[i * 2]).ok_or(PresignError::InvalidHex {
            field,
            reason: "non-lowercase-hex character",
        })?;
        let lo = decode_hex_nibble_lower(bytes[i * 2 + 1]).ok_or(PresignError::InvalidHex {
            field,
            reason: "non-lowercase-hex character",
        })?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

pub fn decode_hex_fixed<const N: usize>(
    input: &str,
    field: &'static str,
) -> Result<[u8; N], PresignError> {
    decode_hex_bytes_fixed(input.as_bytes(), field)
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_reader<R: Read>(mut reader: R) -> Result<[u8; 32], PresignError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32], PresignError> {
    let file = File::open(path)?;
    sha256_reader(file)
}

pub const MAX_KEY_ID_LEN: usize = 128;

#[inline]
pub const fn is_valid_key_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
}

pub fn validate_key_id_bytes(key_id: &[u8]) -> Result<(), &'static str> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN {
        return Err("signer_key_id must be 1..=128 bytes");
    }
    let mut i = 0;
    while i < key_id.len() {
        if !is_valid_key_id_byte(key_id[i]) {
            return Err("signer_key_id contains disallowed characters");
        }
        i += 1;
    }
    Ok(())
}

pub fn validate_key_id(key_id: &str) -> Result<(), PresignError> {
    validate_key_id_bytes(key_id.as_bytes()).map_err(|msg| PresignError::InvalidField(msg.into()))
}

pub fn validate_layers(layers: &[DefenseLayer]) -> Result<(), PresignError> {
    if layers.is_empty() {
        return Err(PresignError::InvalidField(
            "target_layers must not be empty".to_string(),
        ));
    }
    let mut i = 1;
    while i < layers.len() {
        if layers[i] <= layers[i - 1] {
            return Err(PresignError::InvalidField(
                "target_layers must be strictly sorted and deduplicated".to_string(),
            ));
        }
        i += 1;
    }
    Ok(())
}

pub fn normalize_layers(layers: &[DefenseLayer]) -> Result<Vec<DefenseLayer>, PresignError> {
    if layers.is_empty() {
        return Err(PresignError::InvalidField(
            "target_layers must not be empty".to_string(),
        ));
    }
    let mut normalized = layers.to_vec();
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

fn push_json_escaped_bytes(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for &b in s.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LOWER[(c >> 4) as usize]);
                out.push(HEX_LOWER[(c & 0x0f) as usize]);
            }
            c => out.push(c),
        }
    }
    out.push(b'"');
}

fn push_opt_str_field(out: &mut Vec<u8>, name: &[u8], val: &Option<String>, first: &mut bool) {
    if let Some(v) = val {
        if !*first {
            out.push(b',');
        }
        *first = false;
        out.push(b'"');
        out.extend_from_slice(name);
        out.extend_from_slice(b"\":");
        push_json_escaped_bytes(out, v);
    }
}

fn push_u64_decimal(out: &mut Vec<u8>, mut val: u64) {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    if val == 0 {
        out.push(b'0');
        return;
    }
    for slot in &mut digits {
        if val == 0 {
            break;
        }
        *slot = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    for k in 0..20 {
        if k >= len {
            break;
        }
        out.push(digits[len - 1 - k]);
    }
}

fn push_opt_u64_field(out: &mut Vec<u8>, name: &[u8], val: Option<u64>, first: &mut bool) {
    if let Some(v) = val {
        if !*first {
            out.push(b',');
        }
        *first = false;
        out.push(b'"');
        out.extend_from_slice(name);
        out.extend_from_slice(b"\":");
        push_u64_decimal(out, v);
    }
}

fn push_host_binding(out: &mut Vec<u8>, hb: &HostBinding) {
    out.push(b'{');
    let mut first = true;
    push_opt_str_field(out, b"arch", &hb.arch, &mut first);
    push_opt_u64_field(out, b"linux_dev", hb.linux_dev, &mut first);
    push_opt_u64_field(out, b"linux_ino", hb.linux_ino, &mut first);
    push_opt_str_field(out, b"os", &hb.os, &mut first);
    push_opt_str_field(out, b"workload_id", &hb.workload_id, &mut first);
    out.push(b'}');
}

pub const CANONICAL_HEADER_CAPACITY: usize = 384;

/// Fixed-capacity stack buffer used to format the canonical header without heap reallocation.
/// Directly called by `write_canonical_payload_into` and verified by Kani with zero allocator noise.
pub struct CanonicalHeaderBuf {
    pub data: [u8; CANONICAL_HEADER_CAPACITY],
    pub len: usize,
}

impl CanonicalHeaderBuf {
    pub const fn new() -> Self {
        Self {
            data: [0u8; CANONICAL_HEADER_CAPACITY],
            len: 0,
        }
    }

    #[inline]
    #[must_use]
    pub fn push_byte(&mut self, b: u8) -> Option<()> {
        if self.len >= CANONICAL_HEADER_CAPACITY {
            return None;
        }
        self.data[self.len] = b;
        self.len += 1;
        Some(())
    }

    #[inline]
    #[must_use]
    pub fn push_slice(&mut self, s: &[u8]) -> Option<()> {
        if s.len() > CANONICAL_HEADER_CAPACITY - self.len {
            return None;
        }
        let mut i = 0;
        while i < s.len() {
            self.data[self.len] = s[i];
            self.len += 1;
            i += 1;
        }
        Some(())
    }

    #[must_use]
    pub fn push_u64_decimal(&mut self, mut val: u64) -> Option<()> {
        if val < 10 {
            return self.push_byte(b'0' + val as u8);
        }
        let mut digits = [0u8; 20];
        let mut count = 0usize;
        for slot in &mut digits {
            if val == 0 {
                break;
            }
            *slot = b'0' + (val % 10) as u8;
            val /= 10;
            count += 1;
        }
        for k in 0..20 {
            if k >= count {
                break;
            }
            self.push_byte(digits[count - 1 - k])?;
        }
        Some(())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

impl Default for CanonicalHeaderBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes the domain-separated canonical JSON prefix into a fixed stack buffer from raw bytes.
/// Fails closed (returns `None`) if the formatted header would exceed `CANONICAL_HEADER_CAPACITY`.
/// Called directly by `write_canonical_header_fixed` / `write_canonical_payload_into` and Kani.
pub fn write_canonical_header_fixed_bytes(
    schema_version: u32,
    subject_kind: crate::types::SubjectKind,
    monotonic_epoch: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_key_id: &[u8],
) -> Option<CanonicalHeaderBuf> {
    let mut buf = CanonicalHeaderBuf::new();
    buf.push_slice(DOMAIN_PREFIX)?;
    buf.push_byte(b'{')?;
    buf.push_slice(b"\"expires_at_unix\":")?;
    buf.push_u64_decimal(expires_at_unix)?;
    buf.push_slice(b",\"issued_at_unix\":")?;
    buf.push_u64_decimal(issued_at_unix)?;
    buf.push_slice(b",\"monotonic_epoch\":")?;
    buf.push_u64_decimal(monotonic_epoch)?;
    buf.push_slice(b",\"schema_version\":")?;
    buf.push_u64_decimal(u64::from(schema_version))?;
    buf.push_slice(b",\"signer_key_id\":\"")?;
    buf.push_slice(signer_key_id)?;
    buf.push_slice(b"\",\"subject_kind\":\"")?;
    buf.push_slice(subject_kind.as_str().as_bytes())?;
    buf.push_byte(b'"')?;
    Some(buf)
}

/// Writes the domain-separated canonical JSON prefix into a fixed stack buffer.
/// Fails closed (returns `None`) if the formatted header would exceed `CANONICAL_HEADER_CAPACITY`.
/// Called directly by `write_canonical_payload_into` and verified directly by Kani.
pub fn write_canonical_header_fixed(
    schema_version: u32,
    subject_kind: crate::types::SubjectKind,
    monotonic_epoch: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_key_id: &str,
) -> Option<CanonicalHeaderBuf> {
    write_canonical_header_fixed_bytes(
        schema_version,
        subject_kind,
        monotonic_epoch,
        issued_at_unix,
        expires_at_unix,
        signer_key_id.as_bytes(),
    )
}

/// Pure core serializer writing the canonical domain-separated payload directly into `out`.
pub fn write_canonical_payload_into(
    out: &mut Vec<u8>,
    payload: &PreSignPayload,
) -> Result<(), PresignError> {
    if payload.schema_version != SCHEMA_VERSION_V1 {
        return Err(PresignError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION_V1,
            actual: payload.schema_version,
        });
    }
    let _ = decode_hex_fixed::<32>(&payload.subject_sha256, "subject_sha256")?;
    validate_layers(&payload.target_layers)?;
    validate_key_id(&payload.signer_key_id)?;
    if let Some(bundle_hex) = &payload.cosign_bundle_sha256 {
        let _ = decode_hex_fixed::<32>(bundle_hex, "cosign_bundle_sha256")?;
    }

    let hdr = write_canonical_header_fixed(
        payload.schema_version,
        payload.subject_kind,
        payload.monotonic_epoch,
        payload.issued_at_unix,
        payload.expires_at_unix,
        &payload.signer_key_id,
    )
    .ok_or_else(|| PresignError::InvalidField("canonical header buffer overflow".to_string()))?;
    out.extend_from_slice(hdr.as_slice());
    if let Some(bundle_hex) = &payload.cosign_bundle_sha256 {
        out.extend_from_slice(b",\"cosign_bundle_sha256\":\"");
        out.extend_from_slice(bundle_hex.as_bytes());
        out.push(b'"');
    }
    if let Some(hb) = &payload.host_binding {
        if !hb.is_empty() {
            out.extend_from_slice(b",\"host_binding\":");
            push_host_binding(out, hb);
        }
    }
    out.extend_from_slice(b",\"subject_sha256\":\"");
    // Validated lowercase hex [0-9a-f], requires no JSON escaping.
    out.extend_from_slice(payload.subject_sha256.as_bytes());
    out.extend_from_slice(b"\",\"target_layers\":[");
    for (idx, layer) in payload.target_layers.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend_from_slice(layer.as_str().as_bytes());
        out.push(b'"');
    }
    out.extend_from_slice(b"]}");
    Ok(())
}

/// Produces the exact domain-separated canonical byte representation signed by Ed25519.
/// Keys are emitted in fixed alphabetical order so signature verification is immune to
/// JSON key reordering, whitespace differences, or pretty-printing.
pub fn canonical_signing_bytes(payload: &PreSignPayload) -> Result<Vec<u8>, PresignError> {
    let mut out = Vec::with_capacity(512);
    write_canonical_payload_into(&mut out, payload)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SubjectKind;

    #[test]
    fn canonical_header_worst_case_fits_and_overflow_fails_closed() {
        let max_key_id = "k".repeat(128);
        let hdr = write_canonical_header_fixed(
            u32::MAX,
            SubjectKind::IncidentSpec,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            &max_key_id,
        )
        .expect("worst-case valid canonical header must fit within 384 bytes");
        assert!(hdr.len <= CANONICAL_HEADER_CAPACITY);
        let rendered = std::str::from_utf8(hdr.as_slice()).expect("valid UTF-8");
        assert!(rendered.ends_with(",\"subject_kind\":\"incident_spec\""));

        // Oversized signer_key_id must fail closed (None) instead of silently truncating.
        let oversized_key_id = "k".repeat(CANONICAL_HEADER_CAPACITY);
        assert!(write_canonical_header_fixed(
            SCHEMA_VERSION_V1,
            SubjectKind::Policy,
            1,
            1,
            2,
            &oversized_key_id,
        )
        .is_none());

        // Direct buffer overflow checks on push_byte and push_slice.
        let mut buf = CanonicalHeaderBuf::new();
        assert!(buf.push_slice(&[b'a'; CANONICAL_HEADER_CAPACITY]).is_some());
        assert_eq!(buf.len, CANONICAL_HEADER_CAPACITY);
        assert!(buf.push_byte(b'b').is_none());
        assert!(buf.push_slice(b"cd").is_none());
        assert_eq!(buf.len, CANONICAL_HEADER_CAPACITY);
    }
}
