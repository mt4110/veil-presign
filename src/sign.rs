use crate::canonical::{
    canonical_signing_bytes, decode_hex_fixed, encode_hex, normalize_layers, validate_key_id,
};
use crate::types::{
    DefenseLayer, HostBinding, PreSignEnvelope, PreSignPayload, PresignError, SubjectKind,
    TrustedKey, SCHEMA_VERSION_V1,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretKeyFile {
    pub schema_version: u32,
    pub key_id: String,
    pub secret_key_hex: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyFile {
    pub schema_version: u32,
    pub key_id: String,
    pub public_key_hex: String,
}

pub struct KeypairMaterial {
    pub key_id: String,
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

pub struct SignRequest {
    pub subject_kind: SubjectKind,
    pub subject_sha256: [u8; 32],
    pub target_layers: Vec<DefenseLayer>,
    pub host_binding: Option<HostBinding>,
    pub monotonic_epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_key_id: String,
    pub cosign_bundle_sha256: Option<[u8; 32]>,
}

pub fn generate_keypair(key_id: &str) -> Result<KeypairMaterial, PresignError> {
    validate_key_id(key_id)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|e| PresignError::InvalidKey(format!("CSPRNG failure: {e}")))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    Ok(KeypairMaterial {
        key_id: key_id.to_string(),
        signing_key,
        verifying_key,
    })
}

pub fn save_secret_key_file(path: &Path, material: &KeypairMaterial) -> Result<(), PresignError> {
    let secret_bytes = Zeroizing::new(material.signing_key.to_bytes());
    let file_obj = SecretKeyFile {
        schema_version: SCHEMA_VERSION_V1,
        key_id: material.key_id.clone(),
        secret_key_hex: encode_hex(&*secret_bytes),
        public_key_hex: encode_hex(material.verifying_key.as_bytes()),
    };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&file_obj)?);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|e| PresignError::InvalidKey(format!("CSPRNG failure: {e}")))?;
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("secret"),
            std::process::id(),
            encode_hex(&nonce)
        );
        let tmp_path = parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let mut f = opts.open(&tmp_path)?;
        let write_res = (|| -> std::io::Result<()> {
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f.write_all(serialized.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(PresignError::Io(e));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(PresignError::Io(e));
        }
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(serialized.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    Ok(())
}

pub fn save_public_key_file(path: &Path, material: &KeypairMaterial) -> Result<(), PresignError> {
    let file_obj = PublicKeyFile {
        schema_version: SCHEMA_VERSION_V1,
        key_id: material.key_id.clone(),
        public_key_hex: encode_hex(material.verifying_key.as_bytes()),
    };
    let serialized = serde_json::to_string_pretty(&file_obj)?;
    fs::write(path, format!("{serialized}\n"))?;
    Ok(())
}

pub fn load_secret_key_file(path: &Path) -> Result<(String, SigningKey), PresignError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        PresignError::UnsafeTarget(format!("cannot inspect secret key {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PresignError::UnsafeTarget(format!(
            "secret key must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(PresignError::UnsafeTarget(format!(
                "secret key {} has overly permissive mode {mode:04o} (must be 0600 or stricter)",
                path.display()
            )));
        }
    }
    let raw = Zeroizing::new(fs::read_to_string(path)?);
    let parsed: SecretKeyFile = serde_json::from_str(&raw)?;
    if parsed.schema_version != SCHEMA_VERSION_V1 {
        return Err(PresignError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION_V1,
            actual: parsed.schema_version,
        });
    }
    validate_key_id(&parsed.key_id)?;
    let secret_bytes = Zeroizing::new(decode_hex_fixed::<32>(
        &parsed.secret_key_hex,
        "secret_key_hex",
    )?);
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let expected_pub = decode_hex_fixed::<32>(&parsed.public_key_hex, "public_key_hex")?;
    if signing_key.verifying_key().as_bytes() != &expected_pub {
        return Err(PresignError::InvalidKey(
            "secret_key_hex does not match public_key_hex".to_string(),
        ));
    }
    Ok((parsed.key_id, signing_key))
}

pub fn load_public_key_file(path: &Path) -> Result<TrustedKey, PresignError> {
    let raw = fs::read_to_string(path)?;
    let parsed: PublicKeyFile = serde_json::from_str(&raw)?;
    if parsed.schema_version != SCHEMA_VERSION_V1 {
        return Err(PresignError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION_V1,
            actual: parsed.schema_version,
        });
    }
    validate_key_id(&parsed.key_id)?;
    let pub_bytes = decode_hex_fixed::<32>(&parsed.public_key_hex, "public_key_hex")?;
    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| PresignError::InvalidKey(format!("invalid Ed25519 verifying key: {e}")))?;
    Ok(TrustedKey {
        key_id: parsed.key_id,
        verifying_key,
    })
}

pub(crate) fn build_presign_payload(request: &SignRequest) -> Result<PreSignPayload, PresignError> {
    if request.monotonic_epoch == 0 {
        return Err(PresignError::InvalidField(
            "monotonic_epoch must be >= 1".to_string(),
        ));
    }
    if request.expires_at_unix <= request.issued_at_unix {
        return Err(PresignError::InvalidTemporalWindow {
            issued_at_unix: request.issued_at_unix,
            expires_at_unix: request.expires_at_unix,
        });
    }
    validate_key_id(&request.signer_key_id)?;
    let normalized_layers = normalize_layers(&request.target_layers)?;
    let host_binding = request
        .host_binding
        .as_ref()
        .filter(|hb| !hb.is_empty())
        .cloned();
    Ok(PreSignPayload {
        schema_version: SCHEMA_VERSION_V1,
        subject_kind: request.subject_kind,
        subject_sha256: encode_hex(&request.subject_sha256),
        target_layers: normalized_layers,
        host_binding,
        monotonic_epoch: request.monotonic_epoch,
        issued_at_unix: request.issued_at_unix,
        expires_at_unix: request.expires_at_unix,
        signer_key_id: request.signer_key_id.clone(),
        cosign_bundle_sha256: request.cosign_bundle_sha256.map(|d| encode_hex(&d)),
    })
}

pub fn sign_payload(
    request: &SignRequest,
    signing_key: &SigningKey,
) -> Result<PreSignEnvelope, PresignError> {
    let payload = build_presign_payload(request)?;
    let canonical_msg = canonical_signing_bytes(&payload)?;
    let signature = signing_key.sign(&canonical_msg);

    Ok(PreSignEnvelope {
        schema_version: payload.schema_version,
        subject_kind: payload.subject_kind,
        subject_sha256: payload.subject_sha256,
        target_layers: payload.target_layers,
        host_binding: payload.host_binding,
        monotonic_epoch: payload.monotonic_epoch,
        issued_at_unix: payload.issued_at_unix,
        expires_at_unix: payload.expires_at_unix,
        signer_key_id: payload.signer_key_id,
        cosign_bundle_sha256: payload.cosign_bundle_sha256,
        signature_hex: encode_hex(&signature.to_bytes()),
    })
}

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn save_secret_key_replaces_preexisting_0644_with_0600_and_load_rejects_0644() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("key.sec.json");
        fs::write(&path, b"preexisting").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let kp = generate_keypair("perm-test-1").unwrap();
        save_secret_key_file(&path, &kp).unwrap();

        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "overwrite must produce strict 0600 mode");
        assert!(load_secret_key_file(&path).is_ok());

        // Weakening permissions to 0644 must fail closed on load
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_secret_key_file(&path),
            Err(PresignError::UnsafeTarget(_))
        ));

        // Symlinked secret key must fail closed on load
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("key.link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(matches!(
            load_secret_key_file(&link),
            Err(PresignError::UnsafeTarget(_))
        ));
    }
}
