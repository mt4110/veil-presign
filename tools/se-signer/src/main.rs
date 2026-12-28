//! Apple Silicon Secure Enclave external signer adapter (`veil-presign-se-signer`, Lv 32).
//!
//! Implements `veil-presign` External Signer Protocol v1 using non-extractable NIST P-256 keys
//! stored inside Apple Secure Enclave (`com.apple.setoken`, `extr == false`) via Apple's
//! `Security.framework` / `CoreFoundation.framework` C API.
//!
//! Fail-closed guarantee: on non-macOS hosts or whenever Apple Secure Enclave hardware is
//! unavailable or rejects a foreign device's `toid` blob, this binary exits non-zero and
//! NEVER silently downgrades to `sw_ed25519`.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use veil_presign::{
    decode_hex_fixed, encode_hex, generate_keypair, handle_stdio_signer_request,
    load_secret_key_file, read_bounded, save_public_key_file, save_secret_key_file,
    se_attestation_binding_message, validate_key_id, AttestationTier, ExternalSignerRequest,
    SeAttestationBlobV1, SePublicKeyFile, APPLE_SE_TOKEN_ID, MAX_SIGNER_RESPONSE_BYTES,
    SE_ATTESTATION_SCHEMA_V1, SE_PUBLIC_KEY_SCHEMA_V1,
};

const SE_KEY_HANDLE_SCHEMA_V1: &str = "veil-se-key-handle-v1";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeKeyHandleFile {
    schema: String,
    key_id: String,
    token_id: String,
    extractable: bool,
    /// Pinned Ed25519 public key bound to this Secure Enclave handle at keygen time.
    bound_ed25519_public_key_hex: String,
    se_public_key_x963_hex: String,
    se_key_label_hex: String,
    /// Apple SEP hardware UID-wrapped opaque token object identifier (`toid`).
    /// Cannot be decrypted or used on any other physical Apple Silicon device.
    se_token_oid_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_model: Option<String>,
}

#[derive(Debug, Parser)]
#[command(
    name = "veil-presign-se-signer",
    version = env!("CARGO_PKG_VERSION"),
    about = "Apple Silicon Secure Enclave external signer adapter (External Signer Protocol v1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a non-extractable Apple Secure Enclave P-256 key handle and bound Ed25519 keypair
    Keygen {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        out_se_key: PathBuf,
        #[arg(long)]
        out_se_public: PathBuf,
        #[arg(long)]
        out_ed25519_secret: PathBuf,
        #[arg(long)]
        out_ed25519_public: PathBuf,
    },
    /// Read one veil-signer-req-v1 JSON from stdin and emit a hw_secure_enclave attested response
    SignStdio {
        #[arg(long)]
        se_key: PathBuf,
        #[arg(long)]
        ed25519_secret: PathBuf,
    },
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(B64_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(B64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return Err("invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return Err("invalid lowercase hex character".to_string()),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return Err("invalid lowercase hex character".to_string()),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn write_mode_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(
            ".{}.tmp.{}.{seq}.{nanos:x}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("sekey"),
            std::process::id(),
        );
        let tmp_path = parent.join(tmp_name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("open {} failed: {e}", tmp_path.display()))?;
        let res = f
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| f.write_all(content))
            .and_then(|()| f.sync_all());
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write {} failed: {e}", path.display()));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename {} failed: {e}", path.display()));
        }
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|e| format!("write {} failed: {e}", path.display()))?;
    }
    Ok(())
}

fn validate_se_handle_file(
    se_key: &Path,
    ed_key_id: &str,
    ed_pub: &[u8; 32],
) -> Result<SeKeyHandleFile, String> {
    let meta = fs::symlink_metadata(se_key)
        .map_err(|e| format!("cannot stat SE key handle {}: {e}", se_key.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("SE key handle must be a regular non-symlink file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "SE key handle {} has overly permissive mode {mode:04o} (must be 0600 or stricter)",
                se_key.display()
            ));
        }
    }
    let handle_raw = fs::read(se_key).map_err(|e| e.to_string())?;
    let handle: SeKeyHandleFile = serde_json::from_slice(&handle_raw).map_err(|e| e.to_string())?;
    if handle.schema != SE_KEY_HANDLE_SCHEMA_V1
        || handle.token_id != APPLE_SE_TOKEN_ID
        || handle.extractable
    {
        return Err("invalid or extractable SE key handle (refusing downgrade)".to_string());
    }
    if ed_key_id != handle.key_id {
        return Err(format!(
            "SE key handle key_id `{}` does not match Ed25519 secret key_id `{ed_key_id}`",
            handle.key_id
        ));
    }
    let actual_ed_hex = encode_hex(ed_pub);
    if handle.bound_ed25519_public_key_hex != actual_ed_hex {
        return Err(
            "Ed25519 public key does not match bound_ed25519_public_key_hex in SE key handle"
                .to_string(),
        );
    }
    Ok(handle)
}

#[cfg(target_os = "macos")]
mod macos_se {
    use super::*;
    use std::ffi::c_void;
    use std::process::Command;
    use std::ptr;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFErrorRef = *const c_void;
    type SecKeyRef = *const c_void;
    type SecAccessControlRef = *const c_void;
    type CFIndex = isize;

    const K_CF_NUMBER_INT_TYPE: CFIndex = 9;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE: usize = 1 << 30;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanFalse: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFNumberCreate(
            allocator: CFAllocatorRef,
            the_type: CFIndex,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut u8,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> u8;
        fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
        fn CFErrorCopyDescription(err: CFErrorRef) -> CFStringRef;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFTypeRef;
        static kSecAttrKeyType: CFTypeRef;
        static kSecAttrKeyTypeECSECPrimeRandom: CFTypeRef;
        static kSecAttrKeyClass: CFTypeRef;
        static kSecAttrKeyClassPrivate: CFTypeRef;
        static kSecAttrKeySizeInBits: CFTypeRef;
        static kSecAttrTokenID: CFTypeRef;
        static kSecAttrTokenIDSecureEnclave: CFTypeRef;
        static kSecPrivateKeyAttrs: CFTypeRef;
        static kSecAttrIsPermanent: CFTypeRef;
        static kSecAttrAccessControl: CFTypeRef;
        static kSecAttrApplicationLabel: CFTypeRef;
        static kSecAttrIsExtractable: CFTypeRef;
        static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;

        fn SecAccessControlCreateWithFlags(
            allocator: CFAllocatorRef,
            protection: CFTypeRef,
            flags: usize,
            error: *mut CFErrorRef,
        ) -> SecAccessControlRef;
        fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
        fn SecKeyCreateWithData(
            key_data: CFDataRef,
            attributes: CFDictionaryRef,
            error: *mut CFErrorRef,
        ) -> SecKeyRef;
        fn SecKeyCopyAttributes(key: SecKeyRef) -> CFDictionaryRef;
        fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
        fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
        fn SecKeyCreateSignature(
            key: SecKeyRef,
            algorithm: CFStringRef,
            data_to_sign: CFDataRef,
            error: *mut CFErrorRef,
        ) -> CFDataRef;
    }

    struct CfGuard(CFTypeRef);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn describe_cf_error(err: CFErrorRef) -> String {
        if err.is_null() {
            return "unknown Apple Security.framework error".to_string();
        }
        let desc = unsafe { CFErrorCopyDescription(err) };
        let _desc_guard = CfGuard(desc);
        cfstring_to_string(desc).unwrap_or_else(|| "Security.framework error".to_string())
    }

    fn cfstring_to_string(s: CFStringRef) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let mut buf = [0u8; 512];
        let ok = unsafe {
            CFStringGetCString(
                s,
                buf.as_mut_ptr(),
                buf.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).ok()
    }

    fn cfdata_to_vec(d: CFDataRef) -> Option<Vec<u8>> {
        if d.is_null() {
            return None;
        }
        let len = unsafe { CFDataGetLength(d) };
        if len < 0 {
            return None;
        }
        let ptr = unsafe { CFDataGetBytePtr(d) };
        if ptr.is_null() {
            return if len == 0 { Some(Vec::new()) } else { None };
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        Some(slice.to_vec())
    }

    fn make_cfstring(s: &str) -> Result<CfGuard, String> {
        let cf = unsafe {
            CFStringCreateWithBytes(
                kCFAllocatorDefault,
                s.as_ptr(),
                s.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        if cf.is_null() {
            return Err(format!("CFStringCreateWithBytes failed for {s}"));
        }
        Ok(CfGuard(cf))
    }

    pub fn hardware_model() -> Option<String> {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.model"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    pub struct GeneratedSeKey {
        pub token_id: String,
        pub extractable: bool,
        pub pub_x963: [u8; 65],
        pub key_label: [u8; 20],
        pub token_oid: Vec<u8>,
    }

    fn verify_key_attributes(key: SecKeyRef) -> Result<GeneratedSeKey, String> {
        let attrs = unsafe { SecKeyCopyAttributes(key) };
        if attrs.is_null() {
            return Err("hw_secure_enclave_unavailable: SecKeyCopyAttributes failed".to_string());
        }
        let _attrs_guard = CfGuard(attrs);

        let tkid_ref = unsafe { CFDictionaryGetValue(attrs, kSecAttrTokenID) };
        let token_id = cfstring_to_string(tkid_ref)
            .ok_or_else(|| "hw_secure_enclave_unavailable: missing token_id".to_string())?;
        if token_id != APPLE_SE_TOKEN_ID {
            return Err(format!(
                "hw_secure_enclave_unavailable: unexpected token_id `{token_id}`"
            ));
        }

        let extr_ref = unsafe { CFDictionaryGetValue(attrs, kSecAttrIsExtractable) };
        let extractable = if extr_ref.is_null() {
            true
        } else {
            unsafe { CFBooleanGetValue(extr_ref) != 0 }
        };
        if extractable {
            return Err(
                "hw_secure_enclave_policy_violation: key reported extractable=true".to_string(),
            );
        }

        // Verify hardware strictly rejects private key export.
        let mut export_err: CFErrorRef = ptr::null();
        let exported = unsafe { SecKeyCopyExternalRepresentation(key, &mut export_err) };
        let _err_guard = CfGuard(export_err);
        if !exported.is_null() {
            let _exp_guard = CfGuard(exported);
            return Err(
                "hw_secure_enclave_policy_violation: private key allowed external export"
                    .to_string(),
            );
        }

        let toid_key = make_cfstring("toid")?;
        let toid_ref = unsafe { CFDictionaryGetValue(attrs, toid_key.0) };
        let token_oid = cfdata_to_vec(toid_ref)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "hw_secure_enclave_unavailable: missing SEP token OID".to_string())?;

        let klbl_ref = unsafe { CFDictionaryGetValue(attrs, kSecAttrApplicationLabel) };
        let klbl_vec = cfdata_to_vec(klbl_ref)
            .ok_or_else(|| "hw_secure_enclave_unavailable: missing key label".to_string())?;
        let key_label: [u8; 20] = klbl_vec
            .try_into()
            .map_err(|_| "unexpected SE key_label length (expected 20 bytes)".to_string())?;

        let pub_key = unsafe { SecKeyCopyPublicKey(key) };
        if pub_key.is_null() {
            return Err("SecKeyCopyPublicKey returned null".to_string());
        }
        let _pub_guard = CfGuard(pub_key);
        let mut pub_err: CFErrorRef = ptr::null();
        let pub_data = unsafe { SecKeyCopyExternalRepresentation(pub_key, &mut pub_err) };
        let _pub_err_guard = CfGuard(pub_err);
        if pub_data.is_null() {
            return Err(format!(
                "SecKeyCopyExternalRepresentation(pub) failed: {}",
                describe_cf_error(pub_err)
            ));
        }
        let _pub_data_guard = CfGuard(pub_data);
        let pub_vec =
            cfdata_to_vec(pub_data).ok_or_else(|| "empty public key representation".to_string())?;
        let pub_x963: [u8; 65] = pub_vec
            .try_into()
            .map_err(|_| "unexpected SE P-256 public key length (expected 65 bytes)".to_string())?;
        if pub_x963[0] != 0x04 {
            return Err("SE public key is not uncompressed X9.63".to_string());
        }

        Ok(GeneratedSeKey {
            token_id,
            extractable,
            pub_x963,
            key_label,
            token_oid,
        })
    }

    pub fn generate_se_key() -> Result<GeneratedSeKey, String> {
        let mut err: CFErrorRef = ptr::null();
        let ac = unsafe {
            SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                K_SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE,
                &mut err,
            )
        };
        let _err_guard = CfGuard(err);
        if ac.is_null() {
            return Err(format!(
                "hw_secure_enclave_unavailable: SecAccessControlCreateWithFlags failed: {}",
                describe_cf_error(err)
            ));
        }
        let _ac_guard = CfGuard(ac);

        let bits: i32 = 256;
        let key_size = unsafe {
            CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_INT_TYPE,
                (&bits as *const i32).cast::<c_void>(),
            )
        };
        let _ks_guard = CfGuard(key_size);

        let priv_keys = unsafe { [kSecAttrIsPermanent, kSecAttrAccessControl] };
        let priv_vals = unsafe { [kCFBooleanFalse, ac] };
        let priv_attrs = unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                priv_keys.as_ptr(),
                priv_vals.as_ptr(),
                priv_keys.len() as CFIndex,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        let _pa_guard = CfGuard(priv_attrs);

        let keys = unsafe {
            [
                kSecAttrKeyType,
                kSecAttrKeySizeInBits,
                kSecAttrTokenID,
                kSecPrivateKeyAttrs,
            ]
        };
        let vals = unsafe {
            [
                kSecAttrKeyTypeECSECPrimeRandom,
                key_size,
                kSecAttrTokenIDSecureEnclave,
                priv_attrs,
            ]
        };
        let attrs = unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                vals.as_ptr(),
                keys.len() as CFIndex,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        let _a_guard = CfGuard(attrs);

        let mut key_err: CFErrorRef = ptr::null();
        let priv_key = unsafe { SecKeyCreateRandomKey(attrs, &mut key_err) };
        let _ke_guard = CfGuard(key_err);
        if priv_key.is_null() {
            return Err(format!(
                "hw_secure_enclave_unavailable: SecKeyCreateRandomKey failed (never downgrading to sw_ed25519): {}",
                describe_cf_error(key_err)
            ));
        }
        let _pk_guard = CfGuard(priv_key);

        verify_key_attributes(priv_key)
    }

    pub fn sign_with_se_toid(
        token_oid: &[u8],
        expected_pub_x963: &[u8; 65],
        message: &[u8],
    ) -> Result<(Vec<u8>, [u8; 20]), String> {
        let toid_data = unsafe {
            CFDataCreate(
                kCFAllocatorDefault,
                token_oid.as_ptr(),
                token_oid.len() as CFIndex,
            )
        };
        let _td_guard = CfGuard(toid_data);
        let toid_key = make_cfstring("toid")?;

        let keys = unsafe {
            [
                kSecAttrKeyType,
                kSecAttrKeyClass,
                kSecAttrTokenID,
                toid_key.0,
            ]
        };
        let vals = unsafe {
            [
                kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClassPrivate,
                kSecAttrTokenIDSecureEnclave,
                toid_data,
            ]
        };
        let attrs = unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                vals.as_ptr(),
                keys.len() as CFIndex,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        let _a_guard = CfGuard(attrs);

        let empty = unsafe { CFDataCreate(kCFAllocatorDefault, ptr::null(), 0) };
        let _empty_guard = CfGuard(empty);

        let mut load_err: CFErrorRef = ptr::null();
        let key = unsafe { SecKeyCreateWithData(empty, attrs, &mut load_err) };
        let _le_guard = CfGuard(load_err);
        if key.is_null() {
            return Err(format!(
                "hw_secure_enclave_key_rejected: cannot load SEP token OID on this device (foreign device key or SE unavailable): {}",
                describe_cf_error(load_err)
            ));
        }
        let _k_guard = CfGuard(key);

        let verified = verify_key_attributes(key)?;
        if verified.pub_x963 != *expected_pub_x963 {
            return Err(
                "hw_secure_enclave_key_mismatch: loaded SE public key does not match handle"
                    .to_string(),
            );
        }

        let msg_data = unsafe {
            CFDataCreate(
                kCFAllocatorDefault,
                message.as_ptr(),
                message.len() as CFIndex,
            )
        };
        let _md_guard = CfGuard(msg_data);

        let mut sign_err: CFErrorRef = ptr::null();
        let sig_data = unsafe {
            SecKeyCreateSignature(
                key,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                msg_data,
                &mut sign_err,
            )
        };
        let _se_guard = CfGuard(sign_err);
        if sig_data.is_null() {
            return Err(format!(
                "hw_secure_enclave_sign_failed: {}",
                describe_cf_error(sign_err)
            ));
        }
        let _sd_guard = CfGuard(sig_data);

        let sig_der = cfdata_to_vec(sig_data)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "hw_secure_enclave_sign_failed: empty signature".to_string())?;
        Ok((sig_der, verified.key_label))
    }
}

#[cfg(not(target_os = "macos"))]
mod macos_se {
    pub struct GeneratedSeKey {
        pub token_id: String,
        pub extractable: bool,
        pub pub_x963: [u8; 65],
        pub key_label: [u8; 20],
        pub token_oid: Vec<u8>,
    }

    pub fn hardware_model() -> Option<String> {
        None
    }

    pub fn generate_se_key() -> Result<GeneratedSeKey, String> {
        Err(
            "hw_secure_enclave_unavailable: Apple Secure Enclave requires macOS Apple Silicon (refusing downgrade to sw_ed25519)"
                .to_string(),
        )
    }

    pub fn sign_with_se_toid(
        _token_oid: &[u8],
        _expected_pub_x963: &[u8; 65],
        _message: &[u8],
    ) -> Result<(Vec<u8>, [u8; 20]), String> {
        Err(
            "hw_secure_enclave_unavailable: Apple Secure Enclave requires macOS Apple Silicon (refusing downgrade to sw_ed25519)"
                .to_string(),
        )
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen {
            key_id,
            out_se_key,
            out_se_public,
            out_ed25519_secret,
            out_ed25519_public,
        } => {
            validate_key_id(&key_id).map_err(|e| e.to_string())?;
            let se = macos_se::generate_se_key()?;
            let ed_kp = generate_keypair(&key_id).map_err(|e| e.to_string())?;
            let device_model = macos_se::hardware_model();

            let handle = SeKeyHandleFile {
                schema: SE_KEY_HANDLE_SCHEMA_V1.to_string(),
                key_id: key_id.clone(),
                token_id: se.token_id.clone(),
                extractable: se.extractable,
                bound_ed25519_public_key_hex: encode_hex(ed_kp.verifying_key.as_bytes()),
                se_public_key_x963_hex: encode_hex(&se.pub_x963),
                se_key_label_hex: encode_hex(&se.key_label),
                se_token_oid_hex: encode_hex(&se.token_oid),
                device_model: device_model.clone(),
            };
            let se_pub_file = SePublicKeyFile {
                schema: SE_PUBLIC_KEY_SCHEMA_V1.to_string(),
                key_id: key_id.clone(),
                token_id: se.token_id,
                se_public_key_x963_hex: encode_hex(&se.pub_x963),
                se_key_label_hex: encode_hex(&se.key_label),
                device_model,
            };

            let handle_json = serde_json::to_string_pretty(&handle).map_err(|e| e.to_string())?;
            write_mode_0600(&out_se_key, format!("{handle_json}\n").as_bytes())?;

            let pub_json = serde_json::to_string_pretty(&se_pub_file).map_err(|e| e.to_string())?;
            fs::write(&out_se_public, format!("{pub_json}\n"))
                .map_err(|e| format!("write {} failed: {e}", out_se_public.display()))?;

            save_secret_key_file(&out_ed25519_secret, &ed_kp).map_err(|e| e.to_string())?;
            save_public_key_file(&out_ed25519_public, &ed_kp).map_err(|e| e.to_string())?;

            println!(
                "generated Apple Secure Enclave keypair key_id={} token_id={} extractable={} device={}",
                key_id,
                APPLE_SE_TOKEN_ID,
                se.extractable,
                handle.device_model.as_deref().unwrap_or("unknown")
            );
            Ok(())
        }
        Commands::SignStdio {
            se_key,
            ed25519_secret,
        } => {
            let (ed_key_id, signing_key) =
                load_secret_key_file(&ed25519_secret).map_err(|e| e.to_string())?;
            let ed_pub = signing_key.verifying_key().to_bytes();
            let handle = validate_se_handle_file(&se_key, &ed_key_id, &ed_pub)?;

            let raw_req = read_bounded(io::stdin().lock(), MAX_SIGNER_RESPONSE_BYTES)
                .map_err(|e| e.to_string())?;
            let parsed_req: ExternalSignerRequest =
                serde_json::from_slice(&raw_req).map_err(|e| e.to_string())?;
            let mut resp = handle_stdio_signer_request(&raw_req, &ed_key_id, &signing_key)
                .map_err(|e| e.to_string())?;

            let token_oid = decode_hex_vec(&handle.se_token_oid_hex)?;
            let pub_vec = decode_hex_vec(&handle.se_public_key_x963_hex)?;
            let expected_pub: [u8; 65] = pub_vec
                .try_into()
                .map_err(|_| "SE public key handle must be 65 bytes".to_string())?;
            let expected_label: [u8; 20] =
                decode_hex_fixed::<20>(&handle.se_key_label_hex, "se_key_label_hex")
                    .map_err(|e| e.to_string())?;
            let payload_sha256 =
                decode_hex_fixed::<32>(&parsed_req.payload_sha256, "payload_sha256")
                    .map_err(|e| e.to_string())?;
            let ed_sig_bytes = decode_hex_fixed::<64>(&resp.signature_hex, "signature_hex")
                .map_err(|e| e.to_string())?;

            let binding_msg = se_attestation_binding_message(
                &ed_key_id,
                &ed_pub,
                &expected_pub,
                &expected_label,
                &payload_sha256,
                &ed_sig_bytes,
            );
            let (sig_der, key_label) =
                macos_se::sign_with_se_toid(&token_oid, &expected_pub, &binding_msg)?;
            if key_label != expected_label {
                return Err(
                    "hw_secure_enclave_key_mismatch: SE key_label differs from handle".to_string(),
                );
            }

            let blob = SeAttestationBlobV1 {
                schema: SE_ATTESTATION_SCHEMA_V1.to_string(),
                token_id: APPLE_SE_TOKEN_ID.to_string(),
                key_id: ed_key_id,
                ed25519_public_key_hex: encode_hex(&ed_pub),
                se_public_key_x963_hex: encode_hex(&expected_pub),
                se_key_label_hex: encode_hex(&key_label),
                se_signature_der_hex: encode_hex(&sig_der),
                extractable: false,
                device_model: macos_se::hardware_model().or(handle.device_model),
            };
            let blob_bytes = serde_json::to_vec(&blob).map_err(|e| e.to_string())?;

            resp.attestation_tier = AttestationTier::HwSecureEnclave;
            resp.attestation_blob_b64 = Some(encode_base64_standard(&blob_bytes));

            let serialized = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(serialized.as_bytes())
                .and_then(|()| stdout.write_all(b"\n"))
                .and_then(|()| stdout.flush())
                .map_err(|e| e.to_string())?;
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("veil-presign-se-signer error: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_mode_0600_fixes_0644_and_validate_rejects_mismatched_ed_key_and_0644() {
        let dir = std::env::temp_dir().join(format!("veil-se-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("se.key");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let kp1 = generate_keypair("k1").unwrap();
        let kp2 = generate_keypair("k1").unwrap();
        let handle = SeKeyHandleFile {
            schema: SE_KEY_HANDLE_SCHEMA_V1.to_string(),
            key_id: "k1".to_string(),
            token_id: APPLE_SE_TOKEN_ID.to_string(),
            extractable: false,
            bound_ed25519_public_key_hex: encode_hex(kp1.verifying_key.as_bytes()),
            se_public_key_x963_hex: format!("04{}", "11".repeat(64)),
            se_key_label_hex: "22".repeat(20),
            se_token_oid_hex: "33".repeat(32),
            device_model: Some("Mac16,11".to_string()),
        };
        write_mode_0600(&path, serde_json::to_vec(&handle).unwrap().as_slice()).unwrap();

        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(validate_se_handle_file(&path, "k1", kp1.verifying_key.as_bytes()).is_ok());

        // Mismatched Ed25519 key sharing key_id must be rejected fail-closed!
        assert!(validate_se_handle_file(&path, "k1", kp2.verifying_key.as_bytes()).is_err());

        // 0644 handle must be rejected fail-closed!
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_se_handle_file(&path, "k1", kp1.verifying_key.as_bytes()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
