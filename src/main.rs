#![forbid(unsafe_code)]
#![deny(clippy::all)]

use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use veil_presign::rotation::{
    evaluate_fleet_bundle_convergence, init_trust_bundle, load_trust_bundle_file,
    normalize_purpose_scopes, revoke_device_key, rotate_device_key, save_trust_bundle_file,
    verify_envelope_with_trust_bundle_scoped, verify_trust_bundle, write_atomic_regular_file,
    FleetNodeBundleInput, ManagedDeviceKey, OfflineSyncPolicy,
};
use veil_presign::{
    decode_hex_fixed, encode_hex, evaluate_tpm2_pcr_check, exec_verified_command,
    execute_transient_attestation_quote, generate_keypair, handle_stdio_signer_request,
    hash_file_pinned, load_fido2_assertion_file, load_fido2_public_key_file,
    load_linux_hw_public_key_file, load_public_key_file, load_se_public_key_file,
    load_secret_key_file, load_tpm2_pcr_baseline_file, load_tpm2_pcr_planned_update_file,
    load_tpm2_public_key_file, load_tpm2_quote_attestation_file, probe_linux_hw_rot,
    probe_linux_hw_rot_with_tpm2_cap, read_bounded, save_public_key_file, save_secret_key_file,
    save_tpm2_pcr_baseline_file, save_tpm2_pcr_planned_update_file, save_tpm2_public_key_file,
    save_tpm2_quote_attestation_file, sha256_bytes, sha256_file, sign_payload,
    sign_payload_external_with_verifier, sign_tpm2_pcr_planned_update, validate_key_id,
    verify_envelope, verify_fido2_assertion, verify_tpm2_quote_attestation_struct,
    verify_transient_quote_result_for_baseline, verify_tree_manifest, AppleSecureEnclaveVerifier,
    DefenseLayer, EvidenceTier, ExecGateRequest, ExternalSignOptions, ExternalSignerTransport,
    HardwareAttestationVerifier, HostBinding, HostContext, LinuxHwAttestationVerifier,
    NvSafeDeviceTpm2Transport, PcrBaselineVerdict, PcrSelectionSha256, PreSignEnvelope,
    SignRequest, SocketTpm2Transport, SoftwareTpm2ReferenceDevice, SubjectKind, Tpm2PcrBaselineV1,
    Tpm2QuoteAttestationFileV1, Tpm2TransientHierarchy, Tpm2TransientQuoteResult, VerifyOptions,
    DEFAULT_SIGNER_TIMEOUT_MS, DEFAULT_TPM2_PERSISTENT_AK_HANDLE, DEFAULT_TPM2_SOCKET_TIMEOUT_MS,
    MAX_PCR_UPDATE_TTL_SECS, MAX_SIGNER_RESPONSE_BYTES,
};

#[derive(Debug, Parser)]
#[command(
    name = "veil-presign",
    version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("VEIL_GIT_SHA"), ")"),
    about = "Fail-closed pure-Rust pre-execution and pre-load cryptographic admission gate (L1-L7)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Generate an Ed25519 keypair (0600 secret key JSON + public key JSON)
    Keygen {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        out_secret: PathBuf,
        #[arg(long)]
        out_public: PathBuf,
    },
    /// Create a signed PreSignEnvelope v1 for a subject file
    Sign {
        #[arg(long)]
        subject: PathBuf,
        #[arg(long)]
        kind: SubjectKind,
        /// Comma-separated defense layers (e.g. L2,L5)
        #[arg(long, value_delimiter = ',', required = true)]
        layers: Vec<DefenseLayer>,
        #[arg(long)]
        epoch: u64,
        #[arg(long, default_value_t = 86400)]
        ttl_secs: u64,
        #[arg(long)]
        secret_key: Option<PathBuf>,
        #[arg(long)]
        signer_cmd: Option<PathBuf>,
        #[arg(long, allow_hyphen_values = true)]
        signer_arg: Vec<String>,
        #[arg(long)]
        signer_socket: Option<PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        expected_public_key: Option<PathBuf>,
        #[arg(long)]
        se_public_key: Vec<PathBuf>,
        #[arg(long)]
        linux_hw_public_key: Vec<PathBuf>,
        #[arg(long)]
        purpose_scope: Option<String>,
        #[arg(long)]
        require_hw_attestation: bool,
        #[arg(long, default_value_t = DEFAULT_SIGNER_TIMEOUT_MS)]
        signer_timeout_ms: u64,
        #[arg(long)]
        attestation_out: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        issued_at_unix: Option<u64>,
        #[arg(long)]
        bind_host: bool,
        #[arg(long)]
        bind_inode: bool,
        #[arg(long)]
        workload_id: Option<String>,
        #[arg(long)]
        cosign_bundle: Option<PathBuf>,
    },
    /// Software reference external signer reading a single JSON request from stdin
    SignerStdio {
        #[arg(long)]
        secret_key: PathBuf,
    },
    /// Verify a PreSignEnvelope v1 against a subject file (fail-closed)
    Verify {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long, required = true)]
        public_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        kind: Option<SubjectKind>,
        #[arg(long)]
        require_layer: Option<DefenseLayer>,
        #[arg(long)]
        workload_id: Option<String>,
        #[arg(long)]
        cosign_bundle: Option<PathBuf>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Verify an executable via pinned fd (Linux O_PATH -> /proc/self/fd) and execute it
    ExecGate {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long, required = true)]
        public_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        require_layer: Option<DefenseLayer>,
        #[arg(long)]
        workload_id: Option<String>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        json_audit: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Audit a tree manifest of multiple subjects and envelopes in one fail-closed pass
    AuditTree {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, required = true)]
        public_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Manage signed KeyTrustBundle v1 for automated key rotation & cross-device Kill-Switch (Lv 44)
    Trust {
        #[command(subcommand)]
        command: TrustCommands,
    },
}

#[derive(Debug, Subcommand)]
enum TrustCommands {
    /// Initialize a root-signed KeyTrustBundle (v1 unscoped or v2 with purpose scopes)
    Init {
        #[arg(long)]
        authority_secret: PathBuf,
        /// Initial device entries formatted as `<device_id>=<public_key_json_path>`
        #[arg(long = "device-key")]
        device_keys: Vec<String>,
        /// Optional purpose scopes applied to initialized device keys (e.g. backup,log_ship)
        #[arg(long = "purpose-scope", value_delimiter = ',')]
        purpose_scopes: Vec<String>,
        #[arg(long, default_value_t = 86400 * 30)]
        ttl_secs: u64,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Rotate a device key with an overlapping grace period (zero disruption)
    Rotate {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        authority_secret: PathBuf,
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        new_public_key: PathBuf,
        /// Optional purpose scopes bound to the rotated device key (e.g. backup,admin)
        #[arg(long = "purpose-scope", value_delimiter = ',')]
        purpose_scopes: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        grace_secs: u64,
        #[arg(long, default_value_t = 86400 * 30)]
        ttl_secs: u64,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Immediately revoke a device or key ID (Kill-Switch, zero grace period)
    Revoke {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        authority_secret: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a KeyTrustBundle v1 against pinned authority public key(s)
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long, required = true)]
        authority_public_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_bundle_epoch: u64,
        #[arg(long)]
        json: bool,
    },
    /// Verify a PreSignEnvelope against a KeyTrustBundle v1 (with optional offline staleness gate)
    VerifyEnvelope {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long, required = true)]
        authority_public_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_bundle_epoch: u64,
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long, default_value_t = 1)]
        min_epoch: u64,
        #[arg(long)]
        kind: Option<SubjectKind>,
        #[arg(long)]
        require_layer: Option<DefenseLayer>,
        /// Require the signing key to carry this exact purpose scope (required for scoped v2 keys; fail-closed)
        #[arg(long = "purpose-scope")]
        purpose_scope: Option<String>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        max_offline_staleness_secs: Option<u64>,
        #[arg(long)]
        last_sync_unix: Option<u64>,
        #[arg(long, default_value_t = false)]
        sync_required: bool,
        #[arg(long)]
        json: bool,
    },
    /// Read-only non-destructive probe of host hardware Root of Trust (TPM 2.0 / FIDO2 HID)
    ProbeHw {
        /// Optional strictly read-only TPM2_CC_GetCapability query on /dev/tpmrm0
        #[arg(long)]
        tpm2_cap: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a TCG TPM 2.0 TPMS_ATTEST Quote + SHA-256 PCR selection, digest & P-256 low-S signature
    Tpm2QuoteVerify {
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        expected_extra_data_hex: String,
        #[arg(long)]
        expected_pcr_digest_hex: String,
        /// Expected SHA-256 PCR indices (e.g. `0,4,7`) or 3-byte mask hex (e.g. `0x910000`)
        #[arg(long = "expected-pcrs")]
        expected_pcrs: String,
        #[arg(long)]
        json: bool,
    },
    /// Execute an NV-safe transient-handle TPM 2.0 Quote attestation lifecycle (CreatePrimary -> Quote -> FlushContext)
    Tpm2TransientQuote {
        /// Linux TPM2 resource manager char device (e.g. `/dev/tpmrm0`)
        #[arg(long)]
        device: Option<PathBuf>,
        /// Loopback TCP socket of an isolated TPM2 simulator (`127.0.0.1:PORT`)
        #[arg(long)]
        socket_tcp: Option<String>,
        /// Local Unix domain socket of an isolated TPM2 simulator
        #[arg(long)]
        socket_unix: Option<PathBuf>,
        /// In-process deterministic pure-Rust TPM2 reference device (Tier 3)
        #[arg(long)]
        software_ref: bool,
        /// Socket I/O timeout in milliseconds (for `--socket-tcp` / `--socket-unix`)
        #[arg(long, default_value_t = DEFAULT_TPM2_SOCKET_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Primary hierarchy (`null` or `owner`, default `null`)
        #[arg(long, default_value = "null")]
        hierarchy: String,
        /// SHA-256 PCR indices (e.g. `0,7`) or 3-byte mask hex (e.g. `0x810000`)
        #[arg(long, default_value = "0,7")]
        pcrs: String,
        /// Optional 64-char lowercase hex 32-byte extraData challenge (generated randomly if omitted)
        #[arg(long)]
        extra_data_hex: Option<String>,
        /// Optional path to write `veil-tpm2-quote-attest-v1` JSON
        #[arg(long)]
        attestation_out: Option<PathBuf>,
        /// Optional path to write `veil-tpm2-pubkey-v1` JSON
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Sign a bounded planned TPM 2.0 PCR baseline update transition (`Tpm2PcrPlannedUpdateV1`)
    Tpm2SignPcrUpdate {
        #[arg(long)]
        from_baseline: PathBuf,
        #[arg(long)]
        to_pcr_digest_hex: Option<String>,
        #[arg(long)]
        to_quote_json: Option<PathBuf>,
        /// Pinned TPM 2.0 public key JSON (`veil-tpm2-pubkey-v1`), required when
        /// `--to-quote-json` is a standalone `Tpm2QuoteAttestationFileV1`
        #[arg(long)]
        to_quote_pubkey: Option<PathBuf>,
        /// Optional SHA-256 PCR indices (e.g. `0,7`) or 3-byte mask hex (defaults to baseline mask)
        #[arg(long)]
        pcrs: Option<String>,
        /// Optional target evidence tier (defaults to `--from-baseline` evidence tier; downgrades forbidden)
        #[arg(long)]
        evidence_tier: Option<String>,
        /// Optional host identifier to bind into the signed planned update (defaults to `--from-baseline` host_id)
        #[arg(long)]
        host_id: Option<String>,
        #[arg(long)]
        target_epoch: u64,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        authority_secret: PathBuf,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check live NV-safe TPM 2.0 PCR state against a baseline (or save initial baseline / apply signed planned update)
    Tpm2PcrCheck {
        /// Linux TPM2 resource manager char device (e.g. `/dev/tpmrm0`)
        #[arg(long)]
        device: Option<PathBuf>,
        /// Loopback TCP socket of an isolated TPM2 simulator (`127.0.0.1:PORT`)
        #[arg(long)]
        socket_tcp: Option<String>,
        /// Local Unix domain socket of an isolated TPM2 simulator
        #[arg(long)]
        socket_unix: Option<PathBuf>,
        /// In-process deterministic pure-Rust TPM2 reference device (Tier 3)
        #[arg(long)]
        software_ref: bool,
        /// Socket I/O timeout in milliseconds (for `--socket-tcp` / `--socket-unix`)
        #[arg(long, default_value_t = DEFAULT_TPM2_SOCKET_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Primary hierarchy (`null` or `owner`, default `null`)
        #[arg(long, default_value = "null")]
        hierarchy: String,
        /// SHA-256 PCR indices (e.g. `0,7`) or 3-byte mask hex (defaults to `0,7` on save, or baseline mask on check)
        #[arg(long)]
        pcrs: Option<String>,
        /// Path to `veil-presign.tpm2-pcr-baseline.v1` JSON file
        #[arg(long)]
        baseline: PathBuf,
        /// Optional host identifier to bind on `--save-baseline` or enforce during verification
        #[arg(long)]
        host_id: Option<String>,
        /// Save the PCR baseline from a live NV-safe transient quote (requires `--force` to overwrite an existing file)
        #[arg(long, default_value_t = false)]
        save_baseline: bool,
        /// Permit `--save-baseline` to overwrite an existing baseline file
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Optional authority-signed `Tpm2PcrPlannedUpdateV1` JSON authorizing a planned PCR drift
        #[arg(long)]
        planned_update: Option<PathBuf>,
        /// Root authority public key JSON(s) used to verify `--planned-update`
        #[arg(long)]
        authority_public: Vec<PathBuf>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Verify (and optionally atomically converge) KeyTrustBundle parity & Kill-Switch revocations across fleet nodes
    ConvergeCheck {
        #[arg(long)]
        authority_bundle: PathBuf,
        #[arg(long, required = true)]
        authority_public: Vec<PathBuf>,
        /// Node bundle entries formatted as `<node_id>=<bundle_path>` (1..=16 nodes)
        #[arg(long = "node-bundle", required = true)]
        node_bundles: Vec<String>,
        /// Optional per-node last-sync UNIX timestamps formatted as `<node_id>=<unix_ts>` (repeatable)
        #[arg(long = "node-sync-unix")]
        node_sync_unix: Vec<String>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long)]
        max_offline_staleness_secs: Option<u64>,
        /// Device IDs that must be revoked at Device scope and absent from active_keys on every node
        #[arg(long = "require-revoked-device")]
        require_revoked_devices: Vec<String>,
        /// Atomically update stale node bundle files after verifying authority signature & monotonic epoch advance
        #[arg(long, default_value_t = false)]
        sync_to_latest: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a CTAP2 / FIDO2 hardware assertion (authenticatorData || clientDataHash ES256)
    Fido2Verify {
        #[arg(long)]
        assertion: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        rp_id: String,
        #[arg(long)]
        expected_client_hash_hex: String,
        #[arg(long)]
        require_uv: bool,
        #[arg(long)]
        json: bool,
    },
}

fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX_EPOCH: {e}"))
}

fn default_software_ref_tpm2() -> Result<SoftwareTpm2ReferenceDevice, String> {
    let mut ref_pcrs = [[0u8; 32]; 24];
    for (idx, slot) in ref_pcrs.iter_mut().enumerate() {
        *slot = sha256_bytes(&[b'P', b'C', b'R', idx as u8]);
    }
    SoftwareTpm2ReferenceDevice::from_deterministic_seed(
        sha256_bytes(b"veil-presign-software-ref-seed-v1"),
        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
        ref_pcrs,
    )
    .map_err(|e| e.to_string())
}

fn random_extra_data_32() -> Result<[u8; 32], String> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|e| format!("CSPRNG failure generating extra_data: {e}"))?;
    Ok(nonce)
}

#[allow(clippy::too_many_arguments)]
fn with_selected_tpm2_transport<T, F>(
    device: Option<PathBuf>,
    socket_tcp: Option<String>,
    socket_unix: Option<PathBuf>,
    software_ref: bool,
    timeout_ms: u64,
    f: F,
) -> Result<(T, String), String>
where
    F: FnOnce(&mut dyn veil_presign::Tpm2Transport) -> Result<T, String>,
{
    let transport_count = usize::from(device.is_some())
        + usize::from(socket_tcp.is_some())
        + usize::from(socket_unix.is_some())
        + usize::from(software_ref);
    if transport_count != 1 {
        return Err(
            "exactly one of --device, --socket-tcp, --socket-unix, or --software-ref must be specified"
                .to_owned(),
        );
    }
    if let Some(dev_path) = device {
        let mut transport = NvSafeDeviceTpm2Transport::new(&dev_path).map_err(|e| e.to_string())?;
        let out = f(&mut transport)?;
        Ok((out, dev_path.display().to_string()))
    } else if let Some(addr_str) = socket_tcp {
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid --socket-tcp address '{addr_str}': {e}"))?;
        let mut transport =
            SocketTpm2Transport::connect_tcp(addr, timeout_ms).map_err(|e| e.to_string())?;
        let out = f(&mut transport)?;
        Ok((out, format!("tcp://{addr}")))
    } else if let Some(sock_path) = socket_unix {
        #[cfg(unix)]
        {
            let mut transport = SocketTpm2Transport::connect_unix(&sock_path, timeout_ms)
                .map_err(|e| e.to_string())?;
            let out = f(&mut transport)?;
            Ok((out, sock_path.display().to_string()))
        }
        #[cfg(not(unix))]
        {
            let _ = (sock_path, timeout_ms);
            Err("--socket-unix is only supported on Unix platforms".to_owned())
        }
    } else {
        let mut transport = default_software_ref_tpm2()?;
        let out = f(&mut transport)?;
        Ok((out, "software_ref".to_owned()))
    }
}

fn run(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Keygen {
            key_id,
            out_secret,
            out_public,
        } => {
            let material = generate_keypair(&key_id).map_err(|e| e.to_string())?;
            save_secret_key_file(&out_secret, &material).map_err(|e| e.to_string())?;
            save_public_key_file(&out_public, &material).map_err(|e| e.to_string())?;
            println!(
                "generated Ed25519 keypair key_id={} secret={} public={}",
                key_id,
                out_secret.display(),
                out_public.display()
            );
            Ok(0)
        }
        Commands::Sign {
            subject,
            kind,
            layers,
            epoch,
            ttl_secs,
            secret_key,
            signer_cmd,
            signer_arg,
            signer_socket,
            key_id,
            expected_public_key,
            se_public_key,
            linux_hw_public_key,
            purpose_scope,
            require_hw_attestation,
            signer_timeout_ms,
            attestation_out,
            out,
            issued_at_unix,
            bind_host,
            bind_inode,
            workload_id,
            cosign_bundle,
        } => {
            let mode_count = usize::from(secret_key.is_some())
                + usize::from(signer_cmd.is_some())
                + usize::from(signer_socket.is_some());
            if mode_count != 1 {
                return Err(
                    "exactly one of --secret-key, --signer-cmd, or --signer-socket must be specified"
                        .to_string(),
                );
            }
            if !signer_arg.is_empty() && signer_cmd.is_none() {
                return Err("--signer-arg can only be used with --signer-cmd".to_string());
            }

            let pinned = hash_file_pinned(&subject).map_err(|e| e.to_string())?;
            let issued = match issued_at_unix {
                Some(ts) => ts,
                None => current_unix_secs()?,
            };
            let expires = issued
                .checked_add(ttl_secs)
                .ok_or_else(|| "expires_at_unix overflow".to_string())?;

            let mut hb = HostBinding::default();
            if bind_host {
                hb.os = Some(std::env::consts::OS.to_string());
                hb.arch = Some(std::env::consts::ARCH.to_string());
            }
            if bind_inode {
                hb.linux_dev = pinned.linux_dev;
                hb.linux_ino = pinned.linux_ino;
                if hb.linux_dev.is_none() || hb.linux_ino.is_none() {
                    return Err("--bind-inode is only supported on Linux".to_string());
                }
            }
            if let Some(wl) = workload_id {
                hb.workload_id = Some(wl);
            }
            let host_binding = if hb.is_empty() { None } else { Some(hb) };
            let cosign_bundle_sha256 = match cosign_bundle {
                Some(path) => Some(sha256_file(&path).map_err(|e| e.to_string())?),
                None => None,
            };

            let envelope = if let Some(secret_key_path) = secret_key {
                if require_hw_attestation
                    || !se_public_key.is_empty()
                    || !linux_hw_public_key.is_empty()
                    || purpose_scope.is_some()
                {
                    return Err(
                        "--require-hw-attestation / --se-public-key / --linux-hw-public-key / --purpose-scope cannot be satisfied with local --secret-key"
                            .to_string(),
                    );
                }
                if attestation_out.is_some() {
                    return Err(
                        "--attestation-out is only supported with --signer-cmd or --signer-socket"
                            .to_string(),
                    );
                }
                let (file_key_id, signing_key) =
                    load_secret_key_file(&secret_key_path).map_err(|e| e.to_string())?;
                if let Some(ref requested_id) = key_id {
                    if requested_id != &file_key_id {
                        return Err(format!(
                            "--key-id {} does not match secret key file key_id {}",
                            requested_id, file_key_id
                        ));
                    }
                }
                if let Some(ref expected_pub_path) = expected_public_key {
                    let expected =
                        load_public_key_file(expected_pub_path).map_err(|e| e.to_string())?;
                    if expected.key_id != file_key_id
                        || !veil_presign::ct_eq_32(
                            signing_key.verifying_key().as_bytes(),
                            expected.verifying_key.as_bytes(),
                        )
                    {
                        return Err("--expected-public-key does not match --secret-key".to_string());
                    }
                }
                sign_payload(
                    &SignRequest {
                        subject_kind: kind,
                        subject_sha256: pinned.sha256,
                        target_layers: layers,
                        host_binding,
                        monotonic_epoch: epoch,
                        issued_at_unix: issued,
                        expires_at_unix: expires,
                        signer_key_id: file_key_id,
                        cosign_bundle_sha256,
                    },
                    &signing_key,
                )
                .map_err(|e| e.to_string())?
            } else {
                let signer_key_id = key_id.ok_or_else(|| {
                    "--key-id is required when using --signer-cmd or --signer-socket".to_string()
                })?;
                let expected_pk = match expected_public_key {
                    Some(path) => Some(load_public_key_file(&path).map_err(|e| e.to_string())?),
                    None => None,
                };
                let transport = if let Some(program) = signer_cmd {
                    ExternalSignerTransport::Command {
                        program,
                        args: signer_arg,
                    }
                } else if let Some(path) = signer_socket {
                    ExternalSignerTransport::UnixSocket { path }
                } else {
                    unreachable!("validated mode_count == 1")
                };

                if !se_public_key.is_empty() && !linux_hw_public_key.is_empty() {
                    return Err(
                        "--se-public-key and --linux-hw-public-key are mutually exclusive"
                            .to_string(),
                    );
                }
                if purpose_scope.is_some() && linux_hw_public_key.is_empty() {
                    return Err(
                        "--purpose-scope on sign requires --linux-hw-public-key".to_string()
                    );
                }

                let se_verifier = if se_public_key.is_empty() {
                    None
                } else {
                    let pinned = se_public_key
                        .iter()
                        .map(|p| load_se_public_key_file(p))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?;
                    Some(AppleSecureEnclaveVerifier::new(pinned).map_err(|e| e.to_string())?)
                };
                let linux_hw_verifier = if linux_hw_public_key.is_empty() {
                    None
                } else {
                    let pinned = linux_hw_public_key
                        .iter()
                        .map(|p| load_linux_hw_public_key_file(p))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| e.to_string())?;
                    Some(
                        LinuxHwAttestationVerifier::with_required_scope(pinned, purpose_scope)
                            .map_err(|e| e.to_string())?,
                    )
                };
                let hw_verifier: Option<&dyn HardwareAttestationVerifier> =
                    if let Some(ref v) = se_verifier {
                        Some(v as &dyn HardwareAttestationVerifier)
                    } else {
                        linux_hw_verifier
                            .as_ref()
                            .map(|v| v as &dyn HardwareAttestationVerifier)
                    };

                let effective_require_hw = require_hw_attestation
                    || !se_public_key.is_empty()
                    || !linux_hw_public_key.is_empty();
                let outcome = sign_payload_external_with_verifier(
                    &SignRequest {
                        subject_kind: kind,
                        subject_sha256: pinned.sha256,
                        target_layers: layers,
                        host_binding,
                        monotonic_epoch: epoch,
                        issued_at_unix: issued,
                        expires_at_unix: expires,
                        signer_key_id,
                        cosign_bundle_sha256,
                    },
                    &ExternalSignOptions {
                        transport,
                        expected_public_key: expected_pk,
                        require_hw_attestation: effective_require_hw,
                        timeout_ms: signer_timeout_ms,
                    },
                    hw_verifier,
                )
                .map_err(|e| e.to_string())?;

                if let Some(attestation_path) = attestation_out {
                    let mut report_bytes = serde_json::to_vec_pretty(&outcome.attestation_report)
                        .map_err(|e| e.to_string())?;
                    report_bytes.push(b'\n');
                    write_atomic_regular_file(&attestation_path, &report_bytes, 0o600)
                        .map_err(|e| e.to_string())?;
                }
                outcome.envelope
            };

            let mut serialized = serde_json::to_vec_pretty(&envelope).map_err(|e| e.to_string())?;
            serialized.push(b'\n');
            write_atomic_regular_file(&out, &serialized, 0o644).map_err(|e| e.to_string())?;
            println!(
                "signed subject={} kind={} epoch={} out={}",
                subject.display(),
                kind,
                epoch,
                out.display()
            );
            Ok(0)
        }
        Commands::SignerStdio { secret_key } => {
            let (key_id, signing_key) =
                load_secret_key_file(&secret_key).map_err(|e| e.to_string())?;
            let raw_req = read_bounded(io::stdin().lock(), MAX_SIGNER_RESPONSE_BYTES)
                .map_err(|e| e.to_string())?;
            let response = handle_stdio_signer_request(&raw_req, &key_id, &signing_key)
                .map_err(|e| e.to_string())?;
            let serialized = serde_json::to_string(&response).map_err(|e| e.to_string())?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(serialized.as_bytes())
                .and_then(|()| stdout.write_all(b"\n"))
                .and_then(|()| stdout.flush())
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        Commands::Verify {
            envelope,
            subject,
            public_key,
            min_epoch,
            kind,
            require_layer,
            workload_id,
            cosign_bundle,
            now_unix,
            json,
        } => {
            let env_raw = veil_presign::rotation::read_bounded_regular_string(
                &envelope,
                veil_presign::rotation::MAX_TRUST_BUNDLE_BYTES,
            )
            .map_err(|e| e.to_string())?;
            let parsed_env: PreSignEnvelope =
                serde_json::from_str(&env_raw).map_err(|e| e.to_string())?;
            let pinned = hash_file_pinned(&subject).map_err(|e| e.to_string())?;
            let trusted_keys = public_key
                .iter()
                .map(|p| load_public_key_file(p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let mut host_ctx = HostContext::current_platform();
            host_ctx.workload_id = workload_id;
            host_ctx.linux_dev = pinned.linux_dev;
            host_ctx.linux_ino = pinned.linux_ino;
            let expected_cosign_bundle_sha256 = match cosign_bundle {
                Some(path) => Some(veil_presign::encode_hex(
                    &sha256_file(&path).map_err(|e| e.to_string())?,
                )),
                None => None,
            };
            let now = match now_unix {
                Some(ts) => ts,
                None => current_unix_secs()?,
            };
            let report = verify_envelope(
                &parsed_env,
                &pinned.sha256,
                &VerifyOptions {
                    now_unix: now,
                    min_monotonic_epoch: min_epoch,
                    expected_subject_kind: kind,
                    required_layer: require_layer,
                    host_context: Some(host_ctx),
                    expected_cosign_bundle_sha256,
                    trusted_keys,
                },
            )
            .map_err(|e| e.to_string())?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VERIFIED subject={} kind={} epoch={} signer={}",
                    subject.display(),
                    report.subject_kind,
                    report.monotonic_epoch,
                    report.signer_key_id
                );
            }
            Ok(0)
        }
        Commands::ExecGate {
            envelope,
            public_key,
            min_epoch,
            require_layer,
            workload_id,
            now_unix,
            json_audit,
            cmd,
        } => {
            let env_raw = veil_presign::rotation::read_bounded_regular_string(
                &envelope,
                veil_presign::rotation::MAX_TRUST_BUNDLE_BYTES,
            )
            .map_err(|e| e.to_string())?;
            let parsed_env: PreSignEnvelope =
                serde_json::from_str(&env_raw).map_err(|e| e.to_string())?;
            let trusted_keys = public_key
                .iter()
                .map(|p| load_public_key_file(p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let mut host_ctx = HostContext::current_platform();
            host_ctx.workload_id = workload_id;
            let now = match now_unix {
                Some(ts) => ts,
                None => current_unix_secs()?,
            };
            let executable = PathBuf::from(&cmd[0]);
            let args = cmd[1..].to_vec();
            let outcome = exec_verified_command(&ExecGateRequest {
                executable,
                args,
                envelope: parsed_env,
                verify_options: VerifyOptions {
                    now_unix: now,
                    min_monotonic_epoch: min_epoch,
                    expected_subject_kind: Some(SubjectKind::Binary),
                    required_layer: require_layer,
                    host_context: Some(host_ctx),
                    expected_cosign_bundle_sha256: None,
                    trusted_keys,
                },
            })
            .map_err(|e| e.to_string())?;

            if let Some(audit_path) = json_audit {
                let mut serialized =
                    serde_json::to_vec_pretty(&outcome).map_err(|e| e.to_string())?;
                serialized.push(b'\n');
                write_atomic_regular_file(&audit_path, &serialized, 0o600)
                    .map_err(|e| e.to_string())?;
            }
            Ok(outcome.exit_code)
        }
        Commands::AuditTree {
            manifest,
            public_key,
            min_epoch,
            now_unix,
            json,
        } => {
            let trusted_keys = public_key
                .iter()
                .map(|p| load_public_key_file(p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let now = match now_unix {
                Some(ts) => ts,
                None => current_unix_secs()?,
            };
            let report = verify_tree_manifest(&manifest, &trusted_keys, now, min_epoch)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "AUDIT_TREE all_passed={} verified={} failed={}",
                    report.all_passed, report.verified_count, report.failed_count
                );
            }
            if report.all_passed {
                Ok(0)
            } else {
                Ok(1)
            }
        }
        Commands::Trust { command } => match command {
            TrustCommands::Init {
                authority_secret,
                device_keys,
                purpose_scopes,
                ttl_secs,
                now_unix,
                out,
            } => {
                let (auth_id, auth_sk) =
                    load_secret_key_file(&authority_secret).map_err(|e| e.to_string())?;
                let normalized_scopes =
                    normalize_purpose_scopes(&purpose_scopes).map_err(|e| e.to_string())?;
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                let mut managed = Vec::with_capacity(device_keys.len());
                for spec in &device_keys {
                    let (dev_id, pk_path) = spec.split_once('=').ok_or_else(|| {
                        format!("--device-key must be <device_id>=<public_key_path>, got: {spec}")
                    })?;
                    let tk = load_public_key_file(std::path::Path::new(pk_path))
                        .map_err(|e| e.to_string())?;
                    managed.push(ManagedDeviceKey {
                        key_id: tk.key_id,
                        device_id: dev_id.to_owned(),
                        public_key_hex: encode_hex(tk.verifying_key.as_bytes()),
                        not_before_unix: now,
                        not_after_unix: now.saturating_add(ttl_secs),
                        grace_until_unix: None,
                        rotated_from_key_id: None,
                        purpose_scopes: normalized_scopes.clone(),
                    });
                }
                let bundle = init_trust_bundle(&auth_id, &auth_sk, managed, now)
                    .map_err(|e| e.to_string())?;
                save_trust_bundle_file(&out, &bundle).map_err(|e| e.to_string())?;
                println!(
                    "TRUST_INIT schema={} epoch={} authority={} active_keys={} out={}",
                    bundle.schema_version,
                    bundle.bundle_epoch,
                    bundle.authority_key_id,
                    bundle.active_keys.len(),
                    out.display()
                );
                Ok(0)
            }
            TrustCommands::Rotate {
                bundle,
                authority_secret,
                device_id,
                new_public_key,
                purpose_scopes,
                grace_secs,
                ttl_secs,
                now_unix,
                out,
            } => {
                let prev = load_trust_bundle_file(&bundle).map_err(|e| e.to_string())?;
                let (auth_id, auth_sk) =
                    load_secret_key_file(&authority_secret).map_err(|e| e.to_string())?;
                let tk = load_public_key_file(&new_public_key).map_err(|e| e.to_string())?;
                let normalized_scopes =
                    normalize_purpose_scopes(&purpose_scopes).map_err(|e| e.to_string())?;
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                let new_key = ManagedDeviceKey {
                    key_id: tk.key_id,
                    device_id,
                    public_key_hex: encode_hex(tk.verifying_key.as_bytes()),
                    not_before_unix: now,
                    not_after_unix: now.saturating_add(ttl_secs),
                    grace_until_unix: None,
                    rotated_from_key_id: None,
                    purpose_scopes: normalized_scopes,
                };
                let next = rotate_device_key(&prev, &auth_id, &auth_sk, new_key, grace_secs, now)
                    .map_err(|e| e.to_string())?;
                save_trust_bundle_file(&out, &next).map_err(|e| e.to_string())?;
                println!(
                    "TRUST_ROTATE schema={} epoch={} active_keys={} grace_secs={} out={}",
                    next.schema_version,
                    next.bundle_epoch,
                    next.active_keys.len(),
                    grace_secs,
                    out.display()
                );
                Ok(0)
            }
            TrustCommands::Revoke {
                bundle,
                authority_secret,
                key_id,
                device_id,
                reason,
                now_unix,
                out,
            } => {
                let prev = load_trust_bundle_file(&bundle).map_err(|e| e.to_string())?;
                let (auth_id, auth_sk) =
                    load_secret_key_file(&authority_secret).map_err(|e| e.to_string())?;
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                let next = revoke_device_key(
                    &prev,
                    &auth_id,
                    &auth_sk,
                    key_id.as_deref(),
                    device_id.as_deref(),
                    &reason,
                    now,
                )
                .map_err(|e| e.to_string())?;
                save_trust_bundle_file(&out, &next).map_err(|e| e.to_string())?;
                println!(
                    "TRUST_REVOKE epoch={} active_keys={} revocations={} out={}",
                    next.bundle_epoch,
                    next.active_keys.len(),
                    next.revocations.len(),
                    out.display()
                );
                Ok(0)
            }
            TrustCommands::VerifyBundle {
                bundle,
                authority_public_key,
                min_bundle_epoch,
                json,
            } => {
                let loaded = load_trust_bundle_file(&bundle).map_err(|e| e.to_string())?;
                let authorities = authority_public_key
                    .iter()
                    .map(|p| load_public_key_file(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                let rep = verify_trust_bundle(&loaded, &authorities, min_bundle_epoch)
                    .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TRUST_BUNDLE_OK epoch={} active={} revoked={} sha256={}",
                        rep.bundle_epoch,
                        rep.active_key_count,
                        rep.revocation_count,
                        rep.bundle_sha256
                    );
                }
                Ok(0)
            }
            TrustCommands::VerifyEnvelope {
                bundle,
                authority_public_key,
                min_bundle_epoch,
                envelope,
                subject,
                min_epoch,
                kind,
                require_layer,
                purpose_scope,
                now_unix,
                max_offline_staleness_secs,
                last_sync_unix,
                sync_required,
                json,
            } => {
                let loaded = load_trust_bundle_file(&bundle).map_err(|e| e.to_string())?;
                let authorities = authority_public_key
                    .iter()
                    .map(|p| load_public_key_file(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                let env_raw = veil_presign::rotation::read_bounded_regular_string(
                    &envelope,
                    veil_presign::rotation::MAX_TRUST_BUNDLE_BYTES,
                )
                .map_err(|e| e.to_string())?;
                let parsed_env: PreSignEnvelope =
                    serde_json::from_str(&env_raw).map_err(|e| e.to_string())?;
                let pinned = hash_file_pinned(&subject).map_err(|e| e.to_string())?;
                let subject_digest = pinned.sha256;
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                if max_offline_staleness_secs.is_some() && last_sync_unix.is_none() {
                    return Err(
                        "--max-offline-staleness-secs requires explicit --last-sync-unix"
                            .to_owned(),
                    );
                }
                if last_sync_unix.is_some() && max_offline_staleness_secs.is_none() {
                    return Err(
                        "--last-sync-unix requires explicit --max-offline-staleness-secs"
                            .to_owned(),
                    );
                }
                let sync_policy = if sync_required
                    || max_offline_staleness_secs.is_some()
                    || last_sync_unix.is_some()
                {
                    Some(OfflineSyncPolicy {
                        max_offline_staleness_secs,
                        last_sync_unix,
                        last_verified_bundle_epoch: min_bundle_epoch,
                        sync_required,
                    })
                } else {
                    None
                };
                let opts = VerifyOptions {
                    now_unix: now,
                    min_monotonic_epoch: min_epoch,
                    expected_subject_kind: kind,
                    required_layer: require_layer,
                    host_context: None,
                    expected_cosign_bundle_sha256: None,
                    trusted_keys: vec![],
                };
                let rep = verify_envelope_with_trust_bundle_scoped(
                    &loaded,
                    &authorities,
                    min_bundle_epoch,
                    &parsed_env,
                    &subject_digest,
                    &opts,
                    sync_policy.as_ref(),
                    purpose_scope.as_deref(),
                )
                .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TRUST_ENVELOPE_OK signer={} epoch={}",
                        rep.signer_key_id, rep.monotonic_epoch
                    );
                }
                Ok(0)
            }
            TrustCommands::ProbeHw { tpm2_cap, json } => {
                let report = if tpm2_cap {
                    probe_linux_hw_rot_with_tpm2_cap()
                } else {
                    probe_linux_hw_rot()
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else if let Some(ref cap) = report.tpm2_capability_probe {
                    let tier_str = cap
                        .evidence_tier
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "none".to_owned());
                    println!(
                        "HW_ROT_PROBE os={} arch={} tpm2_rm={} tpm2_raw={} tpm2_accessible={} fido2_hid={} recommended_tier={} mode={} tpm2_cap_accessible={} tpm2_evidence_tier={}",
                        report.os,
                        report.arch,
                        report.tpm2_rm_present,
                        report.tpm2_raw_present,
                        report.tpm2_accessible,
                        report.fido2_hid_present,
                        report.recommended_tier,
                        report.mode,
                        cap.accessible,
                        tier_str
                    );
                } else {
                    println!(
                        "HW_ROT_PROBE os={} arch={} tpm2_rm={} tpm2_raw={} tpm2_accessible={} fido2_hid={} recommended_tier={} mode={}",
                        report.os,
                        report.arch,
                        report.tpm2_rm_present,
                        report.tpm2_raw_present,
                        report.tpm2_accessible,
                        report.fido2_hid_present,
                        report.recommended_tier,
                        report.mode
                    );
                }
                Ok(0)
            }
            TrustCommands::Tpm2QuoteVerify {
                attestation,
                public_key,
                expected_extra_data_hex,
                expected_pcr_digest_hex,
                expected_pcrs,
                json,
            } => {
                let attest_file =
                    load_tpm2_quote_attestation_file(&attestation).map_err(|e| e.to_string())?;
                let pinned_key =
                    load_tpm2_public_key_file(&public_key).map_err(|e| e.to_string())?;
                let expected_extra =
                    decode_hex_fixed::<32>(&expected_extra_data_hex, "expected_extra_data_hex")
                        .map_err(|e| e.to_string())?;
                let expected_pcr =
                    decode_hex_fixed::<32>(&expected_pcr_digest_hex, "expected_pcr_digest_hex")
                        .map_err(|e| e.to_string())?;
                let expected_pcr_selection =
                    PcrSelectionSha256::parse_spec(&expected_pcrs).map_err(|e| e.to_string())?;
                let rep = verify_tpm2_quote_attestation_struct(
                    &attest_file,
                    &pinned_key,
                    &expected_extra,
                    &expected_pcr,
                    expected_pcr_selection,
                )
                .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TPM2_QUOTE_OK evidence_tier={} pcrs={:?} pcr_digest={} firmware_version=0x{:016x}",
                        rep.evidence_tier,
                        rep.pcr_indices,
                        rep.pcr_digest_sha256,
                        rep.firmware_version
                    );
                }
                Ok(0)
            }
            TrustCommands::Tpm2TransientQuote {
                device,
                socket_tcp,
                socket_unix,
                software_ref,
                timeout_ms,
                hierarchy,
                pcrs,
                extra_data_hex,
                attestation_out,
                pubkey_out,
                json,
            } => {
                let transport_count = usize::from(device.is_some())
                    + usize::from(socket_tcp.is_some())
                    + usize::from(socket_unix.is_some())
                    + usize::from(software_ref);
                if transport_count != 1 {
                    return Err(
                        "exactly one of --device, --socket-tcp, --socket-unix, or --software-ref must be specified"
                            .to_owned(),
                    );
                }

                let parsed_hierarchy =
                    Tpm2TransientHierarchy::from_str(&hierarchy).map_err(|e| e.to_string())?;
                let selection = PcrSelectionSha256::parse_spec(&pcrs).map_err(|e| e.to_string())?;
                let extra_data = match extra_data_hex {
                    Some(hex) => {
                        decode_hex_fixed::<32>(&hex, "extra_data_hex").map_err(|e| e.to_string())?
                    }
                    None => {
                        let mut nonce = [0u8; 32];
                        getrandom::fill(&mut nonce)
                            .map_err(|e| format!("CSPRNG failure generating extra_data: {e}"))?;
                        nonce
                    }
                };

                let result = if let Some(dev_path) = device {
                    let mut transport =
                        NvSafeDeviceTpm2Transport::new(&dev_path).map_err(|e| e.to_string())?;
                    let mut res = execute_transient_attestation_quote(
                        &mut transport,
                        parsed_hierarchy,
                        &extra_data,
                        selection,
                    )
                    .map_err(|e| e.to_string())?;
                    res.capability.target_device = dev_path.display().to_string();
                    res
                } else if let Some(addr_str) = socket_tcp {
                    let addr: SocketAddr = addr_str
                        .parse()
                        .map_err(|e| format!("invalid --socket-tcp address '{addr_str}': {e}"))?;
                    let mut transport = SocketTpm2Transport::connect_tcp(addr, timeout_ms)
                        .map_err(|e| e.to_string())?;
                    let mut res = execute_transient_attestation_quote(
                        &mut transport,
                        parsed_hierarchy,
                        &extra_data,
                        selection,
                    )
                    .map_err(|e| e.to_string())?;
                    res.capability.target_device = format!("tcp://{addr}");
                    res
                } else if let Some(sock_path) = socket_unix {
                    #[cfg(unix)]
                    {
                        let mut transport =
                            SocketTpm2Transport::connect_unix(&sock_path, timeout_ms)
                                .map_err(|e| e.to_string())?;
                        let mut res = execute_transient_attestation_quote(
                            &mut transport,
                            parsed_hierarchy,
                            &extra_data,
                            selection,
                        )
                        .map_err(|e| e.to_string())?;
                        res.capability.target_device = sock_path.display().to_string();
                        res
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (sock_path, timeout_ms);
                        return Err("--socket-unix is only supported on Unix platforms".to_owned());
                    }
                } else {
                    let mut ref_pcrs = [[0u8; 32]; 24];
                    for (idx, slot) in ref_pcrs.iter_mut().enumerate() {
                        *slot = sha256_bytes(&[b'P', b'C', b'R', idx as u8]);
                    }
                    let mut transport = SoftwareTpm2ReferenceDevice::from_deterministic_seed(
                        sha256_bytes(b"veil-presign-software-ref-seed-v1"),
                        DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
                        ref_pcrs,
                    )
                    .map_err(|e| e.to_string())?;
                    let mut res = execute_transient_attestation_quote(
                        &mut transport,
                        parsed_hierarchy,
                        &extra_data,
                        selection,
                    )
                    .map_err(|e| e.to_string())?;
                    res.capability.target_device = "software_ref".to_owned();
                    res
                };

                if let Some(attest_path) = attestation_out {
                    save_tpm2_quote_attestation_file(&attest_path, &result.attestation)
                        .map_err(|e| e.to_string())?;
                }
                if let Some(pub_path) = pubkey_out {
                    save_tpm2_public_key_file(&pub_path, &result.public_key)
                        .map_err(|e| e.to_string())?;
                }

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TPM2_TRANSIENT_QUOTE_OK evidence_tier={} hierarchy={} pcrs={:?} pcr_digest={} handle={} flushed={} nv_written={} residual_handles={} tamper_rejected={} low_s_normalized={}",
                        result.evidence_tier,
                        result.hierarchy,
                        result.pcr_indices,
                        result.expected_pcr_digest_sha256,
                        result.transient_handle_hex,
                        result.transient_handle_flushed,
                        result.nv_written,
                        result.residual_handles,
                        result.pcr_tamper_rejected,
                        result.signature_normalized_low_s
                    );
                }
                Ok(0)
            }
            TrustCommands::Tpm2SignPcrUpdate {
                from_baseline,
                to_pcr_digest_hex,
                to_quote_json,
                to_quote_pubkey,
                pcrs,
                evidence_tier,
                host_id,
                target_epoch,
                ttl_secs,
                reason,
                authority_secret,
                now_unix,
                out,
                json,
            } => {
                if ttl_secs == 0 || ttl_secs > MAX_PCR_UPDATE_TTL_SECS {
                    return Err(format!(
                        "--ttl-secs must be within 1..={MAX_PCR_UPDATE_TTL_SECS}, got {ttl_secs}"
                    ));
                }
                let target_mode_count =
                    usize::from(to_pcr_digest_hex.is_some()) + usize::from(to_quote_json.is_some());
                if target_mode_count != 1 {
                    return Err(
                        "exactly one of --to-pcr-digest-hex or --to-quote-json must be specified"
                            .to_owned(),
                    );
                }
                if to_quote_pubkey.is_some() && to_quote_json.is_none() {
                    return Err("--to-quote-pubkey requires --to-quote-json".to_owned());
                }

                let baseline =
                    load_tpm2_pcr_baseline_file(&from_baseline).map_err(|e| e.to_string())?;
                if target_epoch <= baseline.baseline_epoch {
                    return Err(format!(
                        "--target-epoch ({target_epoch}) must be strictly greater than baseline epoch ({})",
                        baseline.baseline_epoch
                    ));
                }
                let explicit_tier = match evidence_tier {
                    Some(raw_tier) => {
                        let parsed =
                            EvidenceTier::from_str(&raw_tier).map_err(|e| e.to_string())?;
                        if parsed > baseline.evidence_tier {
                            return Err(format!(
                                "--evidence-tier ({parsed}) downgrades --from-baseline evidence_tier ({})",
                                baseline.evidence_tier
                            ));
                        }
                        Some(parsed)
                    }
                    None => None,
                };
                let effective_tier = explicit_tier.unwrap_or(baseline.evidence_tier);
                let effective_host_id = match (host_id, baseline.host_id.clone()) {
                    (Some(explicit), Some(base_h)) => {
                        validate_key_id(&explicit).map_err(|e| e.to_string())?;
                        if explicit != base_h {
                            return Err(format!(
                                "--host-id ({explicit}) does not match --from-baseline host_id ({base_h})"
                            ));
                        }
                        Some(explicit)
                    }
                    (Some(explicit), None) => {
                        validate_key_id(&explicit).map_err(|e| e.to_string())?;
                        Some(explicit)
                    }
                    (None, base_opt) => base_opt,
                };
                let baseline_mask = decode_hex_fixed::<3>(&baseline.pcr_mask_hex, "pcr_mask_hex")
                    .map_err(|e| e.to_string())?;
                let baseline_selection =
                    PcrSelectionSha256::from_mask(baseline_mask).map_err(|e| e.to_string())?;
                let selection = match pcrs {
                    Some(spec) => {
                        let parsed =
                            PcrSelectionSha256::parse_spec(&spec).map_err(|e| e.to_string())?;
                        if parsed.mask() != baseline_selection.mask() {
                            return Err(format!(
                                "--pcrs mask 0x{} does not match --from-baseline mask 0x{}",
                                encode_hex(&parsed.mask()),
                                baseline.pcr_mask_hex
                            ));
                        }
                        parsed
                    }
                    None => baseline_selection,
                };
                let from_digest = decode_hex_fixed::<32>(
                    &baseline.expected_pcr_digest_sha256,
                    "expected_pcr_digest_sha256",
                )
                .map_err(|e| e.to_string())?;

                let to_digest = if let Some(hex) = to_pcr_digest_hex {
                    decode_hex_fixed::<32>(&hex, "to_pcr_digest_hex").map_err(|e| e.to_string())?
                } else {
                    let quote_path = to_quote_json.expect("validated target_mode_count == 1");
                    let raw = veil_presign::rotation::read_bounded_regular_string(
                        &quote_path,
                        veil_presign::rotation::MAX_TRUST_BUNDLE_BYTES,
                    )
                    .map_err(|e| e.to_string())?;
                    if let Ok(tq) = serde_json::from_str::<Tpm2TransientQuoteResult>(&raw) {
                        if tq.evidence_tier > effective_tier {
                            return Err(format!(
                                "--to-quote-json evidence_tier ({}) downgrades target --evidence-tier ({effective_tier})",
                                tq.evidence_tier
                            ));
                        }
                        let digest = verify_transient_quote_result_for_baseline(&tq, &baseline)
                            .map_err(|e| e.to_string())?;
                        if let Some(ref pk_path) = to_quote_pubkey {
                            let pinned_ak =
                                load_tpm2_public_key_file(pk_path).map_err(|e| e.to_string())?;
                            let extra_data =
                                decode_hex_fixed::<32>(&tq.extra_data_hex, "extra_data_hex")
                                    .map_err(|e| e.to_string())?;
                            verify_tpm2_quote_attestation_struct(
                                &tq.attestation,
                                &pinned_ak,
                                &extra_data,
                                &digest,
                                selection,
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        digest
                    } else if let Ok(att) = serde_json::from_str::<Tpm2QuoteAttestationFileV1>(&raw)
                    {
                        let pk_path = to_quote_pubkey.ok_or_else(|| {
                            "standalone Tpm2QuoteAttestationFileV1 in --to-quote-json requires --to-quote-pubkey <PATH> for cryptographic verification"
                                .to_owned()
                        })?;
                        let pinned_ak =
                            load_tpm2_public_key_file(&pk_path).map_err(|e| e.to_string())?;
                        if att.evidence_tier > baseline.evidence_tier
                            || att.evidence_tier > effective_tier
                        {
                            return Err(format!(
                                "--to-quote-json attestation evidence_tier ({}) downgrades baseline/target tier",
                                att.evidence_tier
                            ));
                        }
                        let parsed = att.parse_tpms_attest().map_err(|e| e.to_string())?;
                        if parsed.quote_info.pcr_select.mask() != selection.mask()
                            || parsed.quote_info.pcr_select.selected_indices()
                                != baseline.pcr_indices
                        {
                            return Err(format!(
                                "--to-quote-json attestation PCR mask 0x{} does not match baseline mask 0x{}",
                                encode_hex(&parsed.quote_info.pcr_select.mask()),
                                baseline.pcr_mask_hex
                            ));
                        }
                        let extra_data: [u8; 32] =
                            parsed.extra_data.as_slice().try_into().map_err(|_| {
                                format!(
                                    "--to-quote-json attestation extraData length must be 32 bytes, got {}",
                                    parsed.extra_data.len()
                                )
                            })?;
                        verify_tpm2_quote_attestation_struct(
                            &att,
                            &pinned_ak,
                            &extra_data,
                            &parsed.quote_info.pcr_digest,
                            selection,
                        )
                        .map_err(|e| e.to_string())?;
                        parsed.quote_info.pcr_digest
                    } else {
                        return Err(format!(
                            "could not parse --to-quote-json {} as Tpm2TransientQuoteResult or Tpm2QuoteAttestationFileV1",
                            quote_path.display()
                        ));
                    }
                };

                let (auth_key_id, auth_sk) =
                    load_secret_key_file(&authority_secret).map_err(|e| e.to_string())?;
                let issued = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                let expires = issued
                    .checked_add(ttl_secs)
                    .ok_or_else(|| "expires_at_unix overflow".to_owned())?;

                let update = sign_tpm2_pcr_planned_update(
                    selection,
                    effective_tier,
                    effective_host_id.as_deref(),
                    &from_digest,
                    &to_digest,
                    target_epoch,
                    issued,
                    expires,
                    &reason,
                    &auth_key_id,
                    &auth_sk,
                )
                .map_err(|e| e.to_string())?;
                save_tpm2_pcr_planned_update_file(&out, &update).map_err(|e| e.to_string())?;

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&update).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TPM2_PCR_UPDATE_SIGNED key_id={} evidence_tier={} pcrs={:?} target_epoch={} expires_at_unix={} out={}",
                        update.key_id,
                        update.evidence_tier,
                        update.pcr_indices,
                        update.target_baseline_epoch,
                        update.expires_at_unix,
                        out.display()
                    );
                }
                Ok(0)
            }
            TrustCommands::Tpm2PcrCheck {
                device,
                socket_tcp,
                socket_unix,
                software_ref,
                timeout_ms,
                hierarchy,
                pcrs,
                baseline,
                host_id,
                save_baseline,
                force,
                planned_update,
                authority_public,
                now_unix,
                json,
            } => {
                let parsed_hierarchy =
                    Tpm2TransientHierarchy::from_str(&hierarchy).map_err(|e| e.to_string())?;
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                if let Some(ref h) = host_id {
                    validate_key_id(h).map_err(|e| e.to_string())?;
                }
                let extra_data = random_extra_data_32()?;

                if save_baseline {
                    if planned_update.is_some() {
                        return Err(
                            "--save-baseline and --planned-update are mutually exclusive"
                                .to_owned(),
                        );
                    }
                    if std::fs::symlink_metadata(&baseline).is_ok() && !force {
                        return Err(format!(
                            "refusing to overwrite existing PCR baseline {} without --force",
                            baseline.display()
                        ));
                    }
                    let pcrs_spec = pcrs.as_deref().unwrap_or("0,7");
                    let selection =
                        PcrSelectionSha256::parse_spec(pcrs_spec).map_err(|e| e.to_string())?;
                    let (quote, _target) = with_selected_tpm2_transport(
                        device,
                        socket_tcp,
                        socket_unix,
                        software_ref,
                        timeout_ms,
                        |transport| {
                            execute_transient_attestation_quote(
                                transport,
                                parsed_hierarchy,
                                &extra_data,
                                selection,
                            )
                            .map_err(|e| e.to_string())
                        },
                    )?;
                    let saved =
                        Tpm2PcrBaselineV1::from_transient_quote_with_host(&quote, 1, now, host_id)
                            .map_err(|e| e.to_string())?;
                    save_tpm2_pcr_baseline_file(&baseline, &saved).map_err(|e| e.to_string())?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&saved).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "TPM2_PCR_BASELINE_SAVED evidence_tier={} pcrs={:?} epoch={} digest={} nv_written={} residual_handles={} out={}",
                            saved.evidence_tier,
                            saved.pcr_indices,
                            saved.baseline_epoch,
                            saved.expected_pcr_digest_sha256,
                            quote.nv_written,
                            quote.residual_handles,
                            baseline.display()
                        );
                    }
                    return Ok(0);
                }

                if force {
                    return Err("--force is only valid with --save-baseline".to_owned());
                }

                let existing_baseline =
                    load_tpm2_pcr_baseline_file(&baseline).map_err(|e| e.to_string())?;
                let selection = match pcrs {
                    Some(spec) => {
                        PcrSelectionSha256::parse_spec(&spec).map_err(|e| e.to_string())?
                    }
                    None => {
                        let mask =
                            decode_hex_fixed::<3>(&existing_baseline.pcr_mask_hex, "pcr_mask_hex")
                                .map_err(|e| e.to_string())?;
                        PcrSelectionSha256::from_mask(mask).map_err(|e| e.to_string())?
                    }
                };
                let loaded_update = match planned_update {
                    Some(ref update_path) => {
                        if authority_public.is_empty() {
                            return Err(
                                "--planned-update requires at least one --authority-public"
                                    .to_owned(),
                            );
                        }
                        Some(
                            load_tpm2_pcr_planned_update_file(update_path)
                                .map_err(|e| e.to_string())?,
                        )
                    }
                    None => None,
                };
                let authority_keys = authority_public
                    .iter()
                    .map(|p| load_public_key_file(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;

                let (report, _target) = with_selected_tpm2_transport(
                    device,
                    socket_tcp,
                    socket_unix,
                    software_ref,
                    timeout_ms,
                    |transport| {
                        evaluate_tpm2_pcr_check(
                            transport,
                            parsed_hierarchy,
                            &extra_data,
                            selection,
                            &existing_baseline,
                            loaded_update.as_ref(),
                            &authority_keys,
                            host_id.as_deref(),
                            now,
                        )
                        .map_err(|e| e.to_string())
                    },
                )?;

                if report.verdict == PcrBaselineVerdict::PlannedTransitionApproved {
                    if let Some(ref updated) = report.updated_baseline {
                        save_tpm2_pcr_baseline_file(&baseline, updated)
                            .map_err(|e| e.to_string())?;
                    }
                }

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TPM2_PCR_CHECK verdict={} matched={} drift={} transition_applied={} epoch={}->{} nv_written={} residual_handles={} pcrs={:?}",
                        report.verdict,
                        report.matched,
                        report.drift_detected,
                        report.planned_transition_applied,
                        report.baseline_epoch_before,
                        report.baseline_epoch_after,
                        report.nv_written,
                        report.residual_handles,
                        report.pcr_indices
                    );
                }
                if report.verdict.is_accepted() {
                    Ok(0)
                } else {
                    Ok(1)
                }
            }
            TrustCommands::ConvergeCheck {
                authority_bundle,
                authority_public,
                node_bundles,
                node_sync_unix,
                now_unix,
                max_offline_staleness_secs,
                require_revoked_devices,
                sync_to_latest,
                json,
            } => {
                let authorities = authority_public
                    .iter()
                    .map(|p| load_public_key_file(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                let mut sync_map: HashMap<String, u64> =
                    HashMap::with_capacity(node_sync_unix.len());
                for spec in &node_sync_unix {
                    let (node_id, ts_str) = spec.split_once('=').ok_or_else(|| {
                        format!("--node-sync-unix must be <node_id>=<unix_ts>, got: {spec}")
                    })?;
                    validate_key_id(node_id).map_err(|e| e.to_string())?;
                    let ts = ts_str.parse::<u64>().map_err(|_| {
                        format!("invalid UNIX timestamp in --node-sync-unix: {spec}")
                    })?;
                    if sync_map.insert(node_id.to_owned(), ts).is_some() {
                        return Err(format!("duplicate node_id in --node-sync-unix: {node_id}"));
                    }
                }
                let mut nodes = Vec::with_capacity(node_bundles.len());
                for spec in &node_bundles {
                    let (node_id, path_str) = spec.split_once('=').ok_or_else(|| {
                        format!("--node-bundle must be <node_id>=<bundle_path>, got: {spec}")
                    })?;
                    let last_sync_unix = sync_map.remove(node_id);
                    nodes.push(FleetNodeBundleInput {
                        node_id: node_id.to_owned(),
                        bundle_path: PathBuf::from(path_str),
                        last_sync_unix,
                    });
                }
                if let Some((unknown_id, _)) = sync_map.into_iter().next() {
                    return Err(format!(
                        "--node-sync-unix references unknown node_id not in --node-bundle: {unknown_id}"
                    ));
                }
                let now = match now_unix {
                    Some(ts) => ts,
                    None => current_unix_secs()?,
                };
                let report = evaluate_fleet_bundle_convergence(
                    &authority_bundle,
                    &authorities,
                    &nodes,
                    now,
                    max_offline_staleness_secs,
                    &require_revoked_devices,
                    sync_to_latest,
                )
                .map_err(|e| e.to_string())?;

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "CONVERGE_CHECK converged={} authority_epoch={} converged_nodes={}/{} synced={}",
                        report.converged,
                        report.authority_epoch,
                        report.converged_count,
                        report.node_count,
                        report.synced_count
                    );
                }
                if report.converged {
                    Ok(0)
                } else {
                    Ok(1)
                }
            }
            TrustCommands::Fido2Verify {
                assertion,
                public_key,
                rp_id,
                expected_client_hash_hex,
                require_uv,
                json,
            } => {
                let assertion_file =
                    load_fido2_assertion_file(&assertion).map_err(|e| e.to_string())?;
                let pinned_key =
                    load_fido2_public_key_file(&public_key).map_err(|e| e.to_string())?;
                let expected_client_hash =
                    decode_hex_fixed::<32>(&expected_client_hash_hex, "expected_client_hash_hex")
                        .map_err(|e| e.to_string())?;
                let rep = verify_fido2_assertion(
                    &assertion_file,
                    &pinned_key,
                    &rp_id,
                    &expected_client_hash,
                    require_uv,
                )
                .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "FIDO2_ASSERTION_OK evidence_tier={} key_id={} rp_id={} sign_count={} up={} uv={}",
                        rep.evidence_tier,
                        rep.key_id,
                        rep.rp_id,
                        rep.sign_count,
                        rep.user_present,
                        rep.user_verified
                    );
                }
                Ok(0)
            }
        },
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("veil-presign error: {err}");
            ExitCode::from(1)
        }
    }
}
