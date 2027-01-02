#![forbid(unsafe_code)]
#![deny(clippy::all)]

use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use veil_presign::rotation::{
    init_trust_bundle, load_trust_bundle_file, normalize_purpose_scopes, revoke_device_key,
    rotate_device_key, save_trust_bundle_file, verify_envelope_with_trust_bundle_scoped,
    verify_trust_bundle, write_atomic_regular_file, ManagedDeviceKey, OfflineSyncPolicy,
};
use veil_presign::{
    decode_hex_fixed, encode_hex, exec_verified_command, execute_transient_attestation_quote,
    generate_keypair, handle_stdio_signer_request, hash_file_pinned, load_fido2_assertion_file,
    load_fido2_public_key_file, load_linux_hw_public_key_file, load_public_key_file,
    load_se_public_key_file, load_secret_key_file, load_tpm2_public_key_file,
    load_tpm2_quote_attestation_file, probe_linux_hw_rot, probe_linux_hw_rot_with_tpm2_cap,
    read_bounded, save_public_key_file, save_secret_key_file, save_tpm2_public_key_file,
    save_tpm2_quote_attestation_file, sha256_bytes, sha256_file, sign_payload,
    sign_payload_external_with_verifier, verify_envelope, verify_fido2_assertion,
    verify_tpm2_quote_attestation_struct, verify_tree_manifest, AppleSecureEnclaveVerifier,
    DefenseLayer, ExecGateRequest, ExternalSignOptions, ExternalSignerTransport,
    HardwareAttestationVerifier, HostBinding, HostContext, LinuxHwAttestationVerifier,
    NvSafeDeviceTpm2Transport, PcrSelectionSha256, PreSignEnvelope, SignRequest,
    SocketTpm2Transport, SoftwareTpm2ReferenceDevice, SubjectKind, Tpm2TransientHierarchy,
    VerifyOptions, DEFAULT_SIGNER_TIMEOUT_MS, DEFAULT_TPM2_PERSISTENT_AK_HANDLE,
    DEFAULT_TPM2_SOCKET_TIMEOUT_MS, MAX_SIGNER_RESPONSE_BYTES,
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
