#![forbid(unsafe_code)]
#![deny(clippy::all)]

use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use veil_presign::{
    exec_verified_command, generate_keypair, hash_file_pinned, load_public_key_file,
    load_secret_key_file, save_public_key_file, save_secret_key_file, sha256_file, sign_payload,
    verify_envelope, verify_tree_manifest, DefenseLayer, ExecGateRequest, HostBinding, HostContext,
    PreSignEnvelope, SignRequest, SubjectKind, VerifyOptions,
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
        secret_key: PathBuf,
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
            out,
            issued_at_unix,
            bind_host,
            bind_inode,
            workload_id,
            cosign_bundle,
        } => {
            let (key_id, signing_key) =
                load_secret_key_file(&secret_key).map_err(|e| e.to_string())?;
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

            let envelope = sign_payload(
                &SignRequest {
                    subject_kind: kind,
                    subject_sha256: pinned.sha256,
                    target_layers: layers,
                    host_binding,
                    monotonic_epoch: epoch,
                    issued_at_unix: issued,
                    expires_at_unix: expires,
                    signer_key_id: key_id,
                    cosign_bundle_sha256,
                },
                &signing_key,
            )
            .map_err(|e| e.to_string())?;

            let serialized = serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
            fs::write(&out, format!("{serialized}\n")).map_err(|e| e.to_string())?;
            println!(
                "signed subject={} kind={} epoch={} out={}",
                subject.display(),
                kind,
                epoch,
                out.display()
            );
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
            let env_raw = fs::read_to_string(&envelope).map_err(|e| e.to_string())?;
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
            let env_raw = fs::read_to_string(&envelope).map_err(|e| e.to_string())?;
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
                let serialized =
                    serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
                fs::write(audit_path, format!("{serialized}\n")).map_err(|e| e.to_string())?;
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
