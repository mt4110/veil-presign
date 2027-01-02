# veil-presign

Fail-closed, pure-Rust (`#![forbid(unsafe_code)]`) pre-execution and pre-load cryptographic admission gate for the Veil L1–L7 defense stack.

## Purpose

Build-time provenance (SLSA + Cosign) proves how an artifact was built, while `veil-presign` enforces **local pre-execution and pre-load verification** right before a binary is spawned or a policy / MCP manifest / script / migration / decoy pack is loaded:

- **Domain-separated `PreSignEnvelope v1`** (`VEIL_PRESIGN_V1\n` + fixed-order canonical JSON) signed with Ed25519 (`ed25519-dalek` `verify_strict`).
- **Rollback protection**: strictly enforces `monotonic_epoch >= min_monotonic_epoch` and `issued_at_unix <= now < expires_at_unix`.
- **Host & inode binding**: optional `os`, `arch`, `workload_id`, and Linux `(dev, ino)` pinning.
- **Linux TOCTOU-resistant `exec-gate`**: pins the target with `O_PATH | O_NOFOLLOW | O_CLOEXEC`, rejects symlinks and world-writable files, streams SHA-256 from `/proc/self/fd/<opath_fd>`, verifies the envelope, and executes `/proc/self/fd/<read_fd>` with zero `unsafe` code.
- **Heterogeneous Hardware Root of Trust (`KeyTrustBundleV2`, TPM 2.0, FIDO2, PIV, Apple SE)**: root-signed trust bundles (`veil-presign.trust-bundle.v2`, domain-separated from v1 to prevent scope-stripping downgrades) bind strict ASCII `--purpose-scope` claims per key with fail-closed verification. Supports heterogeneous hardware RoT verification across TCG TPM 2.0 (`TPMS_ATTEST` Quote + SHA-256 PCR selection/digest + restricted AK attributes), pure-Rust `#![forbid(unsafe_code)]` Linux `/dev/tpmrm0` NV-safe device transport (`trust tpm2-transient-quote`: read-only `TPM2_GetCapability`/`TPM2_PCR_Read` + transient `TPM2_CreatePrimary`/`TPM2_Quote`/`TPM2_FlushContext` + post-flush `TPM_CAP_HANDLES` verification with 0 NV writes and 0 residual handles), CTAP2/FIDO2 (`authenticatorData || clientDataHash` ES256 with `UP`/`UV` and no cloud-sync `BE`/`BS` flags), NIST SP 800-73-4 PIV, and Apple Secure Enclave low-S P-256 ECDSA attestations, plus read-only host discovery (`trust probe-hw --tpm2-cap`).
- **Direct production-code Kani proofs (Lv 61)**: `src/kani_proofs.rs` formally verifies the actual production temporal, epoch, host-binding, constant-time digest, hex codec, layer canonicalization, and canonical-byte framing functions directly, complemented by `tests/lv61_property_fuzz.rs`.

## CLI Usage

```bash
# 1. Generate Ed25519 keypair (0600 secret key)
veil-presign keygen --key-id prod-root-1 --out-secret root.secret.json --out-public root.public.json

# 2. Sign a binary, policy, or MCP manifest
veil-presign sign \
  --subject ./os-defense-policy.v1.json \
  --kind policy \
  --layers L2,L5,L7 \
  --epoch 1 \
  --ttl-secs 86400 \
  --secret-key root.secret.json \
  --out os-defense-policy.v1.envelope.json

# 3. Verify before load (fail-closed)
veil-presign verify \
  --envelope os-defense-policy.v1.envelope.json \
  --subject ./os-defense-policy.v1.json \
  --public-key root.public.json \
  --min-epoch 1 \
  --kind policy \
  --require-layer L5 \
  --json

# 4. Execute a verified binary through the pinned-fd exec-gate
veil-presign exec-gate \
  --envelope ./tool.envelope.json \
  --public-key root.public.json \
  --min-epoch 1 \
  --require-layer L2 \
  -- /usr/local/bin/tool --version

# 5. Audit a tree manifest in one fail-closed pass
veil-presign audit-tree \
  --manifest ./manifest.json \
  --public-key root.public.json \
  --min-epoch 1 \
  --json

# 6. External signer & hardware Root of Trust attestation (Apple SE v2 / Linux TPM 2.0 & FIDO2 HID)
veil-presign sign \
  --subject ./policy.json \
  --kind policy \
  --layers L1,L6 \
  --epoch 1 \
  --key-id hub-se-1 \
  --signer-cmd /path/to/veil-se-signer \
  --se-public-key ./se.public.json \
  --out ./policy.envelope.json

# Linux HW Root of Trust external signer with pinned key & purpose scope:
veil-presign sign \
  --subject ./policy.json \
  --kind policy \
  --layers L1,L5 \
  --epoch 1 \
  --key-id linux-tpm2-backup \
  --signer-socket /run/veil-hw-signer.sock \
  --linux-hw-public-key ./linux-hw.public.json \
  --purpose-scope backup \
  --attestation-out ./attestation.report.json \
  --out ./policy.envelope.json
# Reference stdio signer for software testing:
# veil-presign signer-stdio --secret-key root.secret.json

# 7. Automated key rotation, Kill-Switch & purpose-scoped `KeyTrustBundleV2`
# Pass `--purpose-scope` on init/rotate to emit domain-separated `veil-presign.trust-bundle.v2`;
# scoped v2 keys fail closed unless `verify-envelope` supplies a matching `--purpose-scope`.
veil-presign trust init \
  --authority-secret root.secret.json \
  --device-key macbook=macbook-k1.public.json \
  --purpose-scope backup,log_ship \
  --out trust-bundle.json

veil-presign trust rotate \
  --bundle trust-bundle.json \
  --authority-secret root.secret.json \
  --device-id macbook \
  --new-public-key macbook-k2.public.json \
  --purpose-scope proxy_mesh \
  --grace-secs 3600 \
  --out trust-bundle.json

veil-presign trust revoke \
  --bundle trust-bundle.json \
  --authority-secret root.secret.json \
  --device-id macbook \
  --reason lost_device_killswitch \
  --out trust-bundle.json

veil-presign trust verify-bundle \
  --bundle trust-bundle.json \
  --authority-public-key root.public.json \
  --min-bundle-epoch 1 \
  --json

veil-presign trust verify-envelope \
  --bundle trust-bundle.json \
  --authority-public-key root.public.json \
  --min-bundle-epoch 1 \
  --envelope policy.envelope.json \
  --subject ./policy.json \
  --purpose-scope backup \
  --max-offline-staleness-secs 3600 \
  --last-sync-unix 1800000000 \
  --json

# 8. Read-only host hardware Root of Trust probe & TPM 2.0 / FIDO2 verification
veil-presign trust probe-hw
veil-presign trust probe-hw --tpm2-cap --json

veil-presign trust tpm2-quote-verify \
  --attestation ./tpm2-quote.attest.json \
  --public-key ./tpm2-ak.public.json \
  --expected-extra-data-hex <64-hex-sha256> \
  --expected-pcr-digest-hex <64-hex-sha256> \
  --expected-pcrs 0,4,7 \
  --json

veil-presign trust tpm2-transient-quote \
  --software-ref \
  --pcrs 0,7 \
  --json
# On Linux with /dev/tpmrm0 access (NV-safe, transient handle flushed immediately):
# veil-presign trust tpm2-transient-quote --device /dev/tpmrm0 --hierarchy null --pcrs 0,7 --json

veil-presign trust fido2-verify \
  --assertion ./fido2.assertion.json \
  --public-key ./fido2.public.json \
  --rp-id veil.example.internal \
  --expected-client-hash-hex <64-hex-sha256> \
  --require-uv \
  --json
```

## License

Dual-licensed under MIT or Apache-2.0.
