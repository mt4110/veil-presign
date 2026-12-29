# veil-presign

Fail-closed, pure-Rust (`#![forbid(unsafe_code)]`) pre-execution and pre-load cryptographic admission gate for the Veil L1–L7 defense stack.

## Purpose

Build-time provenance (SLSA + Cosign) proves how an artifact was built, while `veil-presign` enforces **local pre-execution and pre-load verification** right before a binary is spawned or a policy / MCP manifest / script / migration / decoy pack is loaded:

- **Domain-separated `PreSignEnvelope v1`** (`VEIL_PRESIGN_V1\n` + fixed-order canonical JSON) signed with Ed25519 (`ed25519-dalek` `verify_strict`).
- **Rollback protection**: strictly enforces `monotonic_epoch >= min_monotonic_epoch` and `issued_at_unix <= now < expires_at_unix`.
- **Host & inode binding**: optional `os`, `arch`, `workload_id`, and Linux `(dev, ino)` pinning.
- **Linux TOCTOU-resistant `exec-gate`**: pins the target with `O_PATH | O_NOFOLLOW | O_CLOEXEC`, rejects symlinks and world-writable files, streams SHA-256 from `/proc/self/fd/<opath_fd>`, verifies the envelope, and executes `/proc/self/fd/<read_fd>` with zero `unsafe` code.
- **Direct production-code Kani proofs**: `src/kani_proofs.rs` verifies the actual production temporal, epoch, host-binding, constant-time digest, hex codec, layer canonicalization, and canonical-byte framing functions directly.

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

# 6. External signer & Apple Secure Enclave v2 hardware attestation
veil-presign sign \
  --subject ./policy.json \
  --kind policy \
  --layers L1,L6 \
  --epoch 1 \
  --key-id hub-se-1 \
  --signer-cmd /path/to/veil-se-signer \
  --se-public-key ./se.public.json \
  --out ./policy.envelope.json
# Reference stdio signer for software testing:
# veil-presign signer-stdio --secret-key root.secret.json

# 7. Automated key rotation & cross-device Kill-Switch (`KeyTrustBundleV1`)
veil-presign trust init \
  --authority-secret root.secret.json \
  --device-key macbook=macbook-k1.public.json \
  --out trust-bundle.json

veil-presign trust rotate \
  --bundle trust-bundle.json \
  --authority-secret root.secret.json \
  --device-id macbook \
  --new-public-key macbook-k2.public.json \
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
  --max-offline-staleness-secs 3600 \
  --last-sync-unix 1800000000 \
  --json
```

## License

Dual-licensed under MIT or Apache-2.0.
