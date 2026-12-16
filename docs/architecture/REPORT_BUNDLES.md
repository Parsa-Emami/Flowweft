# C22 — reproducible signed private report (candidate)

A report is canonical ASCII JSON with immutable source bytes (base64), exact source/partition/result digests, original mapping and parser versions, observed batch result with coverage and quarantine, separately derived feature schema/table, detector version/policy, inference and explanations, and explicit limitations. Same committed revision and time windows reproduce identical report bytes and SHA-256. The signed envelope adds explicit issuance and expiry times, a pinned Ed25519 public key fingerprint and signature over a domain-separated canonical-body SHA-256. Identical report, key and validity interval produce identical envelope bytes. The trusted key is provisioned independently; a key included in an incoming document never establishes trust. Node's existing pinned crypto provider handles Ed25519, with no new dependency or remote service.

The verifier authenticates the envelope, then uses a fresh private temporary store and the real parser, pinned Parquet, C15 features and C16/C17 inference to reproduce and compare the entire report. Missing or changed evidence cannot produce verified success even with a valid signer. Expiry/future issue time is rejected; max validity 24h. One accepted report stream per private authority directory/workspace and independently pinned key. The separate single-writer authority atomically publishes only a strictly greater observation revision, after checking the previous signature (even if expired), new validity and filesystem identity. No stale/replayed report or newer fork with a changed committed history prefix can replace prior accepted bytes. Real process-kill tests cover before/after replace and after sync. Same-UID hostile rewriting/deletion, trust-key rotation, OS clock integrity and physical power-loss recovery are not claimed.

**Private data warning:** this unredacted bundle contains actual source bytes and IPs. Never publish it. C23 owns redaction; analyst labels are not part of this C22 detector report. Bounds: 16 batches, 8 MiB source, 10,000 declared source rows, 32 MiB envelope. No legacy batches, partial missing evidence or unsupported versions. Existing inference insufficient-history/no-evaluation errors remain explicit. Local owner CLI only; no new HTTP endpoint or write to observed authority.

Owner setup (private existing directory, shell umask 077; keys are generated locally, never committed):
```sh
umask 077
node -e 'const c=require("node:crypto"),f=require("node:fs");const k=c.generateKeyPairSync("ed25519");f.writeFileSync("sign.der",k.privateKey.export({format:"der",type:"pkcs8"}),{flag:"wx",mode:384});f.writeFileSync("trust.der",k.publicKey.export({format:"der",type:"spki"}),{flag:"wx",mode:384})'
mkdir -m 700 accepted
NOW=$(date +%s)
uv run --frozen python -m flowweft.export.bundle build --workspace ws-c04-synthetic --store /private/store --private-key /private/keys/sign.der --revision 1 --baseline-start 2025-10-09T08:53:20.000Z --baseline-end 2025-10-09T08:53:30.000Z --evaluation-end 2025-10-09T08:53:40.000Z --issued-at "$NOW" --expires-at "$((NOW+3600))" > report.json
uv run --frozen python -m flowweft.export.bundle verify --workspace ws-c04-synthetic --bundle report.json --trusted-key /private/keys/trust.der
uv run --frozen python -m flowweft.export.bundle accept --workspace ws-c04-synthetic --bundle report.json --trusted-key /private/keys/trust.der --accepted-root accepted
```
Use a private 0700 working directory; do not redirect over a previously accepted report. Transfer the public trust key independently. Example needs actual C16-style history and evaluation. Source bytes are reproduced in an automatically removed temporary directory; secure erasure is not guaranteed. Exact C22 CI remains required.
