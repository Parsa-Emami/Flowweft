# Verify a signed local distribution

Use a **previously trusted checkout** of this verifier. Do not run scripts from an unverified archive. The [local packager](ARTIFACTS.md) generates unsigned files. A signature from a separate trusted release process is required for this check. No public signing key or authenticated release is asserted here.

## Trust inputs

Obtain the release operator's Ed25519 public key in SPKI DER form, its SHA-256 fingerprint and the current minimum authorized release revision through an independent channel. Never take them from the incoming package. Stop if those values cannot be authenticated. Keep the public key and signature outside the candidate directory.

Choose a persistent, empty, owner-only directory (mode 0700) for accepted receipts on first use. Keep it separate from the release files, data store, labels, grants and keys. Protect and back up this directory. Deleting its contents or restoring a stale copy loses the local revision history. Set the host clock accurately.

## Verify before use

Run the command from trusted source on Linux using the pinned Node runtime and `flock`. Set the six shell variables to the downloaded release directory, detached proof file, trusted key file, independently obtained lowercase fingerprint, minimum positive revision and existing private receipts directory respectively.

```sh
node scripts/verify-release.mjs "$RELEASE_DIR" "$PROOF_JSON" "$TRUSTED_DER" "$KEY_SHA256" "$MIN_REVISION" "$RECEIPTS"
```

A zero exit and `"accepted":true` identify the exact release ID, source commit, source tree and revision. The verifier checks the detached signature, validity window, release floor, prior accepted revision, seven C31 payload hashes and the source identity in provenance. It saves the signed proof in `accepted-release.json` under an exclusive writer lock. A later attempt to accept the same revision fails. Keep the verified files immutable between verification and installation. Never extract to a live store.

On failure, retain the last accepted proof and package. A crash may leave an incomplete staging file or a committed receipt without a success response. Stop and compare the signed proof, current receipt and release IDs before recovery. Keep the original receipt history intact. An unexpected key change requires a separate trusted transition.

## Signer format

A detached proof is a UTF-8 JSON object with the keys `record` and `signature` in that order. The record fields in order are `schema_version` (1), `kind` (`flowweft-distribution`), `key_sha256`, `revision`, `issued_at`, `expires_at`, `release_id`, `source_commit` and `source_tree`. Times are integer Unix seconds. Revision is a monotonically increasing positive safe integer. The release ID is the lowercase SHA-256 of the exact `SHA256SUMS.txt` bytes.

Serialize the record with `JSON.stringify(record, null, 2) + "\n"` and sign those bytes with Ed25519. Encode the signature using standard padded base64 and serialize the whole envelope the same way. The verifier accepts no private key. The disposable keys in the regression suite have no release authority.

## Switch binaries while retaining data

Stop writers. Preserve a complete verified backup of the workspace and related owner data. Extract to a fresh versioned directory and follow the [artifact guide](ARTIFACTS.md). Test the candidate against a private copy including the latest accepted revision, observations and separate statistical results before switching. Retain the previous binary and backup.

A return to an earlier binary requires a **newer signed release revision** naming the earlier package and proof that the older reader can read the latest data. Never restore an older manifest to force compatibility. If the previous reader cannot preserve current data, keep the compatible reader and repair forward.

The regression uses two local builds of the same supported format, a disposable signer and real unpacked engines. It checks that a fourteenth observation committed at workspace revision 6 survives a switch back to the earlier reader. This does not establish cross-version compatibility for arbitrary packages or a trusted public distribution.
