# C15 — versioned deterministic flow features (candidate)

The local owner requests schema flowweft-observed-flow v1 with a fresh one-use workspace-and-schema grant. C14 supplies a consistent, hash-checked snapshot from the authoritative C12 manifest, including exact identity deduplication and rejection of missing, corrupt, legacy or conflicting input. Feature extraction is a separate derived layer: it does not write observations, create findings or modify the manifest. PyArrow reads actual committed Parquet; arithmetic uses Python integers and exact rational components rather than floating point.

Schema v1 defines observed identity/time/endpoint references, duration, direction counters, total bytes and packets, exact bytes/s and packets/s, and response byte share. Integer counters and ratio components are decimal strings to preserve precision in JSON. A zero denominator produces null, not zero or infinity. No arbitrary schema expressions, dynamic code, imputation, learned labels or future-window statistics are supported. The schema is closed and canonically hashed. Every unique observed flow yields one row sorted by flow_id. The semantic feature table hash covers schema hash and rows; source partition IDs, workspace, revision and input/duplicate counts are separately retained in the receipt. Reordering or repeating identical observations preserves the table hash, while changed measurements affect it. Identical partition and schema reconstruct the same receipt after restart.

The C14 budget and limits remain in effect; this layer adds 10,000 unique feature rows and 8 MiB canonical table limit. Exceeding any limit rejects the entire request. No valid observations returns a typed zero-row receipt with an explicit no_valid_observations status. No inference or detector result is created. The local CLI is the supported engine path; general browser access is not introduced. There is no persistent feature cache or new SQL schema. A later detector must bind the exact schema and partition set and select its time window without future leakage.

```sh
uv run --frozen python -m flowweft.importers.identity_batch features --store /private/store --workspace ws-c04-synthetic --feature-schema flowweft-observed-flow --feature-version 1
uv run --frozen python -m pytest tests/test_features.py
```

Tests exercise real committed partition extraction, exact reference calculations and hashes, fresh process restart, reordered/repeated inputs, changed measurements, zero denominators, large exact counters, unavailable provider, missing/legacy/corrupt partitions, unsupported schema, invalid observation, bounded output and scoped authorization. C15 acceptance requires exact CI and C14 dependency acceptance; C16 owns statistical detection and threshold calibration.
