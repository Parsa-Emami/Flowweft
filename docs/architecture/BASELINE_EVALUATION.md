# C25 held-out baseline evaluation

The owner runs the existing C15 feature extractor and C16 byte-volume detector against a committed local store. Independent session assignments and reference classes enter the evaluator on standard input. The detector receives only its original time windows and reads observed flows. The evaluator compares its predictions with the held-out labels and emits one aggregate JSON result. It leaves the observations, analyst labels and store manifest unchanged.

## Reproduce the synthetic example

Use the repository root after setup on Linux with Bash. The example creates an isolated temporary directory. It never opens an existing store.

~~~bash
set -eu
umask 077
scratch=$(mktemp -d)
mkdir -m 700 "$scratch/store" "$scratch/input"
fixtures=tests/fixtures/flowweft/C25
install -m 600 "$fixtures"/{descriptor.json,flows.csv} "$scratch/input/"
uv run --frozen python -m flowweft.importers.identity_batch partition-commit \
  --workspace ws-c25-synthetic --store "$scratch/store" \
  --input-root "$scratch/input" --descriptor descriptor.json --source flows.csv
uv run --frozen python -m benchmarks.evaluate \
  --store "$scratch/store" --workspace ws-c25-synthetic < "$fixtures/reference.json"
~~~

The example has five historical flows in four sessions. Four held-out flows belong to three other sessions. One future row is excluded. The detector flags two held-out flows. Each confusion-matrix cell has count one. Precision, recall, specificity and F1 are all 1/2. These deliberately balanced synthetic outcomes provide an arithmetic check. They cannot establish field accuracy.

## Supply another reference

Use the existing local engine's features command to get stable flow IDs, UTC times and the exact semantic table hash.

~~~bash
uv run --frozen python -m flowweft.importers.identity_batch features \
  --store "$scratch/store" --workspace ws-c25-synthetic
~~~

Follow the [version 1 reference](../../tests/fixtures/flowweft/C25/reference.json). Preserve its field names. Provide the matching workspace and feature-table hash. For every unique flow starting inside the two windows, supply exactly one flow ID, a non-empty session ID and a label. Assign sessions from independent records before scoring. Reusing a session across windows rejects the entire evaluation. Session IDs have the same syntax as workspace IDs. No graph edges or nested session references are accepted.

Historical labels must be null. Holdout labels are "positive", "negative" or null. A positive reference means the evaluator expects a statistical finding. No label is interpreted as a confirmed attack. Unlabelled rows and transports with insufficient history are excluded from scoring and counted separately, with insufficient history taking precedence. Ratios keep their integer numerators and denominators. An undefined ratio is null. Zero scorable rows fail explicitly.

Each UTC window includes the start and excludes the end. The holdout begins exactly at baseline_end. Flows must finish by the end of their own window. Both snapshots must match on workspace, revision, feature table, schema and partitions. Equivalent input order preserves the split and quality. Physical provenance can change when source bytes change.

References are bounded to 3 MiB, 10,000 rows and 256 rows per session. Over-limit input returns a nonzero exit, a truncated status on stderr and no partial metrics. Cancellation and deadlines also discard the result. The cooperative budget covers computation after stdin has been read, with a maximum of 10 seconds. It cannot interrupt a blocked input stream or an individual native read. Keep workspace IDs, reference hashes and partition metadata private. Incorrect session assignments, selection bias and repeated tuning on the same holdout can invalidate conclusions.
