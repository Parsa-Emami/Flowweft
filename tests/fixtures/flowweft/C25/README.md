# C25 held-out quality fixture

All files in this folder are synthetic and released under CC0-1.0. They use documentation IP addresses and the repository's C01 CSV layout. The ten TCP flows comprise five historical samples, four held-out samples and one future sample. The supplied reference labels illustrate the arithmetic only.

Median 100 and MAD 5 give the C16 threshold of 115 bytes. The held-out values 115, 116, 1000 and 90 bytes are labelled positive, negative, positive and negative respectively. The strict comparison leaves one observation in each confusion-matrix cell. The future row is excluded. Reordering, overlap, stale binding, invalid session, degree bounds and other negative cases are exercised by [test_temporal_split.py](../../../test_temporal_split.py).

See the [local reproduction instructions](../../../../docs/architecture/BASELINE_EVALUATION.md).
