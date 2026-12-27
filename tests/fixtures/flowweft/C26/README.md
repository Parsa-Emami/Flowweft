# C26 recovery fixture, version 1

All files here are synthetic and dedicated to the public domain under CC0-1.0. The two CSVs use documentation addresses and nine rows adapted from the [C25 fixture](../C25/README.md), with new IDs. The window comes from C16. No reference labels enter the store.

| Authoritative revision | Batches | Observed flows | Originator bytes | Evaluated flows | Flagged byte counts |
| --- | --- | ---: | ---: | ---: | --- |
| 1 | initial | 6 | 590 | 1 | none |
| 2 | initial and next | 9 | 1821 | 4 | 116 and 1000 |

The first batch includes five historical rows and a 90-byte evaluation row. The second adds three earlier evaluation rows. The historical median is 100 and MAD is 5. The strict threshold excludes 115. All responder counters are zero. The flagged values are statistical findings only.

[cases.json](cases.json) pins the descriptor fields, input hashes, expected snapshots, failures and visible revision at each interruption. [The recovery tests](../../../test_recovery.py) construct corrupt variants in temporary storage, including another valid Parquet object under the wrong content address. They check both partitions independently. See the [drill template](../../../../docs/evidence/batch-template.md) for reproduction and limits.
