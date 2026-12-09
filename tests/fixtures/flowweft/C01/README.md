# C01 synthetic fixtures

All data in this directory is repository-authored synthetic test data, created for FlowWeft C01 and released under **CC0-1.0**. It contains no user traffic, real host addresses, credentials, customer records or third-party corpus.

The documentation-only fixture set uses the RFC 5737 IPv4 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fixed timestamps. `flows.csv` and `conn.log` describe the same three flow observations. `reordered-duplicate.csv` replays those observations in a different order and repeats one row. `invalid-mapping.csv` omits a required destination-port field; `invalid-row.csv` contains a negative duration. `expected-output.json` freezes the expected contract, including stable flow IDs and rejection semantics.

These files define expected behavior only. They do not prove that a parser, engine, detector, storage adapter, export or recovery implementation exists or has passed runtime tests.
