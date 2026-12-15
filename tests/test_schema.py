from copy import deepcopy
import json
from pathlib import Path

import pytest

from flowweft.contracts import Budget, ContractError
from flowweft.importers.schema import (
    MAX_SAMPLE_BYTES, SchemaError, map_schema, map_wire, read_local_sample,
)
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CONFIG = json.loads((FIXTURES / "C07/mapping.json").read_text())
CSV = (FIXTURES / "C01/flows.csv").read_bytes()
ZEEK = (FIXTURES / "C01/conn.log").read_bytes()
NEGATIVE = json.loads((FIXTURES / "C07/negative.json").read_text())


def test_explicit_csv_and_zeek_mappings_match_semantic_fields():
    csv = map_schema(CONFIG, CSV)
    zeek = map_schema({**CONFIG, "source_format": "zeek-conn-log"}, ZEEK)
    assert csv["mapping"] == zeek["mapping"] == CONFIG["mapping"]
    assert csv["required_fields"] == zeek["required_fields"]
    assert not csv["committed"] and not zeek["committed"]
    assert csv["scope"] == "schema-only"
    assert "id.resp_p" in csv["columns"]


@pytest.mark.parametrize("case", NEGATIVE, ids=lambda case: case["id"])
def test_negative_explicit_mapping(case):
    config = deepcopy(CONFIG)
    config.update(case.get("patch", {}))
    config["mapping"].update(case.get("mapping_patch", {}))
    if "remove" in case:
        config["mapping"].pop(case["remove"])
    with pytest.raises(SchemaError, match=case["code"]):
        map_schema(config, CSV)


def test_missing_source_column_reports_semantic_field():
    with pytest.raises(SchemaError, match="FLOW_SCHEMA_MAPPING_REQUIRED") as error:
        map_schema(CONFIG, (FIXTURES / "C01/invalid-mapping.csv").read_bytes())
    assert error.value.fields == ("dst_port",)


@pytest.mark.parametrize("source", [b"\xff\n", b'a,"broken\n', b"a,a\n", b"a,b\none\n",
                                    b"a,b", b"a,\x00\n", b"a," + b"x"*9000 + b"\n"])
def test_malformed_source(source):
    with pytest.raises(SchemaError, match="MALFORMED_SOURCE_SCHEMA"):
        map_schema(CONFIG, source)


def test_packet_shape_and_zeek_non_conn_are_rejected():
    with pytest.raises(SchemaError, match="PACKET_FLOW_MISMATCH"):
        map_schema(CONFIG, b"frame.number,frame.len\n1,60\n")
    with pytest.raises(SchemaError, match="PACKET_FLOW_MISMATCH"):
        map_schema({**CONFIG, "source_format": "zeek-conn-log"}, ZEEK.replace(b"#path conn", b"#path dns"))


def test_zeek_types_and_units_are_explicit():
    config = {**CONFIG, "source_format": "zeek-conn-log"}
    with pytest.raises(SchemaError, match="FLOW_SCHEMA_MAPPING_REQUIRED"):
        map_schema(config, ZEEK.replace(b"addr port addr", b"addr string addr"))
    with pytest.raises(SchemaError, match="FLOW_SCHEMA_MAPPING_REQUIRED"):
        map_schema({**config, "duration_unit": "milliseconds"}, ZEEK)
    with pytest.raises(SchemaError, match="MALFORMED_SOURCE_SCHEMA"):
        map_schema(config, ZEEK.replace(b"#types time", b"#other time"))


def test_size_and_safe_path(tmp_path):
    with pytest.raises(SchemaError, match="SIZE_LIMIT_EXCEEDED"):
        map_schema(CONFIG, b"x" * (MAX_SAMPLE_BYTES + 1))
    (tmp_path / "flow.csv").write_bytes(CSV)
    assert read_local_sample(tmp_path, "flow.csv") == CSV
    (tmp_path / "link.csv").symlink_to(tmp_path / "flow.csv")
    for name in ("../flow.csv", "/flow.csv", "link.csv", ".", "sub/flow.csv"):
        with pytest.raises(SchemaError, match="UNSAFE_SOURCE_PATH"):
            read_local_sample(tmp_path, name)


def test_wire_preserves_duplicate_key_rejection():
    wire = {"mapping_config": json.dumps(CONFIG), "source_sample": CSV.decode()}
    assert map_wire(json.dumps(wire).encode())["status"] == "mapped"
    wire["mapping_config"] = '{"schema_version":1,"schema_version":1}'
    with pytest.raises(ContractError, match="MALFORMED_JSON"):
        map_wire(json.dumps(wire).encode())


def test_interrupted_mapping_never_changes_existing_authority(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    descriptor, result, source = synthetic_batch()
    workspace = descriptor["workspace_id"]
    authority = LocalAuthority()
    store = MetadataStore(root, workspace, authority)
    store.commit(authority.issue(workspace, "op-c07", "commit"), "op-c07",
                 descriptor, result, source)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    with pytest.raises(ContractError, match="CANCELLED"):
        map_schema(CONFIG, CSV, Budget(deadline=10, clock=lambda: 0, cancelled=lambda: True))
    assert map_schema(CONFIG, CSV)["committed"] is False
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before
    assert store.recover(authority.issue(workspace, "recover", "recover"))["revision"] == 1
