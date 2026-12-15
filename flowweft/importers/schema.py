"""C07 bounded CSV/Zeek schema mapping, not row normalization or ingestion."""
from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import re
import stat
from typing import Literal, TypedDict

from flowweft.contracts import Budget, ContractError, INPUT_SCHEMA, decode_descriptor

MAX_SAMPLE_BYTES = 24 * 1024
MAX_COLUMNS = 128
MAX_LINE_BYTES = 8192
REQUIRED_FIELDS = tuple(INPUT_SCHEMA["properties"]["mapping"]["required"])
OPTIONAL_FIELDS = ("service",)
PACKET_NAMES = {"frame.number", "frame.time", "frame.len", "packet_id", "packet_length",
                "packet_number", "ip.len", "tcp.seq", "tcp.ack"}
ZEEK_TYPES = {
    "event_time": {"time"}, "src_ip": {"addr"}, "dst_ip": {"addr"},
    "src_port": {"port"}, "dst_port": {"port"}, "transport": {"enum", "string"},
    "duration": {"interval"}, "orig_bytes": {"count"}, "resp_bytes": {"count"},
    "orig_packets": {"count"}, "resp_packets": {"count"}, "service": {"string"},
}
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class SchemaError(ValueError):
    def __init__(self, code: str, fields: tuple[str, ...] = ()):
        self.code = code
        self.fields = fields
        super().__init__(code)


class MappingReceipt(TypedDict):
    schema_version: Literal[1]
    kind: Literal["mapping-receipt"]
    status: Literal["mapped"]
    scope: Literal["schema-only"]
    committed: Literal[False]
    source_format: Literal["csv-flow", "zeek-conn-log"]
    mapping_version: str
    columns: list[str]
    mapping: dict[str, str]
    timestamp_unit: str
    duration_unit: str
    required_fields: list[str]
    optional_unmapped_fields: list[str]


def rejected(code: str, fields: tuple[str, ...] = ()) -> dict:
    return {"schema_version": 1, "kind": "mapping-error", "status": "rejected",
            "scope": "schema-only", "committed": False, "error_code": code,
            "fields": list(fields)}


def _names(columns: list[str]) -> list[str]:
    if (not 1 <= len(columns) <= MAX_COLUMNS or len(set(columns)) != len(columns)
            or any(not 1 <= len(c) <= 128 or c != c.strip() or
                   any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF
                       for ch in c) for c in columns)):
        raise SchemaError("MALFORMED_SOURCE_SCHEMA")
    if PACKET_NAMES.intersection(c.casefold() for c in columns):
        raise SchemaError("PACKET_FLOW_MISMATCH")
    return columns


def _csv_header(sample: str, budget: Budget) -> tuple[list[str], dict[str, str]]:
    # Strict comma-separated CSV only. The first logical record is the header.
    # No row value coercion or guessing of flow semantics.
    try:
        reader = csv.reader(io.StringIO(sample, newline=""), strict=True)
        columns = _names(next(reader, []))
        if reader.line_num != 1:
            raise SchemaError("MALFORMED_SOURCE_SCHEMA")
        for row in reader:
            budget.check()
            if len(row) != len(columns):
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
    except csv.Error:
        raise SchemaError("MALFORMED_SOURCE_SCHEMA") from None
    return columns, {}


def _zeek_header(sample: str, budget: Budget) -> tuple[list[str], dict[str, str]]:
    lines = sample.splitlines()
    if not lines or lines[0] != r"#separator \x09":
        raise SchemaError("UNSUPPORTED_SOURCE_FORMAT")
    columns = None
    types = None
    path_seen = False
    body_seen = False
    close_seen = False
    seen: set[str] = set()
    for line in lines[1:]:
        budget.check()
        if line.startswith("#"):
            key, separator, value = line.partition("\t")
            if not separator:
                key, separator, value = line.partition(" ")
            if not separator or not value or key in seen or close_seen:
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
            if body_seen and key != "#close":
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
            seen.add(key)
            if key == "#path":
                if value != "conn":
                    raise SchemaError("PACKET_FLOW_MISMATCH")
                path_seen = True
            elif key == "#fields":
                # Zeek TSV uses tabs; the frozen C01 fixture uses spaces in directives.
                columns = _names(value.split("\t") if "\t" in value else value.split(" "))
            elif key == "#types":
                types = value.split("\t") if "\t" in value else value.split(" ")
            elif key == "#close":
                close_seen = True
            elif key not in {"#set_separator", "#empty_field", "#unset_field", "#open"}:
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
        else:
            if close_seen or columns is None or types is None or not path_seen:
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
            body_seen = True
            if len(line.split("\t")) != len(columns):
                raise SchemaError("MALFORMED_SOURCE_SCHEMA")
    if not path_seen or columns is None or types is None or len(types) != len(columns):
        raise SchemaError("MALFORMED_SOURCE_SCHEMA")
    return columns, dict(zip(columns, types))


def map_schema(config: object, sample: bytes, budget: Budget | None = None) -> MappingReceipt:
    budget = budget or Budget.start()
    budget.check()
    if not isinstance(config, dict):
        raise SchemaError("INVALID_MAPPING_REQUEST")
    if type(config.get("schema_version")) is not int or config["schema_version"] != 1:
        raise SchemaError("UNSUPPORTED_SCHEMA_VERSION")
    keys = {"schema_version", "source_format", "record_kind", "mapping_version",
            "mapping", "timestamp_unit", "duration_unit"}
    if set(config) != keys:
        raise SchemaError("INVALID_MAPPING_REQUEST")
    if config["record_kind"] != "flow":
        raise SchemaError("PACKET_FLOW_MISMATCH")
    fmt = config["source_format"]
    if fmt not in ("csv-flow", "zeek-conn-log"):
        raise SchemaError("UNSUPPORTED_SOURCE_FORMAT")
    version = config["mapping_version"]
    if not isinstance(version, str) or not SAFE_NAME.fullmatch(version):
        raise SchemaError("INVALID_MAPPING_REQUEST")
    timestamp, duration = config["timestamp_unit"], config["duration_unit"]
    if timestamp not in ("unix_seconds", "utc_milliseconds") or duration not in ("seconds", "milliseconds"):
        raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED", ("timestamp_unit", "duration_unit"))
    if fmt == "zeek-conn-log" and (timestamp, duration) != ("unix_seconds", "seconds"):
        raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED", ("timestamp_unit", "duration_unit"))
    if type(sample) is not bytes or not sample or len(sample) > MAX_SAMPLE_BYTES:
        raise SchemaError("SIZE_LIMIT_EXCEEDED")
    try:
        text = sample.decode("utf-8", errors="strict")
    except UnicodeError:
        raise SchemaError("MALFORMED_SOURCE_SCHEMA") from None
    if (not text.endswith("\n") or "\x00" in text or
            any(len(line.encode("utf-8")) > MAX_LINE_BYTES for line in text.splitlines())):
        raise SchemaError("MALFORMED_SOURCE_SCHEMA")
    columns, types = (_csv_header(text, budget) if fmt == "csv-flow"
                      else _zeek_header(text, budget))
    mapping = config["mapping"]
    if not isinstance(mapping, dict) or mapping.keys() - set(REQUIRED_FIELDS + OPTIONAL_FIELDS):
        raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED")
    missing = tuple(field for field in REQUIRED_FIELDS if field not in mapping)
    invalid = tuple(field for field, column in mapping.items()
                    if not isinstance(column, str) or column not in columns)
    if missing or invalid:
        raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED", missing + invalid)
    if len(set(mapping.values())) != len(mapping):
        duplicate = tuple(field for field, col in mapping.items()
                          if list(mapping.values()).count(col) > 1)
        raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED", duplicate)
    if types:
        wrong = tuple(field for field, col in mapping.items() if types[col] not in ZEEK_TYPES[field])
        if wrong:
            raise SchemaError("FLOW_SCHEMA_MAPPING_REQUIRED", wrong)
    budget.check()
    return {
        "schema_version": 1, "kind": "mapping-receipt", "status": "mapped",
        "scope": "schema-only", "committed": False, "source_format": fmt,
        "mapping_version": version, "columns": columns, "mapping": dict(mapping),
        "timestamp_unit": timestamp, "duration_unit": duration,
        "required_fields": list(REQUIRED_FIELDS),
        "optional_unmapped_fields": [field for field in OPTIONAL_FIELDS if field not in mapping],
    }


def map_wire(raw: bytes) -> MappingReceipt:
    """Strict wire JSON; mapping_config is raw JSON text to reject duplicate keys."""
    budget = Budget.start()
    value = decode_descriptor(raw, budget)
    if not isinstance(value, dict) or set(value) != {"mapping_config", "source_sample"}:
        raise SchemaError("INVALID_MAPPING_REQUEST")
    config, sample = value["mapping_config"], value["source_sample"]
    if not isinstance(config, str) or not isinstance(sample, str):
        raise SchemaError("INVALID_MAPPING_REQUEST")
    try:
        return map_schema(decode_descriptor(config.encode("utf-8"), budget),
                          sample.encode("utf-8"), budget)
    except UnicodeError:
        raise SchemaError("MALFORMED_SOURCE_SCHEMA") from None


def read_local_sample(root: Path, filename: str) -> bytes:
    """Operator-selected trusted root, one literal basename, no symlinks or devices."""
    if not isinstance(filename, str) or not SAFE_NAME.fullmatch(filename):
        raise SchemaError("UNSAFE_SOURCE_PATH")
    directory = handle = None
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        handle = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=directory)
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise SchemaError("UNSAFE_SOURCE_PATH")
        if not 1 <= info.st_size <= MAX_SAMPLE_BYTES:
            raise SchemaError("SIZE_LIMIT_EXCEEDED")
        with os.fdopen(os.dup(handle), "rb") as stream:
            data = stream.read(MAX_SAMPLE_BYTES + 1)
        if len(data) != info.st_size or len(data) > MAX_SAMPLE_BYTES:
            raise SchemaError("MALFORMED_SOURCE_SCHEMA")
        return data
    except OSError:
        raise SchemaError("UNSAFE_SOURCE_PATH") from None
    finally:
        if handle is not None:
            os.close(handle)
        if directory is not None:
            os.close(directory)
