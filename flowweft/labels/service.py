"""C18 bounded, durable analyst classification history.

Only a trusted local owner can label a verified observed flow. The label
journal has its own atomic publication boundary; no feature, observation,
inference or train/test split writer is reachable through this service.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, TypedDict

from flowweft.core.lineage import bind_features
from flowweft.features.extract import extract_features, SCHEMA_SCOPE
from flowweft.storage.metadata import (
    MetadataStore, StorageError, LOCKFILE, STAGE, NOFOLLOW, _decode, _hash, _id,
    canonical, digest,
)
from flowweft.storage.parquet import ParquetStore

JOURNAL = "labels.json"
MAX_LABELS = 256
MAX_JOURNAL = 512 * 1024
CLASSES = ("benign", "suspicious", "confirmed_attack", "unknown")
LIST_SCOPE = "labels"


class LabelRequest(TypedDict):
    flow_id: str
    classification: str
    previous_label_id: str | None


def _request(value: object) -> LabelRequest:
    if (not isinstance(value, dict) or set(value) != {"flow_id", "classification", "previous_label_id"}
            or not _hash(value["flow_id"]) or not isinstance(value["classification"], str)
            or value["classification"] not in CLASSES
            or (value["previous_label_id"] is not None and not _hash(value["previous_label_id"]))):
        raise StorageError("LABEL_INVALID_REQUEST")
    return value


def _directory(path: Path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        try:
            MetadataStore._private(fd, directory=True)
            info = os.fstat(fd)
            return info.st_dev, info.st_ino
        finally:
            os.close(fd)
    except OSError:
        raise StorageError("UNSAFE_STORAGE_PATH") from None


class LabelService:
    def __init__(self, store: ParquetStore, root: Path, *,
                 checkpoint: Callable[[str], None] = lambda _: None):
        self.store = store
        self.root = Path(root)
        self.port = MetadataStore(self.root, store.workspace, store.authority)
        self.checkpoint = checkpoint

    def _roots(self):
        # Separate directories, not aliases or children of one another. Never
        # create the journal inside the authoritative observation store.
        observed = self.store.root.resolve()
        labels = self.root.resolve()
        binding = _directory(self.root)
        if (binding == _directory(self.store.root) or labels == observed
                or labels in observed.parents or observed in labels.parents):
            raise StorageError("UNSAFE_STORAGE_PATH")
        return binding

    def _source_binding(self):
        capture: dict = {}
        receipt = extract_features(
            self.store, self.store.authority.issue(self.store.workspace, SCHEMA_SCOPE, "features"),
            _lineage=capture,
        )
        return bind_features(receipt, capture, self.store.workspace)

    def _state(self, fd: int, source: dict) -> dict:
        names = set(os.listdir(fd))
        if any(name not in (LOCKFILE, JOURNAL) and not STAGE.fullmatch(name) for name in names):
            raise StorageError("UNSAFE_STORAGE_PATH")
        if JOURNAL not in names:
            state = {"schema_version": 1, "workspace_id": self.store.workspace,
                     "revision": 0, "events": []}
        else:
            state = _decode(self.port._read(fd, JOURNAL, MAX_JOURNAL))
        if (not isinstance(state, dict) or set(state) != {"schema_version", "workspace_id", "revision", "events"}
                or type(state["schema_version"]) is not int or state["schema_version"] != 1
                or type(state["revision"]) is not int or not isinstance(state["events"], list)
                or not 0 <= state["revision"] == len(state["events"]) <= MAX_LABELS):
            raise StorageError("LABEL_JOURNAL_CORRUPT")
        if state["workspace_id"] != self.store.workspace:
            raise StorageError("ACCESS_DENIED")
        latest = {}
        operations = set()
        previous_event = None
        for sequence, event in enumerate(state["events"], 1):
            if (not isinstance(event, dict) or set(event) != {
                    "label_id", "kind", "schema_version", "workspace_id", "sequence",
                    "operation_id", "analyst_uid", "request", "source", "previous_event_id"}
                    or not _hash(event["label_id"]) or event["kind"] != "analyst-classification"
                    or type(event["schema_version"]) is not int or event["schema_version"] != 1
                    or event["workspace_id"] != self.store.workspace
                    or type(event["sequence"]) is not int or event["sequence"] != sequence
                    or not _id(event["operation_id"]) or event["operation_id"] in operations
                    or type(event["analyst_uid"]) is not int or event["analyst_uid"] < 0
                    or event["previous_event_id"] != previous_event
                    or digest(canonical({k:v for k,v in event.items() if k != "label_id"})) != event["label_id"]):
                raise StorageError("LABEL_JOURNAL_CORRUPT")
            request = _request(event["request"])
            flow = request["flow_id"]
            if (request["previous_label_id"] != latest.get(flow)
                    or flow not in source["observations"]
                    or canonical(event["source"]) != canonical(source["observations"][flow])):
                raise StorageError("LABEL_SOURCE_MISMATCH")
            latest[flow] = event["label_id"]
            operations.add(event["operation_id"])
            previous_event = event["label_id"]
        # Remove only recognized, verified-private incomplete stages.
        stages = [name for name in names if STAGE.fullmatch(name)]
        for name in stages:
            item = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=fd)
            try:
                self.port._private(item)
            finally:
                os.close(item)
        for name in stages:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
        return state

    def _publish(self, fd: int, state: dict):
        data = canonical(state)
        if len(data) > MAX_JOURNAL:
            raise StorageError("LABEL_LIMIT")
        stage = self.port._stage(fd, data)
        self.checkpoint("before_label_replace")
        os.replace(stage, JOURNAL, src_dir_fd=fd, dst_dir_fd=fd)
        self.checkpoint("after_label_replace")
        os.fsync(fd)
        self.checkpoint("after_label_sync")

    def record(self, token: str | None, operation: str, request: object) -> dict:
        self.store.authority.consume(token, self.store.workspace, operation, "label-write")
        value = _request(request)
        binding = self._roots()
        with self.port._locked() as fd:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != binding:
                raise StorageError("UNSAFE_STORAGE_PATH")
            source = self._source_binding()
            state = self._state(fd, source)
            flow = value["flow_id"]
            if flow not in source["observations"]:
                raise StorageError("LABEL_FLOW_NOT_FOUND")
            for event in state["events"]:
                if event["operation_id"] == operation:
                    if canonical(event["request"]) != canonical(value) or event["analyst_uid"] != os.geteuid():
                        raise StorageError("IDEMPOTENCY_CONFLICT")
                    return self._receipt(event, state["revision"], "replayed")
            latest = next((e["label_id"] for e in reversed(state["events"])
                           if e["request"]["flow_id"] == flow), None)
            if latest != value["previous_label_id"]:
                raise StorageError("LABEL_STALE_REVISION")
            if state["revision"] >= MAX_LABELS:
                raise StorageError("LABEL_LIMIT")
            body = {"schema_version": 1, "kind": "analyst-classification",
                    "workspace_id": self.store.workspace, "sequence": state["revision"] + 1,
                    "operation_id": operation, "analyst_uid": os.geteuid(),
                    "request": dict(value), "source": source["observations"][flow],
                    "previous_event_id": state["events"][-1]["label_id"] if state["events"] else None}
            event = {"label_id": digest(canonical(body)), **body}
            state["events"].append(event)
            state["revision"] += 1
            self._publish(fd, state)
            return self._receipt(event, state["revision"], "committed")

    @staticmethod
    def _receipt(event: dict, revision: int, status: str) -> dict:
        return {"schema_version": 1, "kind": "analyst-label-receipt", "status": status,
                "label_revision": revision, "label": event, "label_committed": True,
                "observations_committed": False, "split_metadata_changed": False}

    def list_labels(self, token: str | None) -> dict:
        self.store.authority.consume(token, self.store.workspace, LIST_SCOPE, "label-read")
        binding = self._roots()
        with self.port._locked() as fd:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != binding:
                raise StorageError("UNSAFE_STORAGE_PATH")
            source = self._source_binding()
            state = self._state(fd, source)
            latest = {event["request"]["flow_id"]: event["label_id"] for event in state["events"]}
            return {"schema_version": 1, "kind": "analyst-label-history",
                    "workspace_id": self.store.workspace, "label_revision": state["revision"],
                    "observation_revision": source["revision"], "events": state["events"],
                    "current_labels": latest, "status": "complete",
                    "observations_committed": False, "split_metadata_changed": False}
