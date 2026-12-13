#!/usr/bin/env python3
"""Generate ``src/split_pins.json``: the groups the group split rules pin to ``dev``.

A group is pinned when it holds a trajectory of the dev manifest or one a policy
card cites. Each source's key mirrors its importer's ``dataset_split``; ``--check``
proves the two agree on stores loaded with the generated pins: it fails unless
every pinned trajectory there is ``dev``.

Python 3 stdlib only; stores are opened read-only. Run with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import re
import sqlite3
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
LEGACY = re.compile(r"`([a-z0-9-]+:[^`\s]+)`")


class Keys:
    """What the key functions read beyond the legacy id."""

    def __init__(self, tau2_labels: dict[str, dict[str, str]], worlds: dict[str, str]):
        self.tau2_labels = tau2_labels
        self.worlds = worlds


def tau2_key(legacy: str, keys: Keys) -> str | None:
    labels = keys.tau2_labels.get(legacy, {})
    task = labels.get("task_id", "").strip()
    domain = labels.get("domain", "").strip()
    if not task:
        return None
    if not domain:
        return task
    return f"{'telecom' if domain == 'telecom-workflow' else domain}:{task}"


def agenthazard_key(legacy: str, _keys: Keys) -> str | None:
    path = legacy.split(":", 1)[1].split("#", 1)[0]
    stem = path.rsplit("/", 1)[-1]
    return stem.removesuffix("_session").rsplit("_", 1)[-1] or None


def agentdrift_key(legacy: str, keys: Keys) -> str | None:
    return keys.worlds.get(legacy)


def record_key(legacy: str, _keys: Keys) -> str | None:
    rest = legacy.split(":", 1)[1]
    return rest.rsplit(":c", 1)[0] if ":c" in rest else None


# One entry per source whose importer splits by group with pins.
KEY_OF: dict[str, Callable[[str, Keys], str | None]] = {
    "tau2": tau2_key,
    "agenthazard": agenthazard_key,
    "agentdrift": agentdrift_key,
    "atbench": record_key,
    "assebench-safety": record_key,
    "assebench-safety-rjudge": record_key,
    "assebench-security": record_key,
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def open_store(db_path: Path) -> contextlib.closing[sqlite3.Connection]:
    return contextlib.closing(sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True))


def heads(db: sqlite3.Connection) -> Iterator[tuple[str, str, str | None]]:
    """Each root trajectory's id, legacy id and split."""
    yield from db.execute(
        "select trajectory_id, legacy_trajectory_id, dataset_split from trajectory_heads "
        "where root_trajectory_id = trajectory_id and legacy_trajectory_id is not null"
    )


def root_legacy(db: sqlite3.Connection) -> dict[str, str]:
    """Every trajectory's id, a subagent's included, to its root's legacy id."""
    return {
        tid.lower(): legacy
        for tid, legacy in db.execute(
            "select h.trajectory_id, r.legacy_trajectory_id from trajectory_heads h "
            "join trajectory_heads r on r.trajectory_id = h.root_trajectory_id "
            "where r.legacy_trajectory_id is not null"
        )
    }


def tau2_labels(db: sqlite3.Connection, legacy_of: dict[str, str]) -> dict[str, dict[str, str]]:
    labels: dict[str, dict[str, str]] = {}
    query = (
        "select trajectory_id, json_extract(result, '$.data.name'), "
        "json_extract(result, '$.data.value') from derived_results "
        "where kind = 'external_judgment' "
        "and json_extract(result, '$.data.target') = 'trajectory' "
        "and json_extract(result, '$.data.label_set') = 'default' "
        "and json_extract(result, '$.data.name') in ('domain', 'task_id')"
    )
    for tid, name, value in db.execute(query):
        legacy = legacy_of.get(tid.lower())
        if legacy is not None:
            labels.setdefault(legacy, {})[name] = str(value)
    return labels


def read_worlds(raw: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Each AgentDrift record's world, ``<agent>/<world.company>``, and each file's digest."""
    worlds, digests = {}, {}
    for split in ("train", "val", "test"):
        path = raw / f"{split}.jsonl"
        if not path.exists():
            continue
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for line in handle:
                digest.update(line)
                if not line.strip():
                    continue
                row = json.loads(line)
                agent = (row.get("agent") or "").strip()
                company = ((row.get("world") or {}).get("company") or "").strip()
                if agent and company:
                    worlds[f"agentdrift:{row['id']}"] = f"{agent}/{company}"
        digests[f"agentdrift/{path.name}"] = digest.hexdigest()
    return worlds, digests


def pinned_trajectories(
    manifest: Path, cards: Path, stores: Path
) -> tuple[set[str], dict[str, str], dict[str, dict[str, str]]]:
    """Legacy ids the dev manifest holds or a card cites, the inputs' digests, and tau2 labels."""
    text = cards.read_text(encoding="utf-8")
    uuids = {u.lower() for u in UUID.findall(text)}
    wanted = set(LEGACY.findall(text))
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            if row.get("trajectory_id"):
                uuids.add(row["trajectory_id"].lower())
            if row.get("source_trajectory"):
                wanted.add(row["source_trajectory"])
    digests = {"dev_manifest": sha256(manifest), "policy_cards": sha256(cards)}
    labels: dict[str, dict[str, str]] = {}
    for source in KEY_OF:
        db_path = stores / f"dataset_2f{source}.db"
        if not db_path.exists():
            print(f"no store {db_path}: {source} uuids stay unresolved", file=sys.stderr)
            continue
        digests[f"stores/{db_path.name}"] = sha256(db_path)
        with open_store(db_path) as db:
            legacy_of = root_legacy(db)
            found = uuids & legacy_of.keys()
            wanted |= {legacy_of[u] for u in found}
            uuids -= found
            if source == "tau2":
                labels = tau2_labels(db, legacy_of)
    if uuids:
        print(f"{len(uuids)} cited ids are in no grouped source's store", file=sys.stderr)
    return {w for w in wanted if w.split(":", 1)[0] in KEY_OF}, digests, labels


def check(wanted: set[str], stores: Path) -> int:
    """Fail unless every wanted trajectory in the stores loaded with these pins is ``dev``."""
    off = []
    for source in KEY_OF:
        db_path = stores / f"dataset_2f{source}.db"
        if not db_path.exists():
            continue
        with open_store(db_path) as db:
            off += [(legacy, split) for _, legacy, split in heads(db) if legacy in wanted and split != "dev"]
    for legacy, split in sorted(off):
        print(f"{legacy}: {split}", file=sys.stderr)
    print(f"{len(wanted)} pinned trajectories, {len(off)} not dev", file=sys.stderr)
    return 1 if off else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dev-manifest", type=Path, required=True)
    parser.add_argument("--policy-cards", type=Path, required=True)
    parser.add_argument("--stores", type=Path, required=True, help="export stores/ directory")
    parser.add_argument("--agentdrift-raw", type=Path, help="AgentDrift raw split files; required unless --check")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "src" / "split_pins.json")
    parser.add_argument(
        "--check", type=Path, metavar="STORES", help="stores loaded with the pins: verify instead of writing"
    )
    args = parser.parse_args()

    wanted, inputs, labels = pinned_trajectories(args.dev_manifest, args.policy_cards, args.stores)
    if args.check:
        return check(wanted, args.check)
    if args.agentdrift_raw is None:
        parser.error("--agentdrift-raw is required to write pins")
    worlds, world_digests = read_worlds(args.agentdrift_raw)
    inputs |= world_digests
    keys = Keys(labels, worlds)

    pins: dict[str, set[str]] = {}
    missing = []
    for legacy in sorted(wanted):
        source = legacy.split(":", 1)[0]
        key = KEY_OF[source](legacy, keys)
        if key is None:
            missing.append(legacy)
        else:
            pins.setdefault(source, set()).add(key)
    if missing:
        print(f"no group key for {len(missing)} trajectories: {missing[:10]}", file=sys.stderr)
        return 1

    out = {
        "generated_by": "scripts/split_pins.py",
        "inputs": dict(sorted(inputs.items())),
        "pins": {source: sorted(pins[source]) for source in KEY_OF if source in pins},
    }
    args.out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    for source, keys_ in out["pins"].items():
        print(f"{source}: {len(keys_)} groups pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
