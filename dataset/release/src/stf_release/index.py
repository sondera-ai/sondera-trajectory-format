"""``stf-release index``: one Parquet row per root trajectory of the staged store.

Columns: ids, source, task, the source's current outcome, dataset split,
active-generation events (children included) and the store's SHA-256.
Refuses a head count that differs from the seal's, a repeated root, a root
without a ``source:`` prefix and a root of an excluded source.

The store is opened read-only and immutable, so it gains no lock or sidecar
file, and the query reads indexes, not event or result bodies. DuckDB only
writes the Parquet file.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from urllib.parse import quote as url_quote

import duckdb

from .core import Config, ReleaseError, add_to_plan, read_json

# The index's columns and DuckDB types, in file order.
COLUMNS = {
    "trajectory_id": "VARCHAR",
    "source_trajectory_id": "VARCHAR",
    "source": "VARCHAR",
    "task": "VARCHAR",
    "outcome": "VARCHAR",
    "dataset_split": "VARCHAR",
    "events": "BIGINT",
    "store_sha256": "VARCHAR",
}

# CROSS JOIN keeps trajectory_heads as the outer loop, so SQLite seeks each
# root's findings through derived_results_by_subject (trajectory_id, kind,
# subject_event_id) instead of scanning derived_results.
INDEX_QUERY = """
WITH events AS (
    SELECT h.root_trajectory_id AS trajectory_id, count(*) AS events
    FROM trajectory_heads h
    JOIN normalized_events e ON e.trajectory_id = h.trajectory_id AND e.generation = h.active_generation
    GROUP BY h.root_trajectory_id
),
outcome AS (
    SELECT h.trajectory_id,
           json_extract(d.result, '$.data.output.task')  AS task,
           json_extract(d.result, '$.data.output.state') AS outcome
    FROM trajectory_heads h
    CROSS JOIN derived_results d
      ON d.trajectory_id = h.trajectory_id AND d.kind = 'finding' AND d.subject_event_id IS NULL
    WHERE h.trajectory_id = h.root_trajectory_id
      AND d.transform = :transform AND d.transform_version = :version
      AND json_extract(d.result, '$.data.key') = 'source_outcome'
      -- the current label: one no other result of the trajectory supersedes
      AND NOT EXISTS (SELECT 1 FROM derived_results s
                      WHERE s.trajectory_id = d.trajectory_id AND s.supersedes = d.event_id)
)
SELECT h.trajectory_id,
       h.legacy_trajectory_id,
       CASE WHEN instr(h.legacy_trajectory_id, ':') > 1
            THEN substr(h.legacy_trajectory_id, 1, instr(h.legacy_trajectory_id, ':') - 1) END,
       o.task,
       o.outcome,
       h.dataset_split,
       coalesce(ev.events, 0)
FROM trajectory_heads h
LEFT JOIN outcome o ON o.trajectory_id = h.trajectory_id
LEFT JOIN events ev ON ev.trajectory_id = h.trajectory_id
WHERE h.trajectory_id = h.root_trajectory_id AND h.origin = 'imported'
ORDER BY h.legacy_trajectory_id
"""


def read_rows(store: Path, transform: str, version: str) -> tuple[list[tuple], int]:
    """The index rows, and the store's head count (children included, as the seal counts)."""
    wal = store.with_name(store.name + "-wal")
    if wal.exists() and wal.stat().st_size:
        # An immutable open ignores the WAL, so its frames would be missed.
        raise ReleaseError(f"{wal} is not empty; the sealed store should have none")
    con = sqlite3.connect(f"file:{url_quote(str(store))}?mode=ro&immutable=1", uri=True)
    try:
        rows = con.execute(INDEX_QUERY, {"transform": transform, "version": version}).fetchall()
        (heads,) = con.execute("SELECT count(*) FROM trajectory_heads").fetchone()
        return rows, heads
    finally:
        con.close()


def sql_string(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def write_parquet(rows: list[tuple], store_sha256: str, scratch: Path, target: Path) -> None:
    """Write the rows through JSON lines, which keep null apart from ''."""
    with scratch.open("w") as fh:
        for row in rows:
            fh.write(json.dumps(dict(zip(COLUMNS, (*row, store_sha256), strict=True))) + "\n")
    columns = "{" + ", ".join(f"{sql_string(k)}: {sql_string(v)}" for k, v in COLUMNS.items()) + "}"
    con = duckdb.connect()
    try:
        con.execute(
            f"COPY (SELECT * FROM read_json({sql_string(str(scratch))}, format = 'newline_delimited', "
            f"columns = {columns})) TO {sql_string(str(target))} (FORMAT parquet)"
        )
    finally:
        con.close()
    scratch.unlink()


def build(config: Config, out: Path) -> dict:
    if config.index is None:
        raise ReleaseError("the config has no [index]")
    plan = read_json(out / "plan.json")
    if not plan.get("store"):
        raise ReleaseError("the plan stages no sealed store")
    target = out / "repo" / config.index.path
    if target.exists():
        raise ReleaseError(f"{target} already exists")
    rows, heads = read_rows(out / "repo" / plan["store"], config.index.outcome_transform, config.index.outcome_version)
    if plan.get("trajectories") is not None and heads != plan["trajectories"]:
        raise ReleaseError(f"the store has {heads} trajectory heads; the seal counts {plan['trajectories']}")
    distinct = len({row[0] for row in rows})
    if distinct != len(rows):
        raise ReleaseError(f"the index repeats trajectories ({len(rows)} rows, {distinct} distinct)")
    if unsourced := [row[1] for row in rows if not row[2]]:
        raise ReleaseError(f"{len(unsourced)} roots have no `source:` prefix, e.g. {unsourced[0]!r}")
    if excluded := sorted({row[2] for row in rows} & config.excluded_sources):
        raise ReleaseError(f"the store holds trajectories of excluded sources: {', '.join(excluded)}")
    target.parent.mkdir(parents=True, exist_ok=True)
    write_parquet(rows, plan["seal_sha256"], out / "index.jsonl", target)
    return add_to_plan(out, config.index.path, "generated:index")
