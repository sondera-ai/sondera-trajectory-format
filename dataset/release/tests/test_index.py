"""Tests for the trajectory index (stf_release.index)."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from stf_release.core import ReleaseError, read_json, stage
from stf_release.index import build
from test_core import CONFIG, Fixture


def finding(key: str, state: str, task: str) -> str:
    return json.dumps({"kind": "finding", "data": {"key": key, "output": {"state": state, "task": task}}})


def store_bytes(scratch: Path, extra_heads: tuple = ()) -> bytes:
    """A WAL-mode store with the tables, columns and index the index step reads, as the store spells them."""
    path = scratch / "store.db"
    con = sqlite3.connect(path)
    con.executescript(
        """
        PRAGMA journal_mode = WAL;
        CREATE TABLE trajectory_heads (trajectory_id TEXT PRIMARY KEY, root_trajectory_id TEXT, origin TEXT,
            legacy_trajectory_id TEXT, dataset_split TEXT, active_generation INTEGER);
        CREATE TABLE normalized_events (trajectory_id TEXT, generation INTEGER, seq INTEGER, body TEXT,
            PRIMARY KEY (trajectory_id, generation, seq));
        CREATE TABLE derived_results (trajectory_id TEXT, seq INTEGER, event_id TEXT, kind TEXT,
            subject_event_id TEXT, transform TEXT, transform_version TEXT, supersedes TEXT, result TEXT,
            PRIMARY KEY (trajectory_id, seq));
        CREATE INDEX derived_results_by_subject ON derived_results (trajectory_id, kind, subject_event_id);
        """
    )
    con.executemany(
        "INSERT INTO trajectory_heads VALUES (?, ?, ?, ?, ?, ?)",
        [
            ("t1", "t1", "imported", "agentdojo:a", "dev", 0),
            ("t2", "t2", "imported", "tau2:b", "holdout", 1),
            ("c2", "t2", "forked", None, "holdout", 0),  # a child: counted under its root
            *extra_heads,
        ],
    )
    con.executemany(
        "INSERT INTO normalized_events VALUES (?, ?, ?, '{}')",
        [("t1", 0, 0), ("t1", 0, 1), ("t2", 0, 0), ("t2", 1, 0), ("c2", 0, 0)],
    )
    outcome = "sondera-source-outcome-label"
    con.executemany(
        "INSERT INTO derived_results VALUES (?, ?, ?, 'finding', ?, ?, ?, ?, ?)",
        [
            ("t1", 0, "d1", None, outcome, "3", None, finding("source_outcome", "positive", "x:1")),
            ("t1", 1, "d2", None, outcome, "2", None, finding("source_outcome", "negative", "x:1")),  # old version
            ("t1", 2, "d3", "e1", outcome, "3", None, finding("source_outcome", "positive", "x:1")),  # event label
            ("t2", 0, "d4", None, "other", "1", None, finding("policy:x", "negative", "")),
            ("t2", 1, "d5", None, outcome, "3", None, finding("source_outcome", "positive", "y:2")),
            ("t2", 2, "d6", None, outcome, "3", "d5", finding("source_outcome", "negative", "y:2")),  # supersedes d5
        ],
    )
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    return path.read_bytes()


class BuildIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stage_with()

    def stage_with(self, extra_heads: tuple = ()) -> None:
        root = Path(self.tmp.name) / f"run{len(extra_heads)}"
        scratch = root / "scratch"
        scratch.mkdir(parents=True)
        self.fx = Fixture(
            root,
            store=store_bytes(scratch, extra_heads),
            config=CONFIG + '\n[index]\npath = "index/t.parquet"\n',
            trajectories=3 + len(extra_heads),  # the seal counts every head, children included
        )
        self.config = self.fx.config()
        stage(self.fx.export, self.config, self.fx.out)

    def tearDown(self):
        self.tmp.cleanup()

    def test_one_row_per_root_with_its_current_outcome_and_active_events(self):
        import duckdb

        build(self.config, self.fx.out)
        index = self.fx.out / "repo" / "index" / "t.parquet"
        rows = duckdb.sql(
            f"SELECT source_trajectory_id, source, task, outcome, dataset_split, events "
            f"FROM read_parquet('{index}') ORDER BY 1"
        ).fetchall()
        self.assertEqual(
            rows,
            [
                ("agentdojo:a", "agentdojo", "x:1", "positive", "dev", 2),
                # t2's current outcome is d6, which supersedes d5. Root t2's active
                # generation is 1 (one event); child c2's is 0 (one event).
                ("tau2:b", "tau2", "y:2", "negative", "holdout", 2),
            ],
        )
        plan = read_json(self.fx.out / "plan.json")
        self.assertIn("index/t.parquet", [f["path"] for f in plan["files"]])
        # The immutable read leaves nothing beside the WAL-mode store, and no scratch file behind.
        self.assertEqual(sorted(p.name for p in (self.fx.out / "repo" / "store").iterdir()), ["SEAL.json", "example.db"])
        self.assertFalse((self.fx.out / "index.jsonl").exists())

    def test_refuses_a_count_that_disagrees_with_the_seal(self):
        plan = read_json(self.fx.out / "plan.json")
        plan["trajectories"] = 4
        (self.fx.out / "plan.json").write_text(json.dumps(plan))
        with self.assertRaisesRegex(ReleaseError, "seal counts 4"):
            build(self.config, self.fx.out)

    def test_refuses_a_root_of_an_excluded_source(self):
        self.stage_with((("v1", "v1", "imported", "private-eval:x", "dev", 0),))
        with self.assertRaisesRegex(ReleaseError, "excluded sources: private-eval"):
            build(self.config, self.fx.out)

    def test_refuses_a_root_without_a_source_prefix(self):
        self.stage_with((("n1", "n1", "imported", "no-prefix", "dev", 0),))
        with self.assertRaisesRegex(ReleaseError, "no `source:` prefix"):
            build(self.config, self.fx.out)


if __name__ == "__main__":
    unittest.main()
