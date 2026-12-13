"""Tests for the release checks (stf_release.core)."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from stf_release.core import (
    ReleaseError,
    RemoteFile,
    add_to_plan,
    check_staged,
    compare_remote,
    compress_store,
    git_blob_oid,
    load_config,
    safe_repo_path,
    stage,
)

CONFIG = """
[hub]
repo_id = "example-org/example-dataset"

[export]
excluded_sources = ["private-eval"]

[[files]]
from = "{store}"
to = "store/{store}"

[[files]]
from = "SEAL.json"
to = "store/SEAL.json"

[[files]]
local = "card/README.md"
to = "README.md"
"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Fixture:
    """A minimal sealed export directory and a config beside its card."""

    def __init__(self, root: Path, store: bytes | None = None, config: str = CONFIG, trajectories: int = 2):
        self.export = root / "example-export"
        self.export.mkdir()
        store = store if store is not None else b"SQLite format 3\x00" + b"\x01" * 4096
        (self.export / "example.db").write_bytes(store)
        self.seal = {
            "file": "example.db",
            "sha256": sha(store),
            "trajectories": trajectories,
            "loader_commit": "abc123456",
        }
        self.write_seal()
        self.config_dir = root / "config"
        (self.config_dir / "card").mkdir(parents=True)
        (self.config_dir / "card" / "README.md").write_text("# Example\n")
        self.config_path = self.config_dir / "release.toml"
        self.config_path.write_text(config)
        self.out = root / "out"

    def write_seal(self) -> None:
        (self.export / "SEAL.json").write_text(json.dumps(self.seal))

    def config(self):
        return load_config(self.config_path)


class StageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fx = Fixture(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_stages_the_allow_listed_files_and_plans_their_digests(self):
        plan = stage(self.fx.export, self.fx.config(), self.fx.out)
        self.assertEqual((plan["repo_id"], plan["revision"], plan["private"]), ("example-org/example-dataset", "main", True))
        paths = [f["path"] for f in plan["files"]]
        self.assertEqual(paths, ["README.md", "store/SEAL.json", "store/example.db"])
        self.assertEqual(plan["store"], "store/example.db")
        self.assertEqual(plan["commit_message"], f"Release example-export (seal {plan['seal_sha256']})")
        staged = self.fx.out / "repo" / "store" / "example.db"
        self.assertEqual(
            next(f["sha256"] for f in plan["files"] if f["path"] == "store/example.db"),
            sha(staged.read_bytes()),
        )
        self.assertTrue((self.fx.out / "plan.json").is_file())
        self.assertFalse((self.fx.out / "repo" / "plan.json").exists())
        check_staged(self.fx.out, plan)

    def test_refuses_missing_or_incomplete_seal(self):
        self.fx.seal.pop("sha256")
        self.fx.write_seal()
        with self.assertRaisesRegex(ReleaseError, "SEAL.json"):
            stage(self.fx.export, self.fx.config(), self.fx.out)

    def test_refuses_a_store_that_does_not_match_its_seal(self):
        (self.fx.export / "example.db").write_bytes(b"tampered")
        with self.assertRaisesRegex(ReleaseError, "SEAL.json sha256"):
            stage(self.fx.export, self.fx.config(), self.fx.out)

    def test_refuses_leaked_local_path_cloud_uri_or_custom_pattern(self):
        (self.fx.config_dir / "card" / "README.md").write_text("Loaded from /Users/alice/raw\n")
        with self.assertRaisesRegex(ReleaseError, "local home path"):
            stage(self.fx.export, self.fx.config(), self.fx.out / "run1")

        (self.fx.config_dir / "card" / "README.md").write_text("See gs://private-bucket/x\n")
        with self.assertRaisesRegex(ReleaseError, "private cloud storage URI"):
            stage(self.fx.export, self.fx.config(), self.fx.out / "run2")

        (self.fx.config_dir / "card" / "README.md").write_text("Internal project acme-secret-proj\n")
        self.fx.config_path.write_text(
            CONFIG.replace(
                'excluded_sources = ["private-eval"]',
                'excluded_sources = ["private-eval"]\nforbidden_patterns = ["\\\\bacme-secret-proj\\\\b"]',
            )
        )
        with self.assertRaisesRegex(ReleaseError, "forbidden pattern"):
            stage(self.fx.export, self.fx.config(), self.fx.out / "run3")

    def test_compress_store_replaces_raw_link_with_zst_and_preserves_raw_seal(self):
        plan = stage(self.fx.export, self.fx.config(), self.fx.out)
        raw_seal = plan["seal_sha256"]
        compressed = compress_store(self.fx.out, level=3)
        self.assertEqual(compressed["seal_sha256"], raw_seal)
        self.assertEqual(compressed["store"], "store/example.db.zst")
        self.assertFalse((self.fx.out / "repo" / "store" / "example.db").exists())
        self.assertTrue((self.fx.out / "repo" / "store" / "example.db.zst").is_file())
        # Original export store must remain intact after unlinking the staged hard link.
        self.assertTrue((self.fx.export / "example.db").is_file())
        self.assertIn("store/example.db.zst", [f["path"] for f in compressed["files"]])
        self.assertNotIn("store/example.db", [f["path"] for f in compressed["files"]])
        check_staged(self.fx.out, compressed)

    def test_refuses_a_release_without_a_card(self):
        self.fx.config_path.write_text(CONFIG.split("[[files]]\nlocal")[0])
        with self.assertRaisesRegex(ReleaseError, "README.md"):
            stage(self.fx.export, self.fx.config(), self.fx.out)

    def test_refuses_a_non_empty_staging_directory(self):
        self.fx.out.mkdir()
        (self.fx.out / "left").write_text("x")
        with self.assertRaisesRegex(ReleaseError, "not empty"):
            stage(self.fx.export, self.fx.config(), self.fx.out)

    def test_a_stray_staged_file_fails_the_check(self):
        plan = stage(self.fx.export, self.fx.config(), self.fx.out)
        (self.fx.out / "repo" / "stray.txt").write_text("x")
        with self.assertRaisesRegex(ReleaseError, "stray.txt"):
            check_staged(self.fx.out, plan)

    def test_staged_files_are_read_only_and_a_same_size_edit_fails_the_check(self):
        plan = stage(self.fx.export, self.fx.config(), self.fx.out)
        staged = self.fx.out / "repo" / "store" / "example.db"
        self.assertEqual(staged.stat().st_mode & 0o222, 0)
        staged.chmod(0o644)
        data = bytearray(staged.read_bytes())
        data[-1] ^= 0xFF
        staged.write_bytes(bytes(data))
        with self.assertRaisesRegex(ReleaseError, "changed since staging"):
            check_staged(self.fx.out, plan)

    def test_a_generated_file_joins_the_plan_once(self):
        stage(self.fx.export, self.fx.config(), self.fx.out)
        (self.fx.out / "repo" / "index").mkdir()
        (self.fx.out / "repo" / "index" / "t.parquet").write_bytes(b"PAR1")
        plan = add_to_plan(self.fx.out, "index/t.parquet", "generated:index")
        self.assertIn("index/t.parquet", [f["path"] for f in plan["files"]])
        with self.assertRaisesRegex(ReleaseError, "already"):
            add_to_plan(self.fx.out, "index/t.parquet", "generated:index")


class ConfigTests(unittest.TestCase):
    def test_refuses_the_placeholder_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.toml"
            path.write_text('[hub]\nrepo_id = "<namespace>/<dataset-name>"\n')
            with self.assertRaisesRegex(ReleaseError, "repo_id"):
                load_config(path)

    def test_the_example_config_parses_once_filled_in(self):
        example = (Path(__file__).parent.parent / "release.example.toml").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.toml"
            path.write_text(example.replace("<namespace>/<dataset-name>", "example-org/example-dataset"))
            config = load_config(path)
        self.assertTrue(config.private)
        self.assertEqual(config.excluded_sources, frozenset())
        self.assertEqual(config.forbidden_patterns, ())
        self.assertEqual(config.index.path, "index/trajectories.parquet")

    def test_rejects_invalid_forbidden_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.toml"
            path.write_text('[hub]\nrepo_id = "org/ds"\n[export]\nforbidden_patterns = ["[unclosed"]\n')
            with self.assertRaisesRegex(ReleaseError, "forbidden_patterns"):
                load_config(path)

    def test_rejects_unsafe_repo_paths(self):
        for bad in ("../x", "/abs", ".git/config", ".gitattributes", "a//b", ""):
            with self.subTest(bad=bad), self.assertRaises(ReleaseError):
                safe_repo_path(bad)
        self.assertEqual(safe_repo_path("store/x.db"), "store/x.db")


class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fx = Fixture(Path(self.tmp.name))
        self.plan = stage(self.fx.export, self.fx.config(), self.fx.out)
        self.repo = self.fx.out / "repo"

    def tearDown(self):
        self.tmp.cleanup()

    def matching(self) -> list[RemoteFile]:
        remote = []
        for f in self.plan["files"]:
            lfs = f["sha256"] if f["path"].endswith(".db") else None
            remote.append(RemoteFile(f["path"], f["size"], git_blob_oid(self.repo / f["path"]), lfs))
        remote.append(RemoteFile(".gitattributes", 10, "0" * 40, None))
        return remote

    def test_a_matching_tree_has_no_problems(self):
        self.assertEqual(compare_remote(self.plan, self.matching(), self.repo), [])

    def test_reports_a_wrong_lfs_digest_a_missing_file_and_an_extra_one(self):
        remote = [r for r in self.matching() if r.path != "README.md"]
        remote = [
            RemoteFile(r.path, r.size, r.blob_id, "f" * 64) if r.lfs_sha256 else r for r in remote
        ]
        remote.append(RemoteFile("surprise.bin", 1, "0" * 40, None))
        problems = compare_remote(self.plan, remote, self.repo)
        self.assertTrue(any("README.md: not on the Hub" in p for p in problems))
        self.assertTrue(any("store/example.db: sha256" in p for p in problems))
        self.assertTrue(any("surprise.bin" in p for p in problems))

    def test_reports_a_small_file_whose_staged_copy_left_the_plan(self):
        remote = self.matching()
        readme = self.repo / "README.md"
        readme.chmod(0o644)
        readme.write_text("# Exampl!\n")  # same size, other bytes
        remote = [
            RemoteFile(r.path, r.size, git_blob_oid(readme), None) if r.path == "README.md" else r for r in remote
        ]
        problems = compare_remote(self.plan, remote, self.repo)
        self.assertTrue(any("README.md: the staged copy" in p for p in problems), problems)
        readme.unlink()
        problems = compare_remote(self.plan, remote, self.repo)
        self.assertTrue(any("README.md: the staged copy" in p for p in problems), problems)

    def test_git_blob_oid_matches_git(self):
        path = Path(self.tmp.name) / "hello.txt"
        path.write_bytes(b"hello\n")
        # `printf 'hello\n' | git hash-object --stdin`
        self.assertEqual(git_blob_oid(path), "ce013625030ba8dba906f756967f9e9ca394464a")


if __name__ == "__main__":
    unittest.main()
