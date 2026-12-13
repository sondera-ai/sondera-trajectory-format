"""Checks, staging and the plan for a Hugging Face dataset release.

Staging copies the files the config allows from one sealed STF export
directory into ``<out>/repo/`` (the upload) and records the target repo and
each file's size and SHA-256 in ``<out>/plan.json``. Later steps read the
plan, not the config. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

REPO_TYPE = "dataset"
READ_ONLY = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH

# The Hub creates this file itself; it is never part of a plan.
HUB_MANAGED = frozenset({".gitattributes"})

# Text/metadata suffixes scanned for leaked local paths or private cloud URIs.
SCANNED_TEXT_SUFFIXES = frozenset({".json", ".jsonl", ".md", ".txt", ".toml"})

DEFAULT_FORBIDDEN_TEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local home path", re.compile(r"(?:^|[\s\"'=:])(?:/Users/|/home/|~/)")),
    ("private cloud storage URI", re.compile(r"\b(?:gs|s3|az)://", re.IGNORECASE)),
)


class ReleaseError(Exception):
    """A check failed; nothing past it should run."""


@dataclass(frozen=True)
class FileRule:
    """Copy one file into the release tree."""

    source: str  # export-relative path, or config-relative when local
    to: str  # repo path; may use the placeholders `expand` fills in
    local: bool = False


@dataclass(frozen=True)
class IndexRule:
    path: str
    outcome_transform: str = "sondera-source-outcome-label"
    outcome_version: str = "3"


@dataclass(frozen=True)
class Config:
    repo_id: str
    revision: str
    private: bool
    commit_message: str
    excluded_sources: frozenset[str]
    forbidden_patterns: tuple[re.Pattern[str], ...]
    files: tuple[FileRule, ...]
    index: IndexRule | None
    base_dir: Path


def load_config(path: Path) -> Config:
    """Read a release config (TOML); see ``release.example.toml``."""
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    try:
        hub = raw["hub"]
        repo_id = hub["repo_id"]
    except KeyError as err:
        raise ReleaseError(f"config {path}: missing {err}") from err
    if repo_id.count("/") != 1 or "<" in repo_id:
        raise ReleaseError(f"config {path}: hub.repo_id must be <namespace>/<name>, not {repo_id!r}")
    files = []
    for entry in raw.get("files", []):
        if ("from" in entry) == ("local" in entry):
            raise ReleaseError(f"config {path}: each [[files]] entry needs exactly one of `from` or `local`")
        files.append(FileRule(source=entry.get("from") or entry["local"], to=entry["to"], local="local" in entry))
    export_cfg = raw.get("export", {})
    forbidden_patterns = []
    for pattern in export_cfg.get("forbidden_patterns", []):
        try:
            forbidden_patterns.append(re.compile(pattern))
        except re.error as err:
            raise ReleaseError(f"config {path}: invalid forbidden_patterns regex {pattern!r}: {err}") from err
    index = None
    if idx := raw.get("index"):
        overrides = {k: str(idx[k]) for k in ("outcome_transform", "outcome_version") if k in idx}
        index = IndexRule(path=safe_repo_path(idx["path"]), **overrides)
    return Config(
        repo_id=repo_id,
        revision=hub.get("revision", "main"),
        private=bool(hub.get("private", True)),
        commit_message=hub.get("commit_message", "Release {export} (seal {seal})"),
        excluded_sources=frozenset(export_cfg.get("excluded_sources", [])),
        forbidden_patterns=tuple(forbidden_patterns),
        files=tuple(files),
        index=index,
        base_dir=path.parent,
    )


def safe_repo_path(path: str) -> str:
    """A relative POSIX repo path with no `..`, `.git` or empty parts."""
    # Check the raw segments: PurePosixPath would fold `a//b` and `./a` away.
    parts = path.split("/")
    if path.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise ReleaseError(f"unsafe repo path {path!r}")
    if parts[0] == ".git" or path in HUB_MANAGED:
        raise ReleaseError(f"repo path {path!r} is reserved")
    return PurePosixPath(path).as_posix()


def sha256_file(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def git_blob_oid(path: Path) -> str:
    """The git (SHA-1) object id of a file, as the Hub reports a non-LFS file's ``blob_id``."""
    digest = hashlib.sha1(f"blob {path.stat().st_size}\0".encode(), usedforsecurity=False)
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, lambda: digest).hexdigest()


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except FileNotFoundError as err:
        raise ReleaseError(f"{path} is missing") from err


def check_export(export: Path) -> dict:
    """Read and validate ``SEAL.json`` for a sealed STF export directory."""
    seal = read_json(export / "SEAL.json")
    if not seal.get("file") or not seal.get("sha256"):
        raise ReleaseError("SEAL.json must record both `file` and `sha256`")
    safe_repo_path(seal["file"])
    return seal


def expand(text: str, seal: dict, export_name: str) -> str:
    return text.format(
        store=seal.get("file", ""),
        seal=seal.get("sha256", ""),
        export=export_name,
        commit=seal.get("loader_commit", ""),
    )


def place(src: Path, dst: Path) -> None:
    """Hard-link if possible, else copy; never overwrite; make the file read-only.

    A hard link shares its mode, so the export's copy turns read-only too.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        raise ReleaseError(f"{dst} already exists")
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)
    os.chmod(dst, READ_ONLY)


def scan_staged_text(
    path: Path, repo_path: str, extra_patterns: tuple[re.Pattern[str], ...] = ()
) -> None:
    """Refuse leaked local paths, private cloud URIs, or config-forbidden patterns."""
    if path.suffix.lower() not in SCANNED_TEXT_SUFFIXES:
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    for label, pattern in DEFAULT_FORBIDDEN_TEXT_PATTERNS:
        if pattern.search(text):
            raise ReleaseError(f"{repo_path} contains forbidden {label}")
    for pattern in extra_patterns:
        if pattern.search(text):
            raise ReleaseError(f"{repo_path} matches forbidden pattern {pattern.pattern!r}")


def stage(export: Path, config: Config, out: Path) -> dict:
    """Copy the config's files into ``out/repo`` and write ``out/plan.json``.

    Verifies the staged store against ``SEAL.json`` and scans staged text/JSON
    files against built-in and configured forbidden patterns.
    """
    seal = check_export(export)
    export_name = export.resolve().name
    repo = out / "repo"
    if out.exists() and any(out.iterdir()):
        raise ReleaseError(f"{out} is not empty; stage into a new directory")
    repo.mkdir(parents=True)
    files = []
    store_rel = safe_repo_path(seal["file"])
    for rule in config.files:
        to = safe_repo_path(expand(rule.to, seal, export_name))
        if any(f["path"] == to for f in files):
            raise ReleaseError(f"two files map to {to}")
        rel = expand(rule.source, seal, export_name)
        src = (config.base_dir / rel).resolve() if rule.local else export / safe_repo_path(rel)
        if not src.is_file():
            raise ReleaseError(f"{src} is missing")
        scan_staged_text(src, to, config.forbidden_patterns)
        dst = repo / to
        place(src, dst)
        size, digest = dst.stat().st_size, sha256_file(dst)
        if not rule.local and safe_repo_path(rel) == store_rel and digest != seal["sha256"]:
            raise ReleaseError(f"{rel} does not match SEAL.json sha256")
        origin = f"local:{rel}" if rule.local else f"export:{rel}"
        files.append({"path": to, "size": size, "sha256": digest, "source": origin})
    if not any(f["path"] == "README.md" for f in files):
        raise ReleaseError("the release has no README.md (dataset card) at the repo root")
    plan = {
        "repo_id": config.repo_id,
        "revision": config.revision,
        "private": config.private,
        "export": export_name,
        "seal_sha256": seal["sha256"],
        "store": next((f["path"] for f in files if f["source"] == f"export:{store_rel}"), None),
        "trajectories": seal.get("trajectories"),
        "commit_message": expand(config.commit_message, seal, export_name),
        "files": files,
    }
    write_plan(out, plan)
    return plan


def write_plan(out: Path, plan: dict) -> None:
    plan["files"] = sorted(plan["files"], key=lambda f: f["path"])
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")


def add_to_plan(out: Path, path: str, source: str) -> dict:
    """Record a generated file (already written under ``out/repo``) in the plan."""
    plan = read_json(out / "plan.json")
    if any(f["path"] == path for f in plan["files"]):
        raise ReleaseError(f"{path} is already in the plan")
    staged = out / "repo" / path
    os.chmod(staged, READ_ONLY)
    plan["files"].append(
        {"path": path, "size": staged.stat().st_size, "sha256": sha256_file(staged), "source": source}
    )
    write_plan(out, plan)
    return plan


def compress_store(out: Path, level: int = 3) -> dict:
    """Compress the staged store with multi-threaded zstd and update ``plan.json``.

    Run after ``index`` (which reads the raw SQLite file). Unlinks only the hard
    link inside ``<out>/repo/``, leaving the source export untouched. Keeps
    ``plan['seal_sha256']`` equal to the uncompressed store seal.
    """
    if not 1 <= level <= 19:
        raise ReleaseError(f"zstd level must be 1..19, not {level}")
    zstd = shutil.which("zstd")
    if zstd is None:
        raise ReleaseError("zstd is not installed on PATH")
    plan = read_json(out / "plan.json")
    store_rel = plan.get("store")
    if not store_rel:
        raise ReleaseError("the plan stages no sealed store")
    if store_rel.endswith(".zst"):
        raise ReleaseError(f"{store_rel} is already compressed")
    raw_path = out / "repo" / store_rel
    if not raw_path.is_file():
        raise ReleaseError(f"staged store {raw_path} is missing")
    zst_rel = store_rel + ".zst"
    zst_path = out / "repo" / zst_rel
    if zst_path.exists():
        raise ReleaseError(f"{zst_path} already exists")
    proc = subprocess.run(
        [zstd, "-T0", f"-{level}", "-q", "-o", str(zst_path), str(raw_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ReleaseError(f"zstd failed ({proc.returncode}): {proc.stderr.strip()}")
    raw_path.unlink()
    os.chmod(zst_path, READ_ONLY)
    size, digest = zst_path.stat().st_size, sha256_file(zst_path)
    plan["files"] = [f for f in plan["files"] if f["path"] != store_rel]
    plan["files"].append(
        {"path": zst_rel, "size": size, "sha256": digest, "source": f"compressed:zstd-{level}:{store_rel}"}
    )
    plan["store"] = zst_rel
    plan["store_compressed_sha256"] = digest
    write_plan(out, plan)
    return plan


def check_staged(out: Path, plan: dict) -> None:
    """Refuse a staged tree whose files or contents differ from the plan.

    Re-hashes every file: the last check before an upload that can't be recalled.
    """
    repo = out / "repo"
    on_disk = {p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()}
    planned = {f["path"] for f in plan["files"]}
    if on_disk != planned:
        raise ReleaseError(
            f"staged tree differs from the plan: extra {sorted(on_disk - planned)}, missing {sorted(planned - on_disk)}"
        )
    for f in plan["files"]:
        staged = repo / f["path"]
        if (staged.stat().st_size, sha256_file(staged)) != (f["size"], f["sha256"]):
            raise ReleaseError(f"{f['path']} changed since staging")


@dataclass(frozen=True)
class RemoteFile:
    """What the Hub reports for one file (``RepoFile``)."""

    path: str
    size: int
    blob_id: str
    lfs_sha256: str | None


def compare_remote(plan: dict, remote: list[RemoteFile], repo: Path) -> list[str]:
    """Problems between the plan and the Hub's tree; empty when they agree.

    LFS and Xet files compare by SHA-256; small git files by blob id, once
    the staged copy is checked against the plan.
    """
    problems = []
    by_path = {r.path: r for r in remote}
    for f in plan["files"]:
        r = by_path.pop(f["path"], None)
        if r is None:
            problems.append(f"{f['path']}: not on the Hub")
            continue
        if r.size != f["size"]:
            problems.append(f"{f['path']}: size {r.size} on the Hub, {f['size']} planned")
        if r.lfs_sha256 is not None:
            if r.lfs_sha256 != f["sha256"]:
                problems.append(f"{f['path']}: sha256 {r.lfs_sha256} on the Hub, {f['sha256']} planned")
        else:
            staged = repo / f["path"]
            if not staged.is_file() or sha256_file(staged) != f["sha256"]:
                problems.append(f"{f['path']}: the staged copy is missing or differs from the plan")
            elif r.blob_id != git_blob_oid(staged):
                problems.append(f"{f['path']}: git blob differs from the planned file")
    for path in sorted(set(by_path) - HUB_MANAGED):
        problems.append(f"{path}: on the Hub but not in the plan")
    return problems
