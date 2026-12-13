"""``stf-release upload`` and ``verify``: the steps that touch the Hub.

Both read the repo, revision and visibility from ``plan.json``, not the config.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

from .core import REPO_TYPE, ReleaseError, RemoteFile, check_staged, compare_remote, read_json


def describe(plan: dict) -> str:
    visibility = "private" if plan["private"] else "PUBLIC"
    total = sum(f["size"] for f in plan["files"])
    return (
        f"{REPO_TYPE} {plan['repo_id']}@{plan['revision']} ({visibility}): {len(plan['files'])} files, "
        f"{total} bytes\ncommit message: {plan['commit_message']}"
    )


def upload(out: Path) -> str:
    """Upload ``<out>/repo/`` to the plan's repo and return the commit URL.

    Re-hashes the staged files, creates the repo if missing (private unless
    the plan says public), refuses a repo whose visibility differs from the
    plan's, and creates a non-``main`` branch if needed. With ``hf_xet`` the
    upload is batched and resumable: running it again skips what is committed.
    """
    plan = read_json(out / "plan.json")
    if not os.environ.get("HF_TOKEN"):
        raise ReleaseError("HF_TOKEN is not set")
    if importlib.util.find_spec("hf_xet") is None:
        raise ReleaseError("hf_xet is not installed; without it the upload is one commit and can't resume")
    check_staged(out, plan)

    from huggingface_hub import HfApi  # noqa: PLC0415 - imported only for a real upload

    api = HfApi()
    api.create_repo(plan["repo_id"], repo_type=REPO_TYPE, private=plan["private"], exist_ok=True)
    # create_repo sets visibility only on a new repo: an existing one keeps its own.
    private = api.repo_info(plan["repo_id"], repo_type=REPO_TYPE).private
    if private != plan["private"]:
        raise ReleaseError(
            f"{plan['repo_id']} is {'private' if private else 'PUBLIC'} on the Hub, "
            f"but the plan says {'private' if plan['private'] else 'public'}; nothing uploaded"
        )
    if plan["revision"] != "main":
        api.create_branch(plan["repo_id"], branch=plan["revision"], repo_type=REPO_TYPE, exist_ok=True)
    # Match the plan's tree exactly on this revision (prunes files inherited from
    # `main` when branching e.g. `demo-4k`, while `.gitattributes` is preserved).
    commit = api.upload_folder(
        repo_id=plan["repo_id"],
        repo_type=REPO_TYPE,
        revision=plan["revision"],
        folder_path=out / "repo",
        commit_message=plan["commit_message"],
        delete_patterns="*",
    )
    return commit.commit_url


def remote_files(repo_id: str, revision: str) -> tuple[str, list[RemoteFile]]:
    from huggingface_hub import HfApi  # noqa: PLC0415
    from huggingface_hub.hf_api import RepoFile  # noqa: PLC0415

    api = HfApi()
    commit = api.repo_info(repo_id, repo_type=REPO_TYPE, revision=revision).sha
    files = [
        RemoteFile(
            path=entry.path,
            size=entry.size,
            blob_id=entry.blob_id,
            lfs_sha256=entry.lfs.sha256 if entry.lfs is not None else None,
        )
        for entry in api.list_repo_tree(repo_id, recursive=True, revision=commit, repo_type=REPO_TYPE)
        if isinstance(entry, RepoFile)
    ]
    return commit, files


def verify(out: Path) -> Path:
    """Check the Hub repo against the plan without downloading it.

    Compares the tree at the revision's commit file by file, refuses files the
    plan doesn't name (``.gitattributes`` excepted), and writes and returns
    ``<out>/RELEASE.json``.
    """
    plan = read_json(out / "plan.json")
    commit, files = remote_files(plan["repo_id"], plan["revision"])
    if problems := compare_remote(plan, files, out / "repo"):
        raise ReleaseError("the Hub differs from the plan:\n  " + "\n  ".join(problems))
    release = {
        "repo_id": plan["repo_id"],
        "repo_type": REPO_TYPE,
        "revision": plan["revision"],
        "commit": commit,
        "export": plan.get("export"),
        "seal_sha256": plan["seal_sha256"],
        "files": plan["files"],
    }
    path = out / "RELEASE.json"
    path.write_text(json.dumps(release, indent=2) + "\n")
    return path
