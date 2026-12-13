"""``stf-release``: stage, index, optionally compress, upload and verify a Hugging Face dataset release.

    stf-release stage    --config release.toml --export /work/export --out /work/release
    stf-release index    --config release.toml --out /work/release
    stf-release compress --out /work/release [--level 3]
    stf-release upload   --out /work/release            # dry run: prints the plan
    stf-release upload   --out /work/release --yes      # HF_TOKEN set
    stf-release verify   --out /work/release            # HF_TOKEN set
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import hub
from .core import ReleaseError, compress_store, load_config, read_json, stage
from .index import build


def run_stage(args: argparse.Namespace) -> None:
    plan = stage(args.export, load_config(args.config), args.out)
    total = sum(f["size"] for f in plan["files"])
    print(f"staged {len(plan['files'])} files, {total} bytes, for {plan['repo_id']} (seal {plan['seal_sha256']})")
    for f in plan["files"]:
        print(f"  {f['path']}  {f['size']}  {f['sha256']}")


def run_index(args: argparse.Namespace) -> None:
    plan = build(load_config(args.config), args.out)
    entry = next(f for f in plan["files"] if f["source"] == "generated:index")
    print(f"index: {entry['path']}  {entry['size']}  {entry['sha256']}")


def run_compress(args: argparse.Namespace) -> None:
    plan = compress_store(args.out, level=args.level)
    entry = next(f for f in plan["files"] if f["path"] == plan["store"])
    print(f"compressed: {entry['path']}  {entry['size']}  {entry['sha256']} (raw seal {plan['seal_sha256']})")


def run_upload(args: argparse.Namespace) -> None:
    print(hub.describe(read_json(args.out / "plan.json")))
    if not args.yes:
        print("dry run: pass --yes to upload")
        return
    print(f"uploaded: {hub.upload(args.out)}")
    print("next: stf-release verify compares the Hub's digests with the plan")


def run_verify(args: argparse.Namespace) -> None:
    path = hub.verify(args.out)
    print(f"verified against the Hub; wrote {path}")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="stf-release", description="Stage, index, upload and verify a Hugging Face dataset release."
    )
    steps = root.add_subparsers(dest="step", required=True)

    def step(name: str, func, help_text: str, config: bool) -> argparse.ArgumentParser:
        p = steps.add_parser(name, help=help_text, description=help_text)
        if config:
            p.add_argument("--config", type=Path, required=True, help="the release config (TOML)")
        p.add_argument("--out", type=Path, required=True, help="the staging directory")
        p.set_defaults(func=func)
        return p

    p = step(
        "stage",
        run_stage,
        "check an export and copy the files the config allows into <out>/repo/, writing <out>/plan.json",
        config=True,
    )
    p.add_argument("--export", type=Path, required=True, help="local copy of the export prefix")
    step("index", run_index, "build the Parquet trajectory index from the staged store", config=True)
    p = step(
        "compress",
        run_compress,
        "compress the staged store in place with multi-threaded zstd (run after index)",
        config=False,
    )
    p.add_argument("--level", type=int, default=3, help="zstd compression level 1..19 (default: 3)")
    p = step("upload", run_upload, "upload <out>/repo/ to the plan's Hub repo (a dry run without --yes)", config=False)
    p.add_argument("--yes", action="store_true", help="upload; without it, print the plan only")
    step("verify", run_verify, "compare the Hub's file digests with the plan and write RELEASE.json", config=False)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        args.func(args)
    except ReleaseError as err:
        print(f"stf-release {args.step}: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
