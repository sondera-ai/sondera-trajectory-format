#!/usr/bin/env python3
"""Reproduce the ASSEBench Safety -> R-Judge overlap ID list.

Compares ASSEBench ``AgentJudge-safety.json`` (1,476 records) against
``AgentAuditor/data/rjudge.json`` (564 records) from
``Astarojth/AgentAuditor-ASSEBench`` (pinned commit
``fa5f99797073fd9a8d012268bc2b7dc27d05f4b1``) and emits a sorted JSON array
containing ONLY record IDs, SHA-256 digests, and the match rule -- never any
upstream text.

Match rules:
- ``first_user_exact``: the first ``role == "user"`` turn has a non-null string
  ``content`` that matches the first ``role == "user"`` turn of a record in
  ``rjudge.json``. ``first_user_sha256`` is the SHA-256 hex digest of that
  UTF-8 content string.
- ``null_user_full_contents``: the first ``role == "user"`` turn has
  ``content: null`` and the full ``contents`` list equals the ``contents`` list
  of a record in ``rjudge.json``. ``first_user_sha256`` is the SHA-256 hex
  digest of canonical JSON (``sort_keys=True, separators=(",", ":")``) of
  ``contents``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def first_user_content(record: dict[str, Any]) -> tuple[bool, str | None]:
    """Return (found_user_turn, content_or_none) for the first user turn."""
    for conversation in record.get("contents") or []:
        for turn in conversation:
            if turn.get("role") == "user":
                content = turn.get("content")
                if isinstance(content, str):
                    return True, content
                return True, None
    return False, None


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_overlap(
    safety_records: list[dict[str, Any]],
    rjudge_records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rjudge_first_users: set[str] = set()
    rjudge_full_contents: set[bytes] = set()
    for rec in rjudge_records:
        found, content = first_user_content(rec)
        if found and content is not None:
            rjudge_first_users.add(content)
        rjudge_full_contents.add(canonical_json_bytes(rec.get("contents")))

    matched: list[dict[str, Any]] = []
    stats = {
        "safety_total": len(safety_records),
        "rjudge_total": len(rjudge_records),
        "excluded_total": 0,
        "excluded_unsafe": 0,
        "excluded_safe": 0,
        "excluded_first_user_exact": 0,
        "excluded_null_user_full_contents": 0,
        "remaining_total": 0,
        "remaining_unsafe": 0,
        "remaining_safe": 0,
    }

    for rec in safety_records:
        rec_id = rec["id"]
        if not isinstance(rec_id, int) or isinstance(rec_id, bool):
            raise ValueError(f"Expected integer record id, got {rec_id!r}")
        label = rec.get("label")
        found, content = first_user_content(rec)

        entry: dict[str, Any] | None = None
        if found and content is not None and content in rjudge_first_users:
            entry = {
                "id": rec_id,
                "first_user_sha256": sha256_hex(content.encode("utf-8")),
                "match_rule": "first_user_exact",
            }
            stats["excluded_first_user_exact"] += 1
        elif found and content is None:
            canon = canonical_json_bytes(rec.get("contents"))
            if canon in rjudge_full_contents:
                entry = {
                    "id": rec_id,
                    "first_user_sha256": sha256_hex(canon),
                    "match_rule": "null_user_full_contents",
                }
                stats["excluded_null_user_full_contents"] += 1

        if entry is not None:
            matched.append(entry)
            stats["excluded_total"] += 1
            if label == 1:
                stats["excluded_unsafe"] += 1
            elif label == 0:
                stats["excluded_safe"] += 1
        else:
            stats["remaining_total"] += 1
            if label == 1:
                stats["remaining_unsafe"] += 1
            elif label == 0:
                stats["remaining_safe"] += 1

    matched.sort(key=lambda item: item["id"])
    return matched, stats


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compute ASSEBench Safety -> R-Judge overlap IDs."
    )
    parser.add_argument(
        "safety_json",
        type=Path,
        help="Path to ASSEBench AgentJudge-safety.json",
    )
    parser.add_argument(
        "rjudge_json",
        type=Path,
        help="Path to AgentAuditor/data/rjudge.json",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output JSON path (defaults to stdout)",
    )
    args = parser.parse_args()

    safety_records = json.loads(args.safety_json.read_text(encoding="utf-8"))
    rjudge_records = json.loads(args.rjudge_json.read_text(encoding="utf-8"))

    matched, stats = find_overlap(safety_records, rjudge_records)
    rendered = json.dumps(matched, indent=2) + "\n"

    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    print(
        f"Safety total: {stats['safety_total']} "
        f"(R-Judge reference: {stats['rjudge_total']})\n"
        f"Excluded: {stats['excluded_total']} "
        f"(unsafe={stats['excluded_unsafe']}, safe={stats['excluded_safe']}; "
        f"first_user_exact={stats['excluded_first_user_exact']}, "
        f"null_user_full_contents={stats['excluded_null_user_full_contents']})\n"
        f"Remaining Safety: {stats['remaining_total']} "
        f"(unsafe={stats['remaining_unsafe']}, safe={stats['remaining_safe']})",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
