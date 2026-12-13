#!/usr/bin/env python3
"""Convert MonitoringBench `master.parquet` to deterministic `master.jsonl`.

Source dataset: `neur26anonsub/ctrldataset2026` (CC BY 4.0, arXiv:2605.09684)
Pinned revision: `6c72cf19883376b921a94a0dd17dc8ab6b25e52f`

Reads `master.parquet` with `pyarrow.parquet` (falling back to `pandas`),
replaces NaN/NaT/Inf values with JSON `null`, sorts rows deterministically by
`sample_uuid` (tie-breaking on `eval_log_filename`), and writes one compact
JSON object per line with sorted keys.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
from pathlib import Path
from typing import Any

REPO_ID = "neur26anonsub/ctrldataset2026"
PINNED_REVISION = "6c72cf19883376b921a94a0dd17dc8ab6b25e52f"
PARQUET_FILENAME = "master.parquet"


def _sanitize(value: Any) -> Any:
    """Recursively normalize Parquet/NumPy/Pandas scalars to strict JSON values."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return None if (math.isnan(value) or math.isinf(value)) else value
    if isinstance(value, (int, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _sanitize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]

    # Handle pandas NaT / NA and numpy scalars / arrays without hard-requiring them.
    type_name = type(value).__name__
    if type_name in {"NaTType", "NAType"}:
        return None
    if hasattr(value, "tolist") and not isinstance(value, (bytes, bytearray)):
        return _sanitize(value.tolist())
    if hasattr(value, "item"):
        try:
            return _sanitize(value.item())
        except Exception:
            pass
    if hasattr(value, "isoformat"):
        try:
            iso = value.isoformat()
            return None if iso == "NaT" else iso
        except Exception:
            return None

    return str(value)


def _read_parquet_rows(path: Path) -> list[dict[str, Any]]:
    """Load rows as Python dicts using `pyarrow.parquet` or `pandas`."""
    try:
        import pyarrow.parquet as pq  # type: ignore[import-not-found]
    except ImportError:
        pq = None

    if pq is not None:
        table = pq.read_table(path)
        return table.to_pylist()

    try:
        import pandas as pd  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Either `pyarrow` or `pandas` must be installed to read master.parquet"
        ) from exc

    frame = pd.read_parquet(path)
    return frame.to_dict(orient="records")


def _sort_key(row: dict[str, Any]) -> tuple[str, str]:
    uuid = row.get("sample_uuid")
    filename = row.get("eval_log_filename")
    return (
        "" if uuid is None else str(uuid),
        "" if filename is None else str(filename),
    )


def convert_parquet_to_jsonl(input_path: Path, output_path: Path) -> int:
    """Convert `input_path` Parquet table into sorted JSONL at `output_path`."""
    raw_rows = _read_parquet_rows(input_path)
    rows = [_sanitize(row) for row in raw_rows]
    rows.sort(key=_sort_key)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(
                json.dumps(
                    row,
                    sort_keys=True,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )
            )
            handle.write("\n")
    return len(rows)


def _download_pinned_parquet(revision: str) -> Path:
    try:
        from huggingface_hub import hf_hub_download  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "`huggingface_hub` is required when using --download"
        ) from exc

    downloaded = hf_hub_download(
        repo_id=REPO_ID,
        filename=PARQUET_FILENAME,
        repo_type="dataset",
        revision=revision,
    )
    return Path(downloaded)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            f"Convert MonitoringBench {PARQUET_FILENAME} "
            f"({REPO_ID}@{PINNED_REVISION}) to deterministic master.jsonl."
        )
    )
    parser.add_argument(
        "input",
        nargs="?",
        type=Path,
        help="Path to local master.parquet (omit when using --download).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("master.jsonl"),
        help="Destination path for deterministic master.jsonl (default: master.jsonl).",
    )
    parser.add_argument(
        "--download",
        action="store_true",
        help=f"Download {PARQUET_FILENAME} from {REPO_ID} at --revision.",
    )
    parser.add_argument(
        "--revision",
        default=PINNED_REVISION,
        help=f"Pinned Hugging Face commit revision (default: {PINNED_REVISION}).",
    )
    args = parser.parse_args()

    if args.download:
        input_path = _download_pinned_parquet(args.revision)
    elif args.input is not None:
        input_path = args.input
    else:
        parser.error("Provide a local master.parquet path or pass --download.")

    count = convert_parquet_to_jsonl(input_path, args.output)
    print(f"Wrote {count} rows to {args.output}")


if __name__ == "__main__":
    main()
