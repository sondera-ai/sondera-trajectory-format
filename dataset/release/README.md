# stf-release

Publishes one sealed STF trajectory store as a Hugging Face dataset and checks every file before and after the upload. The release config (`release.example.toml`) names the repo, the card and the notice.

```sh
alias stf-release='uv run --project dataset/release stf-release'
cp dataset/release/release.example.toml release/release.toml   # set hub.repo_id, revision, the card, the notice

stf-release stage    --config release/release.toml --export /work/export --out /work/release
stf-release index    --config release/release.toml --out /work/release
stf-release compress --out /work/release --level 3           # optional (e.g. full store on `main`; skip for raw samples)
stf-release upload   --out /work/release                     # dry run
HF_TOKEN=... stf-release upload --out /work/release --yes
HF_TOKEN=... stf-release verify --out /work/release
```

Each step reads what the last one wrote under `--out`, so a release can stop and resume between steps. `stf-release <step> --help` says what each step refuses.

| Step | Writes |
| --- | --- |
| `stage` | `<out>/repo/` (the upload, read-only) and `<out>/plan.json` |
| `index` | the Parquet trajectory index in `<out>/repo/` |
| `compress` | replaces `<out>/repo/<store>` with `<store>.zst` (`zstd -T0`) and updates `plan.json` (preserving `seal_sha256`) |
| `upload` | the Hub repo |
| `verify` | `<out>/RELEASE.json` |

## Guarantees

- The staged store must match `SEAL.json`'s SHA-256 digest and trajectory head count.
- Sources listed in `[export].excluded_sources` are refused during `index`.
- Staged text and JSON files are scanned fail-closed for local home paths, private cloud storage URIs (`gs://`, `s3://`, `az://`), and any extra regexes in `[export].forbidden_patterns`.
- `upload` re-hashes the staged files first, and refuses a repo whose visibility differs from the plan's.
- `index` opens the store read-only and immutable: no locks, no `-wal` or `-shm` files.
- `verify` checks the Hub's digests without downloading anything, and refuses files the plan doesn't name.

## Before a public upload

A public upload can't be recalled. Rehearse into a private repo, and check the card, the viewer and `verify` there. Use a fine-grained token for the one repo, and revoke it afterwards.

The store is in WAL mode: a plain `sqlite3` open leaves `-wal` and `-shm` files behind and fails in a read-only directory. The card should tell users to open it with `file:…?mode=ro&immutable=1`.

Tests: `uv run --project dataset/release python -m unittest discover -s dataset/release/tests`
