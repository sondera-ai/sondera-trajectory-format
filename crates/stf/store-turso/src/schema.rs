//! The SQLite translation of the AlloyDB ledger DDL.
//!
//! Departures from the AlloyDB DDL, all forced by one file per organization
//! on SQLite:
//!
//! - No partitions and no row-level security: the file is the partition and
//!   the isolation boundary. Rows still carry `organization_id`, so they
//!   export unchanged.
//! - No foreign keys: SQLite leaves them unenforced by default, and the
//!   derived store accepts results for trajectories it holds no head for.
//! - UUIDs are bare hyphenated `TEXT`, timestamps RFC 3339 `TEXT` with fixed
//!   nanosecond width (so text order is time order), JSON is `TEXT`, digests
//!   are 32-byte `BLOB`s.
//! - Small-integer codes are their frozen `snake_case` names: the core types
//!   define names, not integer codes, and an exporter maps them.
//! - `transform_version` is `TEXT`, because [`TransformRef::version`] is.
//! - `export_pending.version` is drawn from the store-wide
//!   `store_meta.export_mark_version` counter at every mark, so an exporter
//!   clears only the mark it drained, even after the mark was cleared and
//!   set again.
//! - `erased_trajectories` is the erasure tombstone. It holds ids only and
//!   is checked by every write path, including for trajectories erased
//!   without a head (derived results only).
//! - `erased_seqs` records sequence positions removed from live trajectories
//!   by cross-trajectory lineage erasure so drainers advance past permanent
//!   erasure holes without treating them as uncommitted writer gaps.
//! - `trajectory_heads` carries trajectory-level constants lifted off per-event
//!   normalized rows (`agent_id`, `card_id`, `host`, `writer`, fork
//!   coordinates, active normalizer version, and dataset split).
//! - `trajectory_heads.last_event_at` is the latest source time among the
//!   trajectory's events and NULL when the source gives none; `imported_at`
//!   is the import clock and NULL for a trajectory no importer wrote.
//! - `trajectory_heads.generation_set_at` is the store's clock for the active
//!   generation: when the store created the head until the first flip,
//!   then strictly later at each flip. It orders generation records for an
//!   exporter and is never a source time.
//! - `derived_results.subject_primitive` also takes `trajectory`, with the
//!   trajectory id as the subject id, for a result about the whole
//!   trajectory. It is a subject kind, not a fourth primitive.
//! - `agent_config_changes` and `trajectory_config_changes` keep, per agent
//!   or trajectory and component, the generation of its latest change in that
//!   scope, so an approval stales only on a change to a component it relied on.
//!
//! No migration: a file written under another schema version is refused,
//! and a store opens only files it created.
//!
//! [`TransformRef::version`]: sondera_trajectory_record::TransformRef

/// Bumped whenever a statement below changes a table's shape.
pub(crate) const SCHEMA_VERSION: u32 = 11;

/// Applied first, so the version is checked before any other statement
/// meets an older file's tables.
pub(crate) const META: &str = r"
CREATE TABLE IF NOT EXISTS store_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

pub(crate) const SCHEMA: &str = r"

CREATE TABLE IF NOT EXISTS trajectory_heads (
    trajectory_id        TEXT PRIMARY KEY,
    organization_id      TEXT NOT NULL,
    agent_id             TEXT NOT NULL,
    card_id              TEXT NOT NULL,
    host                 TEXT,
    writer               TEXT NOT NULL,
    origin               TEXT NOT NULL,
    root_trajectory_id   TEXT NOT NULL,
    parent_trajectory_id TEXT,
    fork_event_id        TEXT,
    legacy_trajectory_id TEXT,
    normalizer_major     INTEGER NOT NULL CHECK (normalizer_major >= 0),
    normalizer           TEXT NOT NULL,
    active_generation    INTEGER NOT NULL DEFAULT 0 CHECK (active_generation >= 0),
    raw_seq_head         INTEGER NOT NULL DEFAULT 0 CHECK (raw_seq_head >= 0),
    seq_head             INTEGER NOT NULL DEFAULT 0 CHECK (seq_head >= 0),
    config_generation    INTEGER NOT NULL DEFAULT 0 CHECK (config_generation >= 0),
    status               TEXT NOT NULL,
    started_at           TEXT,
    started_at_reason    TEXT,
    last_event_at        TEXT,
    imported_at          TEXT,
    generation_set_at    TEXT NOT NULL,
    ended_at             TEXT,
    dataset_split        TEXT,
    dataset_split_source TEXT,
    capture_capability   TEXT,
    unobservable_config  TEXT NOT NULL DEFAULT '[]',
    CHECK ((dataset_split IS NULL) = (dataset_split_source IS NULL))
);
CREATE INDEX IF NOT EXISTS trajectory_heads_by_agent
    ON trajectory_heads (organization_id, agent_id, started_at DESC);
CREATE INDEX IF NOT EXISTS trajectory_heads_by_start
    ON trajectory_heads (organization_id, started_at DESC);
CREATE INDEX IF NOT EXISTS trajectory_heads_by_parent
    ON trajectory_heads (parent_trajectory_id);
CREATE UNIQUE INDEX IF NOT EXISTS trajectory_heads_by_legacy
    ON trajectory_heads (organization_id, legacy_trajectory_id);

CREATE TABLE IF NOT EXISTS trajectory_generations (
    trajectory_id   TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0),
    organization_id TEXT NOT NULL,
    normalizer      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (trajectory_id, generation)
);

CREATE TABLE IF NOT EXISTS exported_generations (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0)
);

CREATE TABLE IF NOT EXISTS exported_heads (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    head_digest     BLOB NOT NULL CHECK (length(head_digest) = 32)
);

CREATE TABLE IF NOT EXISTS trajectory_derived_heads (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    seq_head        INTEGER NOT NULL DEFAULT 0 CHECK (seq_head >= 0)
);

CREATE TABLE IF NOT EXISTS transcript_streams (
    stream_id          TEXT PRIMARY KEY,
    organization_id    TEXT NOT NULL,
    trajectory_id      TEXT NOT NULL,
    writer             TEXT NOT NULL,
    runtime            TEXT NOT NULL,
    runtime_session_id TEXT NOT NULL,
    device_id          TEXT,
    subject_id         TEXT,
    next_writer_seq    INTEGER NOT NULL DEFAULT 0 CHECK (next_writer_seq >= 0),
    fold_state         TEXT NOT NULL DEFAULT '{}',
    last_received_at   TEXT NOT NULL,
    closed_at          TEXT,
    UNIQUE (organization_id, writer, runtime, runtime_session_id)
);

CREATE TABLE IF NOT EXISTS raw_events (
    trajectory_id   TEXT NOT NULL,
    seq             INTEGER NOT NULL CHECK (seq >= 0),
    event_id        TEXT NOT NULL,
    stream_id       TEXT NOT NULL,
    writer_seq      INTEGER NOT NULL CHECK (writer_seq >= 0),
    organization_id TEXT NOT NULL,
    writer          TEXT NOT NULL,
    runtime         TEXT NOT NULL,
    runtime_version TEXT,
    native_kind     TEXT NOT NULL,
    received_at     TEXT,
    ingested_at     TEXT NOT NULL,
    capture         TEXT NOT NULL,
    peer            TEXT,
    content_digest  BLOB NOT NULL CHECK (length(content_digest) = 32),
    payload         BLOB NOT NULL,
    sdk_hint        TEXT,
    chain           TEXT,
    PRIMARY KEY (trajectory_id, seq),
    UNIQUE (trajectory_id, stream_id, writer_seq)
);
CREATE INDEX IF NOT EXISTS raw_events_by_event_id
    ON raw_events (trajectory_id, event_id);
CREATE INDEX IF NOT EXISTS raw_events_by_id
    ON raw_events (event_id, trajectory_id);

CREATE TABLE IF NOT EXISTS normalized_events (
    trajectory_id   TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0),
    seq             INTEGER NOT NULL CHECK (seq >= 0),
    event_id        TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    kind            TEXT NOT NULL,
    role            TEXT NOT NULL,
    raw_event_ids   TEXT NOT NULL,
    occurred_at     TEXT,
    observed_at     TEXT NOT NULL,
    content_digest  BLOB NOT NULL CHECK (length(content_digest) = 32),
    envelope        TEXT NOT NULL,
    body            TEXT NOT NULL,
    PRIMARY KEY (trajectory_id, generation, seq),
    UNIQUE (trajectory_id, generation, event_id)
);

CREATE TABLE IF NOT EXISTS derived_results (
    trajectory_id     TEXT NOT NULL,
    seq               INTEGER NOT NULL CHECK (seq >= 0),
    event_id          TEXT NOT NULL,
    organization_id   TEXT NOT NULL,
    kind              TEXT NOT NULL,
    subject_primitive TEXT CHECK (subject_primitive IN ('raw', 'normalized', 'derived', 'trajectory')),
    subject_event_id  TEXT,
    inputs            TEXT NOT NULL,
    transform         TEXT NOT NULL,
    transform_version TEXT NOT NULL,
    grade             TEXT NOT NULL,
    lossy             INTEGER NOT NULL CHECK (lossy IN (0, 1)),
    supersedes        TEXT,
    recorded_at       TEXT NOT NULL,
    content_digest    BLOB NOT NULL CHECK (length(content_digest) = 32),
    schema_major      INTEGER NOT NULL CHECK (schema_major >= 0),
    result            TEXT NOT NULL,
    PRIMARY KEY (trajectory_id, seq),
    UNIQUE (trajectory_id, event_id),
    CHECK ((subject_primitive IS NULL) = (subject_event_id IS NULL))
);
CREATE INDEX IF NOT EXISTS derived_results_by_subject
    ON derived_results (trajectory_id, kind, subject_event_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS config_blobs (
    organization_id  TEXT NOT NULL,
    fingerprint      BLOB NOT NULL CHECK (length(fingerprint) = 32),
    component        TEXT NOT NULL,
    card_fingerprint BLOB CHECK (card_fingerprint IS NULL OR length(card_fingerprint) = 32),
    content          TEXT NOT NULL,
    first_seen_at    TEXT NOT NULL,
    exported         INTEGER NOT NULL DEFAULT 0 CHECK (exported IN (0, 1)),
    PRIMARY KEY (organization_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS erased_config_blobs (
    organization_id TEXT NOT NULL,
    fingerprint     BLOB NOT NULL CHECK (length(fingerprint) = 32),
    erased_at       TEXT NOT NULL,
    propagated      INTEGER NOT NULL DEFAULT 0 CHECK (propagated IN (0, 1)),
    PRIMARY KEY (organization_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS agent_config_heads (
    organization_id TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    generation      INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    PRIMARY KEY (organization_id, agent_id)
);

CREATE TABLE IF NOT EXISTS agent_config_versions (
    organization_id TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0),
    event_id        TEXT NOT NULL UNIQUE,
    writer          TEXT NOT NULL,
    components      TEXT NOT NULL,
    content_digest  BLOB NOT NULL CHECK (length(content_digest) = 32),
    recorded_at     TEXT NOT NULL,
    exported        INTEGER NOT NULL DEFAULT 0 CHECK (exported IN (0, 1)),
    PRIMARY KEY (organization_id, agent_id, generation)
);

CREATE TABLE IF NOT EXISTS agent_config_changes (
    organization_id TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    component       TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0),
    PRIMARY KEY (organization_id, agent_id, component)
);

CREATE TABLE IF NOT EXISTS trajectory_config_changes (
    trajectory_id   TEXT NOT NULL,
    component       TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    generation      INTEGER NOT NULL CHECK (generation >= 0),
    PRIMARY KEY (trajectory_id, component)
);

CREATE TABLE IF NOT EXISTS approval_consumptions (
    trajectory_id     TEXT NOT NULL,
    approval_event_id TEXT NOT NULL,
    organization_id   TEXT NOT NULL,
    consumed_by       TEXT NOT NULL,
    PRIMARY KEY (trajectory_id, approval_event_id)
);

CREATE TABLE IF NOT EXISTS export_pending (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    since           TEXT NOT NULL,
    version         INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0)
);

CREATE TABLE IF NOT EXISTS erased_trajectories (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    erased_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS erased_raw_owners (
    event_id        TEXT PRIMARY KEY,
    trajectory_id   TEXT NOT NULL,
    organization_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS erased_seqs (
    trajectory_id   TEXT NOT NULL,
    primitive       TEXT NOT NULL,
    generation      INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    seq             INTEGER NOT NULL CHECK (seq >= 0),
    organization_id TEXT NOT NULL,
    PRIMARY KEY (trajectory_id, primitive, generation, seq)
);

CREATE TABLE IF NOT EXISTS quarantined_erasures (
    trajectory_id   TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    reason          TEXT NOT NULL,
    quarantined_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS export_leases (
    lease_id        TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    trajectories    TEXT NOT NULL,
    expires_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS export_cursors (
    trajectory_id   TEXT NOT NULL,
    primitive       TEXT NOT NULL,
    generation      INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    organization_id TEXT NOT NULL,
    next            INTEGER NOT NULL DEFAULT 0 CHECK (next >= 0),
    epoch           INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    PRIMARY KEY (trajectory_id, primitive, generation)
);
";
