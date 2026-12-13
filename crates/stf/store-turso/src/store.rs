//! Opening a store, appending the three primitives, reading them back and
//! reprocessing into a new generation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use futures::future::BoxFuture;
use futures::lock::Mutex;
use futures::lock::MutexGuard;
use sha2::{Digest as _, Sha256};
use sondera_trajectory_record::{
    AgentRef, Body, CanonicalBytes, CaptureCapability, ConfigComponent, ConfigGeneration,
    DatasetSplit, DatasetSplitSource, DerivedDraft, DerivedResult, Event, EventSeq, Generation,
    HostAttribution, Lifecycle, NormalizerVersion, Observed, Primitive, State, StoredEvent,
    UnavailableReason,
};
use sondera_trajectory_store::validate_organization_id;
use sondera_trajectory_transcript::{
    Digest, EventId, RawEvent, RawEventId, RawSeq, StreamId, Timestamp, TrajectoryId, Writer,
    WriterSeq,
};
use turso::{Builder, Connection, Value};

use crate::codec::{
    self, EVENT_COLUMNS, EVENT_INSERT, EVENT_SELECT_BY_ID, RAW_COLUMNS, RAW_INSERT,
    RAW_SELECT_BY_WRITER_SEQ, digest, eid, exec, get_digest, get_eid, get_i64, get_opt_eid,
    get_opt_json, get_opt_text, get_opt_tid, get_opt_ts, get_sid, get_text, get_tid, get_ts,
    get_u64, int, name, opt_json, opt_text, opt_tid, query_all, query_one, rid, sid, text, tid, ts,
};
use crate::error::{Result, StoreError, Subject};
use crate::schema::{META, SCHEMA, SCHEMA_VERSION};

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Experimental Turso store for one organization's trajectories: one
/// database file per organization, so isolation is physical and erasing or
/// expiring an organization can delete the file.
///
/// One handle owns one connection; calls serialize on it, which is the
/// per-trajectory head lock of the AlloyDB design made per file.
///
/// # Cancellation
///
/// Every write runs in one `BEGIN IMMEDIATE` transaction and every public
/// method is cancellation-safe at the level of the store: a call dropped
/// before it returns either committed all of its writes or none of them.
/// If it was dropped mid-transaction, the next call on this handle finds the
/// connection outside autocommit and rolls the open transaction back before
/// doing anything else, so no later call reads or extends a half-written
/// one. A dropped call whose `COMMIT` was already sent may have committed;
/// retrying it is safe, because every write deduplicates by id and reports
/// the kept row as [`Committed::Kept`].
pub struct TursoStore {
    pub(crate) organization_id: String,
    path: Option<PathBuf>,
    clock: Option<Timestamp>,
    _database: turso::Database,
    connection: Mutex<Connection>,
}

impl std::fmt::Debug for TursoStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TursoStore")
            .field("organization_id", &self.organization_id)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// How a trajectory came to exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Origin {
    Live,
    /// From an imported transcript or dataset; never adjudicated live.
    Imported,
}

impl Origin {
    /// Stable name, as the store writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Imported => "imported",
        }
    }

    const fn default_writer(self) -> Writer {
        match self {
            Self::Live => Writer::Daemon,
            Self::Imported => Writer::Import,
        }
    }

    fn parse(text: &str) -> Result<Self> {
        match text {
            "live" => Ok(Self::Live),
            "imported" => Ok(Self::Imported),
            other => Err(StoreError::corrupt(format!("unknown origin {other}"))),
        }
    }
}

/// Where a trajectory is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrajectoryStatus {
    Running,
    /// A `Lifecycle::Ended` event was appended.
    Ended,
    Abandoned,
    /// Its primitives were deleted; the head stays so positions are never
    /// reused, and it accepts no further writes.
    Erased,
}

impl TrajectoryStatus {
    /// Stable name, as the store writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Ended => "ended",
            Self::Abandoned => "abandoned",
            Self::Erased => "erased",
        }
    }

    fn parse(text: &str) -> Result<Self> {
        match text {
            "running" => Ok(Self::Running),
            "ended" => Ok(Self::Ended),
            "abandoned" => Ok(Self::Abandoned),
            "erased" => Ok(Self::Erased),
            other => Err(StoreError::corrupt(format!("unknown status {other}"))),
        }
    }
}

/// A trajectory head to create if absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTrajectory {
    pub trajectory: TrajectoryId,
    pub agent_id: String,
    pub origin: Origin,
    /// The trajectory whose raw ledger holds this one's raw events; itself
    /// for a root.
    pub root: TrajectoryId,
    pub parent: Option<TrajectoryId>,
    pub fork_event: Option<EventId>,
    /// The shipped TEXT id, for carried-over trajectories.
    pub legacy_trajectory_id: Option<String>,
    /// Authoritative normalizer version of the trajectory's initial generation.
    pub normalizer: NormalizerVersion,
    /// Earliest source-clock time for the trajectory, or `Observed::Unavailable`
    /// when the source gives no start time (never the import clock).
    pub started_at: Observed<Timestamp>,
    /// Declared capture capability of the format or writer, when known.
    pub capture_capability: Option<CaptureCapability>,
    /// Configuration components never observed or unobservable for this trajectory.
    pub unobservable_config: BTreeSet<ConfigComponent>,
}

/// A trajectory head as stored. Each `*_head` is the next position to
/// assign, which is also the count assigned so far.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrajectoryHead {
    pub trajectory: TrajectoryId,
    pub organization_id: String,
    pub agent_id: String,
    /// Agent-scope content-addressed card fingerprint, when observed.
    pub card_id: Observed<String>,
    /// Observational host attribution lifted off per-event normalized rows.
    pub host: Option<HostAttribution>,
    /// Primary writer for this trajectory.
    pub writer: Writer,
    pub origin: Origin,
    pub root: TrajectoryId,
    pub parent: Option<TrajectoryId>,
    pub fork_event: Option<EventId>,
    pub legacy_trajectory_id: Option<String>,
    pub normalizer_major: u16,
    /// Authoritative normalizer version of the active generation.
    pub normalizer: NormalizerVersion,
    pub active_generation: Generation,
    pub raw_seq_head: RawSeq,
    pub seq_head: EventSeq,
    /// Trajectory-scope configuration generation.
    pub config_generation: ConfigGeneration,
    pub status: TrajectoryStatus,
    /// Earliest source-clock time for the trajectory, or `Observed::Unavailable`
    /// when the source gives no start time (never the import clock).
    pub started_at: Observed<Timestamp>,
    /// The latest source time among the trajectory's events; `None` when
    /// the source gives none. Never the recorder's or an import's clock.
    pub last_event_at: Option<Timestamp>,
    /// When an importer last wrote to the trajectory; `None` for a
    /// trajectory no importer wrote.
    pub imported_at: Option<Timestamp>,
    /// The store's clock for the active generation: when the store created
    /// the head until the first flip, then strictly later at each flip.
    /// Never a source time or the writer's claimed start.
    pub generation_set_at: Timestamp,
    pub ended_at: Option<Timestamp>,
    /// The dataset split the trajectory belongs to, when it has one.
    pub dataset_split: Option<DatasetSplit>,
    /// Declared capture capability of the format or writer, when known.
    pub capture_capability: Option<CaptureCapability>,
    /// Configuration components never observed or unobservable for this trajectory.
    pub unobservable_config: BTreeSet<ConfigComponent>,
}

impl TrajectoryHead {
    /// The fields [`HeadMetadata`] sets.
    #[must_use]
    pub fn metadata(&self) -> HeadMetadata {
        HeadMetadata {
            card_id: self.card_id.clone(),
            host: self.host.clone(),
            writer: self.writer,
        }
    }

    /// Convert this stored head into the STF record-layer [`sondera_trajectory_record::TrajectoryHead`].
    #[must_use]
    pub fn to_record_head(&self) -> sondera_trajectory_record::TrajectoryHead {
        sondera_trajectory_record::TrajectoryHead {
            trajectory: self.trajectory,
            root_trajectory: self.root,
            parent_trajectory: self.parent,
            fork_event: self.fork_event,
            agent: AgentRef {
                agent_id: self.agent_id.clone(),
                card_id: self.card_id.clone(),
            },
            host: self.host.clone(),
            writer: self.writer,
            normalizer_major: self.normalizer_major,
            active_generation: self.active_generation,
            started_at: self.started_at,
            dataset_split: self.dataset_split.clone(),
            capture_capability: self.capture_capability.clone(),
            unobservable_config: self.unobservable_config.clone(),
        }
    }
}

/// Rows a store file holds, by primitive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowCounts {
    pub trajectories: u64,
    pub raw_events: u64,
    pub normalized_events: u64,
    pub derived_results: u64,
}

/// Where one normalized event sits in its trajectory, read without decoding
/// the event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPosition {
    pub event: EventId,
    pub seq: EventSeq,
    /// The frozen `category/kind` name, such as `action/invoke`.
    pub kind: String,
}

/// One writer's raw stream for one runtime session or import source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewStream {
    pub stream: StreamId,
    /// The root trajectory.
    pub trajectory: TrajectoryId,
    pub writer: Writer,
    pub runtime: String,
    pub runtime_session_id: String,
    pub device_id: Option<String>,
    pub subject_id: Option<String>,
}

/// A stream as stored.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct StreamHead {
    pub stream: StreamId,
    pub trajectory: TrajectoryId,
    pub writer: Writer,
    pub runtime: String,
    pub runtime_session_id: String,
    pub device_id: Option<String>,
    pub subject_id: Option<String>,
    /// One past the highest writer sequence kept.
    pub next_writer_seq: WriterSeq,
    /// The normalizer's fold state, saved with each append.
    pub fold_state: serde_json::Value,
    pub last_received_at: Timestamp,
    pub closed_at: Option<Timestamp>,
}

/// One capture-and-normalize transaction: what a writer delivered and what
/// the normalizer made of it. Everything commits or nothing does.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AppendBatch {
    /// Heads created if absent: the root and any child an event routes to.
    pub trajectories: Vec<NewTrajectory>,
    /// Required when `raw` is not empty.
    pub stream: Option<NewStream>,
    /// Replaces the stream's fold state when set and the stream advances.
    pub fold_state: Option<serde_json::Value>,
    /// The store assigns `seq`; `event_id` and `content_digest` must be the
    /// engine-derived values.
    pub raw: Vec<RawEvent>,
    /// The store assigns `generation` (the trajectory's active one) and `seq`.
    /// Each newly kept `ConfigObserved` event advances the head's
    /// trajectory-scope configuration generation by one.
    pub events: Vec<Event>,
    pub derived: Vec<DerivedDraft>,
    /// Canonical configuration content the events observed, kept once
    /// per organization under [`ConfigFingerprint::of`] in the same
    /// transaction. Content already kept under the fingerprint must match.
    ///
    /// [`ConfigFingerprint::of`]: sondera_trajectory_record::ConfigFingerprint::of
    pub config_blobs: Vec<(ConfigComponent, CanonicalBytes)>,
}

/// One write's outcome: committed now, or already kept by an earlier
/// delivery (a resend), in which case the kept value is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Committed<T> {
    New(T),
    Kept(T),
}

impl<T> Committed<T> {
    #[must_use]
    pub const fn is_new(&self) -> bool {
        matches!(self, Self::New(_))
    }

    #[must_use]
    pub const fn value(&self) -> &T {
        match self {
            Self::New(value) | Self::Kept(value) => value,
        }
    }

    #[must_use]
    pub fn into_value(self) -> T {
        match self {
            Self::New(value) | Self::Kept(value) => value,
        }
    }
}

/// What an append committed, in input order.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AppendOutcome {
    pub raw: Vec<Committed<RawEvent>>,
    pub events: Vec<Committed<Event>>,
    pub derived: Vec<Committed<DerivedResult>>,
}

/// The head fields a normalizer lifts off a trajectory's events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadMetadata {
    pub card_id: Observed<String>,
    pub host: Option<HostAttribution>,
    pub writer: Writer,
}

// Transactions are explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`
// statements, never `turso::transaction::Transaction`: in turso 0.7.2 a
// dropped in-progress `Transaction` (a cancelled call, or a `COMMIT` that
// failed) stores `DropBehavior::Rollback` in the connection's dangling flag,
// and the next statement issues `ROLLBACK` and returns its error *before*
// clearing the flag. When the engine has already ended the transaction, that
// `ROLLBACK` fails, and so does every statement after it: the connection is
// wedged. Without `Transaction` the flag stays `Ignore`, and `recover` below
// checks the engine's own autocommit state instead.

/// Roll back a transaction a cancelled or failed call left open. If the
/// rollback fails or leaves the connection outside autocommit, fail closed
/// so subsequent reads and autocommit writes never run inside an uncommitted
/// transaction.
pub(crate) async fn recover(conn: &Connection) -> Result<()> {
    if !conn
        .is_autocommit()
        .map_err(StoreError::db("read autocommit"))?
    {
        conn.execute("ROLLBACK", ())
            .await
            .map_err(StoreError::db("rollback"))?;
        if !conn
            .is_autocommit()
            .map_err(StoreError::db("read autocommit"))?
        {
            return Err(StoreError::Database {
                context: "rollback",
                source: turso::Error::Error(
                    "connection remained outside autocommit after rollback".into(),
                ),
            });
        }
    }
    Ok(())
}

/// Open a write transaction, taking the file's write lock at once.
pub(crate) async fn begin(conn: &Connection, context: &'static str) -> Result<()> {
    conn.execute("BEGIN IMMEDIATE", ())
        .await
        .map_err(StoreError::db(context))?;
    Ok(())
}

/// Commit on success, roll back on failure (including a failed `COMMIT`).
pub(crate) async fn finish<T>(conn: &Connection, outcome: Result<T>) -> Result<T> {
    let outcome = match outcome {
        Ok(value) => conn
            .execute("COMMIT", ())
            .await
            .map(|_| value)
            .map_err(StoreError::db("commit")),
        Err(error) => Err(error),
    };
    if outcome.is_err() {
        // The error being returned matters more than a failed rollback; if
        // rollback fails here, the next `lock()` surfaces it from `recover`.
        let _ = recover(conn).await;
    }
    outcome
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| StoreError::invalid(Subject::Input, "store path is not UTF-8"))
}

async fn connect(location: &str) -> Result<(turso::Database, Connection)> {
    let database = Builder::new_local(location)
        .build()
        .await
        .map_err(StoreError::db("open database"))?;
    let connection = database.connect().map_err(StoreError::db("connect"))?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(StoreError::db("set busy timeout"))?;
    Ok((database, connection))
}

fn validate_organization(organization_id: &str) -> Result<()> {
    validate_organization_id(organization_id).map_err(|_| StoreError::InvalidOrganization)
}

/// The organization id as a file name: lowercase ASCII letters, digits and
/// `-` kept, every other byte (including uppercase ASCII letters, for
/// case-insensitive filesystems) as `_` and two lowercase hex digits, so
/// distinct ids never share a file.
fn file_stem(organization_id: &str) -> String {
    use std::fmt::Write as _;
    let mut stem = String::with_capacity(organization_id.len());
    for byte in organization_id.bytes() {
        if matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-') {
            stem.push(char::from(byte));
        } else {
            let _ = write!(stem, "_{byte:02x}");
        }
    }
    stem
}

/// The organization a store file is named for: the inverse of the name
/// [`TursoStore::file_path`] gives. `None` for a name it never gives.
#[must_use]
pub fn organization_of_file_name(file_name: &str) -> Option<String> {
    let mut stem = file_name.strip_suffix(".db")?.bytes();
    let mut bytes = Vec::with_capacity(file_name.len());
    while let Some(byte) = stem.next() {
        if byte == b'_' {
            let hex = [stem.next()?, stem.next()?];
            bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            bytes.push(byte);
        }
    }
    let organization = String::from_utf8(bytes).ok()?;
    (file_stem(&organization) == file_name.strip_suffix(".db")?).then_some(organization)
}

impl TursoStore {
    /// The database file for `organization_id` under `dir`.
    ///
    /// # Errors
    /// [`StoreError::InvalidOrganization`] for an empty or nil id.
    pub fn file_path(dir: &Path, organization_id: &str) -> Result<PathBuf> {
        validate_organization(organization_id)?;
        Ok(dir.join(format!("{}.db", file_stem(organization_id))))
    }

    /// Open (creating if absent) `<dir>/<organization>.db` and apply the
    /// schema idempotently in one transaction.
    ///
    /// Creating `dir` is a blocking filesystem call made on the calling
    /// task; the store is meant for CLI tools and tests, and this crate
    /// takes no runtime dependency to move it to a blocking pool.
    ///
    /// # Errors
    /// [`StoreError::OrganizationMismatch`] when the file was created for
    /// another organization, [`StoreError::SchemaVersion`] when it was
    /// written under another schema, and IO or engine failures.
    pub async fn open(dir: &Path, organization_id: &str) -> Result<Self> {
        let path = Self::file_path(dir, organization_id)?;
        std::fs::create_dir_all(dir).map_err(|source| StoreError::Io {
            context: "create store directory",
            source,
        })?;
        let location = utf8(&path)?.to_owned();
        Self::build(&location, organization_id, Some(path)).await
    }

    /// Open `<dir>/<organization>.db` as it is, for a reader: the file must
    /// exist, its organization and schema version are checked, and nothing
    /// is written. turso 0.7.2 has no read-only mode (`Builder` in its
    /// `src/lib.rs` offers none), so the write methods stay callable; this
    /// call itself issues only reads.
    ///
    /// # Errors
    /// [`StoreError::Io`] when the file is absent, and as
    /// [`TursoStore::open`] for another organization or schema version.
    pub async fn open_existing(dir: &Path, organization_id: &str) -> Result<Self> {
        Self::open_existing_file(&Self::file_path(dir, organization_id)?, organization_id).await
    }

    /// Open the store file at `path`, whatever it is named, as
    /// [`TursoStore::open_existing`] opens `<dir>/<organization>.db`: the
    /// file must exist and hold `organization_id`'s store under this schema
    /// version, and nothing is written.
    ///
    /// # Errors
    /// [`StoreError::InvalidOrganization`] for an empty or nil id, and as
    /// [`TursoStore::open_existing`].
    pub async fn open_existing_file(path: &Path, organization_id: &str) -> Result<Self> {
        validate_organization(organization_id)?;
        let path = path.to_path_buf();
        std::fs::metadata(&path).map_err(|source| StoreError::Io {
            context: "open existing store",
            source,
        })?;
        let (database, connection) = connect(utf8(&path)?).await?;
        let tables = user_tables(&connection).await?;
        check_meta(&connection, &tables, organization_id).await?;
        Ok(Self {
            organization_id: organization_id.to_owned(),
            path: Some(path),
            clock: None,
            _database: database,
            connection: Mutex::new(connection),
        })
    }

    /// Pin a fixed store clock for reproducible offline builds (deterministic
    /// `generation_set_at`, `first_seen_at`, and `export_pending.since`).
    #[must_use]
    pub const fn with_clock(mut self, clock: Timestamp) -> Self {
        self.clock = Some(clock);
        self
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.clock.unwrap_or_else(Timestamp::now)
    }

    /// Move the write-ahead log into the database file and truncate it, so
    /// the file alone holds everything written. `false` when the engine was
    /// busy and the log may still hold pages.
    ///
    /// # Errors
    /// Engine failures while taking the connection.
    pub async fn checkpoint(&self) -> Result<bool> {
        let connection = self.lock().await?;
        Ok(crate::lifecycle::truncate_wal(&connection).await)
    }

    /// How many rows the file holds of each primitive, over every
    /// generation.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn row_counts(&self) -> Result<RowCounts> {
        let connection = self.lock().await?;
        let count = async |table: &str| -> Result<u64> {
            let row = query_one(
                &connection,
                &format!("SELECT COUNT(*) FROM {table}"),
                vec![],
            )
            .await?
            .ok_or_else(|| StoreError::corrupt("COUNT returned no row"))?;
            u64::try_from(get_i64(&row, 0)?).map_err(StoreError::corrupt)
        };
        Ok(RowCounts {
            trajectories: count("trajectory_heads").await?,
            raw_events: count("raw_events").await?,
            normalized_events: count("normalized_events").await?,
            derived_results: count("derived_results").await?,
        })
    }

    /// SHA-256 over every row of every table, tables by name with their
    /// column names and rows in rowid order, each value tagged with its
    /// type. Two files that hold the
    /// same rows give the same digest whatever their page layout or free
    /// space.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn logical_digest(&self) -> Result<Digest> {
        fn field(hasher: &mut Sha256, tag: u8, bytes: &[u8]) {
            hasher.update([tag]);
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }
        let connection = self.lock().await?;
        let mut hasher = Sha256::new();
        hasher.update(b"sondera.turso.logical.v1");
        for table in user_tables(&connection).await? {
            field(&mut hasher, b'T', table.as_bytes());
            let mut rows = connection
                .query(format!("SELECT * FROM \"{table}\" ORDER BY rowid"), ())
                .await
                .map_err(StoreError::db("read table"))?;
            for column in rows.column_names() {
                field(&mut hasher, b'C', column.as_bytes());
            }
            while let Some(row) = rows.next().await.map_err(StoreError::db("read row"))? {
                hasher.update(b"R");
                hasher.update((row.column_count() as u64).to_be_bytes());
                for index in 0..row.column_count() {
                    match row.get_value(index).map_err(StoreError::db("read value"))? {
                        Value::Null => hasher.update([0]),
                        Value::Integer(v) => field(&mut hasher, 1, &v.to_be_bytes()),
                        Value::Real(v) => field(&mut hasher, 2, &v.to_bits().to_be_bytes()),
                        Value::Text(v) => field(&mut hasher, 3, v.as_bytes()),
                        Value::Blob(v) => field(&mut hasher, 4, &v),
                    }
                }
            }
        }
        Ok(Digest::from_bytes(hasher.finalize().into()))
    }

    /// Stop syncing the write-ahead log at each commit; a checkpoint still
    /// syncs the file (`PRAGMA synchronous = NORMAL`, the `WaitSync` commit
    /// state in `turso_core`'s `storage/pager.rs`). A crash of the machine
    /// can lose the latest commits, never corrupt the file: for a build that
    /// starts over when it fails.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn sync_at_checkpoints_only(&self) -> Result<()> {
        let connection = self.lock().await?;
        connection
            .execute("PRAGMA synchronous = NORMAL", ())
            .await
            .map_err(StoreError::db("set synchronous"))?;
        Ok(())
    }

    /// An in-memory store, for tests and one-shot tools.
    ///
    /// # Errors
    /// As [`TursoStore::open`].
    pub async fn open_in_memory(organization_id: &str) -> Result<Self> {
        validate_organization(organization_id)?;
        Self::build(":memory:", organization_id, None).await
    }

    async fn build(location: &str, organization_id: &str, path: Option<PathBuf>) -> Result<Self> {
        let (database, connection) = connect(location).await?;
        begin(&connection, "begin schema").await?;
        let outcome = apply_schema(&connection, organization_id).await;
        finish(&connection, outcome).await?;
        Ok(Self {
            organization_id: organization_id.to_owned(),
            path,
            clock: None,
            _database: database,
            connection: Mutex::new(connection),
        })
    }

    /// The connection, after rolling back anything a cancelled or failed
    /// call left open.
    pub(crate) async fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        let connection = self.connection.lock().await;
        recover(&connection).await?;
        Ok(connection)
    }

    /// Run `work` for a storage-trait call after checking that
    /// `organization_id` names the organization this store holds.
    pub(crate) fn scoped<'a, T, E>(
        &'a self,
        organization_id: &'a str,
        work: impl Future<Output = Result<T>> + Send + 'a,
    ) -> BoxFuture<'a, std::result::Result<T, E>>
    where
        T: Send + 'a,
        E: From<StoreError> + 'a,
    {
        Box::pin(async move {
            validate_organization(organization_id)?;
            if organization_id != self.organization_id {
                return Err(StoreError::OrganizationMismatch.into());
            }
            Ok(work.await?)
        })
    }

    /// Run `work` in one `BEGIN IMMEDIATE` transaction on the locked
    /// connection: commit on success, roll back on failure.
    pub(crate) async fn write<T>(
        &self,
        context: &'static str,
        work: impl AsyncFnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let connection = self.lock().await?;
        begin(&connection, context).await?;
        let outcome = work(&connection).await;
        finish(&connection, outcome).await
    }

    #[must_use]
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }

    /// The database file, or `None` in memory.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    // ------------------------------------------------------------ append

    /// Commit one capture-and-normalize batch in one transaction.
    ///
    /// Raw events dedup on `(trajectory, stream, writer_seq)`, normalized
    /// events on `(trajectory, generation, event_id)` and derived results on
    /// `(trajectory, event_id)`: a resend with the same content digest
    /// reports the kept row as [`Committed::Kept`] and is not an error. New
    /// rows take the next positions from the head rows, so `seq` stays
    /// gapless per trajectory across appends. Derived drafts commit at the
    /// derived head. Each trajectory the batch advanced, including one that
    /// only gained a new derived result, gets its export mark set or its
    /// version bumped.
    ///
    /// Cancellation: see [`TursoStore`]; a dropped append commits nothing
    /// unless its `COMMIT` was sent, and a retry reports what was kept.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for a batch whose rows disagree with its
    /// stream or fail integrity verification,
    /// [`StoreError::UnknownTrajectory`] for an event routed to a trajectory
    /// with no head, [`StoreError::Erased`] for an erased trajectory (head
    /// or tombstone), [`StoreError::OrganizationMismatch`] for a seed naming
    /// another organization, and [`StoreError::Conflict`] for a stream or
    /// head that contradicts the kept one, or a resend under a kept id or
    /// fingerprint whose content differs.
    pub async fn append(&self, batch: AppendBatch) -> Result<AppendOutcome> {
        validate_batch(&batch)?;
        self.write("begin append", async |conn| {
            self.append_tx(conn, batch).await
        })
        .await
    }

    /// [`TursoStore::append`], then in the same transaction what
    /// [`TursoStore::set_trajectory_head_metadata`] and
    /// [`TursoStore::set_dataset_split`] would do after it: `metadata` on
    /// each head the batch names whose metadata differs, and `split` on its
    /// trajectory. Nothing commits unless all of it does.
    ///
    /// # Errors
    /// As those three calls.
    pub async fn append_annotated(
        &self,
        batch: AppendBatch,
        metadata: &HeadMetadata,
        split: Option<(TrajectoryId, &DatasetSplit)>,
    ) -> Result<AppendOutcome> {
        validate_batch(&batch)?;
        let trajectories: Vec<TrajectoryId> =
            batch.trajectories.iter().map(|t| t.trajectory).collect();
        self.write("begin append", async |conn| {
            let outcome = self.append_tx(conn, batch).await?;
            let org = self.organization_id.as_str();
            for trajectory in trajectories {
                if let Some(head) = read_head(conn, trajectory).await?
                    && head.metadata() != *metadata
                {
                    head_metadata_tx(conn, org, trajectory, metadata, self.now()).await?;
                }
            }
            if let Some((trajectory, split)) = split {
                set_dataset_split_tx(conn, org, trajectory, split, self.now()).await?;
            }
            Ok(outcome)
        })
        .await
    }

    async fn append_tx(&self, conn: &Connection, batch: AppendBatch) -> Result<AppendOutcome> {
        let org = self.organization_id.as_str();
        let now = self.now();
        let stream_writer = batch.stream.as_ref().map(|s| s.writer);
        for new in &batch.trajectories {
            let writer = stream_writer.unwrap_or_else(|| new.origin.default_writer());
            insert_head(conn, org, new, writer, &new.normalizer, now).await?;
        }
        for (component, canonical) in &batch.config_blobs {
            crate::config::put_blob_tx(conn, org, *component, canonical, None, now).await?;
        }

        let mut heads: BTreeMap<TrajectoryId, TrajectoryHead> = BTreeMap::new();
        let mut advanced: BTreeSet<TrajectoryId> = BTreeSet::new();
        let mut outcome = AppendOutcome::default();

        if let Some(stream) = &batch.stream {
            load_writable_head(conn, &mut heads, stream.trajectory).await?;
            let latest_received = batch
                .raw
                .iter()
                .map(RawEvent::ingested_at)
                .max()
                .unwrap_or(now);
            let stream_inserted = upsert_stream(conn, org, stream, latest_received).await?;
            let mut stream_new_raw = false;

            for raw in batch.raw {
                let raw_id = raw.event_id();
                let raw_digest = raw.content_digest();
                let raw_trajectory = raw.trajectory();
                let raw_stream = raw.stream();
                let raw_writer_seq = raw.writer_seq();
                let existing = query_one(
                    conn,
                    RAW_SELECT_BY_WRITER_SEQ,
                    vec![
                        tid(raw_trajectory),
                        sid(raw_stream),
                        int(raw_writer_seq.get())?,
                    ],
                )
                .await?;
                if let Some(row) = existing {
                    let kept = codec::raw_from_row(&row)?;
                    if kept.content_digest() != raw_digest {
                        return Err(StoreError::conflict(
                            Subject::RawEvent(raw_id),
                            "a resent raw event carries other content than the kept one",
                        ));
                    }
                    outcome.raw.push(Committed::Kept(kept));
                    continue;
                }
                let head = heads
                    .get_mut(&stream.trajectory)
                    .expect("root head loaded above");
                let mut parts = raw.into_parts();
                parts.seq = head.raw_seq_head;
                let raw = RawEvent::from_stored(parts)
                    .map_err(|e| StoreError::invalid(Subject::RawEvent(raw_id), e.to_string()))?;
                head.raw_seq_head = next(head.raw_seq_head.next())?;
                if raw.writer() == Writer::Import {
                    head.imported_at = head.imported_at.max(Some(raw.ingested_at()));
                }
                exec(
                    conn,
                    "insert raw event",
                    RAW_INSERT,
                    codec::raw_params(org, &raw)?,
                )
                .await?;
                stream_new_raw = true;
                advanced.insert(stream.trajectory);
                outcome.raw.push(Committed::New(raw));
            }

            if stream_new_raw {
                exec(
                    conn,
                    "advance stream",
                    "UPDATE transcript_streams SET \
                     next_writer_seq = MAX(next_writer_seq, \
                        COALESCE((SELECT MAX(writer_seq) + 1 FROM raw_events WHERE trajectory_id = ? AND stream_id = ?), 0)), \
                     last_received_at = MAX(last_received_at, ?) \
                     WHERE stream_id = ?",
                    vec![
                        tid(stream.trajectory),
                        sid(stream.stream),
                        ts(&latest_received),
                        sid(stream.stream),
                    ],
                )
                .await?;
            }
            if (stream_inserted || stream_new_raw)
                && let Some(fold_state) = &batch.fold_state
            {
                exec(
                    conn,
                    "save fold state",
                    "UPDATE transcript_streams SET fold_state = ? WHERE stream_id = ?",
                    vec![codec::json(fold_state)?, sid(stream.stream)],
                )
                .await?;
            }
        }

        for event in batch.events {
            let event_trajectory = event.trajectory();
            let event_id = event.event_id();
            let event_digest = event.content_digest();
            let head = load_writable_head(conn, &mut heads, event_trajectory).await?;
            let generation = head.active_generation;
            let existing = query_one(
                conn,
                EVENT_SELECT_BY_ID,
                vec![
                    tid(event_trajectory),
                    codec::generation_value(generation),
                    eid(event_id),
                ],
            )
            .await?;
            if let Some(row) = existing {
                let kept = codec::event_from_row(&row)?;
                if kept.content_digest() != event_digest {
                    return Err(StoreError::conflict(
                        Subject::Event(event_id),
                        "a resent normalized event carries other content than the kept one",
                    ));
                }
                outcome.events.push(Committed::Kept(kept));
                continue;
            }
            let head = heads.get_mut(&event_trajectory).expect("head loaded above");
            let mut parts = event.into_parts();
            parts.generation = generation;
            parts.seq = head.seq_head;
            let event = Event::from_stored(parts)
                .map_err(|e| StoreError::invalid(Subject::Event(event_id), e.to_string()))?;
            head.seq_head = next(head.seq_head.next())?;
            head.last_event_at = head.last_event_at.max(event.occurred_at().known().copied());
            let changed = apply_state(head, &event)?;
            let config_generation = head.config_generation;
            exec(
                conn,
                "insert normalized event",
                EVENT_INSERT,
                codec::event_params(org, &event)?,
            )
            .await?;
            if let Some(component) = changed {
                crate::config::record_trajectory_change(
                    conn,
                    org,
                    event_trajectory,
                    component,
                    config_generation,
                )
                .await?;
            }
            advanced.insert(event_trajectory);
            outcome.events.push(Committed::New(event));
        }

        let mut marked = BTreeSet::new();
        for trajectory in &advanced {
            if let Some(head) = heads.get(trajectory) {
                save_head(conn, head).await?;
            }
            mark_export_pending(conn, org, *trajectory, now).await?;
            marked.insert(*trajectory);
        }

        for draft in batch.derived {
            let committed = crate::derived::put_tx(conn, org, draft).await?;
            // A derived-only trajectory still has something to export.
            if let Committed::New(result) = &committed
                && marked.insert(result.trajectory())
            {
                mark_export_pending(conn, org, result.trajectory(), now).await?;
            }
            outcome.derived.push(committed);
        }
        Ok(outcome)
    }

    // ------------------------------------------------------------ reads

    /// The `EXPLAIN QUERY PLAN` lines of each duplicate check that runs
    /// before a raw, normalized or derived write, by table, so a test can
    /// hold them to index seeks.
    ///
    /// # Errors
    /// Engine or decode failures.
    #[doc(hidden)]
    pub async fn duplicate_check_plans(&self) -> Result<Vec<(&'static str, Vec<String>)>> {
        let conn = self.lock().await?;
        let mut plans = Vec::new();
        for (table, sql) in [
            ("raw_events", RAW_SELECT_BY_WRITER_SEQ),
            ("normalized_events", EVENT_SELECT_BY_ID),
            ("derived_results", codec::DERIVED_SELECT_BY_ID),
        ] {
            let params = vec![text(""); sql.matches('?').count()];
            let plan = query_all(&conn, &format!("EXPLAIN QUERY PLAN {sql}"), params)
                .await?
                .iter()
                .map(|row| get_text(row, 3))
                .collect::<Result<Vec<_>>>()?;
            plans.push((table, plan));
        }
        Ok(plans)
    }

    /// One trajectory's head.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn head(&self, trajectory: TrajectoryId) -> Result<Option<TrajectoryHead>> {
        let connection = self.lock().await?;
        read_head(&connection, trajectory).await
    }

    /// Update trajectory-level metadata (`card_id`, `host`, `writer`) lifted
    /// off per-event normalized records and mark the trajectory pending export.
    ///
    /// # Errors
    /// [`StoreError::UnknownTrajectory`], [`StoreError::Erased`], or engine
    /// failures.
    pub async fn set_trajectory_head_metadata(
        &self,
        trajectory: TrajectoryId,
        card_id: Observed<String>,
        host: Option<HostAttribution>,
        writer: Writer,
    ) -> Result<()> {
        let metadata = HeadMetadata {
            card_id,
            host,
            writer,
        };
        self.write("begin head metadata", async |tx| {
            head_metadata_tx(tx, &self.organization_id, trajectory, &metadata, self.now()).await
        })
        .await
    }

    /// Record or update the exact [`NormalizerVersion`] (including patch and
    /// optional `scrub_version`) for `(trajectory, generation)`.
    ///
    /// # Errors
    /// [`StoreError::UnknownTrajectory`], [`StoreError::Erased`], or engine
    /// failures.
    pub async fn set_generation_normalizer(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        normalizer: NormalizerVersion,
    ) -> Result<()> {
        self.write("begin generation normalizer", async |tx| {
            let head = writable_head(tx, trajectory).await?;
            let now = self.now();
            upsert_generation_normalizer(
                tx,
                &self.organization_id,
                trajectory,
                generation,
                &normalizer,
                now,
            )
            .await?;
            if head.active_generation == generation {
                exec(
                    tx,
                    "update head normalizer",
                    "UPDATE trajectory_heads SET normalizer_major = ?, normalizer = ? WHERE trajectory_id = ?",
                    vec![
                        Value::Integer(i64::from(normalizer.major)),
                        codec::json(&normalizer)?,
                        tid(trajectory),
                    ],
                )
                .await?;
                mark_export_pending(tx, &self.organization_id, trajectory, now).await?;
            }
            Ok(())
        })
        .await
    }

    /// Read the recorded [`NormalizerVersion`] for `(trajectory, generation)`,
    /// if stored in `trajectory_generations`.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub(crate) async fn generation_normalizer(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> Result<Option<NormalizerVersion>> {
        let connection = self.lock().await?;
        read_generation_normalizer(&connection, trajectory, generation).await
    }

    /// Last active generation pointer marked exported for `trajectory`.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn last_exported_generation(
        &self,
        trajectory: TrajectoryId,
    ) -> Result<Option<Generation>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            "SELECT generation FROM exported_generations WHERE trajectory_id = ?",
            vec![tid(trajectory)],
        )
        .await?;
        row.map(|row| {
            u32::try_from(get_i64(&row, 0)?)
                .map(Generation::new)
                .map_err(StoreError::corrupt)
        })
        .transpose()
    }

    /// Record that `generation` has been published to the export sink for
    /// `trajectory`. No-op if the trajectory is erased.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_generation_exported(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> Result<()> {
        self.write("begin mark generation exported", async |tx| {
            if is_erased(tx, trajectory).await? {
                return Ok(());
            }
            exec(
                tx,
                "mark generation exported",
                "INSERT INTO exported_generations (trajectory_id, organization_id, generation) \
                 VALUES (?, ?, ?) \
                 ON CONFLICT (trajectory_id) DO UPDATE SET generation = excluded.generation",
                vec![
                    tid(trajectory),
                    text(self.organization_id.clone()),
                    codec::generation_value(generation),
                ],
            )
            .await?;
            Ok(())
        })
        .await
    }

    /// Digest of the trajectory head last marked exported for `trajectory`.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn last_exported_head(&self, trajectory: TrajectoryId) -> Result<Option<Digest>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            "SELECT head_digest FROM exported_heads WHERE trajectory_id = ?",
            vec![tid(trajectory)],
        )
        .await?;
        row.map(|row| get_digest(&row, 0)).transpose()
    }

    /// Record that the trajectory head with `head_digest` has been published to
    /// the export sink for `trajectory`. No-op if the trajectory is erased.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_head_exported(
        &self,
        trajectory: TrajectoryId,
        head_digest: Digest,
    ) -> Result<()> {
        self.write("begin mark head exported", async |tx| {
            if is_erased(tx, trajectory).await? {
                return Ok(());
            }
            exec(
                tx,
                "mark head exported",
                "INSERT INTO exported_heads (trajectory_id, organization_id, head_digest) \
                 VALUES (?, ?, ?) \
                 ON CONFLICT (trajectory_id) DO UPDATE SET head_digest = excluded.head_digest",
                vec![
                    tid(trajectory),
                    text(self.organization_id.clone()),
                    digest(&head_digest),
                ],
            )
            .await?;
            Ok(())
        })
        .await
    }

    /// Every trajectory head, most recently started first.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn list_trajectories(&self) -> Result<Vec<TrajectoryHead>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!("SELECT {HEAD_COLUMNS} FROM trajectory_heads ORDER BY started_at DESC, trajectory_id"),
            vec![],
        )
        .await?;
        rows.iter().map(head_from_row).collect()
    }

    /// A stream as stored.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn stream(&self, stream: StreamId) -> Result<Option<StreamHead>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            "SELECT stream_id, trajectory_id, writer, runtime, runtime_session_id, device_id, subject_id, \
             next_writer_seq, fold_state, last_received_at, closed_at FROM transcript_streams WHERE stream_id = ?",
            vec![sid(stream)],
        )
        .await?;
        row.map(|row| {
            Ok(StreamHead {
                stream: get_sid(&row, 0)?,
                trajectory: get_tid(&row, 1)?,
                writer: codec::from_name(&get_text(&row, 2)?)?,
                runtime: get_text(&row, 3)?,
                runtime_session_id: get_text(&row, 4)?,
                device_id: get_opt_text(&row, 5)?,
                subject_id: get_opt_text(&row, 6)?,
                next_writer_seq: WriterSeq::new(get_u64(&row, 7)?),
                fold_state: codec::get_json(&row, 8)?,
                last_received_at: get_ts(&row, 9)?,
                closed_at: get_opt_ts(&row, 10)?,
            })
        })
        .transpose()
    }

    /// A trajectory's raw events in raw `seq` order.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn raw_events(&self, trajectory: TrajectoryId) -> Result<Vec<RawEvent>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!("SELECT {RAW_COLUMNS} FROM raw_events WHERE trajectory_id = ? ORDER BY seq"),
            vec![tid(trajectory)],
        )
        .await?;
        rows.iter().map(codec::raw_from_row).collect()
    }

    /// Up to `limit` raw events of `trajectory` starting at `from_seq`, in
    /// ascending `seq` order.
    ///
    /// # Errors
    /// Engine, decode, or integer-range failures.
    pub async fn raw_events_from(
        &self,
        trajectory: TrajectoryId,
        from_seq: RawSeq,
        limit: usize,
    ) -> Result<Vec<RawEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_val = codec::limit(limit)?;
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {RAW_COLUMNS} FROM raw_events \
                 WHERE trajectory_id = ? AND seq >= ? ORDER BY seq LIMIT ?"
            ),
            vec![tid(trajectory), int(from_seq.get())?, limit_val],
        )
        .await?;
        rows.iter().map(codec::raw_from_row).collect()
    }

    /// One raw event by id.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn raw_event(
        &self,
        trajectory: TrajectoryId,
        id: RawEventId,
    ) -> Result<Option<RawEvent>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            &format!(
                "SELECT {RAW_COLUMNS} FROM raw_events WHERE trajectory_id = ? AND event_id = ?"
            ),
            vec![tid(trajectory), rid(id)],
        )
        .await?;
        row.as_ref().map(codec::raw_from_row).transpose()
    }

    /// A trajectory's normalized events in its active generation, in `seq`
    /// order. Empty for a trajectory with no head.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn events(&self, trajectory: TrajectoryId) -> Result<Vec<Event>> {
        let connection = self.lock().await?;
        let Some(head) = read_head(&connection, trajectory).await? else {
            return Ok(Vec::new());
        };
        events_in(&connection, trajectory, head.active_generation).await
    }

    /// A trajectory's normalized events in `generation`, in `seq` order.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn events_in_generation(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
    ) -> Result<Vec<Event>> {
        let connection = self.lock().await?;
        events_in(&connection, trajectory, generation).await
    }

    /// Up to `limit` normalized events in `generation` starting at `from_seq`,
    /// in ascending `seq` order.
    ///
    /// # Errors
    /// Engine, decode, or integer-range failures.
    pub async fn events_in_generation_from(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> Result<Vec<Event>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_val = codec::limit(limit)?;
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {EVENT_COLUMNS} FROM normalized_events \
                 WHERE trajectory_id = ? AND generation = ? AND seq >= ? ORDER BY seq LIMIT ?"
            ),
            vec![
                tid(trajectory),
                codec::generation_value(generation),
                int(from_seq.get())?,
                limit_val,
            ],
        )
        .await?;
        rows.iter().map(codec::event_from_row).collect()
    }

    /// One normalized event by id, in the active generation.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn event(&self, trajectory: TrajectoryId, id: EventId) -> Result<Option<Event>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            &format!(
                "SELECT {EVENT_COLUMNS} FROM normalized_events n JOIN trajectory_heads h \
                 ON h.trajectory_id = n.trajectory_id AND h.active_generation = n.generation \
                 WHERE n.trajectory_id = ? AND n.event_id = ?"
            ),
            vec![tid(trajectory), eid(id)],
        )
        .await?;
        row.as_ref().map(codec::event_from_row).transpose()
    }

    /// Like [`TursoStore::events_in_generation_from`], decoding through
    /// [`StoredEvent`] so an event of a newer schema minor reads as opaque
    /// instead of failing the page.
    ///
    /// # Errors
    /// Engine, decode, or integer-range failures.
    pub async fn stored_events_in_generation_from(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        from_seq: EventSeq,
        limit: usize,
    ) -> Result<Vec<StoredEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_val = codec::limit(limit)?;
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {EVENT_COLUMNS} FROM normalized_events \
                 WHERE trajectory_id = ? AND generation = ? AND seq >= ? ORDER BY seq LIMIT ?"
            ),
            vec![
                tid(trajectory),
                codec::generation_value(generation),
                int(from_seq.get())?,
                limit_val,
            ],
        )
        .await?;
        rows.iter().map(codec::stored_event_from_row).collect()
    }

    /// Every normalized event's id, position and kind in the active
    /// generation, in `seq` order, without decoding the events.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn event_positions(&self, trajectory: TrajectoryId) -> Result<Vec<EventPosition>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT n.event_id, n.seq, n.kind FROM normalized_events n JOIN trajectory_heads h \
             ON h.trajectory_id = n.trajectory_id AND h.active_generation = n.generation \
             WHERE n.trajectory_id = ? ORDER BY n.seq",
            vec![tid(trajectory)],
        )
        .await?;
        rows.iter()
            .map(|row| {
                Ok(EventPosition {
                    event: get_eid(row, 0)?,
                    seq: EventSeq::new(get_u64(row, 1)?),
                    kind: get_text(row, 2)?,
                })
            })
            .collect()
    }

    /// Like [`TursoStore::event`], decoding through [`StoredEvent`].
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn stored_event(
        &self,
        trajectory: TrajectoryId,
        id: EventId,
    ) -> Result<Option<StoredEvent>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            &format!(
                "SELECT {EVENT_COLUMNS} FROM normalized_events n JOIN trajectory_heads h \
                 ON h.trajectory_id = n.trajectory_id AND h.active_generation = n.generation \
                 WHERE n.trajectory_id = ? AND n.event_id = ?"
            ),
            vec![tid(trajectory), eid(id)],
        )
        .await?;
        row.as_ref().map(codec::stored_event_from_row).transpose()
    }

    // ------------------------------------------------------------ reprocessing

    /// Write a reprocessed account of a trajectory as a new generation, one
    /// past the highest it holds, with positions from zero. Readers keep the
    /// active generation until [`TursoStore::flip_active_generation`].
    ///
    /// Cancellation: see [`TursoStore`]; a dropped call writes no
    /// generation.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for no events (an empty generation would
    /// reuse its number on the next write), an event failing verification,
    /// or an event of another trajectory, [`StoreError::Conflict`] for one
    /// event id given twice with different content digests (an identical
    /// duplicate is kept once), [`StoreError::UnknownTrajectory`],
    /// [`StoreError::Erased`].
    pub async fn write_generation(
        &self,
        trajectory: TrajectoryId,
        events: Vec<Event>,
    ) -> Result<Generation> {
        self.write_generation_inner(trajectory, None, events).await
    }

    /// Like [`TursoStore::write_generation`], recording an explicit
    /// [`NormalizerVersion`] for the new generation.
    ///
    /// # Errors
    /// As [`TursoStore::write_generation`].
    pub async fn write_generation_with_normalizer(
        &self,
        trajectory: TrajectoryId,
        normalizer: NormalizerVersion,
        events: Vec<Event>,
    ) -> Result<Generation> {
        self.write_generation_inner(trajectory, Some(normalizer), events)
            .await
    }

    async fn write_generation_inner(
        &self,
        trajectory: TrajectoryId,
        normalizer: Option<NormalizerVersion>,
        events: Vec<Event>,
    ) -> Result<Generation> {
        if events.is_empty() {
            return Err(StoreError::invalid(
                Subject::Trajectory(trajectory),
                "a reprocessed generation holds at least one event",
            ));
        }
        for event in &events {
            if event.trajectory() != trajectory {
                return Err(StoreError::invalid(
                    Subject::Event(event.event_id()),
                    format!("event belongs to another trajectory than {trajectory}"),
                ));
            }
            event.verify().map_err(|e| {
                StoreError::invalid(Subject::Event(event.event_id()), e.to_string())
            })?;
        }
        self.write("begin generation", async |conn| {
            self.write_generation_tx(conn, trajectory, normalizer, events)
                .await
        })
        .await
    }

    async fn write_generation_tx(
        &self,
        conn: &Connection,
        trajectory: TrajectoryId,
        normalizer: Option<NormalizerVersion>,
        events: Vec<Event>,
    ) -> Result<Generation> {
        let head = writable_head(conn, trajectory).await?;
        let highest = query_one(
            conn,
            // A generation whose events were all erased keeps its number.
            "SELECT MAX(generation) FROM ( \
               SELECT generation FROM normalized_events WHERE trajectory_id = ?1 \
               UNION ALL SELECT generation FROM trajectory_generations WHERE trajectory_id = ?1 \
               UNION ALL SELECT generation FROM erased_seqs WHERE trajectory_id = ?1 AND primitive = ?2)",
            vec![tid(trajectory), text(Primitive::Normalized.as_str())],
        )
        .await?
        .map(|row| match row.get_value(0) {
            Ok(Value::Integer(n)) => Ok(Some(n)),
            Ok(Value::Null) => Ok(None),
            other => Err(StoreError::corrupt(format!("max generation is {other:?}"))),
        })
        .transpose()?
        .flatten();
        let floor = i64::from(head.active_generation.get());
        let generation = highest
            .map_or(floor, |n| n.max(floor))
            .checked_add(1)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                StoreError::invalid(Subject::Trajectory(trajectory), "generation overflow")
            })?;
        let generation = Generation::new(generation);
        let mut seen: BTreeMap<EventId, Digest> = BTreeMap::new();
        let mut seq = EventSeq::ZERO;
        for event in events {
            let event_id = event.event_id();
            let event_digest = event.content_digest();
            // An identical duplicate is one event; the same id with other
            // content is two accounts of one event, and neither is chosen.
            match seen.entry(event_id) {
                std::collections::btree_map::Entry::Occupied(kept) => {
                    if *kept.get() != event_digest {
                        return Err(StoreError::conflict(
                            Subject::Event(event_id),
                            "the generation holds this event id twice with other content",
                        ));
                    }
                    continue;
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(event_digest);
                }
            }
            let mut parts = event.into_parts();
            parts.generation = generation;
            parts.seq = seq;
            let event = Event::from_stored(parts)
                .map_err(|e| StoreError::invalid(Subject::Event(event_id), e.to_string()))?;
            seq = next(seq.next())?;
            exec(
                conn,
                "insert generation event",
                EVENT_INSERT,
                codec::event_params(&self.organization_id, &event)?,
            )
            .await?;
        }
        let now = self.now();
        let gen_normalizer = normalizer.unwrap_or_else(|| head.normalizer.clone());
        upsert_generation_normalizer(
            conn,
            &self.organization_id,
            trajectory,
            generation,
            &gen_normalizer,
            now,
        )
        .await?;
        mark_export_pending(conn, &self.organization_id, trajectory, now).await?;
        Ok(generation)
    }

    /// Record which dataset split `trajectory` belongs to. A split is set
    /// once: the same split again changes nothing, another is a conflict,
    /// so no later write moves a trajectory across a holdout boundary.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for an empty split name, [`StoreError::Conflict`]
    /// for a different split than the kept one,
    /// [`StoreError::UnknownTrajectory`], [`StoreError::Erased`].
    pub async fn set_dataset_split(
        &self,
        trajectory: TrajectoryId,
        split: &DatasetSplit,
    ) -> Result<()> {
        self.write("begin dataset split", async |conn| {
            set_dataset_split_tx(conn, &self.organization_id, trajectory, split, self.now()).await
        })
        .await
    }

    /// Make `generation` the one readers see, blue-green per trajectory,
    /// and record `normalizer_major` as the major that produced it (the
    /// head names the normalizer of the active generation). Flipping back to
    /// an earlier generation is a rollback and allowed; pass that
    /// generation's major.
    ///
    /// Cancellation: see [`TursoStore`]; a dropped flip changes nothing.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] when the generation holds no events and is not
    /// already active, [`StoreError::UnknownTrajectory`], [`StoreError::Erased`].
    pub async fn flip_active_generation(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        normalizer_major: u16,
    ) -> Result<()> {
        self.write("begin flip", async |conn| {
            flip_tx(
                conn,
                &self.organization_id,
                trajectory,
                generation,
                normalizer_major,
                None,
                self.now(),
            )
            .await
        })
        .await
    }

    /// Like [`TursoStore::flip_active_generation`], recording an explicit
    /// [`NormalizerVersion`] (including patch and optional `scrub_version`)
    /// for the active generation.
    ///
    /// # Errors
    /// As [`TursoStore::flip_active_generation`].
    pub async fn flip_active_generation_with_normalizer(
        &self,
        trajectory: TrajectoryId,
        generation: Generation,
        normalizer: NormalizerVersion,
    ) -> Result<()> {
        let connection = self.lock().await?;
        begin(&connection, "begin flip").await?;
        let major = normalizer.major;
        let outcome = flip_tx(
            &connection,
            &self.organization_id,
            trajectory,
            generation,
            major,
            Some(normalizer),
            self.now(),
        )
        .await;
        finish(&connection, outcome).await
    }
}

async fn head_metadata_tx(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    metadata: &HeadMetadata,
    now: Timestamp,
) -> Result<()> {
    let _ = writable_head(conn, trajectory).await?;
    exec(
        conn,
        "update head metadata",
        "UPDATE trajectory_heads SET card_id = ?, host = ?, writer = ? WHERE trajectory_id = ?",
        vec![
            codec::json(&metadata.card_id)?,
            opt_json(metadata.host.as_ref())?,
            text(metadata.writer.as_str()),
            tid(trajectory),
        ],
    )
    .await?;
    mark_export_pending(conn, org, trajectory, now).await
}

async fn set_dataset_split_tx(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    split: &DatasetSplit,
    now: Timestamp,
) -> Result<()> {
    if split.name().trim().is_empty() {
        return Err(StoreError::invalid(
            Subject::Trajectory(trajectory),
            "a dataset split has a name",
        ));
    }
    // A source that would not read back is refused here: a split is set
    // once, so one written wrong could never be corrected.
    if let Err(unreadable) = split.source().check() {
        return Err(StoreError::invalid(
            Subject::Trajectory(trajectory),
            unreadable.to_string(),
        ));
    }
    let head = writable_head(conn, trajectory).await?;
    match &head.dataset_split {
        Some(kept) if kept == split => return Ok(()),
        Some(_) => {
            return Err(StoreError::conflict(
                Subject::Trajectory(trajectory),
                "the trajectory already belongs to another dataset split",
            ));
        }
        None => {}
    }
    exec(
        conn,
        "set dataset split",
        "UPDATE trajectory_heads SET dataset_split = ?, dataset_split_source = ? WHERE trajectory_id = ?",
        vec![
            text(split.name()),
            text(split.source().to_text()),
            tid(trajectory),
        ],
    )
    .await?;
    mark_export_pending(conn, org, trajectory, now).await?;
    Ok(())
}

async fn upsert_generation_normalizer(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    generation: Generation,
    normalizer: &NormalizerVersion,
    updated_at: Timestamp,
) -> Result<()> {
    exec(
        conn,
        "upsert generation normalizer",
        "INSERT INTO trajectory_generations (trajectory_id, generation, organization_id, normalizer, updated_at) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (trajectory_id, generation) \
         DO UPDATE SET normalizer = excluded.normalizer, updated_at = excluded.updated_at",
        vec![
            tid(trajectory),
            codec::generation_value(generation),
            text(org),
            codec::json(normalizer)?,
            ts(&updated_at),
        ],
    )
    .await?;
    Ok(())
}

async fn read_generation_normalizer(
    conn: &Connection,
    trajectory: TrajectoryId,
    generation: Generation,
) -> Result<Option<NormalizerVersion>> {
    let row = query_one(
        conn,
        "SELECT normalizer FROM trajectory_generations WHERE trajectory_id = ? AND generation = ?",
        vec![tid(trajectory), codec::generation_value(generation)],
    )
    .await?;
    row.as_ref().map(|row| codec::get_json(row, 0)).transpose()
}

async fn flip_tx(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    generation: Generation,
    normalizer_major: u16,
    explicit_normalizer: Option<NormalizerVersion>,
    now: Timestamp,
) -> Result<()> {
    let head = writable_head(conn, trajectory).await?;
    let (count, next_seq) = query_one(
        conn,
        // An erasure hole keeps its position: the next seq passes it.
        "SELECT COUNT(*), MAX(COALESCE(MAX(seq) + 1, 0), \
           (SELECT COALESCE(MAX(seq) + 1, 0) FROM erased_seqs \
            WHERE trajectory_id = ?1 AND primitive = ?3 AND generation = ?2)) \
         FROM normalized_events WHERE trajectory_id = ?1 AND generation = ?2",
        vec![
            tid(trajectory),
            codec::generation_value(generation),
            text(Primitive::Normalized.as_str()),
        ],
    )
    .await?
    .map(|row| Ok::<_, StoreError>((get_u64(&row, 0)?, get_u64(&row, 1)?)))
    .transpose()?
    .unwrap_or((0, 0));
    if count == 0 && head.active_generation != generation {
        return Err(StoreError::invalid(
            Subject::Trajectory(trajectory),
            format!("generation {generation} holds no events"),
        ));
    }
    let seq_head = if head.active_generation == generation {
        next_seq.max(head.seq_head.get())
    } else {
        next_seq
    };
    let flipped_at = now.max(head.generation_set_at + jiff::SignedDuration::from_micros(1));
    let normalizer = match explicit_normalizer {
        Some(n) => n,
        None => {
            if let Some(mut recorded) =
                read_generation_normalizer(conn, trajectory, generation).await?
            {
                recorded.major = normalizer_major;
                recorded
            } else {
                NormalizerVersion::new(head.normalizer.name.clone(), normalizer_major, 0, 0)
            }
        }
    };
    upsert_generation_normalizer(conn, org, trajectory, generation, &normalizer, flipped_at)
        .await?;
    exec(
        conn,
        "flip generation",
        "UPDATE trajectory_heads \
         SET active_generation = ?, seq_head = ?, normalizer_major = ?, normalizer = ?, generation_set_at = ? \
         WHERE trajectory_id = ?",
        vec![
            codec::generation_value(generation),
            int(seq_head)?,
            Value::Integer(i64::from(normalizer.major)),
            codec::json(&normalizer)?,
            ts(&flipped_at),
            tid(trajectory),
        ],
    )
    .await?;
    mark_export_pending(conn, org, trajectory, flipped_at).await?;
    Ok(())
}

/// Check the file's organization and schema version, then apply the schema.
/// A file written under another version, or a non-empty database without
/// valid store metadata, is refused before any statement meets its tables:
/// there is no migration.
async fn apply_schema(conn: &Connection, organization_id: &str) -> Result<()> {
    let existing_tables = user_tables(conn).await?;
    if existing_tables.is_empty() {
        conn.execute_batch(META)
            .await
            .map_err(StoreError::db("apply store meta"))?;
        exec(
            conn,
            "stamp organization",
            "INSERT INTO store_meta (key, value) VALUES ('organization_id', ?)",
            vec![text(organization_id)],
        )
        .await?;
        exec(
            conn,
            "stamp schema version",
            "INSERT INTO store_meta (key, value) VALUES ('schema_version', ?)",
            vec![text(SCHEMA_VERSION.to_string())],
        )
        .await?;
    } else {
        check_meta(conn, &existing_tables, organization_id).await?;
    }
    conn.execute_batch(SCHEMA)
        .await
        .map_err(StoreError::db("apply schema"))?;
    Ok(())
}

async fn user_tables(conn: &Connection) -> Result<BTreeSet<String>> {
    query_all(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        vec![],
    )
    .await?
    .iter()
    .map(|row| get_text(row, 0))
    .collect()
}

/// Refuse a database whose metadata names another organization or schema
/// version, or has none.
async fn check_meta(
    conn: &Connection,
    tables: &BTreeSet<String>,
    organization_id: &str,
) -> Result<()> {
    if !tables.contains("store_meta") {
        return Err(StoreError::corrupt("database has no store_meta"));
    }
    let rows = query_all(conn, "SELECT key, value FROM store_meta", vec![]).await?;
    let mut meta = BTreeMap::new();
    for row in &rows {
        meta.insert(get_text(row, 0)?, get_text(row, 1)?);
    }
    match meta.get("organization_id") {
        Some(stored) if stored != organization_id => {
            return Err(StoreError::OrganizationMismatch);
        }
        Some(_) => {}
        None => {
            return Err(StoreError::corrupt(
                "existing store_meta is missing organization_id",
            ));
        }
    }
    match meta.get("schema_version") {
        Some(found) if *found != SCHEMA_VERSION.to_string() => Err(StoreError::SchemaVersion {
            found: found.clone(),
            supported: SCHEMA_VERSION,
        }),
        Some(_) => Ok(()),
        None => Err(StoreError::corrupt(
            "existing store_meta is missing schema_version",
        )),
    }
}

fn validate_batch(batch: &AppendBatch) -> Result<()> {
    if batch.stream.is_none() && (!batch.raw.is_empty() || batch.fold_state.is_some()) {
        return Err(StoreError::invalid(
            Subject::Input,
            "raw events and fold state need a stream",
        ));
    }
    for new in &batch.trajectories {
        if new.root == new.trajectory && new.parent.is_some() {
            return Err(StoreError::invalid(
                Subject::Trajectory(new.trajectory),
                "a root trajectory names a parent",
            ));
        }
    }
    if let Some(stream) = &batch.stream {
        for raw in &batch.raw {
            if raw.trajectory() != stream.trajectory
                || raw.stream() != stream.stream
                || raw.writer() != stream.writer
            {
                return Err(StoreError::invalid(
                    Subject::RawEvent(raw.event_id()),
                    "raw event does not belong to the batch's stream",
                ));
            }
            if raw.writer_seq().get() >= i64::MAX.unsigned_abs() {
                return Err(StoreError::invalid(
                    Subject::RawEvent(raw.event_id()),
                    "raw event writer sequence exceeds the maximum storable sequence",
                ));
            }
            raw.verify().map_err(|e| {
                StoreError::invalid(Subject::RawEvent(raw.event_id()), e.to_string())
            })?;
        }
    }
    for event in &batch.events {
        event
            .verify()
            .map_err(|e| StoreError::invalid(Subject::Event(event.event_id()), e.to_string()))?;
    }
    Ok(())
}

/// Advance the head for an event the recorder newly commits: configuration
/// generation and the end of the trajectory.
///
/// The store owns the trajectory-scope configuration generation: each newly
/// kept `ConfigObserved` advances it by one, whatever generation the
/// normalizer wrote into the event, so a normalizer cannot move it backwards
/// or skip it ahead of what was observed. Returns the component a
/// configuration observation changed, which changed at the new generation.
fn apply_state(head: &mut TrajectoryHead, event: &Event) -> Result<Option<ConfigComponent>> {
    match event.body() {
        Body::State(State::ConfigObserved { component, .. }) => {
            head.config_generation = next(head.config_generation.next())?;
            return Ok(Some(*component));
        }
        Body::State(State::Lifecycle(Lifecycle::Ended { .. })) => {
            head.status = TrajectoryStatus::Ended;
            head.ended_at = Some(event.observed_at());
        }
        Body::State(State::Lifecycle(Lifecycle::Resumed { .. }))
            if matches!(
                head.status,
                TrajectoryStatus::Ended | TrajectoryStatus::Abandoned
            ) =>
        {
            head.status = TrajectoryStatus::Running;
            head.ended_at = None;
        }
        _ => {}
    }
    Ok(None)
}

fn next<T>(position: Option<T>) -> Result<T> {
    position.ok_or_else(|| StoreError::invalid(Subject::Input, "position overflow"))
}

/// Set the trajectory's export mark, or bump its version so an exporter
/// draining an earlier version keeps it (see `clear_export_pending`).
pub(crate) async fn mark_export_pending(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    now: Timestamp,
) -> Result<()> {
    // Versions come from one store-wide counter, so a mark set after a
    // clear never repeats the cleared version a stale drainer may hold.
    exec(
        conn,
        "advance export mark version",
        "INSERT INTO store_meta (key, value) \
         VALUES ('export_mark_version', (SELECT COALESCE(MAX(version) + 1, 0) FROM export_pending)) \
         ON CONFLICT (key) DO UPDATE SET value = CAST(store_meta.value AS INTEGER) + 1",
        vec![],
    )
    .await?;
    exec(
        conn,
        "mark export pending",
        "INSERT INTO export_pending (trajectory_id, organization_id, since, version) \
         VALUES (?, ?, ?, (SELECT CAST(value AS INTEGER) FROM store_meta WHERE key = 'export_mark_version')) \
         ON CONFLICT (trajectory_id) DO UPDATE SET version = excluded.version",
        vec![tid(trajectory), text(org), ts(&now)],
    )
    .await?;
    Ok(())
}

/// Whether the trajectory's erasure tombstone is kept, with or without a
/// head.
pub(crate) async fn is_erased(conn: &Connection, trajectory: TrajectoryId) -> Result<bool> {
    Ok(query_one(
        conn,
        "SELECT 1 FROM erased_trajectories WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?
    .is_some())
}

/// Refuse an erased trajectory.
pub(crate) async fn ensure_not_erased(conn: &Connection, trajectory: TrajectoryId) -> Result<()> {
    if is_erased(conn, trajectory).await? {
        return Err(StoreError::Erased(trajectory));
    }
    Ok(())
}

/// Create `new`'s head if absent. Its generation clock starts at `now`, the
/// store's clock: `started_at` is the writer's claim and never orders flips.
async fn insert_head(
    conn: &Connection,
    org: &str,
    new: &NewTrajectory,
    writer: Writer,
    normalizer: &NormalizerVersion,
    now: Timestamp,
) -> Result<()> {
    ensure_not_erased(conn, new.trajectory).await?;
    if let Some(legacy) = &new.legacy_trajectory_id {
        let row = query_one(
            conn,
            "SELECT trajectory_id FROM trajectory_heads WHERE organization_id = ? AND legacy_trajectory_id = ?",
            vec![text(org), text(legacy.clone())],
        )
        .await?;
        if let Some(row) = row
            && get_tid(&row, 0)? != new.trajectory
        {
            return Err(StoreError::conflict(
                Subject::Trajectory(new.trajectory),
                "the legacy id is already carried by another trajectory",
            ));
        }
    }
    let (started, started_reason) = match new.started_at {
        Observed::Known(at) => (ts(&at), Value::Null),
        Observed::Unavailable(reason) => (Value::Null, text(name(&reason)?)),
    };
    let default_card_id: Observed<String> = Observed::Unavailable(UnavailableReason::NotExposed);
    exec(
        conn,
        "insert trajectory head",
        "INSERT INTO trajectory_heads (trajectory_id, organization_id, agent_id, card_id, host, writer, origin, \
         root_trajectory_id, parent_trajectory_id, fork_event_id, legacy_trajectory_id, normalizer_major, \
         normalizer, status, started_at, started_at_reason, generation_set_at, capture_capability, \
         unobservable_config) \
         VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (trajectory_id) DO NOTHING",
        vec![
            tid(new.trajectory),
            text(org),
            text(new.agent_id.clone()),
            codec::json(&default_card_id)?,
            text(writer.as_str()),
            text(new.origin.as_str()),
            tid(new.root),
            opt_tid(new.parent),
            codec::opt_eid(new.fork_event),
            opt_text(new.legacy_trajectory_id.clone()),
            Value::Integer(i64::from(normalizer.major)),
            codec::json(normalizer)?,
            text(TrajectoryStatus::Running.as_str()),
            started,
            started_reason,
            ts(&now),
            opt_json(new.capture_capability.as_ref())?,
            codec::json(&new.unobservable_config)?,
        ],
    )
    .await?;
    exec(
        conn,
        "insert initial generation normalizer",
        "INSERT INTO trajectory_generations (trajectory_id, generation, organization_id, normalizer, updated_at) \
         VALUES (?, 0, ?, ?, ?) ON CONFLICT (trajectory_id, generation) DO NOTHING",
        vec![
            tid(new.trajectory),
            text(org),
            codec::json(normalizer)?,
            ts(&now),
        ],
    )
    .await?;
    // A kept head is the identity of the trajectory: a resend must name the
    // same one, never silently a different agent, origin or lineage.
    let kept = read_head(conn, new.trajectory)
        .await?
        .ok_or_else(|| StoreError::corrupt("trajectory head vanished after insert"))?;
    if kept.status == TrajectoryStatus::Erased {
        return Err(StoreError::Erased(new.trajectory));
    }
    let same = kept.agent_id == new.agent_id
        && kept.origin == new.origin
        && kept.root == new.root
        && kept.parent == new.parent
        && kept.fork_event == new.fork_event
        && kept.legacy_trajectory_id == new.legacy_trajectory_id;
    if !same {
        return Err(StoreError::conflict(
            Subject::Trajectory(new.trajectory),
            "the head contradicts the kept head (agent, origin, root, parent, fork or legacy id)",
        ));
    }
    Ok(())
}

async fn upsert_stream(
    conn: &Connection,
    org: &str,
    stream: &NewStream,
    received: Timestamp,
) -> Result<bool> {
    let writer = stream.writer.as_str();
    let kept = query_one(
        conn,
        "SELECT stream_id, trajectory_id, writer, runtime, runtime_session_id FROM transcript_streams \
         WHERE stream_id = ? OR (organization_id = ? AND writer = ? AND runtime = ? AND runtime_session_id = ?)",
        vec![
            sid(stream.stream),
            text(org),
            text(writer),
            text(stream.runtime.clone()),
            text(stream.runtime_session_id.clone()),
        ],
    )
    .await?;
    if let Some(row) = kept {
        let same = get_sid(&row, 0)? == stream.stream
            && get_tid(&row, 1)? == stream.trajectory
            && get_text(&row, 2)? == writer
            && get_text(&row, 3)? == stream.runtime
            && get_text(&row, 4)? == stream.runtime_session_id;
        return if same {
            Ok(false)
        } else {
            Err(StoreError::conflict(
                Subject::Stream(stream.stream),
                "the stream contradicts the kept stream",
            ))
        };
    }
    exec(
        conn,
        "insert stream",
        "INSERT INTO transcript_streams (stream_id, organization_id, trajectory_id, writer, runtime, \
         runtime_session_id, device_id, subject_id, last_received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            sid(stream.stream),
            text(org),
            tid(stream.trajectory),
            text(writer),
            text(stream.runtime.clone()),
            text(stream.runtime_session_id.clone()),
            opt_text(stream.device_id.clone()),
            opt_text(stream.subject_id.clone()),
            ts(&received),
        ],
    )
    .await?;
    Ok(true)
}

pub(crate) const HEAD_COLUMNS: &str = "trajectory_id, organization_id, agent_id, card_id, host, writer, origin, \
     root_trajectory_id, parent_trajectory_id, fork_event_id, legacy_trajectory_id, normalizer_major, normalizer, \
     active_generation, raw_seq_head, seq_head, config_generation, status, started_at, started_at_reason, \
     last_event_at, ended_at, imported_at, dataset_split, dataset_split_source, generation_set_at, \
     capture_capability, unobservable_config";

fn head_from_row(row: &turso::Row) -> Result<TrajectoryHead> {
    let started_at = match get_opt_ts(row, 18)? {
        Some(at) => Observed::Known(at),
        None => {
            let reason = match get_opt_text(row, 19)? {
                Some(reason_str) => codec::from_name(&reason_str)?,
                None => UnavailableReason::NotExposed,
            };
            Observed::Unavailable(reason)
        }
    };
    Ok(TrajectoryHead {
        trajectory: get_tid(row, 0)?,
        organization_id: get_text(row, 1)?,
        agent_id: get_text(row, 2)?,
        card_id: codec::get_json(row, 3)?,
        host: get_opt_json(row, 4)?,
        writer: codec::from_name(&get_text(row, 5)?)?,
        origin: Origin::parse(&get_text(row, 6)?)?,
        root: get_tid(row, 7)?,
        parent: get_opt_tid(row, 8)?,
        fork_event: get_opt_eid(row, 9)?,
        legacy_trajectory_id: get_opt_text(row, 10)?,
        normalizer_major: u16::try_from(get_i64(row, 11)?).map_err(StoreError::corrupt)?,
        normalizer: codec::get_json(row, 12)?,
        active_generation: Generation::new(
            u32::try_from(get_i64(row, 13)?).map_err(StoreError::corrupt)?,
        ),
        raw_seq_head: RawSeq::new(get_u64(row, 14)?),
        seq_head: EventSeq::new(get_u64(row, 15)?),
        config_generation: ConfigGeneration::new(get_u64(row, 16)?),
        status: TrajectoryStatus::parse(&get_text(row, 17)?)?,
        started_at,
        last_event_at: get_opt_ts(row, 20)?,
        ended_at: get_opt_ts(row, 21)?,
        imported_at: get_opt_ts(row, 22)?,
        dataset_split: match (get_opt_text(row, 23)?, get_opt_text(row, 24)?) {
            (Some(name), Some(source)) => {
                let parsed_source =
                    DatasetSplitSource::parse(&source).map_err(StoreError::corrupt)?;
                Some(DatasetSplit::new(name, parsed_source).map_err(StoreError::corrupt)?)
            }
            (None, None) => None,
            _ => return Err(StoreError::corrupt("a dataset split without its source")),
        },
        generation_set_at: get_ts(row, 25)?,
        capture_capability: get_opt_json(row, 26)?,
        unobservable_config: codec::get_json(row, 27)?,
    })
}

pub(crate) async fn read_head(
    conn: &Connection,
    trajectory: TrajectoryId,
) -> Result<Option<TrajectoryHead>> {
    let row = query_one(
        conn,
        &format!("SELECT {HEAD_COLUMNS} FROM trajectory_heads WHERE trajectory_id = ?"),
        vec![tid(trajectory)],
    )
    .await?;
    row.as_ref().map(head_from_row).transpose()
}

/// The head, refusing an unknown or erased trajectory.
pub(crate) async fn writable_head(
    conn: &Connection,
    trajectory: TrajectoryId,
) -> Result<TrajectoryHead> {
    ensure_not_erased(conn, trajectory).await?;
    let head = read_head(conn, trajectory)
        .await?
        .ok_or(StoreError::UnknownTrajectory(trajectory))?;
    if head.status == TrajectoryStatus::Erased {
        return Err(StoreError::Erased(trajectory));
    }
    Ok(head)
}

async fn load_writable_head<'h>(
    conn: &Connection,
    heads: &'h mut BTreeMap<TrajectoryId, TrajectoryHead>,
    trajectory: TrajectoryId,
) -> Result<&'h TrajectoryHead> {
    match heads.entry(trajectory) {
        std::collections::btree_map::Entry::Occupied(kept) => Ok(kept.into_mut()),
        std::collections::btree_map::Entry::Vacant(slot) => {
            Ok(slot.insert(writable_head(conn, trajectory).await?))
        }
    }
}

async fn save_head(conn: &Connection, head: &TrajectoryHead) -> Result<()> {
    exec(
        conn,
        "advance trajectory head",
        "UPDATE trajectory_heads SET raw_seq_head = ?, seq_head = ?, config_generation = ?, status = ?, \
         last_event_at = ?, imported_at = ?, ended_at = ? WHERE trajectory_id = ?",
        vec![
            int(head.raw_seq_head.get())?,
            int(head.seq_head.get())?,
            int(head.config_generation.get())?,
            text(head.status.as_str()),
            codec::opt_ts(head.last_event_at.as_ref()),
            codec::opt_ts(head.imported_at.as_ref()),
            codec::opt_ts(head.ended_at.as_ref()),
            tid(head.trajectory),
        ],
    )
    .await?;
    Ok(())
}

async fn events_in(
    conn: &Connection,
    trajectory: TrajectoryId,
    generation: Generation,
) -> Result<Vec<Event>> {
    let rows = query_all(
        conn,
        &format!(
            "SELECT {EVENT_COLUMNS} FROM normalized_events WHERE trajectory_id = ? AND generation = ? ORDER BY seq"
        ),
        vec![tid(trajectory), codec::generation_value(generation)],
    )
    .await?;
    rows.iter().map(codec::event_from_row).collect()
}
