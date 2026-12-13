//! Binding values into SQL and decoding rows back into the core types.

use serde::Serialize;
use serde::de::DeserializeOwned;
use sondera_trajectory_record::{
    DerivedResult, DerivedResultParts, DerivedSeq, Event, Generation, StoredEvent, TransformRef,
};
use sondera_trajectory_transcript::{
    DerivedId, Digest, EventId, RawEvent, RawEventId, RawEventParts, RawSeq, StreamId, Timestamp,
    TrajectoryId, WriterSeq,
};
use turso::{Connection, Row, Value};

use crate::error::{Result, StoreError, Subject};

// ---------------------------------------------------------------- binding

pub(crate) fn tid(id: TrajectoryId) -> Value {
    Value::Text(id.to_string())
}

pub(crate) fn opt_tid(id: Option<TrajectoryId>) -> Value {
    id.map_or(Value::Null, tid)
}

pub(crate) fn rid(id: RawEventId) -> Value {
    Value::Text(id.to_bare_uuid_string())
}

pub(crate) fn eid(id: EventId) -> Value {
    Value::Text(id.to_bare_uuid_string())
}

pub(crate) fn did(id: DerivedId) -> Value {
    Value::Text(id.to_bare_uuid_string())
}

pub(crate) fn sid(id: StreamId) -> Value {
    Value::Text(id.to_string())
}

pub(crate) fn opt_eid(id: Option<EventId>) -> Value {
    id.map_or(Value::Null, eid)
}

pub(crate) fn opt_did(id: Option<DerivedId>) -> Value {
    id.map_or(Value::Null, did)
}

pub(crate) fn text(value: impl Into<String>) -> Value {
    Value::Text(value.into())
}

pub(crate) fn opt_text(value: Option<impl Into<String>>) -> Value {
    value.map_or(Value::Null, |v| Value::Text(v.into()))
}

pub(crate) fn int(value: u64) -> Result<Value> {
    i64::try_from(value).map(Value::Integer).map_err(|_| {
        StoreError::invalid(
            Subject::Input,
            format!("position {value} exceeds a signed 64-bit column"),
        )
    })
}

pub(crate) fn limit(value: usize) -> Result<Value> {
    int(u64::try_from(value).unwrap_or(u64::MAX))
}

pub(crate) fn digest(value: &Digest) -> Value {
    Value::Blob(value.as_bytes().to_vec())
}

pub(crate) fn opt_digest(value: Option<&Digest>) -> Value {
    value.map_or(Value::Null, digest)
}

pub(crate) fn ts(timestamp: &Timestamp) -> Value {
    // Keep nine fractional digits so Turso sorts timestamps chronologically.
    Value::Text(format!("{timestamp:.9}"))
}

pub(crate) fn opt_ts(at: Option<&Timestamp>) -> Value {
    at.map_or(Value::Null, ts)
}

pub(crate) fn json<T: Serialize + ?Sized>(value: &T) -> Result<Value> {
    serde_json::to_string(value)
        .map(Value::Text)
        .map_err(|error| {
            StoreError::invalid(Subject::Input, format!("value does not serialize: {error}"))
        })
}

pub(crate) fn opt_json<T: Serialize>(value: Option<&T>) -> Result<Value> {
    value
        .map(json)
        .transpose()
        .map(|v| v.unwrap_or(Value::Null))
}

/// A unit enum's frozen serde name.
pub(crate) fn name<T: Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => Ok(name),
        Ok(other) => Err(StoreError::invalid(
            Subject::Input,
            format!("{other} is not a unit name"),
        )),
        Err(error) => Err(StoreError::invalid(
            Subject::Input,
            format!("value does not serialize: {error}"),
        )),
    }
}

pub(crate) fn from_name<T: DeserializeOwned>(name: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).map_err(StoreError::corrupt)
}

// ---------------------------------------------------------------- decoding

pub(crate) async fn query_all(
    conn: &Connection,
    sql: &str,
    params: Vec<Value>,
) -> Result<Vec<Row>> {
    let mut rows = conn
        .query(sql, params)
        .await
        .map_err(StoreError::db("query"))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await.map_err(StoreError::db("read row"))? {
        out.push(row);
    }
    Ok(out)
}

pub(crate) async fn query_one(
    conn: &Connection,
    sql: &str,
    params: Vec<Value>,
) -> Result<Option<Row>> {
    let mut stmt = conn
        .prepare_cached(sql)
        .await
        .map_err(StoreError::db("prepare query"))?;
    let mut rows = stmt.query(params).await.map_err(StoreError::db("query"))?;
    rows.next().await.map_err(StoreError::db("read row"))
}

pub(crate) async fn exec(
    conn: &Connection,
    context: &'static str,
    sql: &str,
    params: Vec<Value>,
) -> Result<u64> {
    let mut stmt = conn
        .prepare_cached(sql)
        .await
        .map_err(StoreError::db(context))?;
    stmt.execute(params).await.map_err(StoreError::db(context))
}

fn value(row: &Row, idx: usize) -> Result<Value> {
    row.get_value(idx).map_err(StoreError::db("read column"))
}

pub(crate) fn get_opt_text(row: &Row, idx: usize) -> Result<Option<String>> {
    match value(row, idx)? {
        Value::Null => Ok(None),
        Value::Text(text) => Ok(Some(text)),
        other => Err(StoreError::corrupt(format!(
            "column {idx} is {other:?}, not text"
        ))),
    }
}

pub(crate) fn get_text(row: &Row, idx: usize) -> Result<String> {
    get_opt_text(row, idx)?.ok_or_else(|| StoreError::corrupt(format!("column {idx} is null")))
}

pub(crate) fn get_i64(row: &Row, idx: usize) -> Result<i64> {
    match value(row, idx)? {
        Value::Integer(n) => Ok(n),
        other => Err(StoreError::corrupt(format!(
            "column {idx} is {other:?}, not an integer"
        ))),
    }
}

pub(crate) fn get_u64(row: &Row, idx: usize) -> Result<u64> {
    let n = get_i64(row, idx)?;
    u64::try_from(n).map_err(|_| StoreError::corrupt(format!("column {idx} is negative")))
}

pub(crate) fn get_blob(row: &Row, idx: usize) -> Result<Vec<u8>> {
    match value(row, idx)? {
        Value::Blob(bytes) => Ok(bytes),
        other => Err(StoreError::corrupt(format!(
            "column {idx} is {other:?}, not a blob"
        ))),
    }
}

pub(crate) fn get_opt_blob(row: &Row, idx: usize) -> Result<Option<Vec<u8>>> {
    match value(row, idx)? {
        Value::Null => Ok(None),
        Value::Blob(bytes) => Ok(Some(bytes)),
        other => Err(StoreError::corrupt(format!(
            "column {idx} is {other:?}, not a blob"
        ))),
    }
}

pub(crate) fn get_digest(row: &Row, idx: usize) -> Result<Digest> {
    let bytes = get_blob(row, idx)?;
    Digest::try_from(bytes.as_slice())
        .map_err(|_| StoreError::corrupt(format!("column {idx} is not 32 bytes")))
}

pub(crate) fn get_opt_digest(row: &Row, idx: usize) -> Result<Option<Digest>> {
    get_opt_blob(row, idx)?
        .map(|bytes| {
            Digest::try_from(bytes.as_slice())
                .map_err(|_| StoreError::corrupt(format!("column {idx} is not 32 bytes")))
        })
        .transpose()
}

pub(crate) fn get_tid(row: &Row, idx: usize) -> Result<TrajectoryId> {
    get_text(row, idx)?.parse().map_err(StoreError::corrupt)
}

pub(crate) fn get_opt_tid(row: &Row, idx: usize) -> Result<Option<TrajectoryId>> {
    get_opt_text(row, idx)?
        .map(|s| s.parse().map_err(StoreError::corrupt))
        .transpose()
}

pub(crate) fn get_sid(row: &Row, idx: usize) -> Result<StreamId> {
    get_text(row, idx)?.parse().map_err(StoreError::corrupt)
}

pub(crate) fn get_rid(row: &Row, idx: usize) -> Result<RawEventId> {
    RawEventId::parse_bare_uuid(&get_text(row, idx)?).map_err(StoreError::corrupt)
}

pub(crate) fn get_eid(row: &Row, idx: usize) -> Result<EventId> {
    EventId::parse_bare_uuid(&get_text(row, idx)?).map_err(StoreError::corrupt)
}

pub(crate) fn get_opt_eid(row: &Row, idx: usize) -> Result<Option<EventId>> {
    get_opt_text(row, idx)?
        .as_deref()
        .map(EventId::parse_bare_uuid)
        .transpose()
        .map_err(StoreError::corrupt)
}

pub(crate) fn get_did(row: &Row, idx: usize) -> Result<DerivedId> {
    DerivedId::parse_bare_uuid(&get_text(row, idx)?).map_err(StoreError::corrupt)
}

pub(crate) fn get_opt_did(row: &Row, idx: usize) -> Result<Option<DerivedId>> {
    get_opt_text(row, idx)?
        .as_deref()
        .map(DerivedId::parse_bare_uuid)
        .transpose()
        .map_err(StoreError::corrupt)
}

pub(crate) fn parse_ts(text: &str) -> Result<Timestamp> {
    text.parse::<Timestamp>().map_err(StoreError::corrupt)
}

pub(crate) fn get_ts(row: &Row, idx: usize) -> Result<Timestamp> {
    parse_ts(&get_text(row, idx)?)
}

pub(crate) fn get_opt_ts(row: &Row, idx: usize) -> Result<Option<Timestamp>> {
    get_opt_text(row, idx)?.as_deref().map(parse_ts).transpose()
}

pub(crate) fn get_json<T: DeserializeOwned>(row: &Row, idx: usize) -> Result<T> {
    serde_json::from_str(&get_text(row, idx)?).map_err(StoreError::corrupt)
}

pub(crate) fn get_opt_json<T: DeserializeOwned>(row: &Row, idx: usize) -> Result<Option<T>> {
    get_opt_text(row, idx)?
        .map(|text| serde_json::from_str(&text).map_err(StoreError::corrupt))
        .transpose()
}

pub(crate) fn generation_value(generation: Generation) -> Value {
    Value::Integer(i64::from(generation.get()))
}

// ---------------------------------------------------------------- raw events

macro_rules! raw_columns {
    () => {
        "trajectory_id, seq, event_id, stream_id, writer_seq, writer, runtime, runtime_version, \
         native_kind, received_at, ingested_at, capture, peer, content_digest, payload, sdk_hint, chain"
    };
}

pub(crate) const RAW_COLUMNS: &str = raw_columns!();

// The duplicate checks before every raw, normalized and derived write read
// one row by its unique key. Each reads the rowid through the key's own
// index, then the row by rowid: selecting the columns directly, turso 0.7.2
// seeks only a prefix of another index and filters the rest of the
// trajectory or generation, so a trajectory's writes grow quadratically.
// `TursoStore::duplicate_check_plans` and the `duplicate_checks_are_seeks`
// test hold all three to seeks.

/// One raw event by its unique `(trajectory_id, stream_id, writer_seq)`.
pub(crate) const RAW_SELECT_BY_WRITER_SEQ: &str = concat!(
    "SELECT ",
    raw_columns!(),
    " FROM raw_events WHERE rowid = (SELECT rowid FROM raw_events \
     WHERE trajectory_id = ? AND stream_id = ? AND writer_seq = ?)"
);

pub(crate) fn raw_params(organization_id: &str, raw: &RawEvent) -> Result<Vec<Value>> {
    Ok(vec![
        tid(raw.trajectory()),
        int(raw.seq().get())?,
        rid(raw.event_id()),
        sid(raw.stream()),
        int(raw.writer_seq().get())?,
        text(raw.writer().as_str()),
        text(raw.runtime()),
        opt_text(raw.runtime_version()),
        text(raw.native_kind()),
        opt_ts(raw.received_at().as_ref()),
        ts(&raw.ingested_at()),
        json(raw.capture())?,
        opt_json(raw.peer())?,
        digest(&raw.content_digest()),
        Value::Blob(raw.payload().to_vec()),
        opt_json(raw.sdk_hint())?,
        opt_json(raw.chain())?,
        text(organization_id),
    ])
}

pub(crate) const RAW_INSERT: &str = "INSERT INTO raw_events (trajectory_id, seq, event_id, stream_id, writer_seq, \
     writer, runtime, runtime_version, native_kind, received_at, ingested_at, capture, peer, content_digest, \
     payload, sdk_hint, chain, organization_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
     ON CONFLICT (trajectory_id, stream_id, writer_seq) DO NOTHING";

pub(crate) fn raw_from_row(row: &Row) -> Result<RawEvent> {
    let parts = RawEventParts {
        trajectory: get_tid(row, 0)?,
        seq: RawSeq::new(get_u64(row, 1)?),
        event_id: get_rid(row, 2)?,
        stream: get_sid(row, 3)?,
        writer_seq: WriterSeq::new(get_u64(row, 4)?),
        writer: from_name(&get_text(row, 5)?)?,
        runtime: get_text(row, 6)?,
        runtime_version: get_opt_text(row, 7)?,
        native_kind: get_text(row, 8)?,
        received_at: get_opt_ts(row, 9)?,
        ingested_at: get_ts(row, 10)?,
        capture: get_json(row, 11)?,
        peer: get_opt_json(row, 12)?,
        content_digest: get_digest(row, 13)?,
        payload: get_blob(row, 14)?,
        sdk_hint: get_opt_json(row, 15)?,
        chain: get_opt_json(row, 16)?,
    };
    RawEvent::from_stored(parts).map_err(StoreError::corrupt)
}

// ---------------------------------------------------------------- normalized events

pub(crate) const EVENT_INSERT: &str = "INSERT INTO normalized_events (trajectory_id, generation, seq, event_id, \
     organization_id, kind, role, raw_event_ids, occurred_at, observed_at, content_digest, envelope, body) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
     ON CONFLICT (trajectory_id, generation, event_id) DO NOTHING";

/// The envelope is the event's JSON without its body; the body is its own
/// column, and the key fields are real columns beside both.
pub(crate) fn event_params(organization_id: &str, event: &Event) -> Result<Vec<Value>> {
    let mut envelope = serde_json::to_value(event).map_err(|error| {
        StoreError::invalid(
            Subject::Event(event.event_id()),
            format!("event does not serialize: {error}"),
        )
    })?;
    let body = envelope
        .as_object_mut()
        .and_then(|fields| fields.remove("body"))
        .ok_or_else(|| {
            StoreError::invalid(
                Subject::Event(event.event_id()),
                "event serializes without a body",
            )
        })?;
    let raw_ids: Vec<String> = event
        .origin()
        .raw
        .iter()
        .map(RawEventId::to_bare_uuid_string)
        .collect();
    Ok(vec![
        tid(event.trajectory()),
        generation_value(event.generation()),
        int(event.seq().get())?,
        eid(event.event_id()),
        text(organization_id),
        text(event.body().kind()),
        text(name(&event.role())?),
        json(&raw_ids)?,
        opt_ts(event.occurred_at().known()),
        ts(&event.observed_at()),
        digest(&event.content_digest()),
        json(&envelope)?,
        json(&body)?,
    ])
}

pub(crate) const EVENT_COLUMNS: &str = "envelope, body";

/// One normalized event by its unique `(trajectory_id, generation, event_id)`.
pub(crate) const EVENT_SELECT_BY_ID: &str = "SELECT envelope, body FROM normalized_events \
     WHERE rowid = (SELECT rowid FROM normalized_events \
     WHERE trajectory_id = ? AND generation = ? AND event_id = ?)";

/// A stored event's envelope with its body put back, as the record crate
/// decodes it.
fn stored_record(row: &Row) -> Result<serde_json::Value> {
    let mut envelope: serde_json::Value = get_json(row, 0)?;
    let body: serde_json::Value = get_json(row, 1)?;
    envelope
        .as_object_mut()
        .ok_or_else(|| StoreError::corrupt("envelope is not an object"))?
        .insert("body".into(), body);
    Ok(envelope)
}

pub(crate) fn event_from_row(row: &Row) -> Result<Event> {
    let event: Event = serde_json::from_value(stored_record(row)?).map_err(StoreError::corrupt)?;
    event.verify().map_err(StoreError::corrupt)?;
    Ok(event)
}

/// Like [`event_from_row`], but an event of a newer schema minor decodes as
/// [`StoredEvent::Opaque`] instead of failing.
pub(crate) fn stored_event_from_row(row: &Row) -> Result<StoredEvent> {
    let event: StoredEvent =
        serde_json::from_value(stored_record(row)?).map_err(StoreError::corrupt)?;
    if let StoredEvent::Typed(typed) = &event {
        typed.verify().map_err(StoreError::corrupt)?;
    }
    Ok(event)
}

// ---------------------------------------------------------------- derived results

macro_rules! derived_columns {
    () => {
        "event_id, trajectory_id, seq, inputs, transform, transform_version, grade, lossy, \
         supersedes, recorded_at, content_digest, schema_major, result"
    };
}

pub(crate) const DERIVED_COLUMNS: &str = derived_columns!();

/// One derived result by its unique `(trajectory_id, event_id)`.
pub(crate) const DERIVED_SELECT_BY_ID: &str = concat!(
    "SELECT ",
    derived_columns!(),
    " FROM derived_results WHERE rowid = \
     (SELECT rowid FROM derived_results WHERE trajectory_id = ? AND event_id = ?)"
);

pub(crate) const DERIVED_INSERT: &str = "INSERT INTO derived_results (event_id, trajectory_id, seq, inputs, \
     transform, transform_version, grade, lossy, supersedes, recorded_at, content_digest, schema_major, result, \
     organization_id, kind, subject_primitive, subject_event_id) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
     ON CONFLICT (trajectory_id, event_id) DO NOTHING";

/// The subject columns are filled from [`DerivedResult::about`], both or
/// neither, for the by-subject index.
pub(crate) fn derived_params(organization_id: &str, result: &DerivedResult) -> Result<Vec<Value>> {
    let subject = result.about();
    Ok(vec![
        did(result.event_id()),
        tid(result.trajectory()),
        int(result.seq().get())?,
        json(result.inputs())?,
        text(result.transform().id()),
        text(result.transform().version()),
        text(result.grade().as_str()),
        Value::Integer(i64::from(result.lossy())),
        opt_did(result.supersedes()),
        ts(&result.recorded_at()),
        digest(&result.content_digest()),
        Value::Integer(i64::from(result.schema_major())),
        json(result.body())?,
        text(organization_id),
        text(result.body().kind()),
        opt_text(subject.map(|subject| subject.kind())),
        opt_text(subject.map(|subject| subject.uuid_string())),
    ])
}

pub(crate) fn derived_from_row(row: &Row) -> Result<DerivedResult> {
    let transform =
        TransformRef::new(get_text(row, 4)?, get_text(row, 5)?).map_err(StoreError::corrupt)?;
    let schema_major = u32::try_from(get_i64(row, 11)?).map_err(StoreError::corrupt)?;
    let parts = DerivedResultParts {
        event_id: get_did(row, 0)?,
        trajectory: get_tid(row, 1)?,
        seq: DerivedSeq::new(get_u64(row, 2)?),
        inputs: get_json(row, 3)?,
        transform,
        grade: from_name(&get_text(row, 6)?)?,
        lossy: get_i64(row, 7)? != 0,
        supersedes: get_opt_did(row, 8)?,
        recorded_at: get_ts(row, 9)?,
        content_digest: get_digest(row, 10)?,
        schema_major,
        body: get_json(row, 12)?,
    };
    DerivedResult::from_stored(parts).map_err(StoreError::corrupt)
}
