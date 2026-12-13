//! Agent configuration as versioned input, and single-use approval
//! consumption.

use std::collections::{BTreeMap, BTreeSet};

use sondera_trajectory_record::{
    CanonicalBytes, ComponentChanges, ComponentState, ConfigComponent, ConfigFingerprint,
    ConfigGeneration, ConfigPin, ConfigReliance,
};
use sondera_trajectory_store::{AgentConfigVersionRecord, ConfigBlobRecord};
use sondera_trajectory_transcript::{DerivedId, Digest, EventId, Timestamp, TrajectoryId, Writer};
use turso::Connection;

use crate::codec::{
    self, did, digest, eid, exec, get_did, get_digest, get_eid, get_json, get_opt_digest, get_text,
    get_ts, get_u64, int, name, opt_digest, query_all, query_one, text, tid, ts,
};
use crate::error::{Result, StoreError, Subject};
use crate::store::{TursoStore, begin, finish, writable_head};

const AGENT_CONFIG_ID_TAG: &str = "sondera.tem2.agent-config.v1";
const BLOB_PROBE_CHUNK: usize = 500;

/// One component's canonical content, stored once by fingerprint.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigBlob {
    pub fingerprint: ConfigFingerprint,
    pub component: ConfigComponent,
    /// Optional agent-card fingerprint this blob was observed alongside.
    pub card_fingerprint: Option<Digest>,
    /// The canonical (JCS) bytes as stored.
    pub canonical: Vec<u8>,
    pub first_seen_at: Timestamp,
}

/// What recording an agent-scope snapshot did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentConfigRecord {
    /// The snapshot differs from the current version (a revert to earlier
    /// content included) and was recorded at the next generation.
    Recorded(AgentConfigVersionRecord),
    /// The snapshot repeats the current version, which is not an event.
    Unchanged(AgentConfigVersionRecord),
}

impl AgentConfigRecord {
    #[must_use]
    pub const fn version(&self) -> &AgentConfigVersionRecord {
        match self {
            Self::Recorded(version) | Self::Unchanged(version) => version,
        }
    }
}

/// What consuming an approval did (single use and configuration staleness).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApprovalConsumption {
    /// Consumed now, or by this same adjudication before (a retry).
    Consumed,
    /// Already consumed by another adjudication.
    AlreadyConsumedBy(DerivedId),
    /// Not consumed: a component the approval relied on (every component,
    /// when it names none) changed in either scope since it was bound, so
    /// it no longer holds.
    Stale {
        /// The pin the approval was bound under.
        approved: ConfigPin,
        /// The generations kept now.
        current: ConfigPin,
    },
}

fn agent_config_event_id(
    organization_id: &str,
    agent_id: &str,
    generation: ConfigGeneration,
) -> EventId {
    EventId::from_tagged(
        AGENT_CONFIG_ID_TAG,
        &[
            organization_id.as_bytes(),
            agent_id.as_bytes(),
            &generation.get().to_be_bytes(),
        ],
    )
}

const VERSION_COLUMNS: &str =
    "agent_id, generation, event_id, writer, components, content_digest, recorded_at";

fn version_from_row(row: &turso::Row) -> Result<AgentConfigVersionRecord> {
    let record = AgentConfigVersionRecord {
        agent_id: get_text(row, 0)?,
        generation: ConfigGeneration::new(get_u64(row, 1)?),
        event_id: get_eid(row, 2)?,
        writer: codec::from_name(&get_text(row, 3)?)?,
        components: get_json(row, 4)?,
        content_digest: get_digest(row, 5)?,
        recorded_at: get_ts(row, 6)?,
    };
    record.verify().map_err(StoreError::corrupt)?;
    Ok(record)
}

fn config_blob_record_from_row(row: &turso::Row) -> Result<ConfigBlobRecord> {
    let record = ConfigBlobRecord {
        fingerprint: ConfigFingerprint::from_digest(get_digest(row, 0)?),
        component: codec::from_name(&get_text(row, 1)?)?,
        card_fingerprint: get_opt_digest(row, 2)?,
        content: get_json(row, 3)?,
        first_seen_at: get_ts(row, 4)?,
    };
    record.verify().map_err(StoreError::corrupt)?;
    Ok(record)
}

/// Keep one component's canonical content once per organization, under the
/// fingerprint computed here. Content already kept under the fingerprint
/// must be the same component and bytes.
pub(crate) async fn put_blob_tx(
    conn: &Connection,
    org: &str,
    component: ConfigComponent,
    canonical: &CanonicalBytes,
    card_fingerprint: Option<Digest>,
    first_seen_at: Timestamp,
) -> Result<ConfigFingerprint> {
    let fingerprint = ConfigFingerprint::of(component, canonical);
    let content = std::str::from_utf8(canonical.as_bytes()).map_err(|_| {
        StoreError::invalid(
            Subject::ConfigBlob(fingerprint),
            "canonical configuration is not UTF-8",
        )
    })?;
    let _: serde_json::Value = serde_json::from_str(content).map_err(|e| {
        StoreError::invalid(
            Subject::ConfigBlob(fingerprint),
            format!("canonical configuration is not valid JSON: {e}"),
        )
    })?;
    let component_name = name(&component)?;
    exec(
        conn,
        "clear erased config blob tombstone",
        "DELETE FROM erased_config_blobs WHERE organization_id = ? AND fingerprint = ?",
        vec![text(org), digest(fingerprint.as_digest())],
    )
    .await?;
    exec(
        conn,
        "insert config blob",
        "INSERT INTO config_blobs (organization_id, fingerprint, component, card_fingerprint, content, first_seen_at, exported) \
         VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT (organization_id, fingerprint) DO NOTHING",
        vec![
            text(org),
            digest(fingerprint.as_digest()),
            text(component_name.clone()),
            opt_digest(card_fingerprint.as_ref()),
            text(content),
            ts(&first_seen_at),
        ],
    )
    .await?;
    let kept = query_one(
        conn,
        "SELECT component, content FROM config_blobs WHERE organization_id = ? AND fingerprint = ?",
        vec![text(org), digest(fingerprint.as_digest())],
    )
    .await?
    .ok_or_else(|| StoreError::corrupt("config blob vanished after insert"))?;
    if get_text(&kept, 0)? != component_name || get_text(&kept, 1)? != content {
        return Err(StoreError::conflict(
            Subject::ConfigBlob(fingerprint),
            "the content kept under this fingerprint differs",
        ));
    }
    Ok(fingerprint)
}

/// Record that `component` changed in `trajectory`'s scope at
/// `generation`, its latest change there.
pub(crate) async fn record_trajectory_change(
    conn: &Connection,
    org: &str,
    trajectory: TrajectoryId,
    component: ConfigComponent,
    generation: ConfigGeneration,
) -> Result<()> {
    exec(
        conn,
        "record config change",
        "INSERT INTO trajectory_config_changes (trajectory_id, component, organization_id, generation) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT (trajectory_id, component) DO UPDATE SET generation = excluded.generation",
        vec![
            tid(trajectory),
            text(name(&component)?),
            text(org),
            int(generation.get())?,
        ],
    )
    .await?;
    Ok(())
}

/// Record that `component` changed in `agent_id`'s scope at `generation`,
/// its latest change there.
async fn record_agent_change(
    conn: &Connection,
    org: &str,
    agent_id: &str,
    component: ConfigComponent,
    generation: ConfigGeneration,
) -> Result<()> {
    exec(
        conn,
        "record agent config change",
        "INSERT INTO agent_config_changes (organization_id, agent_id, component, generation) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT (organization_id, agent_id, component) \
         DO UPDATE SET generation = excluded.generation",
        vec![
            text(org),
            text(agent_id),
            text(name(&component)?),
            int(generation.get())?,
        ],
    )
    .await?;
    Ok(())
}

/// Where each component last changed, in the agent's scope and the
/// trajectory's.
async fn component_changes_tx(
    conn: &Connection,
    org: &str,
    agent_id: &str,
    trajectory: TrajectoryId,
) -> Result<ComponentChanges> {
    let mut changes = ComponentChanges::new();
    let rows = query_all(
        conn,
        "SELECT component, generation FROM agent_config_changes \
         WHERE organization_id = ? AND agent_id = ?",
        vec![text(org), text(agent_id)],
    )
    .await?;
    for row in &rows {
        let component: ConfigComponent = codec::from_name(&get_text(row, 0)?)?;
        changes.entry(component).or_default().agent = ConfigGeneration::new(get_u64(row, 1)?);
    }
    let rows = query_all(
        conn,
        "SELECT component, generation FROM trajectory_config_changes WHERE trajectory_id = ?",
        vec![tid(trajectory)],
    )
    .await?;
    for row in &rows {
        let component: ConfigComponent = codec::from_name(&get_text(row, 0)?)?;
        changes.entry(component).or_default().trajectory = ConfigGeneration::new(get_u64(row, 1)?);
    }
    Ok(changes)
}

async fn current_version(
    conn: &Connection,
    org: &str,
    agent_id: &str,
) -> Result<Option<AgentConfigVersionRecord>> {
    let row = query_one(
        conn,
        &format!(
            "SELECT {VERSION_COLUMNS} FROM agent_config_versions \
             WHERE organization_id = ? AND agent_id = ? ORDER BY generation DESC LIMIT 1"
        ),
        vec![text(org), text(agent_id)],
    )
    .await?;
    row.as_ref().map(version_from_row).transpose()
}

impl TursoStore {
    /// Store one component's canonical content once, by fingerprint.
    /// [`AppendBatch::config_blobs`](crate::AppendBatch::config_blobs) does
    /// the same inside an append.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for content that is not UTF-8 JSON text, and
    /// [`StoreError::Conflict`] when other content is kept under the
    /// fingerprint.
    pub async fn put_config_blob(
        &self,
        component: ConfigComponent,
        canonical: &CanonicalBytes,
        first_seen_at: Timestamp,
    ) -> Result<ConfigFingerprint> {
        self.write("begin config blob", async |conn| {
            put_blob_tx(
                conn,
                &self.organization_id,
                component,
                canonical,
                None,
                first_seen_at,
            )
            .await
        })
        .await
    }

    /// Store a verified [`ConfigBlobRecord`] (preserving `card_fingerprint`)
    /// pending export.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] if verification or canonicalization fails, or
    /// [`StoreError::Conflict`] if conflicting content is kept under the same
    /// fingerprint.
    pub async fn put_config_blob_record(
        &self,
        record: &ConfigBlobRecord,
    ) -> Result<ConfigFingerprint> {
        record
            .verify()
            .map_err(|e| StoreError::invalid(Subject::ConfigBlob(record.fingerprint), e.message))?;
        let canonical = CanonicalBytes::jcs(&record.content).map_err(|e| {
            StoreError::invalid(Subject::ConfigBlob(record.fingerprint), e.to_string())
        })?;
        self.write("begin config blob record", async |conn| {
            put_blob_tx(
                conn,
                &self.organization_id,
                record.component,
                &canonical,
                record.card_fingerprint,
                record.first_seen_at,
            )
            .await
        })
        .await
    }

    /// A stored blob, or `None` when absent or erased; a reader then treats
    /// the component as `Unknown { Erased }`.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn config_blob(&self, fingerprint: ConfigFingerprint) -> Result<Option<ConfigBlob>> {
        let connection = self.lock().await?;
        let row = query_one(
            &connection,
            "SELECT component, card_fingerprint, content, first_seen_at \
             FROM config_blobs WHERE organization_id = ? AND fingerprint = ?",
            vec![
                text(self.organization_id.clone()),
                digest(fingerprint.as_digest()),
            ],
        )
        .await?;
        row.map(|row| {
            let component: ConfigComponent = codec::from_name(&get_text(&row, 0)?)?;
            let card_fingerprint = get_opt_digest(&row, 1)?;
            let content_text = get_text(&row, 2)?;
            let first_seen_at = get_ts(&row, 3)?;
            let content_value: serde_json::Value =
                serde_json::from_str(&content_text).map_err(StoreError::corrupt)?;
            ConfigBlobRecord {
                fingerprint,
                component,
                card_fingerprint,
                content: content_value,
                first_seen_at,
            }
            .verify()
            .map_err(StoreError::corrupt)?;
            Ok(ConfigBlob {
                fingerprint,
                component,
                card_fingerprint,
                canonical: content_text.into_bytes(),
                first_seen_at,
            })
        })
        .transpose()
    }

    /// Delete a blob that holds an erased subject's data and arm sink erasure
    /// propagation when a row was removed. Returns whether it was kept.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn delete_config_blob(&self, fingerprint: ConfigFingerprint) -> Result<bool> {
        let connection = self.lock().await?;
        begin(&connection, "begin delete config blob").await?;
        let tx = &*connection;
        let outcome = async {
            let deleted = exec(
                tx,
                "delete config blob",
                "DELETE FROM config_blobs WHERE organization_id = ? AND fingerprint = ?",
                vec![
                    text(self.organization_id.clone()),
                    digest(fingerprint.as_digest()),
                ],
            )
            .await?;
            if deleted > 0 {
                exec(
                    tx,
                    "tombstone erased config blob",
                    "INSERT INTO erased_config_blobs (organization_id, fingerprint, erased_at, propagated) \
                     VALUES (?, ?, ?, 0) \
                     ON CONFLICT (organization_id, fingerprint) \
                     DO UPDATE SET erased_at = excluded.erased_at, propagated = 0",
                    vec![
                        text(self.organization_id.clone()),
                        digest(fingerprint.as_digest()),
                        ts(&self.now()),
                    ],
                )
                .await?;
            }
            Ok(deleted > 0)
        }
        .await;
        let deleted = finish(tx, outcome).await?;
        if deleted && self.path().is_some() {
            let _ = crate::lifecycle::truncate_wal(&connection).await;
        }
        Ok(deleted)
    }

    /// Erase a configuration blob locally and unconditionally arm sink erasure
    /// propagation (even if the blob was already removed locally).
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_config_blob_erased(&self, fingerprint: ConfigFingerprint) -> Result<()> {
        let connection = self.lock().await?;
        begin(&connection, "begin mark config blob erased").await?;
        let tx = &*connection;
        let outcome = async {
            let deleted = exec(
                tx,
                "delete config blob",
                "DELETE FROM config_blobs WHERE organization_id = ? AND fingerprint = ?",
                vec![
                    text(self.organization_id.clone()),
                    digest(fingerprint.as_digest()),
                ],
            )
            .await?;
            exec(
                tx,
                "tombstone erased config blob",
                "INSERT INTO erased_config_blobs (organization_id, fingerprint, erased_at, propagated) \
                 VALUES (?, ?, ?, 0) \
                 ON CONFLICT (organization_id, fingerprint) \
                 DO UPDATE SET erased_at = excluded.erased_at, propagated = 0",
                vec![
                    text(self.organization_id.clone()),
                    digest(fingerprint.as_digest()),
                    ts(&self.now()),
                ],
            )
            .await?;
            Ok(deleted > 0)
        }
        .await;
        let deleted = finish(tx, outcome).await?;
        if deleted && self.path().is_some() {
            let _ = crate::lifecycle::truncate_wal(&connection).await;
        }
        Ok(())
    }

    /// Pending configuration blobs not yet exported to the sink.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn pending_config_blobs(&self) -> Result<Vec<ConfigBlobRecord>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT fingerprint, component, card_fingerprint, content, first_seen_at \
             FROM config_blobs WHERE organization_id = ? AND exported = 0 \
             ORDER BY first_seen_at, fingerprint",
            vec![text(self.organization_id.clone())],
        )
        .await?;
        rows.iter().map(config_blob_record_from_row).collect()
    }

    /// Mark configuration blobs as exported to the sink.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_config_blobs_exported(
        &self,
        fingerprints: &[ConfigFingerprint],
    ) -> Result<()> {
        if fingerprints.is_empty() {
            return Ok(());
        }
        self.write("begin mark config blobs exported", async |tx| {
            for &fp in fingerprints {
                exec(
                    tx,
                    "mark config blob exported",
                    "UPDATE config_blobs SET exported = 1 \
                     WHERE organization_id = ? AND fingerprint = ?",
                    vec![text(self.organization_id.clone()), digest(fp.as_digest())],
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// Erased configuration blob fingerprints awaiting sink propagation.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn erased_config_blobs(&self) -> Result<Vec<ConfigFingerprint>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            "SELECT fingerprint FROM erased_config_blobs \
             WHERE organization_id = ? AND propagated = 0 \
             ORDER BY erased_at, fingerprint",
            vec![text(self.organization_id.clone())],
        )
        .await?;
        rows.iter()
            .map(|row| get_digest(row, 0).map(ConfigFingerprint::from_digest))
            .collect()
    }

    /// Mark configuration blob erasures as propagated to the sink.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_config_blob_erasure_propagated(
        &self,
        fingerprints: &[ConfigFingerprint],
    ) -> Result<()> {
        if fingerprints.is_empty() {
            return Ok(());
        }
        self.write("begin mark config blob erasure propagated", async |tx| {
            for &fp in fingerprints {
                exec(
                    tx,
                    "mark config blob erasure propagated",
                    "UPDATE erased_config_blobs SET propagated = 1 \
                     WHERE organization_id = ? AND fingerprint = ?",
                    vec![text(self.organization_id.clone()), digest(fp.as_digest())],
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// Subset of `fingerprints` that have an erasure tombstone in this store,
    /// regardless of propagation state.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn erased_config_blobs_in(
        &self,
        fingerprints: &[ConfigFingerprint],
    ) -> Result<BTreeSet<ConfigFingerprint>> {
        if fingerprints.is_empty() {
            return Ok(BTreeSet::new());
        }
        let connection = self.lock().await?;
        let mut found = BTreeSet::new();
        for chunk in fingerprints.chunks(BLOB_PROBE_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let mut params = Vec::with_capacity(1 + chunk.len());
            params.push(text(self.organization_id.clone()));
            params.extend(chunk.iter().map(|fp| digest(fp.as_digest())));
            let rows = query_all(
                &connection,
                &format!(
                    "SELECT fingerprint FROM erased_config_blobs \
                     WHERE organization_id = ? AND fingerprint IN ({placeholders})"
                ),
                params,
            )
            .await?;
            for row in &rows {
                found.insert(ConfigFingerprint::from_digest(get_digest(row, 0)?));
            }
        }
        Ok(found)
    }

    /// Clear config-blob erasure-propagated marks so the next erasure pass
    /// re-runs sink erasure.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn clear_config_blob_erasure_propagated(
        &self,
        fingerprints: &[ConfigFingerprint],
    ) -> Result<()> {
        if fingerprints.is_empty() {
            return Ok(());
        }
        self.write("begin clear config blob erasure propagated", async |tx| {
            for &fp in fingerprints {
                exec(
                    tx,
                    "clear config blob erasure propagated",
                    "UPDATE erased_config_blobs SET propagated = 0 \
                     WHERE organization_id = ? AND fingerprint = ?",
                    vec![text(self.organization_id.clone()), digest(fp.as_digest())],
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// Record an agent-scope configuration snapshot. The first is
    /// generation one (zero means none is recorded); every change after it
    /// advances the generation by one, including a revert to earlier content.
    /// A repeat records nothing.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for a blank `agent_id` or a writer other than
    /// [`Writer::ConsoleReview`] or [`Writer::Census`].
    pub async fn record_agent_config(
        &self,
        agent_id: &str,
        writer: Writer,
        components: BTreeMap<ConfigComponent, ComponentState>,
        recorded_at: Timestamp,
    ) -> Result<AgentConfigRecord> {
        if agent_id.trim().is_empty() {
            return Err(StoreError::invalid(
                Subject::Input,
                "agent_id must not be blank",
            ));
        }
        if !matches!(writer, Writer::ConsoleReview | Writer::Census) {
            return Err(StoreError::invalid(
                Subject::Input,
                "agent-scope configuration is written by ConsoleReview or Census",
            ));
        }
        self.write("begin agent config", async |conn| {
            self.record_agent_config_tx(conn, agent_id, writer, components, recorded_at)
                .await
        })
        .await
    }

    async fn record_agent_config_tx(
        &self,
        conn: &Connection,
        agent_id: &str,
        writer: Writer,
        components: BTreeMap<ConfigComponent, ComponentState>,
        recorded_at: Timestamp,
    ) -> Result<AgentConfigRecord> {
        let org = self.organization_id.as_str();
        let current = current_version(conn, org, agent_id).await?;
        let (current, generation) = match current {
            Some(current) if current.components == components => {
                return Ok(AgentConfigRecord::Unchanged(current));
            }
            Some(current) => {
                let next = current.generation.next().ok_or_else(|| {
                    StoreError::invalid(Subject::Input, "configuration generation overflow")
                })?;
                (Some(current), next)
            }
            None => (None, ConfigGeneration::FIRST),
        };
        let event_id = agent_config_event_id(org, agent_id, generation);
        let version = AgentConfigVersionRecord::commit(
            agent_id,
            generation,
            event_id,
            writer,
            components,
            recorded_at,
        )
        .map_err(|e| StoreError::invalid(Subject::Input, e.message))?;
        let components_json = serde_json::to_string(&version.components).map_err(|error| {
            StoreError::invalid(
                Subject::Input,
                format!("components do not serialize: {error}"),
            )
        })?;
        exec(
            conn,
            "advance agent config head",
            "INSERT INTO agent_config_heads (organization_id, agent_id, generation) VALUES (?, ?, ?) \
             ON CONFLICT (organization_id, agent_id) DO UPDATE SET generation = excluded.generation",
            vec![text(org), text(agent_id), int(generation.get())?],
        )
        .await?;
        exec(
            conn,
            "insert agent config version",
            "INSERT INTO agent_config_versions (organization_id, agent_id, generation, event_id, writer, components, \
             content_digest, recorded_at, exported) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
            vec![
                text(org),
                text(agent_id),
                int(generation.get())?,
                eid(version.event_id),
                text(writer.as_str()),
                text(components_json),
                digest(&version.content_digest),
                ts(&recorded_at),
            ],
        )
        .await?;
        let changed_components: BTreeSet<ConfigComponent> = match &current {
            None => version.components.keys().copied().collect(),
            Some(before) => before
                .components
                .keys()
                .chain(version.components.keys())
                .filter(|component| {
                    before.components.get(component) != version.components.get(component)
                })
                .copied()
                .collect(),
        };
        for component in changed_components {
            record_agent_change(conn, org, agent_id, component, generation).await?;
        }
        Ok(AgentConfigRecord::Recorded(version))
    }

    /// Pending agent-scope configuration versions not yet exported to the sink.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn pending_agent_config_versions(&self) -> Result<Vec<AgentConfigVersionRecord>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {VERSION_COLUMNS} FROM agent_config_versions \
                 WHERE organization_id = ? AND exported = 0 \
                 ORDER BY recorded_at, agent_id, generation"
            ),
            vec![text(self.organization_id.clone())],
        )
        .await?;
        rows.iter().map(version_from_row).collect()
    }

    /// Mark agent-scope configuration versions as exported to the sink.
    ///
    /// # Errors
    /// Engine failures.
    pub async fn mark_agent_config_versions_exported(&self, event_ids: &[EventId]) -> Result<()> {
        if event_ids.is_empty() {
            return Ok(());
        }
        self.write("begin mark agent config versions exported", async |tx| {
            for &id in event_ids {
                exec(
                    tx,
                    "mark agent config version exported",
                    "UPDATE agent_config_versions SET exported = 1 \
                     WHERE organization_id = ? AND event_id = ?",
                    vec![text(self.organization_id.clone()), eid(id)],
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// The agent's current configuration version.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn agent_config(&self, agent_id: &str) -> Result<Option<AgentConfigVersionRecord>> {
        let connection = self.lock().await?;
        current_version(&connection, &self.organization_id, agent_id).await
    }

    /// Every configuration version of an agent, oldest first.
    ///
    /// # Errors
    /// Engine or decode failures.
    pub async fn agent_config_versions(
        &self,
        agent_id: &str,
    ) -> Result<Vec<AgentConfigVersionRecord>> {
        let connection = self.lock().await?;
        let rows = query_all(
            &connection,
            &format!(
                "SELECT {VERSION_COLUMNS} FROM agent_config_versions \
                 WHERE organization_id = ? AND agent_id = ? ORDER BY generation"
            ),
            vec![text(self.organization_id.clone()), text(agent_id)],
        )
        .await?;
        rows.iter().map(version_from_row).collect()
    }

    /// Where each configuration component last changed for `trajectory`,
    /// in its agent's scope and its own: what an approval records as
    /// [`ConfigReliance::on`] the components its decision relied on.
    ///
    /// # Errors
    /// [`StoreError::UnknownTrajectory`] for a trajectory with no head,
    /// [`StoreError::Erased`] for an erased one, and engine or decode
    /// failures.
    pub async fn component_changes(&self, trajectory: TrajectoryId) -> Result<ComponentChanges> {
        let connection = self.lock().await?;
        let head = writable_head(&connection, trajectory).await?;
        component_changes_tx(
            &connection,
            &self.organization_id,
            &head.agent_id,
            trajectory,
        )
        .await
    }

    /// Consume an approval once, if it still holds. In one transaction:
    /// a consumption already kept is reported (a retry by the same
    /// adjudication is [`ApprovalConsumption::Consumed`] again, another's is
    /// [`ApprovalConsumption::AlreadyConsumedBy`]); otherwise the binding's
    /// `approved_under` pin and `relied_on` components are checked by
    /// [`ConfigReliance::still_current`] against the trajectory head's
    /// configuration generation, the agent's (`agent_config_heads`, zero
    /// when none is recorded) and where each component last changed. A
    /// change to a relied-on component in either scope (to any component,
    /// for [`ConfigReliance::All`]) is [`ApprovalConsumption::Stale`] and
    /// consumes nothing; a revert to earlier content is a change.
    ///
    /// Cancellation: see [`TursoStore`]; a dropped call consumes nothing
    /// unless its `COMMIT` was sent, and a retry reports the kept
    /// consumption.
    ///
    /// # Errors
    /// [`StoreError::UnknownTrajectory`] for a trajectory with no head,
    /// [`StoreError::Erased`] for an erased trajectory (head or tombstone),
    /// and engine failures.
    pub async fn consume_approval(
        &self,
        trajectory: TrajectoryId,
        approval: EventId,
        approved_under: ConfigPin,
        relied_on: &ConfigReliance,
        consumed_by: DerivedId,
    ) -> Result<ApprovalConsumption> {
        self.write("begin approval", async |conn| {
            self.consume_approval_tx(
                conn,
                trajectory,
                approval,
                approved_under,
                relied_on,
                consumed_by,
            )
            .await
        })
        .await
    }

    async fn consume_approval_tx(
        &self,
        conn: &Connection,
        trajectory: TrajectoryId,
        approval: EventId,
        approved_under: ConfigPin,
        relied_on: &ConfigReliance,
        consumed_by: DerivedId,
    ) -> Result<ApprovalConsumption> {
        let org = self.organization_id.as_str();
        let head = writable_head(conn, trajectory).await?;
        let kept = query_one(
            conn,
            "SELECT consumed_by FROM approval_consumptions WHERE trajectory_id = ? AND approval_event_id = ?",
            vec![tid(trajectory), eid(approval)],
        )
        .await?;
        if let Some(row) = kept {
            let kept = get_did(&row, 0)?;
            return Ok(if kept == consumed_by {
                ApprovalConsumption::Consumed
            } else {
                ApprovalConsumption::AlreadyConsumedBy(kept)
            });
        }
        let agent = query_one(
            conn,
            "SELECT generation FROM agent_config_heads WHERE organization_id = ? AND agent_id = ?",
            vec![text(org), text(head.agent_id.clone())],
        )
        .await?
        .map(|row| get_u64(&row, 0).map(ConfigGeneration::new))
        .transpose()?
        .unwrap_or(ConfigGeneration::ZERO);
        let current = ConfigPin {
            agent,
            trajectory: head.config_generation,
        };
        let changes = match relied_on {
            ConfigReliance::All => ComponentChanges::new(),
            ConfigReliance::Components(_) => {
                component_changes_tx(conn, org, &head.agent_id, trajectory).await?
            }
        };
        if !relied_on.still_current(approved_under, current, &changes) {
            return Ok(ApprovalConsumption::Stale {
                approved: approved_under,
                current,
            });
        }
        exec(
            conn,
            "consume approval",
            "INSERT INTO approval_consumptions (trajectory_id, approval_event_id, organization_id, consumed_by) \
             VALUES (?, ?, ?, ?)",
            vec![tid(trajectory), eid(approval), text(org), did(consumed_by)],
        )
        .await?;
        Ok(ApprovalConsumption::Consumed)
    }
}
