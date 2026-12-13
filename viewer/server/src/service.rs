//! `sondera.trajectory.v1alpha1.TrajectoryViewerService` over the opened
//! stores. Read-only: no method here writes to a store.

use std::str::FromStr;
use std::sync::Arc;

use sondera_trajectory_record::{EventSeq, StoredEvent};
use sondera_trajectory_transcript::{DerivedId, EventId, RawEventId, RawSeq, TrajectoryId};
use sondera_trajectory_view::filter::{FieldFilter, Filter};
use sondera_trajectory_viewer_pb::v1alpha1 as pb;
use sondera_trajectory_viewer_pb::v1alpha1::trajectory_viewer_service_server::TrajectoryViewerService;
use tonic::{Request, Response, Status};

use crate::catalog::{OpenedStore, Row};
use crate::convert;

/// The request metadata naming the store a call reads.
pub const STORE_METADATA: &str = "x-sondera-store";
/// Events per page when the caller asks for none: the viewer UI's window.
pub const DEFAULT_EVENT_PAGE: usize = 250;
pub const DEFAULT_PAGE: usize = 50;
pub const MAX_PAGE: usize = 1000;

#[derive(Debug, Clone)]
pub struct Viewer {
    stores: Arc<Vec<OpenedStore>>,
}

impl Viewer {
    #[must_use]
    pub fn new(stores: Vec<OpenedStore>) -> Self {
        Self {
            stores: Arc::new(stores),
        }
    }

    fn store<T>(&self, request: &Request<T>) -> Result<&OpenedStore, Status> {
        let named = request
            .metadata()
            .get(STORE_METADATA)
            .map(|value| {
                value
                    .to_str()
                    .map_err(|_| Status::invalid_argument("x-sondera-store is not text"))
            })
            .transpose()?;
        match named {
            Some(id) => self
                .stores
                .iter()
                .find(|store| store.id == id)
                .ok_or_else(|| {
                    Status::not_found(format!("no store `{id}`; ListStores names them"))
                }),
            None => self
                .stores
                .first()
                .ok_or_else(|| Status::failed_precondition("the server opened no store")),
        }
    }
}

fn internal(err: impl std::fmt::Display) -> Status {
    Status::internal(err.to_string())
}

fn invalid(err: impl std::fmt::Display) -> Status {
    Status::invalid_argument(err.to_string())
}

/// One page's bounds over a list of `len` items, and the token of the next
/// page (empty after the last). A token is the offset of the page it opens.
struct Page {
    start: usize,
    size: usize,
}

impl Page {
    fn of(page_size: i32, page_token: &str, default: usize) -> Result<Self, Status> {
        let size = match page_size {
            0 => default,
            n if n < 0 => return Err(Status::invalid_argument("page_size is negative")),
            n => usize::try_from(n).unwrap_or(MAX_PAGE).min(MAX_PAGE),
        };
        let start = if page_token.is_empty() {
            0
        } else {
            page_token
                .parse()
                .map_err(|_| Status::invalid_argument("page_token was not issued by this server"))?
        };
        Ok(Self { start, size })
    }

    /// The page's items of `items`, and the next token.
    fn slice<'a, T>(&self, items: &'a [T]) -> (&'a [T], String) {
        let end = self.start.saturating_add(self.size).min(items.len());
        let page = items.get(self.start..end).unwrap_or_default();
        (page, self.next(end, items.len()))
    }

    /// The next token when the page ended at `end` of `total`.
    fn next(&self, end: usize, total: usize) -> String {
        if end < total {
            end.to_string()
        } else {
            String::new()
        }
    }
}

fn total(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Refuses any order but `field` (or none).
fn ordered_by(order_by: &str, field: &str) -> Result<(), Status> {
    match order_by.trim() {
        "" => Ok(()),
        order if order == field => Ok(()),
        order => Err(Status::invalid_argument(format!(
            "cannot order by `{order}`; only `{field}`"
        ))),
    }
}

fn trajectory_id(name: &str, collection: &str) -> Result<TrajectoryId, Status> {
    let id = name
        .strip_prefix(collection)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| {
            Status::invalid_argument(format!("`{name}` is not `{collection}/{{id}}`"))
        })?;
    TrajectoryId::from_str(id)
        .map_err(|_| Status::invalid_argument(format!("`{id}` is not a trajectory id")))
}

/// `<collection>/{trajectory}/<child>/{id}`.
fn child_name<'a>(
    name: &'a str,
    collection: &str,
    child: &str,
) -> Result<(TrajectoryId, &'a str), Status> {
    let invalid = || {
        Status::invalid_argument(format!(
            "`{name}` is not `{collection}/{{id}}/{child}/{{id}}`"
        ))
    };
    let rest = name
        .strip_prefix(collection)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(invalid)?;
    let (trajectory, rest) = rest.split_once('/').ok_or_else(invalid)?;
    let id = rest
        .strip_prefix(child)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(invalid)?;
    let trajectory = TrajectoryId::from_str(trajectory)
        .map_err(|_| Status::invalid_argument(format!("`{trajectory}` is not a trajectory id")))?;
    Ok((trajectory, id))
}

fn row(store: &OpenedStore, trajectory: TrajectoryId) -> Result<&Row, Status> {
    store
        .row(trajectory)
        .ok_or_else(|| Status::not_found(format!("no trajectory {trajectory} in this store")))
}

fn stored_seq(event: &StoredEvent) -> EventSeq {
    match event {
        StoredEvent::Typed(event) => event.seq(),
        StoredEvent::Opaque(event) => event.seq(),
    }
}

/// The one subject an equality term names, when the filter has one.
fn named_subject(filter: &FieldFilter) -> Option<&str> {
    filter
        .terms
        .iter()
        .find(|(field, equal, _)| field == "subject" && *equal)
        .map(|(_, _, value)| value.as_str())
}

#[tonic::async_trait]
impl TrajectoryViewerService for Viewer {
    async fn list_stores(
        &self,
        _request: Request<pb::ListStoresRequest>,
    ) -> Result<Response<pb::ListStoresResponse>, Status> {
        Ok(Response::new(pb::ListStoresResponse {
            stores: self.stores.iter().map(convert::store).collect(),
        }))
    }

    async fn get_trajectory(
        &self,
        request: Request<pb::GetTrajectoryRequest>,
    ) -> Result<Response<pb::Trajectory>, Status> {
        let store = self.store(&request)?;
        let request = request.get_ref();
        let row = row(store, trajectory_id(&request.name, "trajectories")?)?;
        let full = request.view == i32::from(pb::TrajectoryView::Full);
        Ok(Response::new(convert::trajectory(row, full)))
    }

    async fn list_trajectories(
        &self,
        request: Request<pb::ListTrajectoriesRequest>,
    ) -> Result<Response<pb::ListTrajectoriesResponse>, Status> {
        let store = self.store(&request)?;
        let request = request.get_ref();
        let filter = Filter::parse(&request.filter).map_err(invalid)?;
        let mut rows: Vec<&Row> = store
            .rows
            .iter()
            .filter(|row| filter.matches(&row.facts))
            .collect();
        let order = request.order_by.trim();
        let (field, descending) = match order.split_whitespace().collect::<Vec<_>>().as_slice() {
            [] => ("start_time", true),
            [field] | [field, "asc"] => (*field, false),
            [field, "desc"] => (*field, true),
            _ => {
                return Err(Status::invalid_argument(format!(
                    "cannot order by `{order}`"
                )));
            }
        };
        match field {
            "start_time" => rows.sort_by_key(|row| row.head.started_at.known().copied()),
            "event_count" => rows.sort_by_key(|row| row.head.seq_head),
            _ => {
                return Err(Status::invalid_argument(format!(
                    "cannot order by `{field}`"
                )));
            }
        }
        if descending {
            rows.reverse();
        }
        let (page, next_page_token) =
            Page::of(request.page_size, &request.page_token, DEFAULT_PAGE)?.slice(&rows);
        Ok(Response::new(pb::ListTrajectoriesResponse {
            trajectories: page
                .iter()
                .map(|row| convert::trajectory(row, false))
                .collect(),
            next_page_token,
            total_size: total(rows.len()),
        }))
    }

    async fn get_event(
        &self,
        request: Request<pb::GetEventRequest>,
    ) -> Result<Response<pb::Event>, Status> {
        let store = self.store(&request)?;
        let (trajectory, id) = child_name(&request.get_ref().name, "trajectories", "events")?;
        row(store, trajectory)?;
        let id = EventId::from_str(id)
            .map_err(|_| Status::invalid_argument(format!("`{id}` is not an event id")))?;
        let stored = store
            .store
            .stored_event(trajectory, id)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                Status::not_found(format!("no event {id} in trajectory {trajectory}"))
            })?;
        Ok(Response::new(pb::Event {
            record_json: convert::record_json(&stored),
            ..convert::event(trajectory, &stored)
        }))
    }

    async fn list_events(
        &self,
        request: Request<pb::ListEventsRequest>,
    ) -> Result<Response<pb::ListEventsResponse>, Status> {
        let store = self.store(&request)?;
        let request = request.get_ref();
        let trajectory = trajectory_id(&request.parent, "trajectories")?;
        let row = row(store, trajectory)?;
        ordered_by(&request.order_by, "seq")?;
        let filter = FieldFilter::parse(&request.filter, &["kind", "role", "generation"])
            .map_err(invalid)?;
        let page = Page::of(request.page_size, &request.page_token, DEFAULT_EVENT_PAGE)?;
        let generation = row.head.active_generation;
        let count = usize::try_from(row.facts.event_count).unwrap_or(usize::MAX);
        if filter.terms.is_empty() {
            // The token is the `seq` to read from: positions can have gaps.
            let events = store
                .store
                .stored_events_in_generation_from(
                    trajectory,
                    generation,
                    EventSeq::new(u64::try_from(page.start).unwrap_or(u64::MAX)),
                    page.size,
                )
                .await
                .map_err(internal)?;
            let last = events.last().map(stored_seq);
            return Ok(Response::new(pb::ListEventsResponse {
                page_start: events.first().map_or(0, |e| stored_seq(e).get()),
                next_page_token: match last {
                    Some(last)
                        if events.len() == page.size
                            && last.get() + 1 < row.head.seq_head.get() =>
                    {
                        (last.get() + 1).to_string()
                    }
                    _ => String::new(),
                },
                events: events
                    .iter()
                    .map(|e| convert::event(trajectory, e))
                    .collect(),
                total_size: total(count),
            }));
        }
        let all = store
            .store
            .stored_events_in_generation_from(trajectory, generation, EventSeq::ZERO, count.max(1))
            .await
            .map_err(internal)?;
        let generation_text = generation.get().to_string();
        let matching: Vec<&StoredEvent> = all
            .iter()
            .filter(|event| {
                let role = match event {
                    StoredEvent::Typed(typed) => Some(typed.role().as_str()),
                    StoredEvent::Opaque(_) => None,
                };
                filter.matches(|field| match field {
                    "kind" => Some(event.kind()),
                    "role" => role,
                    "generation" => Some(generation_text.as_str()),
                    _ => None,
                })
            })
            .collect();
        let (events, next_page_token) = page.slice(&matching);
        Ok(Response::new(pb::ListEventsResponse {
            page_start: events.first().map_or(0, |e| stored_seq(e).get()),
            events: events
                .iter()
                .map(|e| convert::event(trajectory, e))
                .collect(),
            next_page_token,
            total_size: total(matching.len()),
        }))
    }

    async fn get_derived_result(
        &self,
        request: Request<pb::GetDerivedResultRequest>,
    ) -> Result<Response<pb::DerivedResult>, Status> {
        let store = self.store(&request)?;
        let (trajectory, id) =
            child_name(&request.get_ref().name, "trajectories", "derivedResults")?;
        row(store, trajectory)?;
        let id = DerivedId::from_str(id)
            .map_err(|_| Status::invalid_argument(format!("`{id}` is not a derived result id")))?;
        let result = store
            .store
            .derived_result(trajectory, id)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                Status::not_found(format!("no derived result {id} in trajectory {trajectory}"))
            })?;
        Ok(Response::new(convert::derived(&result)))
    }

    async fn list_derived_results(
        &self,
        request: Request<pb::ListDerivedResultsRequest>,
    ) -> Result<Response<pb::ListDerivedResultsResponse>, Status> {
        let store = self.store(&request)?;
        let request = request.get_ref();
        let trajectory = trajectory_id(&request.parent, "trajectories")?;
        row(store, trajectory)?;
        ordered_by(&request.order_by, "seq")?;
        let filter = FieldFilter::parse(&request.filter, &["kind", "subject", "transform", "key"])
            .map_err(invalid)?;
        // A named event subject reads only the results about it.
        let all = match named_subject(&filter).and_then(|name| name.rsplit_once("/events/")) {
            Some((parent, event)) if parent == request.parent => {
                let event = EventId::from_str(event).map_err(|_| {
                    Status::invalid_argument(format!("`{event}` is not an event id"))
                })?;
                store.store.derived_results_about(trajectory, event).await
            }
            _ => store.store.derived_results(trajectory).await,
        }
        .map_err(internal)?;
        let matching: Vec<_> = all
            .iter()
            .filter(|result| {
                let subject = convert::subject(result);
                let key = convert::finding_key(result);
                filter.matches(|field| match field {
                    "kind" => Some(result.body().kind()),
                    "subject" => Some(subject.as_deref().unwrap_or("trajectory")),
                    "transform" => Some(result.transform().id()),
                    "key" => key.as_deref(),
                    _ => None,
                })
            })
            .collect();
        let (page, next_page_token) =
            Page::of(request.page_size, &request.page_token, DEFAULT_PAGE)?.slice(&matching);
        Ok(Response::new(pb::ListDerivedResultsResponse {
            derived_results: page.iter().map(|result| convert::derived(result)).collect(),
            next_page_token,
            total_size: total(matching.len()),
        }))
    }

    async fn get_transcript(
        &self,
        request: Request<pb::GetTranscriptRequest>,
    ) -> Result<Response<pb::Transcript>, Status> {
        let store = self.store(&request)?;
        let trajectory = trajectory_id(&request.get_ref().name, "transcripts")?;
        let row = row(store, trajectory)?;
        Ok(Response::new(pb::Transcript {
            name: convert::transcript_name(trajectory),
            trajectory: convert::trajectory_name(trajectory),
            source: row.facts.source.clone(),
            raw_event_count: row.head.raw_seq_head.get(),
        }))
    }

    async fn get_raw_event(
        &self,
        request: Request<pb::GetRawEventRequest>,
    ) -> Result<Response<pb::RawEvent>, Status> {
        let store = self.store(&request)?;
        let (trajectory, id) = child_name(&request.get_ref().name, "transcripts", "rawEvents")?;
        let root = row(store, trajectory)?.head.root;
        let id = RawEventId::from_str(id)
            .map_err(|_| Status::invalid_argument(format!("`{id}` is not a raw event id")))?;
        // A child trajectory's events cite raw events its root holds.
        let mut raw = store
            .store
            .raw_event(trajectory, id)
            .await
            .map_err(internal)?;
        if raw.is_none() && root != trajectory {
            raw = store.store.raw_event(root, id).await.map_err(internal)?;
        }
        let raw = raw.ok_or_else(|| {
            Status::not_found(format!("no raw event {id} in transcript {trajectory}"))
        })?;
        Ok(Response::new(convert::raw_event(&raw)))
    }

    async fn list_raw_events(
        &self,
        request: Request<pb::ListRawEventsRequest>,
    ) -> Result<Response<pb::ListRawEventsResponse>, Status> {
        let store = self.store(&request)?;
        let request = request.get_ref();
        let trajectory = trajectory_id(&request.parent, "transcripts")?;
        let row = row(store, trajectory)?;
        ordered_by(&request.order_by, "raw_seq")?;
        let filter = FieldFilter::parse(&request.filter, &["stream"]).map_err(invalid)?;
        let page = Page::of(request.page_size, &request.page_token, DEFAULT_PAGE)?;
        let count = usize::try_from(row.head.raw_seq_head.get()).unwrap_or(usize::MAX);
        if filter.terms.is_empty() {
            let raw = store
                .store
                .raw_events_from(
                    trajectory,
                    RawSeq::new(u64::try_from(page.start).unwrap_or(u64::MAX)),
                    page.size,
                )
                .await
                .map_err(internal)?;
            return Ok(Response::new(pb::ListRawEventsResponse {
                next_page_token: page.next(page.start.saturating_add(raw.len()), count),
                raw_events: raw.iter().map(convert::raw_event).collect(),
                total_size: total(count),
            }));
        }
        let all = store
            .store
            .raw_events_from(trajectory, RawSeq::ZERO, count.max(1))
            .await
            .map_err(internal)?;
        let matching: Vec<_> = all
            .iter()
            .filter(|raw| {
                let stream = raw.stream().to_string();
                filter.matches(|_| Some(stream.as_str()))
            })
            .collect();
        let (raw, next_page_token) = page.slice(&matching);
        Ok(Response::new(pb::ListRawEventsResponse {
            raw_events: raw.iter().map(|raw| convert::raw_event(raw)).collect(),
            next_page_token,
            total_size: total(matching.len()),
        }))
    }
}
