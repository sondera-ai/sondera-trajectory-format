//! Group dev/holdout splits with dev pins. A group that holds a dev-set
//! trajectory or one a policy card cites goes to `dev` whatever its hash
//! says, so the holdout holds nothing a policy was written or tuned
//! against. `split_pins.json` lists those groups by source and group key;
//! `scripts/split_pins.py` generates it. The rules are `-pinned-v1` from the
//! first generated pin set; a later one changes which groups are `dev`, so
//! it takes a new rule version.

use serde::Deserialize;
use sondera_trajectory_record::DatasetSplit;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// Every trajectory is `dev`.
pub(crate) const ALL_DEV_SPLIT_RULE: &str = "all-dev-v1";

#[derive(Deserialize)]
struct PinFile {
    pins: BTreeMap<String, BTreeSet<String>>,
}

static PINS: LazyLock<BTreeMap<String, BTreeSet<String>>> = LazyLock::new(|| {
    serde_json::from_str::<PinFile>(include_str!("split_pins.json"))
        .expect("split_pins.json holds a pins map")
        .pins
});

fn is_pinned(source: &str, key: &str) -> bool {
    #[cfg(test)]
    if let Some(pinned) = TEST_PINS.with(|pins| {
        pins.borrow()
            .as_ref()
            .map(|(pinned, keys)| pinned == source && keys.contains(key))
    }) {
        return pinned;
    }
    PINS.get(source).is_some_and(|keys| keys.contains(key))
}

/// `dev` under `rule` when `source` pins `key`, else
/// [`assigned_split`](crate::assigned_split) of `key` under `rule`.
pub(crate) fn group_split(source: &str, key: &str, rule: &str) -> Option<DatasetSplit> {
    let key = key.trim();
    if !key.is_empty() && is_pinned(source, key) {
        DatasetSplit::assigned("dev", rule).ok()
    } else {
        crate::assigned_split(key, rule)
    }
}

/// `dev` under [`ALL_DEV_SPLIT_RULE`].
pub(crate) fn all_dev() -> Option<DatasetSplit> {
    DatasetSplit::assigned("dev", ALL_DEV_SPLIT_RULE).ok()
}

#[cfg(test)]
thread_local! {
    static TEST_PINS: std::cell::RefCell<Option<(String, BTreeSet<String>)>> =
        const { std::cell::RefCell::new(None) };
}

/// A key with `prefix` whose hash lands on `side` under `rule`.
#[cfg(test)]
pub(crate) fn key_on(prefix: &str, side: &str, rule: &str) -> String {
    (0..)
        .map(|n| format!("{prefix}{n}"))
        .find(|key| crate::assigned_split(key, rule).is_some_and(|s| s.name() == side))
        .expect("some key lands on each side")
}

/// Every run of `group` falls on `holdout` under `rule`, and on `dev` once
/// the importer's source pins `key`.
#[cfg(test)]
pub(crate) fn assert_group_rule(
    importer: &dyn crate::Import,
    rule: &str,
    key: &str,
    group: &[crate::RawTrajectory],
) {
    let sides = |side: &str| {
        for run in group {
            assert_eq!(
                importer.dataset_split(run),
                DatasetSplit::assigned(side, rule).ok(),
                "{}",
                run.trajectory_id
            );
        }
    };
    sides("holdout");
    let pins = Some((importer.name().to_owned(), BTreeSet::from([key.to_owned()])));
    TEST_PINS.with(|cell| *cell.borrow_mut() = pins);
    sides("dev");
    TEST_PINS.with(|cell| *cell.borrow_mut() = None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pinned_source_is_a_registered_format() {
        let names: BTreeSet<&str> = crate::registry().iter().map(|s| s.name()).collect();
        for source in PINS.keys() {
            assert!(names.contains(source.as_str()), "{source}");
        }
    }
}
