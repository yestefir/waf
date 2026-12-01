//! What differs between two sets of sites.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::config::Site;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Change {
    pub site: String,
    /// `added`, `removed` or `changed`.
    pub kind: &'static str,
    /// Settings that differ, for a changed site.
    pub fields: Vec<String>,
}

fn object(site: &Site) -> Map<String, Value> {
    match serde_json::to_value(site) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

pub fn changes(before: &[Site], after: &[Site]) -> Vec<Change> {
    let mut result = Vec::new();
    for old in before {
        match after.iter().find(|site| site.name == old.name) {
            None => result.push(Change {
                site: old.name.clone(),
                kind: "removed",
                fields: Vec::new(),
            }),
            Some(new) => {
                let (old_fields, new_fields) = (object(old), object(new));
                let mut fields: Vec<String> = old_fields
                    .keys()
                    .chain(new_fields.keys())
                    .filter(|key| old_fields.get(*key) != new_fields.get(*key))
                    .cloned()
                    .collect();
                fields.sort();
                fields.dedup();
                if !fields.is_empty() {
                    result.push(Change {
                        site: new.name.clone(),
                        kind: "changed",
                        fields,
                    });
                }
            }
        }
    }
    for new in after {
        if !before.iter().any(|site| site.name == new.name) {
            result.push(Change {
                site: new.name.clone(),
                kind: "added",
                fields: Vec::new(),
            });
        }
    }
    result
}
