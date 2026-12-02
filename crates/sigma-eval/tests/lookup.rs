//! `matches_lookup` over a caller's own field lookup.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sigma_eval::{Lookup, Rule, matches_lookup};

struct Map(BTreeMap<String, Vec<Value>>);

impl Lookup for Map {
    fn values(&self, field: &str) -> Vec<&Value> {
        self.0
            .get(field)
            .map(|v| v.iter().collect())
            .unwrap_or_default()
    }
}

fn map(pairs: &[(&str, Vec<Value>)]) -> Map {
    Map(pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect())
}

fn rule(selection: &str) -> Rule {
    Rule::from_yaml(&format!(
        "title: t\ndetection:\n  selection:\n{selection}\n  condition: selection\n"
    ))
    .unwrap()
}

#[test]
fn endswith_matches() {
    let r = rule("    Image|endswith: /curl");
    let m = map(&[("Image", vec![json!("/usr/bin/curl")])]);
    assert!(matches_lookup(&r, &m));
    assert!(!matches_lookup(&r, &map(&[])));
}

#[test]
fn exists_false_on_absent_field() {
    let r = rule("    ParentImage|exists: false");
    assert!(matches_lookup(&r, &map(&[])));
    let m = map(&[("ParentImage", vec![json!("/bin/sh")])]);
    assert!(!matches_lookup(&r, &m));
}

#[test]
fn any_element_of_a_multi_valued_field() {
    let r = rule("    CommandLine|contains: W6MARK");
    let m = map(&[("CommandLine", vec![json!("a"), json!("x W6MARK y")])]);
    assert!(matches_lookup(&r, &m));
    let m = map(&[("CommandLine", vec![json!("a"), json!("b")])]);
    assert!(!matches_lookup(&r, &m));
}
