//! What a rule declares and how it uses each field.

use sigma_eval::{FieldUse, Logsource, Rule};

const MARKER: &str = "title: Marker
id: 7f0c
level: high
status: test
license: MIT
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains|all: [a, b]
  condition: selection
";

fn one(value: &str) -> FieldUse {
    let r = Rule::from_yaml(&format!(
        "title: t\ndetection:\n  s:\n    Image: '{value}'\n  condition: s\n"
    ))
    .unwrap();
    let mut uses = r.field_uses();
    assert_eq!(uses.len(), 1, "{uses:?}");
    uses.remove(0)
}

#[test]
fn metadata_from_raw() {
    let r = Rule::from_yaml(MARKER).unwrap();
    assert_eq!(r.id(), Some("7f0c"));
    assert_eq!(r.level(), Some("high"));
    assert_eq!(r.status(), Some("test"));
    assert_eq!(r.license(), Some("MIT"));
    assert_eq!(
        r.logsource(),
        Logsource {
            category: Some("process_creation".into()),
            product: Some("linux".into()),
            service: None,
        }
    );
    let bare =
        Rule::from_yaml("title: t\ndetection:\n  s:\n    Image: x\n  condition: s\n").unwrap();
    assert_eq!(bare.id(), None);
    assert_eq!(bare.logsource(), Logsource::default());
}

#[test]
fn modifiers_and_value_counts() {
    let r = Rule::from_yaml(MARKER).unwrap();
    let uses = r.field_uses();
    assert_eq!(
        uses,
        [FieldUse {
            field: "CommandLine".into(),
            modifiers: vec!["contains".into(), "all".into()],
            values: 2,
            max_value_len: 1,
            inner_wildcard: false,
            has_upper: false,
        }]
    );
}

#[test]
fn inner_wildcard() {
    assert!(one("a*b").inner_wildcard);
    assert!(one("a?").inner_wildcard);
    assert!(!one("*a*").inner_wildcard);
    assert!(!one("*a").inner_wildcard);
    // Escaped wildcards are literal.
    assert!(!one("a\\*b").inner_wildcard);
}

#[test]
fn has_upper() {
    assert!(one("Foo").has_upper);
    assert!(!one("foo").has_upper);
    assert_eq!(one("/usr/bin/x").max_value_len, 10);
}
