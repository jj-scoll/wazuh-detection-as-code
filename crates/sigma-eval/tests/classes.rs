//! Rule classes the evaluator refuses rather than approximates.

use sigma_eval::{Error, Rule};

#[test]
fn aggregation_is_unsupported() {
    let e = Rule::from_yaml(
        "title: t\ndetection:\n  selection:\n    Image: /bin/sh\n  condition: selection | count() > 5\n",
    )
    .unwrap_err();
    assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
}

#[test]
fn correlation_is_unsupported() {
    let e = Rule::from_yaml(
        "title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\n\
         detection:\n  selection:\n    Image: /bin/sh\n  condition: selection\n",
    )
    .unwrap_err();
    assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
    // A correlation document has no detection at all.
    let e =
        Rule::from_yaml("title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n").unwrap_err();
    assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
}
