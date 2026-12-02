//! Well-formed models pass; the report's mock-up error is reproduced; the
//! two profiles differ exactly on the course rules.

mod common;
use common::*;
use cpsa_z3_checker::{check_model, Check, Profile, Status};

#[test]
fn reference_models_are_well_formed_in_both_profiles() {
    for name in [
        "nspk.scm",
        "nspk_lowe.scm",
        "nssk.scm",
        "woolam.scm",
        "wep.scm",
    ] {
        for profile in [Profile::Course, Profile::Cpsa] {
            let r = check_model(&fixture(name), profile);
            assert!(r.ok(), "{name} ({profile:?}):\n{}", r.render(true));
            assert_eq!(r.z3, Status::Sat, "{name}");
            assert_eq!(r.diagnostics.len(), 0, "{name}:\n{}", r.render(true));
        }
    }
}

#[test]
fn nspk_has_the_nine_generated_skeletons() {
    let r = check_model(&fixture("nspk.scm"), Profile::Course);
    assert_eq!(r.stats.roles, 3);
    assert_eq!(r.stats.skeletons, 9);
    // One satisfiable check settles a well-formed model.
    assert_eq!(r.stats.solver_calls, 1);
}

#[test]
fn reproduces_the_mock_up_error() {
    // Figure 2.1: bob's event 4 encrypts with the name a instead of (pubk a).
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(enc (cat na nb) (pubk a))",
        "(enc (cat na nb) a)",
    );
    let r = check_model(&src, Profile::Course);
    assert_eq!(r.z3, Status::Unsat);
    let d = only_error(&r);
    assert_eq!(
        d.to_string(),
        "error: Role bob, event 4: (enc (cat na nb) a) uses the name a as a key\n    \
         Did you mean (pubk a)? Names are public, so the adversary could decrypt this."
    );
    assert_eq!(d.check, Check::Course);
    // The minimal core is the declaration and the key requirement, nothing else.
    assert_eq!(d.core.len(), 2, "{:#?}", d.core);
    assert!(d
        .core
        .iter()
        .any(|c| c.starts_with("fact: declared(bob.a) ∧ sort(bob.a) = name")));
    assert!(d
        .core
        .iter()
        .any(|c| c.starts_with("need: sort(bob.a) ∉ {name, tag}")));
}

#[test]
fn name_as_key_is_a_course_rule_only() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(enc (cat na nb) (pubk a))",
        "(enc (cat na nb) a)",
    );
    let r = check_model(&src, Profile::Cpsa);
    assert!(
        r.ok(),
        "CPSA accepts any term as a key:\n{}",
        r.render(true)
    );
}

#[test]
fn reports_every_independent_error_in_one_run() {
    let src = fixture("nspk.scm");
    let src = mutate(
        &src,
        "(defrole bob",
        "(enc (cat na nb) (pubk a))",
        "(enc (cat na nb) a)",
    );
    let src = mutate(&src, "(defrole alice", "(pubk b))))\n", "(pubk na))))\n");
    let src = mutate(&src, ";; Point of view: bob", "(nb nb))", "(n nb))");
    let r = check_model(&src, Profile::Course);
    assert_eq!(r.errors().count(), 3, "{}", r.render(true));
    let key = find(&r, Check::Course, "uses the name a as a key");
    assert!(in_role(key, "bob") && at_event(key, 4));
    let pubk = find(
        &r,
        Check::Sort,
        "pubk expects a name, but na is declared text",
    );
    assert!(in_role(pubk, "alice") && at_event(pubk, 5));
    let bind = find(&r, Check::Skeleton, "role bob has no variable n");
    assert!(in_skeleton(bind, 2));
    // Diagnostics come out in source order.
    let lines: Vec<usize> = r.diagnostics.iter().map(|d| d.location.pos.line).collect();
    assert!(lines.windows(2).all(|w| w[0] <= w[1]), "{lines:?}");
}

#[test]
fn macros_expand_before_checking() {
    // wep.scm uses the xor macro; an error inside a macro argument is
    // reported at the use site.
    let src = mutate(
        &fixture("wep.scm"),
        "(defrole resp",
        "(ltk a b)",
        "(ltk a v)",
    );
    let r = check_model(&src, Profile::Course);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Sort);
    assert!(
        d.message
            .contains("ltk expects a name, but v is declared text"),
        "{d}"
    );
    assert!(in_role(d, "resp") && at_event(d, 1));
}

#[test]
fn json_output_is_machine_readable() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(enc (cat na nb) (pubk a))",
        "(enc (cat na nb) a)",
    );
    let r = check_model(&src, Profile::Course);
    let v: serde_json::Value = serde_json::to_value(&r).unwrap();
    assert_eq!(v["z3"], "unsat");
    let d = &v["diagnostics"][0];
    assert_eq!(d["check"], "course");
    assert_eq!(d["location"]["scope"]["kind"], "role");
    assert_eq!(d["location"]["scope"]["role"], "bob");
    assert_eq!(d["location"]["site"]["number"], 4);
}
