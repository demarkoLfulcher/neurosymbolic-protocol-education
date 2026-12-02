//! Seeded errors of the kinds students make (report §2.1.2 and the
//! evaluation plan in §2.4.10): each test plants one mistake in a correct
//! model and checks that it is caught, located and explained.

mod common;
use common::*;
use cpsa_z3_checker::{check_model, Check, Profile, Site};

fn course(src: &str) -> cpsa_z3_checker::Report {
    check_model(src, Profile::Course)
}

// ---------------------------------------------------------------- sorts

#[test]
fn nonce_passed_to_pubk() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(enc (cat na nb) (pubk a))",
        "(enc (cat na nb) (pubk na))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Sort);
    assert!(in_role(d, "bob") && at_event(d, 4));
    assert_eq!(
        d.message,
        "(pubk na): pubk expects a name, but na is declared text"
    );
    assert!(d.hint.as_deref().unwrap().contains("principal names"));
}

#[test]
fn mesg_variable_passed_to_ltk() {
    let src = mutate(
        &fixture("nssk.scm"),
        "(defrole init",
        "(enc na b kab tkt (ltk a s))",
        "(enc na b kab tkt (ltk tkt s))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert!(
        d.message
            .contains("ltk expects a name, but tkt is declared mesg"),
        "{d}"
    );
}

#[test]
fn compound_term_passed_to_pubk() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(pubk a)",
        "(pubk (cat a b))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(
        d.message,
        "(pubk (cat a b)): pubk expects a name, but (cat a b) is a compound message"
    );
    // A constructor's sort is a constant, so the requirement alone is the core.
    assert_eq!(d.core.len(), 1);
}

#[test]
fn mesg_variable_used_as_key() {
    let src = mutate(&fixture("nssk.scm"), "(defrole init", "(send (enc nb \"1\" kab))", "(send (enc nb \"1\" tkt))");
    for profile in [Profile::Course, Profile::Cpsa] {
        let r = check_model(&src, profile);
        let d = only_error(&r);
        assert_eq!(d.check, Check::Sort);
        assert_eq!(d.message, "(enc nb \"1\" tkt) uses the mesg variable tkt as a key");
    }
}

#[test]
fn tag_used_as_key() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(recv (enc nb (pubk b)))",
        "(recv (enc nb \"k\"))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Course);
    assert!(in_role(d, "bob") && at_event(d, 5));
    assert!(d.message.contains("uses the tag \"k\" as a key"), "{d}");
    assert!(check_model(&src, Profile::Cpsa).ok());
}

#[test]
fn uses_of_an_undeclared_variable_contradict_each_other() {
    let src = fixture("woolam.scm");
    let src = mutate(
        &src,
        "(defrole init",
        "(vars (a b s name) (nb text))",
        "(vars (a b name) (nb text))",
    );
    let src = mutate(
        &src,
        "(defrole init",
        "(send (enc nb (ltk a s)))",
        "(send (enc nb (ltk a s) (invk s)))",
    );
    let r = course(&src);
    let d = find(&r, Check::Sort, "no sort fits every use");
    assert!(d.message.contains("(ltk a s) needs a name"), "{d}");
    assert!(
        d.message.contains("(invk s) needs an asymmetric key"),
        "{d}"
    );
    find(&r, Check::Declaration, "s is used but not declared");
}

// ---------------------------------------------------------- declarations

#[test]
fn undeclared_nonce_gets_a_suggested_declaration() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(vars (a b s name) (na nb text))",
        "(vars (a b s name) (na text))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Declaration);
    assert_eq!(d.message, "nb is used but not declared");
    assert!(
        in_role(d, "bob") && at_event(d, 4),
        "first use is event 4: {d}"
    );
    // (uniq-orig nb) needs an atom, and the skeletons bind bob's nb to a
    // text variable, so text is the only sort that satisfies every use.
    assert_eq!(
        d.hint.as_deref(),
        Some("Add (nb text) to the vars. Its uses only allow a text value.")
    );
}

#[test]
fn undeclared_key_gets_a_key_sort() {
    let src = mutate(
        &fixture("nssk.scm"),
        "(defrole init",
        "(kab skey) (tkt mesg)",
        "(tkt mesg)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.message, "kab is used but not declared");
    // Used as a key (so not mesg) and bound to a skeleton skey: only skey fits.
    assert_eq!(d.hint.as_deref(), Some("Add (kab skey) to the vars. Its uses only allow a symmetric key."));
}

#[test]
fn undeclared_principal_is_inferred_to_be_a_name() {
    let src = mutate(
        &fixture("woolam.scm"),
        "(defrole init",
        "(vars (a b s name) (nb text))",
        "(vars (a b name) (nb text))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(
        d.hint.as_deref(),
        Some("Add (s name) to the vars. Its uses only allow a name.")
    );
}

#[test]
fn variable_declared_twice_with_different_sorts() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole alice",
        "(na nb text))",
        "(na nb text) (a text))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Declaration);
    assert_eq!(d.message, "a is declared twice, as name and as text");
    assert_eq!(d.location.site, Site::Vars);
    // Only the two declarations: no requirement is blamed.
    assert_eq!(d.core.len(), 2, "{:#?}", d.core);
    assert!(d.core.iter().all(|c| c.starts_with("fact:")));
}

// ----------------------------------------------------------- annotations

#[test]
fn uniq_orig_on_a_mesg_variable() {
    let src = mutate(
        &fixture("woolam.scm"),
        "(defrole resp",
        "(uniq-orig nb)",
        "(uniq-orig x)",
    );
    let r = check_model(&src, Profile::Cpsa);
    let d = find(&r, Check::Sort, "(uniq-orig x): uniq-orig takes an atom");
    assert!(d.message.ends_with("but x is declared mesg"), "{d}");
    // x is also received before anything sends it.
    find(
        &r,
        Check::Origination,
        "uniq-orig x doesn't originate in resp",
    );
}

#[test]
fn non_orig_on_a_nonce_is_a_course_error() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "(non-orig (privk a)",
        "(non-orig na (privk a)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Course);
    assert!(in_skeleton(d, 2));
    assert!(
        d.message
            .contains("non-orig is for keys the adversary never learns"),
        "{d}"
    );
    assert_eq!(
        d.hint.as_deref(),
        Some("If na is a fresh value, it should be (uniq-orig na).")
    );
    assert!(
        check_model(&src, Profile::Cpsa).ok(),
        "CPSA accepts a non-orig nonce"
    );
}

#[test]
fn non_orig_on_a_name() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "(non-orig (privk a)",
        "(non-orig a (privk a)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(
        d.hint.as_deref(),
        Some("Names are public. Did you mean (non-orig (privk a))?")
    );
}

// ----------------------------------------------------------- origination

#[test]
fn uniq_orig_in_the_wrong_role() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole alice",
        "(uniq-orig na)",
        "(uniq-orig nb)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Origination);
    assert!(in_role(d, "alice"));
    assert_eq!(
        d.message,
        "uniq-orig nb doesn't originate in alice: it is first received, at event 4 (recv (enc (cat na nb) (pubk a)))"
    );
}

#[test]
fn non_orig_value_that_is_sent() {
    let src = mutate(
        &fixture("nssk.scm"),
        "(defrole serv",
        "(uniq-orig kab)",
        "(uniq-orig kab) (non-orig kab)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Origination);
    assert!(
        d.message.starts_with("non-orig kab is carried by event 2"),
        "{d}"
    );
}

#[test]
fn forwarded_field_hidden_in_a_hash_is_not_acquired() {
    let src = mutate(
        &fixture("woolam.scm"),
        "(defrole resp",
        "(recv x)",
        "(recv (hash x))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Origination);
    assert!(
        d.message.starts_with("mesg variable x is not acquired"),
        "{d}"
    );
}

#[test]
fn annotation_on_a_value_the_trace_never_uses_is_a_warning() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole server",
        "(vars (a b s name))",
        "(vars (a b s name) (n text))",
    );
    let src = mutate(
        &src,
        "(defrole server",
        "(privk s))))))",
        "(privk s))))\n    (uniq-orig n)))",
    );
    let r = course(&src);
    assert!(r.ok(), "{}", r.render(true));
    let w = r.warnings().next().expect("a warning");
    assert!(
        w.message
            .contains("has no effect: n does not occur in server's trace"),
        "{w}"
    );
}

#[test]
fn role_that_starts_by_echoing_its_input() {
    let src = mutate(&fixture("woolam.scm"), "(defrole resp", "(send nb)", "(send a)");
    let r = course(&src);
    let d = find(&r, Check::Origination, "which makes it a listener");
    assert!(in_role(d, "resp") && at_event(d, 2));
    // nb is no longer sent first, so it also stops originating.
    find(&r, Check::Origination, "uniq-orig nb doesn't originate");
}

// -------------------------------------------------------------- skeletons

#[test]
fn binding_to_a_variable_the_role_lacks() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "(nb nb))",
        "(n nb))",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Skeleton);
    assert!(in_skeleton(d, 2));
    assert_eq!(d.message, "role bob has no variable n");
    assert_eq!(d.hint.as_deref(), Some("Its variables are: a b na nb s."));
}

#[test]
fn binding_with_mismatched_sorts() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "(defstrandmax bob (a a)",
        "(defstrandmax bob (a na)",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Skeleton);
    assert_eq!(
        d.message,
        "(a na) binds bob's name variable a to na, which is a text value"
    );
    // Core: the binding, bob's declaration of a, the skeleton's declaration of na.
    assert_eq!(d.core.len(), 3, "{:#?}", d.core);
}

#[test]
fn mesg_role_variable_accepts_any_term() {
    // A mesg variable can be bound to a compound term.
    let src = mutate(
        &fixture("woolam.scm"),
        "(defstrandmax resp",
        "(x x)",
        "(x (enc nb (ltk a s)))",
    );
    let r = course(&src);
    assert!(r.ok(), "{}", r.render(true));
}

#[test]
fn strand_taller_than_its_role() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "(defstrandmax bob ",
        "(defstrand bob 6 ",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Skeleton);
    assert_eq!(
        d.message,
        "height 6 is longer than bob's trace, which has 5 events"
    );
    assert_eq!(
        d.core.len(),
        3,
        "height fact, trace length fact, range requirement: {:#?}",
        d.core
    );
}

#[test]
fn ordering_pair_with_nodes_out_of_range() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Combination: alice + bob\n",
        "(non-orig",
        "(precedes ((0 2) (1 7)) ((0 2) (3 0)))\n  (non-orig",
    );
    let r = course(&src);
    assert_eq!(r.errors().count(), 2, "{}", r.render(true));
    find(
        &r,
        Check::Skeleton,
        "node (1 7) is out of range: strand 1 has height 5, so its nodes are 0 to 4",
    );
    find(
        &r,
        Check::Skeleton,
        "node (3 0) refers to strand 3, but the skeleton has 2 strands",
    );
}

#[test]
fn strand_of_an_unknown_role() {
    let src = mutate(
        &fixture("nspk.scm"),
        ";; Point of view: bob",
        "defstrandmax bob",
        "defstrandmax bobb",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.message, "protocol nspk has no role bobb");
    assert_eq!(
        d.hint.as_deref(),
        Some("Its roles are: alice, bob, server.")
    );
}

// ------------------------------------------------------------ front end

#[test]
fn misspelled_operator() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defrole bob",
        "(pubk a)",
        "(pubkey a)",
    );
    let r = course(&src);
    let d = find(&r, Check::Syntax, "unknown operator pubkey");
    assert!(in_role(d, "bob"));
}

#[test]
fn unbalanced_parentheses() {
    let src = fixture("nspk.scm");
    let src = &src[..src.rfind(')').unwrap()];
    let r = course(src);
    assert_eq!(only_error(&r).check, Check::Syntax);
}

#[test]
fn unsupported_algebra_is_reported_once() {
    let src = mutate(
        &fixture("nspk.scm"),
        "(defprotocol nspk",
        "basic",
        "diffie-hellman",
    );
    let r = course(&src);
    let d = only_error(&r);
    assert_eq!(d.check, Check::Unsupported);
}
