//! The parser and normalizer on the SPORE files' real irregularities.

mod common;
use common::spore;
use spore_translator::parse_spec;
use spore_translator::spec::{show_msg, FixKind};

fn fixes(name: &str, kind: FixKind) -> Vec<String> {
    parse_spec(&spore(name)).unwrap().fixes.into_iter().filter(|f| f.kind == kind).map(|f| f.detail).collect()
}

#[test]
fn reads_title_sections_and_drops_the_footer() {
    let s = parse_spec(&spore("nspk")).unwrap();
    assert_eq!(s.title, "Needham-Schroeder Public Key");
    assert_eq!(s.steps.len(), 7);
    assert!(s.requirements.starts_with("Mutual authentication of A and B."));
    assert!(s.claimed_attacks.contains("Lowe 1995"));
    // Attack traces in the claimed-attacks section are not protocol steps.
    assert!(s.informal.is_empty());
    assert_eq!(s.decls.len(), 6);
}

#[test]
fn renumbers_double_dot_labels() {
    let s = parse_spec(&spore("wooLamPi3")).unwrap();
    assert_eq!(s.steps.iter().map(|x| x.label).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
    assert_eq!(s.steps[0].raw_label, "1..");
    assert_eq!(fixes("wooLamPi3", FixKind::Relabel).len(), 5);
}

#[test]
fn joins_indented_wrapped_lines() {
    let s = parse_spec(&spore("kerberos")).unwrap();
    assert_eq!(s.steps.len(), 6);
    assert_eq!(
        show_msg(&s.steps[1].msg),
        "U, {U, C, G, Kcg, T1start, T1expire}Kag, {G, Kcg, T1start, T1expire}Ku"
    );
    assert_eq!(fixes("kerberos", FixKind::JoinedLine).len(), 4);
}

#[test]
fn joins_wrapped_lines_that_start_at_the_margin() {
    // kaoChow3 breaks "{A, B, Ta,\nKab}Kbs" with no indentation.
    let s = parse_spec(&spore("kaoChow3")).unwrap();
    assert_eq!(show_msg(&s.steps[2].msg), "{A, B, Na, Kab, Kt}Kas, {Na, Kab}Kt, Nb, {A, B, Ta, Kab}Kbs");
}

#[test]
fn separates_terms_missing_a_comma() {
    assert_eq!(fixes("kslLowe", FixKind::InsertedComma), ["read \"Nb Kab\" as \"Nb, Kab\""]);
    let s = parse_spec(&spore("kslLowe")).unwrap();
    assert_eq!(show_msg(&s.steps[2].msg), "{A, Nb, Kab}Kbs, {Na, B, Kab}Kas");
}

#[test]
fn splits_a_function_glued_to_its_argument() {
    assert_eq!(
        fixes("andrew", FixKind::SplitApplication),
        ["read \"succNa\" as \"succ(Na)\"", "read \"succNb\" as \"succ(Nb)\""]
    );
}

#[test]
fn reads_aliases_computes_and_knows_lines() {
    let bull = parse_spec(&spore("bull")).unwrap();
    let xa = bull.aliases.iter().find(|a| a.name == "Xa").unwrap();
    assert_eq!(xa.owner.as_deref(), Some("A"));
    assert_eq!(xa.term.to_string(), "(h((A, B, Na), Kas), (A, B, Na))");
    // Message 4 spans four lines.
    assert_eq!(bull.steps[3].msg.len(), 16);

    let gong = parse_spec(&spore("gong")).unwrap();
    assert_eq!(gong.aliases.len(), 3);
    assert_eq!(show_msg(&gong.steps[2].msg[1..2]), "f1(Ns, Nb, A, Pb) xor K");

    let yahalom = parse_spec(&spore("yahalom")).unwrap();
    assert_eq!(yahalom.knows[0], ("A".to_string(), vec!["A".into(), "B".into(), "S".into(), "Kas".into()]));
}

#[test]
fn keeps_an_unreadable_line_for_the_model_instead_of_gluing_it_on() {
    let src = "// Toy\n A, B : principal\n Na : nonce\n 1. A -> B : {Na}PK(B)\n A checks that Na is fresh\n 2. B -> A : Na\n";
    let s = parse_spec(src).unwrap();
    assert_eq!(s.steps.len(), 2);
    assert_eq!(s.informal.len(), 1);
    assert_eq!(s.informal[0].text, "A checks that Na is fresh");
}

#[test]
fn every_corpus_file_parses() {
    for name in common::corpus() {
        let s = parse_spec(&spore(&name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!s.steps.is_empty(), "{name}");
        assert!(s.informal.is_empty(), "{name}: {:?}", s.informal);
    }
}
