//! The type rules (report, Table 2.2) and the gaps they leave.

mod common;
use common::{corpus, gold, spore};
use spore_translator::parse_spec;
use spore_translator::types::{classify, GapKind, Kind, Source};

fn kinds(name: &str) -> spore_translator::types::TypeTable {
    classify(&parse_spec(&spore(name)).unwrap(), &Default::default()).0
}

#[test]
fn key_pairs_get_their_owner_from_the_name() {
    let t = kinds("nspk");
    assert_eq!(t.kind("KPb"), Some(&Kind::PublicKey { owner: "B".into() }));
    assert_eq!(t.kind("KSs"), Some(&Kind::PrivateKey { owner: "S".into() }));
}

#[test]
fn keys_named_after_two_principals_are_long_term() {
    let t = kinds("nssk");
    assert_eq!(t.kind("Kas"), Some(&Kind::LongTermKey { a: "A".into(), b: "S".into() }));
    assert_eq!(t.kind("Kab"), Some(&Kind::SessionKey), "Kab is sent inside message 2");
    assert_eq!(t.kind("dec"), Some(&Kind::Successor));
    assert_eq!(t.kind("Na"), Some(&Kind::Nonce));
    // KSL's ticket key Kbb is B's own long-term key.
    assert_eq!(kinds("ksl").kind("Kbb"), Some(&Kind::LongTermKey { a: "B".into(), b: "B".into() }));
}

#[test]
fn usage_rules_cover_undeclared_principals_and_keys() {
    let wmf = kinds("wideMouthedFrog");
    assert_eq!(wmf.kind("B"), Some(&Kind::Principal));
    assert_eq!(wmf.entries["B"].source, Source::Rule("sender or receiver of a message".into()));
    // Kt is never declared, but it is a key and is sent in message 2.
    assert_eq!(kinds("kaoChow2").kind("Kt"), Some(&Kind::SessionKey));
    // inc is undeclared, but its name says what it is.
    assert_eq!(kinds("spliceas").kind("inc"), Some(&Kind::Successor));
}

#[test]
fn function_types_map_to_cpsa_operators() {
    let x509 = kinds("ccittx509_1c");
    assert_eq!(x509.kind("h"), Some(&Kind::Hash), "declared (one-way)");
    assert_eq!(x509.kind("PK"), Some(&Kind::PublicKeyFn));
    assert_eq!(x509.kind("Ta"), Some(&Kind::Timestamp));
    assert_eq!(x509.kind("Ya"), Some(&Kind::Data));
    assert_eq!(kinds("wooLamPif").kind("shared"), Some(&Kind::SharedKeyFn));
    assert_eq!(kinds("sk3").kind("0"), Some(&Kind::Constant));
}

#[test]
fn the_rules_leave_exactly_the_reference_gaps() {
    let mut total = 0;
    for name in corpus() {
        let (_, gaps) = classify(&parse_spec(&spore(&name)).unwrap(), &Default::default());
        let ids: Vec<String> = gaps.iter().map(|g| g.id.clone()).collect();
        let expected: Vec<String> = gold(&name).into_keys().collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(sorted, expected, "{name}");
        total += ids.len();
    }
    assert_eq!(total, 12);
}

#[test]
fn key_owner_options_start_with_the_pair_that_uses_the_key() {
    let (_, gaps) = classify(&parse_spec(&spore("sk3")).unwrap(), &Default::default());
    let kac = gaps.iter().find(|g| g.id == "key:Kac").unwrap();
    assert_eq!(kac.kind, GapKind::KeyOwner);
    assert_eq!(kac.options[0].label, "(ltk ca a)");
    assert_eq!(kac.options.last().unwrap().label, "session");
}

#[test]
fn options_are_limited_by_symbolic_constraints() {
    // Gong's functions take four arguments: only hash fits, so no gap.
    let gong = kinds("gong");
    assert_eq!(gong.kind("f1"), Some(&Kind::Hash));
    assert!(matches!(&gong.entries["f1"].source, Source::Rule(r) if r.contains("4 argument")));

    // WEP's C takes one argument (hash or successor); RC4 two (hash or xor).
    let (_, wep) = classify(&parse_spec(&spore("wep")).unwrap(), &Default::default());
    let labels = |id: &str| -> Vec<String> {
        wep.iter().find(|g| g.id == id).unwrap().options.iter().map(|c| c.label.clone()).collect()
    };
    assert_eq!(labels("function:C"), ["hash", "successor"]);
    assert_eq!(labels("function:RC4"), ["hash", "xor"]);
    // M is never used as a key, so "key" is not offered.
    assert!(!labels("undeclared:M").contains(&"key".to_string()));

    // S encrypts under SK3's Ka first, so every candidate pair includes S.
    let (_, sk3) = classify(&parse_spec(&spore("sk3")).unwrap(), &Default::default());
    let ka = sk3.iter().find(|g| g.id == "key:Ka").unwrap();
    assert!(ka.question.contains("S encrypts with it first"));
    for c in &ka.options {
        assert!(c.label == "session" || c.label.split_whitespace().any(|w| w.trim_matches(')') == "s"), "{}", c.label);
    }
}
