//! Whole translations: the report's Listing 2, forwarded tickets, gap
//! handling, and every protocol of the corpus through the Z3 checker.

mod common;
use common::*;
use spore_translator::types::Source;
use spore_translator::{translate, Oracle, Scripted};

#[test]
fn nspk_matches_listing_2_of_the_report() {
    let t = translate_rules_only(&spore("nspk"), "nspk");
    assert_eq!(
        role_block(&t.cpsa, "alice"),
        [
            "(defrole alice",
            "(vars (a b s name) (na nb text))",
            "(trace",
            "(send (cat a b))",
            "(recv (enc (cat (pubk b) b) (privk s)))",
            "(send (enc (cat na a) (pubk b)))",
            "(recv (enc (cat na nb) (pubk a)))",
            "(send (enc nb (pubk b))))",
            "(uniq-orig na))",
        ]
    );
    assert_eq!(
        role_block(&t.cpsa, "bob"),
        [
            "(defrole bob",
            "(vars (a b s name) (na nb text))",
            "(trace",
            "(recv (enc (cat na a) (pubk b)))",
            "(send (cat b a))",
            "(recv (enc (cat (pubk a) a) (privk s)))",
            "(send (enc (cat na nb) (pubk a)))",
            "(recv (enc nb (pubk b))))",
            "(uniq-orig nb)))",
        ]
    );
    // The key server answers A and then B; one exchange is the role.
    assert_eq!(
        role_block(&t.cpsa, "server"),
        [
            "(defrole server",
            "(vars (a b s name))",
            "(trace",
            "(recv (cat a b))",
            "(send (enc (cat (pubk b) b) (privk s)))))",
        ]
    );
    assert!(t.report.z3.unwrap().errors.is_empty());
}

#[test]
fn lowe_fix_adds_bobs_name_to_message_6() {
    let t = translate_rules_only(&spore("nspkLowe"), "nspkLowe");
    assert!(role_block(&t.cpsa, "bob").contains(&"(send (enc (cat na nb b) (pubk a)))".to_string()));
}

#[test]
fn a_ticket_the_initiator_cannot_read_becomes_a_mesg_variable() {
    let t = translate_rules_only(&spore("nssk"), "nssk");
    let alice = role_block(&t.cpsa, "alice");
    assert!(alice.contains(&";; x1 = {Kab, A}Kbs (A cannot read it)".to_string()), "{alice:#?}");
    assert!(alice.contains(&"(recv (enc (cat na b kab x1) (ltk a s)))".to_string()), "{alice:#?}");
    assert!(alice.contains(&"(send x1)".to_string()));
    assert!(alice.contains(&"(send (enc (cat nb \"1\") kab)))".to_string()), "dec(Nb) is (cat nb \"1\"): {alice:#?}");
    // The server creates the session key, so it gets uniq-orig.
    assert!(role_block(&t.cpsa, "server").last().unwrap().contains("(uniq-orig kab)"));
}

#[test]
fn woo_lam_pi3_relays_an_opaque_field() {
    let t = translate_rules_only(&spore("wooLamPi3"), "wooLamPi3");
    let bob = role_block(&t.cpsa, "bob");
    assert!(bob.contains(&"(vars (a b s name) (nb text) (x1 mesg))".to_string()), "{bob:#?}");
    assert!(bob.contains(&"(send (enc (cat a x1) (ltk b s)))".to_string()));
}

#[test]
fn wep_uses_the_xor_macro_and_the_answered_types() {
    let (t, asked) = translate_gold("wep");
    assert_eq!(asked.len(), 4);
    assert!(t.cpsa.contains("(defmacro (xor a b)\n  (cat (enc a b) (enc b a)))"));
    let alice = role_block(&t.cpsa, "alice");
    assert!(alice.contains(&"(vars (a b name) (v text) (m data))".to_string()), "{alice:#?}");
    assert!(alice.contains(&"(send (cat v (xor (cat m (hash m)) (hash (cat v (ltk a b)))))))".to_string()), "{alice:#?}");
    // The answers are recorded in the header and the report.
    assert!(t.cpsa.contains(";; undeclared:M: data [scripted]"));
    assert!(t.report.gaps.iter().all(|g| g.answer.source == Source::Llm));
}

#[test]
fn an_answer_outside_the_options_is_retried_then_defaulted() {
    let mut oracle = Scripted::default();
    oracle.answers.insert("undeclared:Ta".into(), "a banana".into());
    let t = translate(&spore("kaoChow3"), &opts("kaoChow3"), Some(&mut oracle as &mut dyn Oracle), &mut |_| {}).unwrap();
    let r = &t.report.gaps[0];
    assert_eq!(r.attempts.len(), 2, "asked again once");
    assert!(r.attempts[0].rejected_because.as_deref().unwrap().contains("is not one of"));
    assert!(r.attempts[1].prompt.contains("A previous answer was rejected"));
    assert_eq!(r.answer.source, Source::Default);
    assert_eq!(r.answer.text, "nonce");
}

#[test]
fn an_informal_line_is_rewritten_and_parsed_like_any_other() {
    let src = "// Toy\n A, B : principal\n Na : nonce\n Kab : key\n h : nonce -> nonce\n \
               A derives the check value X as h(Na)\n 1. A -> B : {Na}Kab\n 2. B -> A : X\n";
    let mut oracle = Scripted::default();
    oracle.answers.insert("informal:6".into(), "alias X = h(Na)".into());
    let t = translate(src, &opts("toy"), Some(&mut oracle as &mut dyn Oracle), &mut |_| {}).unwrap();
    assert!(role_block(&t.cpsa, "bob").contains(&"(send (hash na)))))".to_string()), "{}", t.cpsa);
    // X was defined by the rewritten line, so it was never asked about.
    assert_eq!(t.report.gaps.len(), 1);

    // An answer that uses an identifier the protocol doesn't have is rejected.
    let mut bad = Scripted::default();
    bad.answers.insert("informal:6".into(), "alias X = h(Nz)".into());
    let t = translate(src, &opts("toy"), Some(&mut bad as &mut dyn Oracle), &mut |_| {}).unwrap();
    assert!(t.report.gaps[0].attempts[0].rejected_because.as_deref().unwrap().contains("Nz is not declared"));
}

#[test]
fn every_protocol_translates_to_a_model_the_z3_checker_accepts() {
    for name in corpus() {
        let (t, _) = translate_gold(&name);
        let z3 = t.report.z3.as_ref().unwrap();
        assert!(z3.errors.is_empty(), "{name}:\n{}\n{:#?}", t.cpsa, z3.errors);
        assert_eq!(z3.status, "sat", "{name}");
        // The model was only asked about the reference gaps.
        assert_eq!(t.report.gaps.len(), gold(&name).len(), "{name}");
    }
}

#[test]
fn without_a_model_the_defaults_still_give_well_formed_models() {
    for name in corpus() {
        let t = translate_rules_only(&spore(&name), &name);
        assert!(t.report.z3.unwrap().errors.is_empty(), "{name}");
    }
}

#[test]
fn a_long_term_key_answer_is_accepted_in_either_order() {
    let mut oracle = Scripted::default();
    for (k, v) in gold("sk3") {
        oracle.answers.insert(k, v);
    }
    oracle.answers.insert("key:Ka".into(), "(ltk a s)".into());
    let t = translate(&spore("sk3"), &opts("sk3"), Some(&mut oracle as &mut dyn Oracle), &mut |_| {}).unwrap();
    let ka = t.report.gaps.iter().find(|g| g.gap.id == "key:Ka").unwrap();
    assert_eq!(ka.attempts.len(), 1);
    assert_eq!(ka.answer.text, "(ltk s a)");
}

#[test]
fn a_certificate_that_does_not_name_the_owner_gives_only_some_key() {
    // SPLICE/AS message 2 is {AS, C, N1, pk(S)}sk(AS): S is not named, so C
    // cannot tell pk(S) from another key (the public-key substitution attack).
    let t = translate_rules_only(&spore("spliceas"), "spliceas");
    let c = role_block(&t.cpsa, "c");
    assert!(c.contains(&"(vars (c s as name) (n1 t l n2 text) (pk-s akey))".to_string()), "{c:#?}");
    assert!(c.contains(&"(send (cat c s (enc (cat c t l (enc n2 pk-s)) (privk c))))".to_string()), "{c:#?}");
    // The Hwang-Chen fix names S in message 2, so the key is bound to S again.
    let fixed = translate_rules_only(&spore("spliceas2"), "spliceas2");
    assert!(!role_block(&fixed.cpsa, "c").iter().any(|l| l.contains("akey")));
}
