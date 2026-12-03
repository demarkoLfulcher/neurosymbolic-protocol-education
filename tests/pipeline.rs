//! Tests of the pipeline, from a SPORE spec to the output files.
//!
//!     cargo test --no-default-features
//!
//! The end-to-end tests run CPSA 4 (`~/.cabal/bin/cpsa4`, else `cpsa4` on the
//! PATH) and are skipped when it is not installed. No test needs the model.

use cpsa_tutor::analysis::{self, Goal, GoalKind, Verdict};
use cpsa_tutor::attack::{self, EvKind};
use cpsa_tutor::checker::check_model;
use cpsa_tutor::model::Model;
use cpsa_tutor::questions;
use cpsa_tutor::runner::{self, find_cpsa, Outcome, Run};
use cpsa_tutor::session::{self, protocol_of, Session, Settings};
use cpsa_tutor::skeletons::{self, SkelKind};
use cpsa_tutor::translator::{translate, Options, Translation};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn spec(name: &str) -> String {
    std::fs::read_to_string(root().join(format!("data/spore/{name}.txt"))).unwrap()
}

fn translated(name: &str) -> Translation {
    translate(&spec(name), &Options { name: Some(name.into()), ..Options::default() }, None, &mut |_| {}).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cpsa-tutor-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

// ------------------------------------------------------------- translation

#[test]
fn every_spore_protocol_translates_and_passes_z3_with_its_skeletons() {
    let mut skeletons = 0;
    for e in std::fs::read_dir(root().join("data/spore")).unwrap() {
        let name = e.unwrap().path().file_stem().unwrap().to_string_lossy().to_string();
        let t = translated(&name);
        let p = protocol_of(&t.cpsa).unwrap();
        let sk = skeletons::generate(&p);
        let full = format!("{}\n{}", t.cpsa, sk.iter().map(|s| s.text.clone()).collect::<Vec<_>>().join("\n"));
        let r = check_model(&full);
        assert!(r.ok(), "{name}:\n{}", r.render(true));
        skeletons += sk.len();
    }
    assert!(skeletons > 300, "{skeletons} skeletons");
}

#[test]
fn the_rules_leave_kerberos_three_gaps_for_the_model() {
    let gaps: Vec<String> = translated("kerberos").report.gaps.iter().map(|g| g.gap.id.clone()).collect();
    assert_eq!(gaps, ["undeclared:T1", "undeclared:T2", "key:Ku"]);
}

#[test]
fn needham_schroeder_gets_the_report_s_nine_skeletons() {
    let sk = skeletons::generate(&protocol_of(&translated("nspk").cpsa).unwrap());
    let count = |f: fn(&SkelKind) -> bool| sk.iter().filter(|s| f(&s.kind)).count();
    assert_eq!(sk.len(), 9);
    assert_eq!(count(|k| matches!(k, SkelKind::PointOfView { .. })), 3);
    assert_eq!(count(|k| matches!(k, SkelKind::Combination { .. })), 4);
    assert_eq!(count(|k| matches!(k, SkelKind::LeakCheck { .. })), 2);
}

// ------------------------------------------------------------- Z3 checker

#[test]
fn z3_explains_a_name_used_as_a_key() {
    let model = "(defprotocol nspk basic
      (defrole bob
        (vars (a b s name) (na nb text))
        (trace
          (recv (enc (cat na a) (pubk b)))
          (send (cat b a))
          (recv (enc (cat (pubk a) a) (privk s)))
          (send (enc (cat na nb) a))
          (recv (enc nb (pubk b))))
        (uniq-orig nb)))";
    let r = check_model(model);
    let errors: Vec<_> = r.errors().collect();
    assert_eq!(errors.len(), 1, "{}", r.render(true));
    assert_eq!(errors[0].message, "(enc (cat na nb) a) uses the name a as a key");
    assert!(errors[0].hint.as_deref().unwrap_or("").starts_with("Did you mean (pubk a)?"));
    assert_eq!(errors[0].core.len(), 2, "a minimal core: the use and the declaration");
}

// ------------------------------------------------- attack trace and questions

/// SPLICE/AS, the client's point of view, from a saved CPSA output.
fn saved_splice_run() -> (analysis::Context, Vec<Run>, Vec<Goal>) {
    let t = translated("spliceas");
    let p = protocol_of(&t.cpsa).unwrap();
    let ctx = analysis::context(&t, p.clone());
    let sk = skeletons::generate(&p).into_iter().find(|s| s.name == "pov-c").unwrap();
    let output = std::fs::read_to_string(root().join("tests/fixtures/splice_pov_c_output.txt")).unwrap();
    let shapes = runner::parse_shapes(&output).unwrap();
    let runs = vec![Run { skeleton: sk, outcome: Outcome::Complete, shapes, seconds: 0.0, input: PathBuf::new(), output: PathBuf::new() }];
    let goals = analysis::evaluate(&ctx, &runs);
    (ctx, runs, goals)
}

#[test]
fn the_splice_attack_s_key_step_rewrites_message_1() {
    let (ctx, runs, goals) = saved_splice_run();
    let g1 = goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: "c".into(), partner: "as".into() }).unwrap();
    assert_eq!(g1.verdict, Verdict::Fails);
    assert!(g1.evidence.contains(&"C's key pk-s, which C takes to be s's, is (pubk s-0)".to_string()));
    let a = attack::find(&ctx, &runs, &goals).unwrap();
    let adv = a.events.iter().find(|e| e.kind == EvKind::Adversary).unwrap();
    assert_eq!((adv.id.as_str(), adv.message.as_str()), ("e2", "(cat c s-0 n1)"));
    let key = a.key.as_ref().unwrap();
    assert_eq!((key.event.as_str(), key.receive.as_str(), key.original.as_str()), ("e2", "e3", "e1"));
    assert_eq!(key.changes, [("s".to_string(), "s-0".to_string())]);
}

#[test]
fn the_step_question_is_keyed_by_the_shape() {
    let (ctx, runs, goals) = saved_splice_run();
    let a = attack::find(&ctx, &runs, &goals).unwrap();
    let q = questions::step_question(&a, goals.iter().find(|g| g.id == a.goal).unwrap()).unwrap();
    assert_eq!(q.stem, "In the attack, as accepts message 1 (cat c s-0 n1) as coming from c. Where did it come from?");
    assert_eq!(q.options[q.correct.unwrap()], "The adversary took c's message 1 to as, (cat c s n1), and changed s to s-0");
    assert_eq!(q.options.len(), 4, "{:#?}", q.options);
    // The question's listing of the attack leaves the adversary out.
    let listing = questions::attack_listing(&a);
    assert_eq!(listing[1], "as receives message 1, apparently from c: (cat c s-0 n1)");
    assert!(listing.iter().all(|l| !l.contains("adversary")));
}

#[test]
fn the_secrecy_question_follows_the_leak_checks() {
    let (ctx, _, _) = saved_splice_run();
    let goal = |value: &str, verdict| Goal {
        id: value.into(),
        kind: GoalKind::Secrecy { role: "c".into(), value: value.into() },
        statement: String::new(),
        verdict,
        evidence: vec![format!("leak check on {value}")],
        run: None,
        shape: None,
    };
    let one = questions::secrecy_question(&ctx, &[goal("n2", Verdict::Fails)]).unwrap();
    assert!(one.options[one.correct.unwrap()].starts_with("Yes"));
    let two = questions::secrecy_question(&ctx, &[goal("n1", Verdict::Holds), goal("n2", Verdict::Fails)]).unwrap();
    assert_eq!(two.options[two.correct.unwrap()], "Only N2");
    assert!(questions::secrecy_question(&ctx, &[goal("n2", Verdict::Inconclusive)]).is_none());
}

// ----------------------------------------------------- end to end, with CPSA

#[test]
fn the_local_cpsa_comes_first() {
    assert_eq!(find_cpsa(Some("/some/cpsa4")), Some(PathBuf::from("/some/cpsa4")));
    let cabal = PathBuf::from(std::env::var("HOME").unwrap()).join(".cabal/bin/cpsa4");
    if cabal.is_file() {
        assert_eq!(find_cpsa(None), Some(cabal));
    }
}

/// Runs the tool on a protocol, without the model; `None` without CPSA.
fn run_tool(name: &str) -> Option<(Session, PathBuf)> {
    let Some(cpsa) = find_cpsa(None) else {
        eprintln!("no CPSA 4 installed; skipping");
        return None;
    };
    let out = tmp(name);
    let set = Settings { out: out.clone(), cpsa, time_limit: 30, name: name.into() };
    Some((session::run(&spec(name), &set, &mut Model::none()).unwrap(), out))
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn needham_schroeder_end_to_end() {
    let Some((s, out)) = run_tool("nspk") else { return };
    // Lowe's attack: B's authentication of A fails, and Nb leaks.
    let g = s.goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: "bob".into(), partner: "alice".into() }).unwrap();
    assert_eq!(g.verdict, Verdict::Fails);
    let key = s.attack.as_ref().unwrap().key.as_ref().unwrap();
    assert_eq!(key.changes, [("b-0".to_string(), "b".to_string())]);

    // The model, the questions and the answers, as separate text files.
    assert!(read(out.join("nspk.scm")).starts_with(";; Needham-Schroeder"));
    let questions = read(out.join("questions.txt"));
    let answers = read(out.join("answers.txt"));
    assert!(out.join("summary.txt").is_file() && out.join("log.json").is_file());
    assert_eq!(s.questions.len(), 5);
    for i in 1..=5 {
        assert!(questions.contains(&format!("Q{i} (")) && answers.contains(&format!("Q{i} (")), "Q{i}");
    }
    assert!(!questions.contains("Answer:") && !questions.contains("Key from:"), "no answers in questions.txt");
    assert!(answers.contains(". Add B's name inside the encryption in message 6\n"), "Lowe's fix is the key:\n{answers}");
    assert!(answers.contains(". Only Nb\n"), "{answers}");
}

#[test]
fn splice_as_end_to_end() {
    let Some((s, out)) = run_tool("spliceas") else { return };
    assert!(s.runs.iter().all(|r| r.outcome == Outcome::Complete));
    assert!(s.goals.iter().all(|g| g.verdict == Verdict::Fails), "{:#?}", s.goals);
    // The BEST-fix key is Hwang and Chen's repair, and every distractor still fails.
    let fix = s.questions.iter().find(|q| q.kind == "best-fix").unwrap();
    assert_eq!(fix.options[fix.correct.unwrap()], "Add S's name inside the encryption in message 2");
    for (i, o) in fix.options.iter().enumerate().filter(|(i, _)| Some(*i) != fix.correct) {
        let t = s.fix_trials.iter().find(|t| t.description == *o).unwrap();
        assert_eq!(t.verdict, Some(Verdict::Fails), "option {i}: {o}");
    }
    assert!(read(out.join("answers.txt")).contains("and changed s to s-0\n"));
}
