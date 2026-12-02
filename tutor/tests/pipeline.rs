//! The tutor's symbolic pipeline. Tests marked "needs CPSA" run only when
//! `CPSA_BIN` points to a CPSA 4 executable:
//!
//!     CPSA_BIN=~/Projects/auto-cpsa/bin/cpsa4 cargo test --no-default-features

use cpsa_tutor::analysis::{self, Goal, GoalKind, Verdict};
use cpsa_tutor::check::check;
use cpsa_tutor::model::Model;
use cpsa_tutor::runner::{self, Outcome, Run};
use cpsa_tutor::attack::{self, EvKind};
use cpsa_tutor::questions;
use cpsa_tutor::session::{explain_spec, protocol_of, Settings};
use cpsa_tutor::skeletons::{self, SkelKind};
use cpsa_z3_checker::{check_model, Profile};
use spore_translator::{translate, Options, Translation};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn spec(name: &str) -> String {
    std::fs::read_to_string(root().join(format!("data/spore/{name}.txt"))).unwrap()
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
}

fn translated(name: &str) -> Translation {
    translate(&spec(name), &Options { name: Some(name.into()), ..Options::default() }, None, &mut |_| {}).unwrap()
}

fn cpsa() -> Option<PathBuf> {
    std::env::var("CPSA_BIN").ok().map(PathBuf::from)
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cpsa-tutor-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn skeleton_generator_matches_the_report() {
    // The mock-up in Figure 2.1: 9 skeletons for Needham-Schroeder.
    let p = protocol_of(&translated("nspk").cpsa).unwrap();
    let sk = skeletons::generate(&p);
    let count = |f: fn(&SkelKind) -> bool| sk.iter().filter(|s| f(&s.kind)).count();
    assert_eq!(sk.len(), 9);
    assert_eq!(count(|k| matches!(k, SkelKind::PointOfView { .. })), 3);
    assert_eq!(count(|k| matches!(k, SkelKind::Combination { .. })), 4);
    assert_eq!(count(|k| matches!(k, SkelKind::LeakCheck { .. })), 2);
    let bob = sk.iter().find(|s| s.name == "pov-bob").unwrap();
    assert!(bob.text.contains("(defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))"), "{}", bob.text);
    assert!(bob.text.contains("(non-orig (privk a) (privk b) (privk s))"), "{}", bob.text);
}

#[test]
fn every_generated_skeleton_passes_the_z3_checker() {
    let dir = root().join("data/spore");
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let t = translated(&name);
        let p = protocol_of(&t.cpsa).unwrap();
        let sk = skeletons::generate(&p);
        let full = format!("{}\n{}", t.cpsa, sk.iter().map(|s| s.text.clone()).collect::<Vec<_>>().join("\n"));
        let r = check_model(&full, Profile::Course);
        assert!(r.ok(), "{name}:\n{}", r.render(true));
        n += sk.len();
    }
    assert!(n > 300, "{n} skeletons");
}

/// The analysis and attack on a saved CPSA output (no CPSA needed).
fn saved_splice_run() -> (analysis::Context, Vec<Run>) {
    let t = translated("spliceas");
    let p = protocol_of(&t.cpsa).unwrap();
    let ctx = analysis::context(&t, p.clone());
    let sk = skeletons::generate(&p).into_iter().find(|s| s.name == "pov-c").unwrap();
    let shapes = runner::parse_shapes(&fixture("splice_pov_c_output.txt")).unwrap();
    let run = Run { skeleton: sk, outcome: Outcome::Complete, shapes, seconds: 0.0, input: PathBuf::new(), output: PathBuf::new() };
    (ctx, vec![run])
}

#[test]
fn the_client_view_of_splice_as_shows_the_key_substitution() {
    let (ctx, runs) = saved_splice_run();
    let goals = analysis::evaluate(&ctx, &runs);
    let g1 = goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: "c".into(), partner: "as".into() }).unwrap();
    assert_eq!(g1.verdict, Verdict::Fails);
    assert!(g1.evidence.contains(&"C's key pk-s, which C takes to be s's, is (pubk s-0)".to_string()), "{:#?}", g1.evidence);
    let g2 = goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: "c".into(), partner: "server".into() }).unwrap();
    assert!(g2.evidence.iter().any(|e| e.contains("there is no server strand")));
    // Secrecy has no run here, so it is inconclusive, not guessed.
    assert!(goals.iter().filter(|g| matches!(g.kind, GoalKind::Secrecy { .. })).all(|g| g.verdict == Verdict::Inconclusive));
}

#[test]
fn the_attack_has_the_adversary_rewrite_message_1() {
    let (ctx, runs) = saved_splice_run();
    let goals = analysis::evaluate(&ctx, &runs);
    let attack = attack::find(&ctx, &runs, &goals).unwrap();
    assert_eq!(attack.goal, "g1");
    let first_adv = attack.events.iter().find(|e| e.kind == EvKind::Adversary).unwrap();
    assert_eq!(first_adv.id, "e2");
    assert_eq!(first_adv.message, "(cat c s-0 n1)");
    assert_eq!(first_adv.peer, "as");
    assert!(attack.exposed.contains(&"s-0".to_string()), "{:?}", attack.exposed);
    // The key step: C's message 1 (e1) with s changed to s-0, received by AS at e3.
    let key = attack.key.as_ref().unwrap();
    assert_eq!((key.event.as_str(), key.receive.as_str(), key.original.as_str()), ("e2", "e3", "e1"));
    assert_eq!(key.changes, [("s".to_string(), "s-0".to_string())]);
}

#[test]
fn the_step_question_is_keyed_by_the_shape() {
    let (ctx, runs) = saved_splice_run();
    let goals = analysis::evaluate(&ctx, &runs);
    let attack = attack::find(&ctx, &runs, &goals).unwrap();
    let goal = goals.iter().find(|g| g.id == attack.goal).unwrap();
    let q = questions::step_question(&attack, goal).unwrap();
    assert_eq!(q.stem, "In the attack, as accepts message 1 (cat c s-0 n1) as coming from c. Where did it come from?");
    assert_eq!(q.options[q.correct.unwrap()], "The adversary took c's message 1 to as, (cat c s n1), and changed s to s-0");
    // Distractors: the honest reading, a replay of a different message, and
    // "from scratch" (false: n1 is C's fresh value).
    assert_eq!(q.options.len(), 4, "{:#?}", q.options);
    assert!(q.options.contains(&"c sent it to as as message 1, exactly as received".to_string()));
    assert!(q.options.iter().any(|o| o.starts_with("The adversary replayed ") && !o.contains("(cat c s-0 n1)")));
    assert!(q.options.contains(&"The adversary made it up from scratch, using only values it chose itself".to_string()));
    // The honest events shown with the questions leave the adversary out.
    let listing = questions::attack_listing(&attack);
    assert_eq!(listing[0], "c sends message 1 to as: (cat c s n1)");
    assert_eq!(listing[1], "as receives message 1, apparently from c: (cat c s-0 n1)");
    assert!(listing.iter().all(|l| !l.contains("adversary")));
}

#[test]
fn the_secrecy_question_follows_the_leak_checks() {
    let (ctx, _) = saved_splice_run();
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
    assert_eq!(two.options.len(), 4);
    assert!(questions::secrecy_question(&ctx, &[goal("n2", Verdict::Inconclusive)]).is_none());
}

#[test]
fn explain_mode_without_a_model_needs_cpsa() {
    let Some(cpsa) = cpsa() else { return eprintln!("CPSA_BIN not set; skipping") };
    let out = tmp("explain");
    let set = Settings { out: out.clone(), cpsa, time_limit: 30, name: "spliceas".into() };
    let s = explain_spec(&spec("spliceas"), &set, &mut Model::none()).unwrap();
    assert_eq!(s.runs.len(), 10);
    assert!(s.runs.iter().all(|r| r.outcome == Outcome::Complete));
    assert!(s.goals.iter().all(|g| g.verdict == Verdict::Fails), "{:#?}", s.goals);
    for f in ["spliceas.scm", "summary.md", "questions.md", "report.json"] {
        assert!(out.join(f).is_file(), "{f}");
    }
    assert!(!out.join("scenario.md").exists());
    // The BEST-fix key is the published repair (Hwang and Chen): name S in message 2.
    let fix = s.questions.iter().find(|q| q.kind == "best-fix").unwrap();
    assert_eq!(fix.options[fix.correct.unwrap()], "Add S's name inside the encryption in message 2");
    // Every distractor was re-run and still fails.
    for (i, o) in fix.options.iter().enumerate() {
        if Some(i) != fix.correct {
            let t = s.fix_trials.iter().find(|t| t.description == *o).unwrap();
            assert_eq!(t.verdict, Some(Verdict::Fails), "{o}");
        }
    }
    let step = s.questions.iter().find(|q| q.kind == "step").unwrap();
    assert!(step.options[step.correct.unwrap()].ends_with("and changed s to s-0"));
    // N2 leaks: the secrecy question's key is "yes".
    let secrecy = s.questions.iter().find(|q| q.kind == "secrecy").unwrap();
    assert!(secrecy.options[secrecy.correct.unwrap()].starts_with("Yes"));
}

#[test]
fn lowe_attack_and_fix_need_cpsa() {
    let Some(cpsa) = cpsa() else { return eprintln!("CPSA_BIN not set; skipping") };
    for (name, expect) in [("nspk", Verdict::Fails), ("nspkLowe", Verdict::Holds)] {
        let out = tmp(name);
        let set = Settings { out, cpsa: cpsa.clone(), time_limit: 30, name: name.into() };
        let s = explain_spec(&spec(name), &set, &mut Model::none()).unwrap();
        let g = s.goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: "bob".into(), partner: "alice".into() }).unwrap();
        assert_eq!(g.verdict, expect, "{name}: {:#?}", g.evidence);
    }
}

#[test]
fn check_mode_needs_cpsa() {
    let Some(cpsa) = cpsa() else { return eprintln!("CPSA_BIN not set; skipping") };
    let run = |file: &str| check(&fixture(file), &spec("spliceas"), "spliceas", &cpsa, &tmp(file), 30, &mut Model::none()).unwrap();

    let same = run("splice_reference_copy.scm");
    assert!(same.ok());

    let bad = run("splice_name_as_key.scm");
    assert_eq!(bad.z3_errors.len(), 1);
    assert!(bad.z3_errors[0].contains("(enc n2 s) uses the name s as a key"));

    // Writing (pubk s) for the certified key hides the attack on g1.
    let naive = run("splice_naive.scm");
    assert!(!naive.ok());
    let g1 = naive.comparisons.iter().find(|c| c.goal == "g1").unwrap();
    assert_eq!((g1.reference, g1.student), (Verdict::Fails, Verdict::Holds));
}


#[test]
fn a_key_server_is_not_required_to_know_who_asked_needs_cpsa() {
    let Some(cpsa) = cpsa() else { return eprintln!("CPSA_BIN not set; skipping") };
    let set = Settings { out: tmp("nspk-server"), cpsa, time_limit: 30, name: "nspk".into() };
    let s = explain_spec(&spec("nspk"), &set, &mut Model::none()).unwrap();
    let verdict = |pov: &str, partner: &str| {
        s.goals.iter().find(|g| g.kind == GoalKind::Authentication { pov: pov.into(), partner: partner.into() }).unwrap().verdict
    };
    // {KPb, B}KSs never names A, so S need not agree on who A is.
    assert_eq!(verdict("alice", "server"), Verdict::Holds);
    assert_eq!(verdict("bob", "server"), Verdict::Holds);
    // Lowe's attack: the adversary re-encrypts A's message 3 for B.
    assert_eq!(verdict("bob", "alice"), Verdict::Fails);
    let attack = s.attack.as_ref().unwrap();
    assert_eq!(attack.goal, s.goals.iter().find(|g| g.verdict == Verdict::Fails).unwrap().id);
    let key = attack.key.as_ref().unwrap();
    assert_eq!(attack.event(&key.original).unwrap().message, "(enc na a (pubk b-0))");
    assert_eq!(attack.event(&key.receive).unwrap().message, "(enc na a (pubk b))");
    assert_eq!(key.changes, [("b-0".to_string(), "b".to_string())]);
    // Nb leaks and Na does not.
    let secrecy = s.questions.iter().find(|q| q.kind == "secrecy").unwrap();
    assert_eq!(secrecy.options[secrecy.correct.unwrap()], "Only Nb");
}
