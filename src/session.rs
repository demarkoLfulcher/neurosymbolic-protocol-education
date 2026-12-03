//! The whole pipeline, from a SPORE spec to the output folder:
//!
//! | File | Contents |
//! |---|---|
//! | `<name>.scm` | the CPSA model, with its skeletons |
//! | `questions.txt` | the protocol, the attack CPSA found, and the questions (no answers) |
//! | `answers.txt` | the answer to each question, why, and where the key comes from |
//! | `summary.txt` | the goals, CPSA's verdicts, an explanation per goal, and the evidence |
//! | `cpsa/` | CPSA's input and output for each skeleton (and diagrams, if `cpsa4graph` is next to `cpsa4`); `cpsa/fixes/` for the BEST-fix re-runs |
//! | `log.json` | everything above as data, plus every language model call |

use crate::analysis::{self, Context, Goal, Verdict};
use crate::attack::{self, Attack};
use crate::explain::{self, Paragraph};
use crate::model::Model;
use crate::questions::{self, FixTrial, Question};
use crate::runner::{self, Outcome, Run};
use crate::skeletons::{self, Skel, SkelKind};
use crate::checker::{check_model, load, sexpr};
use serde::Serialize;
use crate::translator::{translate, Options, Oracle, Progress, Translation};
use std::path::{Path, PathBuf};

pub struct Settings {
    pub out: PathBuf,
    pub cpsa: PathBuf,
    pub time_limit: u64,
    pub name: String,
}

#[derive(Serialize)]
pub struct Session {
    pub protocol: String,
    pub title: String,
    pub skeletons: Vec<Skel>,
    pub runs: Vec<Run>,
    pub goals: Vec<Goal>,
    pub explanation: Vec<Paragraph>,
    pub combinations: Vec<String>,
    /// The attack CPSA found on the first failing authentication goal.
    pub attack: Option<Attack>,
    pub questions: Vec<Question>,
    pub fix_trials: Vec<FixTrial>,
    pub model: Option<String>,
    pub llm_calls: Vec<crate::model::Call>,
    pub translation: crate::translator::Report,
    #[serde(skip)]
    pub translated: Option<Translation>,
}

pub fn stage(n: usize, name: &str, status: &str) {
    let dots = ".".repeat(18usize.saturating_sub(name.len()));
    eprintln!("[{n}/6] {name} {dots} {status}");
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Wraps `text` to `width` columns, keeping its leading spaces; continuation
/// lines start with `indent`.
fn wrap(text: &str, width: usize, indent: &str) -> String {
    let lead = &text[..text.len() - text.trim_start().len()];
    let mut out = String::new();
    let mut line = lead.to_string();
    let mut fresh = true;
    for word in text.split_whitespace() {
        if !fresh && line.chars().count() + 1 + word.chars().count() > width {
            out.push_str(&line);
            out.push('\n');
            line = indent.to_string();
            fresh = true;
        }
        if !fresh {
            line.push(' ');
        }
        line.push_str(word);
        fresh = false;
    }
    out.push_str(&line);
    out
}

/// A heading underlined with `ch`.
fn heading(text: &str, ch: char) -> String {
    format!("{text}\n{}\n\n", ch.to_string().repeat(text.chars().count()))
}

/// The readable name of a question kind.
fn kind_name(kind: &str) -> &str {
    match kind {
        "step" => "attack step",
        "best-fix" => "BEST fix",
        k => k,
    }
}

fn rel(base: &Path, p: &Path) -> String {
    p.strip_prefix(base).unwrap_or(p).display().to_string()
}

/// Parses the single `defprotocol` of a model.
pub fn protocol_of(model: &str) -> Result<crate::checker::model::Protocol, String> {
    let forms = sexpr::parse(model).map_err(|e| e.to_string())?;
    let forms = load::expand_macros(forms).map_err(|d| d.message)?;
    let (m, _) = load::load(&forms);
    m.protocols.into_iter().next().ok_or_else(|| "no defprotocol in the model".to_string())
}

/// Runs every skeleton; returns the runs and the diagrams drawn.
pub fn run_all(cpsa: &Path, protocol_text: &str, skels: &[Skel], dir: &Path, time: u64) -> Vec<Run> {
    skels
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let run = runner::run_one(cpsa, protocol_text, s, dir, i, time);
            runner::draw(cpsa, &run);
            run
        })
        .collect()
}

pub fn run(src: &str, set: &Settings, model: &mut Model) -> Result<Session, String> {
    // [1/6] translate
    let opts = Options { name: Some(set.name.clone()), retries: 1, check: true };
    let mut gaps = 0;
    let t = {
        let oracle: Option<&mut dyn Oracle> = model.llm.as_mut().map(|l| l as &mut dyn Oracle);
        translate(src, &opts, oracle, &mut |p| {
            if let Progress::Answered { gap, answer, .. } = p {
                gaps += 1;
                eprintln!("      gap {gap}: {answer}");
            }
        })
        .map_err(|e| e.to_string())?
    };
    let protocol = protocol_of(&t.cpsa)?;
    let model_path = set.out.join(format!("{}.scm", set.name));
    stage(1, "translate", &format!("ok    {} ({} roles, {gaps} gap(s))", model_path.display(), protocol.roles.len()));
    for w in &t.report.warnings {
        eprintln!("      note: {w}");
    }

    // [2/6] skeletons
    let skels = skeletons::generate(&protocol);
    let count = |f: fn(&SkelKind) -> bool| skels.iter().filter(|s| f(&s.kind)).count();
    stage(
        2,
        "skeletons",
        &format!(
            "{:<5} {} points of view, {} combinations, {} leak checks",
            skels.len(),
            count(|k| matches!(k, SkelKind::PointOfView { .. })),
            count(|k| matches!(k, SkelKind::Combination { .. })),
            count(|k| matches!(k, SkelKind::LeakCheck { .. }))
        ),
    );
    let full = format!(
        "{}\n{}",
        t.cpsa,
        skels.iter().map(|s| s.text.clone()).collect::<Vec<_>>().join("\n")
    );
    write(&model_path, &full)?;

    // [3/6] Z3
    let z3 = check_model(&full);
    let status = if z3.ok() { "sat" } else { "unsat" };
    stage(3, "Z3 checks", &format!("{}/{} {status}", if z3.ok() { skels.len() } else { 0 }, skels.len()));
    if !z3.ok() {
        return Err(format!("the generated model does not pass the Z3 checker:\n{}", z3.render(false)));
    }

    // [4/6] CPSA
    let proto_text = runner::protocol_text(&t.cpsa)?;
    let cpsa_dir = set.out.join("cpsa");
    let runs = run_all(&set.cpsa, &proto_text, &skels, &cpsa_dir, set.time_limit);
    let shapes: usize = runs.iter().map(|r| r.shapes.len()).sum();
    let unfinished = runs.iter().filter(|r| r.outcome != Outcome::Complete).count();
    stage(4, "cpsa", &format!("done  {}/ ({} runs, {shapes} shapes, {unfinished} unfinished)", cpsa_dir.display(), runs.len()));

    // [5/6] explain
    let ctx: Context = analysis::context(&t, protocol);
    let goals = analysis::evaluate(&ctx, &runs);
    let explanation = explain::explain(&ctx, &goals, model);
    let combinations = analysis::combinations(&runs);
    let summary_path = set.out.join("summary.txt");
    write(&summary_path, &summary_txt(&ctx, &t, &skels, &runs, &goals, &explanation, &combinations, &set.out))?;
    stage(5, "explain", &format!("done  {}", summary_path.display()));

    // [6/6] questions
    let attack = attack::find(&ctx, &runs, &goals);
    let gen = questions::generate(
        &t,
        &ctx,
        &goals,
        &runs,
        attack.as_ref(),
        &set.cpsa,
        &cpsa_dir.join("fixes"),
        set.time_limit,
        model,
        &mut |line| eprintln!("      fix trial: {line}"),
    );
    let questions_path = set.out.join("questions.txt");
    write(&questions_path, &questions_txt(&ctx, &goals, attack.as_ref(), &gen.questions))?;
    write(&set.out.join("answers.txt"), &answers_txt(&ctx, attack.as_ref(), &gen.questions, &gen.fix_trials))?;
    let reworded = gen.questions.iter().filter(|q| q.stem_by_model).count();
    stage(
        6,
        "questions",
        &format!(
            "done  {} and answers.txt ({} question(s), {}; {reworded} stem(s) reworded by the model)",
            questions_path.display(),
            gen.questions.len(),
            if attack.is_some() { "from the spec and the attack" } else { "from the spec; no attack found" }
        ),
    );

    let session = Session {
        protocol: set.name.clone(),
        title: ctx.spec.title.clone(),
        skeletons: skels,
        runs,
        goals,
        explanation,
        combinations,
        attack,
        questions: gen.questions,
        fix_trials: gen.fix_trials,
        model: model.name(),
        llm_calls: model.calls.clone(),
        translation: t.report.clone(),
        translated: Some(t),
    };
    write(&set.out.join("log.json"), &serde_json::to_string_pretty(&session).unwrap())?;
    Ok(session)
}

/// The one-paragraph headline printed at the end, as in the report's mock-up.
pub fn headline(s: &Session) -> String {
    match s.goals.iter().find(|g| g.verdict == Verdict::Fails) {
        Some(g) => {
            let run = g.run.map(|r| &s.runs[r]);
            let shapes = run.map(|r| r.shapes.len()).unwrap_or(0);
            format!(
                "{}: {shapes} shape(s). {} fails: {}.\nSee questions.txt{}.",
                run.map(|r| r.skeleton.title.clone()).unwrap_or_default(),
                g.statement.split(':').next().unwrap_or(""),
                g.evidence.iter().skip(1).cloned().collect::<Vec<_>>().join("; "),
                match s.questions.len() {
                    0 => String::new(),
                    1 => ", Q1".into(),
                    n => format!(", Q1-Q{n}"),
                }
            )
        }
        None => format!("Every goal holds or is inconclusive ({} goals). See summary.txt and questions.txt.", s.goals.len()),
    }
}

#[allow(clippy::too_many_arguments)]
fn summary_txt(ctx: &Context, t: &Translation, skels: &[Skel], runs: &[Run], goals: &[Goal], expl: &[Paragraph], combos: &[String], out: &Path) -> String {
    let mut s = heading(&format!("{}: summary", ctx.spec.title), '=');
    s.push_str(&heading("The protocol", '-'));
    s.push_str(&ctx.spec.listing());
    s.push('\n');
    if !ctx.spec.requirements.trim().is_empty() {
        s.push_str(&wrap(&format!("Requirements (SPORE): {}", ctx.spec.requirements.trim()), 100, ""));
        s.push_str("\n\n");
    }
    if !ctx.spec.claimed_attacks.trim().is_empty() {
        s.push_str(&wrap(&format!("Claimed attacks (literature): {}", ctx.spec.claimed_attacks.trim()), 100, ""));
        s.push_str("\n\n");
    }
    s.push_str(&heading("The CPSA model", '-'));
    s.push_str(&format!("The generated model, with its skeletons, is in {}.scm.\n", ctx.name));
    for w in &t.report.warnings {
        s.push_str(&format!("  - {}\n", wrap(w, 96, "    ")));
    }
    for r in &t.report.roles {
        for k in &r.unbound_keys {
            let note = format!(
                "In role {}, {} stands for {} as {} receives it. The certificate does not name the key's owner, so \
                 the model lets CPSA decide whose key it is.",
                r.role, k.var, k.term, r.principal
            );
            s.push_str(&format!("  - {}\n", wrap(&note, 96, "    ")));
        }
    }
    s.push('\n');
    s.push_str(&heading("What CPSA found", '-'));
    for g in goals {
        s.push_str(&format!("  {:<4} {:<13} {}\n", g.id, g.verdict.word().to_uppercase(), g.statement));
    }
    s.push('\n');
    s.push_str(&heading("Explanation", '-'));
    for p in expl {
        let mark = if p.by_model { "" } else { " (Built from the evidence: no model text passed the checks.)" };
        s.push_str(&wrap(&format!("[{}] {}{mark}", p.goal, p.text), 100, "     "));
        s.push_str("\n\n");
    }
    s.push_str(&heading("Evidence", '-'));
    for g in goals {
        s.push_str(&wrap(&format!("  {}: {}", g.id, g.evidence.join("; ")), 100, "      "));
        s.push('\n');
    }
    if !combos.is_empty() {
        s.push('\n');
        s.push_str(&heading("Roles running together", '-'));
        for c in combos {
            s.push_str(&wrap(&format!("  - {c}"), 100, "    "));
            s.push('\n');
        }
    }
    s.push('\n');
    s.push_str(&heading("CPSA runs", '-'));
    for (i, r) in runs.iter().enumerate() {
        let result = match &r.outcome {
            Outcome::Complete => "complete".to_string(),
            Outcome::Aborted(why) => format!("stopped: {why}"),
            Outcome::Error(e) => format!("error: {e}"),
        };
        s.push_str(&format!(
            "  {:>2}. {:<40} {:<10} {:>2} shape(s) {:>6.1} s   {}\n",
            i + 1,
            skels[i].title,
            result,
            r.shapes.len(),
            r.seconds,
            rel(out, &r.output)
        ));
    }
    s
}

fn questions_txt(ctx: &Context, goals: &[Goal], attack: Option<&Attack>, qs: &[Question]) -> String {
    let mut s = heading(&format!("{}: questions", ctx.spec.title), '=');
    s.push_str("The answers are in answers.txt.\n\n");
    s.push_str(&heading("The protocol", '-'));
    s.push_str(&ctx.spec.listing());
    s.push('\n');
    if !ctx.spec.requirements.trim().is_empty() {
        s.push_str(&wrap(&format!("Requirements (SPORE): {}", ctx.spec.requirements.trim()), 100, ""));
        s.push_str("\n\n");
    }
    match attack.and_then(|a| goals.iter().find(|g| g.id == a.goal).map(|g| (a, g))) {
        Some((a, g)) => {
            s.push_str(&heading("The attack CPSA found", '-'));
            s.push_str(&wrap(
                &format!(
                    "Shape {} of \"{}\" shows that this goal fails: {}. These are the honest principals' events, in \
                     an order the shape allows. A receive that no listed send matches was delivered by the adversary.",
                    a.shape, a.skeleton, g.statement
                ),
                100,
                "",
            ));
            s.push_str("\n\n");
            for (i, l) in questions::attack_listing(a).iter().enumerate() {
                s.push_str(&format!("  {:>2}. {l}\n", i + 1));
            }
            s.push('\n');
        }
        None => {
            s.push_str(&heading("Attacks", '-'));
            s.push_str("CPSA found no attack on the authentication goals; summary.txt has the verdicts.\n\n");
        }
    }
    s.push_str(&heading("Questions", '-'));
    for (i, q) in qs.iter().enumerate() {
        s.push_str(&wrap(&format!("Q{} ({}). {}", i + 1, kind_name(&q.kind), q.stem), 100, "    "));
        s.push('\n');
        if q.options.is_empty() {
            s.push_str("    (Open question: write your answer.)\n");
        }
        for (j, o) in q.options.iter().enumerate() {
            s.push_str(&wrap(&format!("    {}. {o}", questions::letter(j)), 100, "       "));
            s.push('\n');
        }
        s.push('\n');
    }
    s
}

fn answers_txt(ctx: &Context, attack: Option<&Attack>, qs: &[Question], trials: &[FixTrial]) -> String {
    let mut s = heading(&format!("{}: answers", ctx.spec.title), '=');
    for (i, q) in qs.iter().enumerate() {
        s.push_str(&format!("Q{} ({})\n", i + 1, kind_name(&q.kind)));
        match q.correct.and_then(|c| q.options.get(c).map(|o| (c, o))) {
            Some((c, o)) => {
                s.push_str(&wrap(&format!("  Answer: {}. {o}", questions::letter(c)), 100, "             "));
                s.push('\n');
                s.push_str(&wrap(&format!("  Why: {}", q.answer), 100, "       "));
                s.push('\n');
            }
            None => {
                s.push_str("  Answer:\n");
                for line in q.answer.lines() {
                    s.push_str(&format!("    {line}\n"));
                }
            }
        }
        s.push_str(&wrap(&format!("  Key from: {}.", q.key_source), 100, "            "));
        s.push_str("\n\n");
    }
    if !trials.is_empty() {
        s.push_str(&heading("BEST-fix trials (CPSA re-runs)", '-'));
        for t in trials {
            s.push_str(&format!("  {:<60} {}\n", t.description, t.verdict.map(|v| v.word()).unwrap_or("not checked")));
        }
        s.push('\n');
    }
    if let Some(a) = attack {
        s.push_str(&heading("The attack, with the adversary's steps", '-'));
        for e in &a.events {
            s.push_str(&format!("  {:>3}: {}\n", e.id, attack::describe(e)));
        }
    }
    s
}
