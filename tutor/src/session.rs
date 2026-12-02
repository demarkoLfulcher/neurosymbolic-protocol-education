//! `explain` mode: the whole pipeline of the report's Figure 2.3, writing a
//! study folder.

use crate::analysis::{self, Context, Goal, Verdict};
use crate::attack::{self, Attack};
use crate::explain::{self, Paragraph};
use crate::model::Model;
use crate::questions::{self, FixTrial, Question};
use crate::runner::{self, Outcome, Run};
use crate::skeletons::{self, Skel, SkelKind};
use cpsa_z3_checker::{check_model, load, sexpr, Profile};
use serde::Serialize;
use spore_translator::{translate, Options, Oracle, Progress, Translation};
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
    pub translation: spore_translator::Report,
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

fn rel(base: &Path, p: &Path) -> String {
    p.strip_prefix(base).unwrap_or(p).display().to_string()
}

/// Parses the single `defprotocol` of a model.
pub fn protocol_of(model: &str) -> Result<cpsa_z3_checker::model::Protocol, String> {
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

pub fn explain_spec(src: &str, set: &Settings, model: &mut Model) -> Result<Session, String> {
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
    let z3 = check_model(&full, Profile::Course);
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
    let summary_path = set.out.join("summary.md");
    write(&summary_path, &summary_md(&ctx, &t, &skels, &runs, &goals, &explanation, &combinations, &set.out))?;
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
        &set.out.join("fixes"),
        set.time_limit,
        model,
        &mut |line| eprintln!("      fix trial: {line}"),
    );
    let questions_path = set.out.join("questions.md");
    write(&questions_path, &questions_md(&ctx, &goals, attack.as_ref(), &gen.questions, &gen.fix_trials))?;
    let reworded = gen.questions.iter().filter(|q| q.stem_by_model).count();
    stage(
        6,
        "questions",
        &format!(
            "done  {} ({} question(s), {}; {reworded} stem(s) reworded by the model)",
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
    write(&set.out.join("report.json"), &serde_json::to_string_pretty(&session).unwrap())?;
    Ok(session)
}

/// The one-paragraph headline printed at the end, as in the report's mock-up.
pub fn headline(s: &Session) -> String {
    match s.goals.iter().find(|g| g.verdict == Verdict::Fails) {
        Some(g) => {
            let run = g.run.map(|r| &s.runs[r]);
            let shapes = run.map(|r| r.shapes.len()).unwrap_or(0);
            format!(
                "{}: {shapes} shape(s). {} fails: {}.\nSee questions.md{}.",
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
        None => format!("Every goal holds or is inconclusive ({} goals). See summary.md and questions.md.", s.goals.len()),
    }
}

#[allow(clippy::too_many_arguments)]
fn summary_md(ctx: &Context, t: &Translation, skels: &[Skel], runs: &[Run], goals: &[Goal], expl: &[Paragraph], combos: &[String], out: &Path) -> String {
    let mut md = format!("# {}: study summary\n\n", ctx.spec.title);
    md.push_str("## The protocol\n\n```\n");
    md.push_str(&ctx.spec.listing());
    md.push_str("```\n\n");
    if !ctx.spec.requirements.trim().is_empty() {
        md.push_str(&format!("**Requirements (SPORE).** {}\n\n", ctx.spec.requirements.trim().replace('\n', " ")));
    }
    if !ctx.spec.claimed_attacks.trim().is_empty() {
        md.push_str(&format!("**Claimed attacks (literature).** {}\n\n", ctx.spec.claimed_attacks.trim().replace('\n', " ")));
    }
    md.push_str("## The CPSA model\n\n");
    md.push_str(&format!("The generated model, with its skeletons, is in `{}.scm`. ", ctx.name));
    if !t.report.warnings.is_empty() {
        md.push_str("Translation notes:\n\n");
        for w in &t.report.warnings {
            md.push_str(&format!("- {w}\n"));
        }
    }
    let notes: Vec<String> = t
        .report
        .roles
        .iter()
        .flat_map(|r| {
            r.unbound_keys
                .iter()
                .map(move |k| format!("- In role `{}`, `{}` stands for {} as {} receives it. The certificate does not name the key's owner, so the model lets CPSA decide whose key it is.", r.role, k.var, k.term, r.principal))
        })
        .collect();
    if !notes.is_empty() {
        md.push('\n');
        md.push_str(&notes.join("\n"));
        md.push('\n');
    }
    md.push_str("\n## What CPSA found\n\n| Goal | Statement | Verdict |\n|---|---|---|\n");
    for g in goals {
        md.push_str(&format!("| {} | {} | **{}** |\n", g.id, g.statement, g.verdict.word()));
    }
    md.push_str("\n## Explanation\n\n");
    for p in expl {
        let mark = if p.by_model { "" } else { " *(from the evidence; no model text passed the checks)*" };
        md.push_str(&format!("**[{}]** {}{mark}\n\n", p.goal, p.text));
    }
    md.push_str("## Evidence\n\n");
    for g in goals {
        md.push_str(&format!("- **{}**: {}\n", g.id, g.evidence.join("; ")));
    }
    if !combos.is_empty() {
        md.push_str("\n## Roles running together\n\n");
        for c in combos {
            md.push_str(&format!("- {c}\n"));
        }
    }
    md.push_str("\n## CPSA runs\n\n| # | Skeleton | Result | Shapes | Seconds | Output |\n|---|---|---|---|---|---|\n");
    for (i, r) in runs.iter().enumerate() {
        let result = match &r.outcome {
            Outcome::Complete => "complete".to_string(),
            Outcome::Aborted(why) => format!("stopped: {why}"),
            Outcome::Error(e) => format!("error: {e}"),
        };
        let svg = r.output.with_extension("xhtml");
        let diagram = if svg.is_file() { format!(", [diagram]({})", rel(out, &svg)) } else { String::new() };
        md.push_str(&format!(
            "| {} | {} | {result} | {} | {:.1} | [text]({}){diagram} |\n",
            i + 1,
            skels[i].title,
            r.shapes.len(),
            r.seconds,
            rel(out, &r.output)
        ));
    }
    md
}

fn questions_md(ctx: &Context, goals: &[Goal], attack: Option<&Attack>, qs: &[Question], trials: &[FixTrial]) -> String {
    let mut md = format!("# {}: questions\n\n", ctx.spec.title);
    md.push_str("## The protocol\n\n```\n");
    md.push_str(&ctx.spec.listing());
    md.push_str("```\n\n");
    if !ctx.spec.requirements.trim().is_empty() {
        md.push_str(&format!("**Requirements (SPORE).** {}\n\n", ctx.spec.requirements.trim().replace('\n', " ")));
    }
    match attack.and_then(|a| goals.iter().find(|g| g.id == a.goal).map(|g| (a, g))) {
        Some((a, g)) => {
            md.push_str(&format!(
                "## The attack CPSA found\n\nShape {} of *{}* shows that this goal fails: {}. These are the honest \
                 principals' events, in an order the shape allows. A receive that no listed send matches was delivered \
                 by the adversary.\n\n",
                a.shape, a.skeleton, g.statement
            ));
            for (i, l) in questions::attack_listing(a).iter().enumerate() {
                md.push_str(&format!("{}. {l}\n", i + 1));
            }
            md.push('\n');
        }
        None => md.push_str("## Attacks\n\nCPSA found no attack on the authentication goals; see `summary.md` for the verdicts.\n\n"),
    }
    md.push_str("## Questions\n\n");
    for (i, q) in qs.iter().enumerate() {
        md.push_str(&format!("**Q{} ({}).** {}\n\n", i + 1, q.kind, q.stem));
        for (j, o) in q.options.iter().enumerate() {
            md.push_str(&format!("{}. {o}\n", (b'A' + j as u8) as char));
        }
        if !q.options.is_empty() {
            md.push('\n');
        }
        md.push_str(&format!("<details><summary>Answer</summary>\n\n{}\n\n*Key from: {}.*\n\n</details>\n\n", q.answer.replace('\n', "  \n"), q.key_source));
    }
    if !trials.is_empty() {
        md.push_str("## Fix trials (CPSA re-runs)\n\n| Change | Goal after the change |\n|---|---|\n");
        for t in trials {
            md.push_str(&format!("| {} | {} |\n", t.description, t.verdict.map(|v| v.word()).unwrap_or("not checked")));
        }
    }
    if let Some(a) = attack {
        md.push_str("\n<details><summary>The attack with the adversary's steps</summary>\n\n");
        for e in &a.events {
            md.push_str(&format!("- `{}`: {}\n", e.id, attack::describe(e)));
        }
        md.push_str("\n</details>\n");
    }
    md
}
