//! The question generator (report §2.4.8, Table 2.4). Questions are about
//! the protocol specification and the attacks CPSA found. The language model
//! may reword the stems; the options and answer keys never come from it:
//!
//! | Question     | Answer key from |
//! |--------------|-----------------|
//! | Attack step  | the attack's shape: the receive with no matching send, and the honest message the adversary reused |
//! | Requirement  | the goal the attack violates (or, with no attack, a goal CPSA shows holding) |
//! | BEST fix     | CPSA reruns: each option is a modified protocol; the key's rerun has no violating shape and every distractor's still has one |
//! | Secrecy      | the leak-check runs: which values the listener can hear |
//! | Definition   | the CPSA model: the send and receive events of one message |

use crate::analysis::{self, Context, Goal, GoalKind, Verdict};
use crate::attack::{atoms, Attack, EvKind};
use crate::model::{extract_json, Model};
use crate::runner;
use crate::skeletons::{self, SkelKind};
use crate::checker::{load, sexpr};
use serde::Serialize;
use crate::translator::spec::Term;
use crate::translator::{translate_spec, Options, Oracle, Scripted, Translation};
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct Question {
    pub kind: String,
    pub stem: String,
    pub stem_by_model: bool,
    /// Empty for open questions.
    pub options: Vec<String>,
    /// Index of the correct option, for multiple choice.
    pub correct: Option<usize>,
    /// The worked answer.
    pub answer: String,
    /// Where the key comes from.
    pub key_source: String,
    /// Text a reworded stem must keep (a message, a message line).
    #[serde(skip)]
    pub keep: Vec<String>,
}

/// A candidate fix: add a principal's name inside an encryption.
#[derive(Clone, Debug, Serialize)]
pub struct FixTrial {
    pub description: String,
    pub step: usize,
    pub name: String,
    pub verdict: Option<Verdict>,
    pub evidence: Vec<String>,
}

/// Deterministic shuffle so the key is not always first.
fn place(correct: String, distractors: Vec<String>, seed: usize) -> (Vec<String>, usize) {
    let mut opts = distractors;
    let at = seed % (opts.len() + 1);
    opts.insert(at, correct);
    (opts, at)
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// The letter of option `i`: A, B, C, ...
pub fn letter(i: usize) -> char {
    (b'A' + i as u8) as char
}

fn step_word(s: Option<usize>) -> String {
    s.map(|s| format!("message {s}")).unwrap_or_else(|| "a message".into())
}

/// "b-0 to b" (`by` false) or "b-0 replaced by b" (`by` true).
fn changes_text(changes: &[(String, String)], by: bool) -> String {
    let parts: Vec<String> = changes.iter().map(|(a, b)| if by { format!("{a} replaced by {b}") } else { format!("{a} to {b}") }).collect();
    match parts.len() {
        0 => String::new(),
        1 => parts[0].clone(),
        n => format!("{} and {}", parts[..n - 1].join(", "), parts[n - 1]),
    }
}

/// Attack step: where did the message that breaks the goal come from? The
/// key is the adversary step read off the shape; each distractor is false
/// by the shape: the claimed sender never sent it, a replayed message
/// differs from it, and it carries a fresh value of an honest principal.
pub fn step_question(attack: &Attack, goal: &Goal) -> Option<Question> {
    let key = attack.key.as_ref()?;
    let adv = attack.event(&key.event)?;
    let recv = attack.event(&key.receive)?;
    let orig = attack.event(&key.original)?;
    let how = if key.changes.is_empty() {
        format!("and delivered it unchanged to {}", recv.actor)
    } else {
        format!("and changed {}", changes_text(&key.changes, false))
    };
    let correct = format!("The adversary took {}'s {} to {}, {}, {how}", orig.actor, step_word(orig.step), orig.peer, orig.message);
    let mut distractors = vec![format!("{} sent it to {} as {}, exactly as received", recv.peer, recv.actor, step_word(recv.step))];
    // A replay of another honest message: false, since that message differs.
    let other = attack
        .events
        .iter()
        .filter(|e| e.kind == EvKind::Send && e.id != orig.id && e.message != recv.message)
        .min_by_key(|e| (e.step != recv.step, e.step.unwrap_or(0).abs_diff(recv.step.unwrap_or(0))));
    if let Some(o) = other {
        distractors.push(format!("The adversary replayed {}'s {}, {}, unchanged", o.actor, step_word(o.step), o.message));
    }
    // Made up from scratch: false when it carries an honest fresh value.
    let words = atoms(&recv.message);
    if attack.fresh.iter().any(|v| words.contains(v)) {
        distractors.push("The adversary made it up from scratch, using only values it chose itself".into());
    }
    let (options, at) = place(correct, distractors, attack.events.len());
    let readable: Vec<&String> = attack
        .exposed
        .iter()
        .filter(|n| orig.message.contains(&format!("(pubk {n})")) || (orig.message.contains("(ltk") && atoms(&orig.message).contains(n)))
        .collect();
    let open = match readable.first() {
        Some(n) if !key.changes.is_empty() => format!(
            " The adversary can open it because the shape does not assume {n}'s key secret: {n} may be the adversary itself."
        ),
        _ => String::new(),
    };
    let fresh_note = match attack.fresh.iter().find(|v| words.contains(v)) {
        Some(v) => format!(" It carries {v}, a fresh value of an honest principal, so it was not made up from scratch."),
        None => String::new(),
    };
    Some(Question {
        kind: "step".into(),
        stem: format!(
            "In the attack, {} accepts {} {} as coming from {}. Where did it come from?",
            recv.actor,
            step_word(recv.step),
            recv.message,
            recv.peer
        ),
        stem_by_model: false,
        answer: format!(
            "No strand sends {} in that form, so the adversary delivered it ({}). It is {}'s {} ({}), {}, with {}.{open}{fresh_note} \
             This is how the adversary breaks the goal: {}.",
            recv.message,
            adv.id,
            orig.actor,
            step_word(orig.step),
            orig.id,
            orig.message,
            if key.changes.is_empty() { format!("its recipient changed from {} to {}", orig.peer, recv.actor) } else { changes_text(&key.changes, true) },
            goal.statement
        ),
        options,
        correct: Some(at),
        key_source: format!(
            "shape {} of {}: the receive at {} has no matching send, and its message is {}'s with {}",
            attack.shape,
            attack.skeleton,
            recv.id,
            orig.id,
            if key.changes.is_empty() { "a new recipient".into() } else { changes_text(&key.changes, true) }
        ),
        keep: vec![recv.message.clone()],
    })
}

/// Requirement, with an attack: which goal does it violate? Distractors are
/// goals the attack does not violate: other points of view, or the same
/// point of view where the shape satisfies them.
fn violated_question(ctx: &Context, goals: &[Goal], goal: &Goal, shape: Option<&runner::Shape>) -> Question {
    let pov_of = |g: &Goal| match &g.kind {
        GoalKind::Authentication { pov, .. } => Some(pov.clone()),
        GoalKind::Secrecy { .. } => None,
    };
    let distractors: Vec<String> = goals
        .iter()
        .filter(|g| g.id != goal.id)
        .filter(|g| match (pov_of(g), pov_of(goal), shape) {
            (Some(a), Some(b), Some(s)) if a == b => !analysis::shape_violates(ctx, s, &g.kind),
            (Some(_), _, _) => true,
            (None, _, _) => g.verdict == Verdict::Holds,
        })
        .take(3)
        .map(|g| g.statement.clone())
        .collect();
    let (options, at) = place(goal.statement.clone(), distractors, goals.len() + 1);
    Question {
        kind: "requirement".into(),
        stem: "Which requirement does the attack violate, and from whose point of view?".into(),
        stem_by_model: false,
        answer: format!("{}.", capitalize(&goal.evidence.join("; "))),
        options,
        correct: Some(at),
        key_source: format!("goal {} of the point-of-view analysis", goal.id),
        keep: vec![],
    }
}

/// Requirement, without an attack: which goal does CPSA show holding?
/// Distractors are goals that fail; without any, there is no question.
fn holding_question(goals: &[Goal]) -> Option<Question> {
    let goal = goals
        .iter()
        .find(|g| g.verdict == Verdict::Holds && matches!(g.kind, GoalKind::Authentication { .. }))
        .or_else(|| goals.iter().find(|g| g.verdict == Verdict::Holds))?;
    let distractors: Vec<String> = goals.iter().filter(|g| g.verdict == Verdict::Fails).take(3).map(|g| g.statement.clone()).collect();
    if distractors.is_empty() {
        return None;
    }
    let (options, at) = place(goal.statement.clone(), distractors, goals.len() + 1);
    Some(Question {
        kind: "requirement".into(),
        stem: "Which of these requirements does CPSA show the protocol meets?".into(),
        stem_by_model: false,
        answer: format!("{}. Each other option fails.", capitalize(&goal.evidence.join("; "))),
        options,
        correct: Some(at),
        key_source: format!("goal {} of the point-of-view analysis", goal.id),
        keep: vec![],
    })
}

/// Secrecy: which of the protocol's secret values can the adversary learn?
/// The options are sets of values; the key is the set whose leak checks
/// found a shape.
pub fn secrecy_question(ctx: &Context, goals: &[Goal]) -> Option<Question> {
    let decided: Vec<(&Goal, String)> = goals
        .iter()
        .filter(|g| g.verdict != Verdict::Inconclusive)
        .filter_map(|g| match &g.kind {
            GoalKind::Secrecy { value, .. } => Some((g, ctx.spore_name(value))),
            _ => None,
        })
        .take(3)
        .collect();
    if decided.is_empty() {
        return None;
    }
    let names: Vec<String> = decided.iter().map(|(_, n)| n.clone()).collect();
    let leaks: Vec<bool> = decided.iter().map(|(g, _)| g.verdict == Verdict::Fails).collect();
    let evidence: Vec<String> = decided.iter().map(|(g, n)| format!("{n}: {}", g.evidence.join("; "))).collect();
    let all_values = names.join(", ");
    if names.len() == 1 {
        let n = &names[0];
        let yes = format!("Yes: an adversary listening on the network can learn {n}");
        let no = format!("No: {n} stays secret");
        let (options, at) = if leaks[0] { (vec![yes, no], 0) } else { (vec![yes, no], 1) };
        return Some(Question {
            kind: "secrecy".into(),
            stem: format!("Can the adversary learn {n}?"),
            stem_by_model: false,
            answer: format!("{}.", evidence.join("; ")),
            options,
            correct: Some(at),
            key_source: "the leak-check runs of CPSA".into(),
            keep: vec![],
        });
    }
    let text = |set: &[bool]| -> String {
        let chosen: Vec<&String> = names.iter().zip(set).filter(|(_, b)| **b).map(|(n, _)| n).collect();
        match chosen.len() {
            0 => "None of them".into(),
            n if n == names.len() => format!("All of them: {}", chosen.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")),
            1 => format!("Only {}", chosen[0]),
            _ => format!("Only {}", chosen.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" and ")),
        }
    };
    let correct = text(&leaks);
    let mut candidates: Vec<Vec<bool>> = (0..names.len()).map(|i| (0..names.len()).map(|j| i == j).collect()).collect();
    candidates.push(vec![false; names.len()]);
    candidates.push(vec![true; names.len()]);
    let mut distractors: Vec<String> = Vec::new();
    for c in candidates {
        let t = text(&c);
        if t != correct && !distractors.contains(&t) {
            distractors.push(t);
        }
    }
    distractors.truncate(3);
    let (options, at) = place(correct, distractors, names.len() + leaks.iter().filter(|b| **b).count());
    Some(Question {
        kind: "secrecy".into(),
        stem: format!("Which of these values can the adversary learn: {all_values}?"),
        stem_by_model: false,
        answer: format!("{}.", evidence.join("; ")),
        options,
        correct: Some(at),
        key_source: "the leak-check runs of CPSA, one per value".into(),
        keep: vec![],
    })
}

/// Adds `name` inside the first encryption of message `step`.
fn with_name(spec: &crate::translator::spec::Spec, step: usize, name: &str) -> Option<crate::translator::spec::Spec> {
    let mut spec = spec.clone();
    let s = spec.steps.iter_mut().find(|s| s.label == step)?;
    fn add(t: &mut Term, name: &str) -> bool {
        match t {
            Term::Enc(xs, _) => {
                if xs.iter().any(|x| *x == Term::Id(name.into())) {
                    return false;
                }
                xs.push(Term::Id(name.into()));
                true
            }
            Term::Tuple(xs) => xs.iter_mut().any(|x| add(x, name)),
            _ => false,
        }
    }
    s.msg.iter_mut().any(|t| add(t, name)).then_some(spec)
}

/// Re-runs the goal's point of view on a modified protocol.
fn try_fix(base: &Translation, ctx: &Context, goal: &Goal, spec: crate::translator::spec::Spec, cpsa: &Path, dir: &Path, time: u64) -> (Option<Verdict>, Vec<String>) {
    let GoalKind::Authentication { pov, .. } = &goal.kind else { return (None, vec![]) };
    let mut oracle = Scripted::default();
    for g in &base.report.gaps {
        oracle.answers.insert(g.gap.id.clone(), g.answer.text.clone());
    }
    let opts = Options { name: Some(ctx.name.clone()), retries: 0, check: true };
    let t = translate_spec(spec, &opts, Some(&mut oracle as &mut dyn Oracle), &mut |_| {});
    if t.report.z3.as_ref().is_some_and(|z| !z.errors.is_empty()) {
        return (None, vec!["the modified model does not pass the Z3 checker".into()]);
    }
    let Ok(forms) = sexpr::parse(&t.cpsa) else { return (None, vec![]) };
    let Ok(forms) = load::expand_macros(forms) else { return (None, vec![]) };
    let (model, _) = load::load(&forms);
    let Some(protocol) = model.protocols.first().cloned() else { return (None, vec![]) };
    let new_ctx = analysis::context(&t, protocol.clone());
    let skels = skeletons::generate(&protocol);
    let Some(sk) = skels.iter().find(|s| s.kind == SkelKind::PointOfView { role: pov.clone() }) else { return (None, vec![]) };
    let proto_text = runner::protocol_text(&t.cpsa).unwrap_or_default();
    let run = runner::run_one(cpsa, &proto_text, sk, dir, 0, time);
    let goals = analysis::evaluate(&new_ctx, std::slice::from_ref(&run));
    match goals.into_iter().find(|g| g.kind == goal.kind) {
        Some(g) => (Some(g.verdict), g.evidence),
        None => (None, vec![]),
    }
}

/// BEST fix: candidates add a principal's name inside an encrypted message;
/// CPSA decides which ones repair the violated goal.
fn fix_question(base: &Translation, ctx: &Context, goal: &Goal, cpsa: &Path, dir: &Path, time: u64, log: &mut dyn FnMut(&str)) -> (Option<Question>, Vec<FixTrial>) {
    if goal.verdict != Verdict::Fails || !matches!(goal.kind, GoalKind::Authentication { .. }) {
        return (None, vec![]);
    }
    let principals = ctx.spec.participants();
    let mut trials = Vec::new();
    for s in &ctx.spec.steps {
        for p in &principals {
            if trials.len() >= 12 {
                break;
            }
            let Some(spec) = with_name(&ctx.spec, s.label, p) else { continue };
            let n = trials.len() + 1;
            let (verdict, evidence) = try_fix(base, ctx, goal, spec, cpsa, &dir.join(format!("{n:02}-msg{}-{p}", s.label)), time);
            let description = format!("Add {p}'s name inside the encryption in message {}", s.label);
            log(&format!("{description}: {}", verdict.map(|v| v.word()).unwrap_or("not checked")));
            trials.push(FixTrial { description, step: s.label, name: p.clone(), verdict, evidence });
        }
    }
    let fixes: Vec<&FixTrial> = trials.iter().filter(|t| t.verdict == Some(Verdict::Holds)).collect();
    let still: Vec<&FixTrial> = trials.iter().filter(|t| t.verdict == Some(Verdict::Fails)).collect();
    let (Some(key), false) = (fixes.first(), still.is_empty()) else { return (None, trials) };
    let distractors: Vec<String> = still.iter().take(3).map(|t| t.description.clone()).collect();
    let (options, at) = place(key.description.clone(), distractors, trials.len());
    let q = Question {
        kind: "best-fix".into(),
        stem: format!("Which change would BEST ensure: {}?", goal.statement),
        stem_by_model: false,
        answer: format!(
            "CPSA re-run on the modified protocol: {}. Each other option was also re-run and still has a \
             violating shape.",
            key.evidence.join("; ")
        ),
        options,
        correct: Some(at),
        key_source: format!("{} CPSA re-runs of the {} point of view, one per option", trials.len(), match &goal.kind {
            GoalKind::Authentication { pov, .. } => pov.as_str(),
            _ => "",
        }),
        keep: vec![],
    };
    (Some(q), trials)
}

/// Definition: write the events for one message in both roles. The message
/// is the one the attack's key step targets, else the first encrypted one.
fn definition_question(ctx: &Context, attack: Option<&Attack>) -> Option<Question> {
    let step = attack
        .and_then(|a| a.key.as_ref().and_then(|k| a.event(&k.receive)))
        .and_then(|e| e.step)
        .or_else(|| ctx.spec.steps.iter().find(|s| s.msg.iter().any(|t| matches!(t, Term::Enc(..)))).map(|s| s.label))
        .unwrap_or(1);
    let s = ctx.spec.steps.iter().find(|s| s.label == step)?;
    let event = |principal: &str, dir: crate::checker::model::Dir| -> Option<(String, String)> {
        let info = ctx.role_of_principal(principal)?;
        let role = ctx.protocol.role(&info.role)?;
        let i = info.steps.iter().position(|n| *n == step)?;
        let e = role.trace.get(i)?;
        (e.dir == dir).then(|| (info.role.clone(), e.to_string()))
    };
    let (sr, send) = event(&s.from, crate::checker::model::Dir::Send)?;
    let (rr, recv) = event(&s.to, crate::checker::model::Dir::Recv)?;
    let line = format!("{} -> {} : {}", s.from, s.to, crate::translator::spec::show_msg(&s.msg));
    Some(Question {
        kind: "definition".into(),
        stem: format!("Message {step} is {line}. Write the matching events in both roles."),
        stem_by_model: false,
        options: vec![],
        correct: None,
        answer: format!("In role {sr}: {send}\nIn role {rr}: {recv}"),
        key_source: "the generated CPSA model".into(),
        keep: vec![line],
    })
}

/// The honest principals' events of the attack, as the questions show them.
pub fn attack_listing(attack: &Attack) -> Vec<String> {
    attack
        .events
        .iter()
        .filter(|e| e.kind != EvKind::Adversary)
        .map(|e| {
            let step = e.step.map(|s| format!("message {s}")).unwrap_or_default();
            match e.kind {
                EvKind::Send => format!("{} sends {step} to {}: {}", e.actor, e.peer, e.message),
                _ => format!("{} receives {step}, apparently from {}: {}", e.actor, e.peer, e.message),
            }
        })
        .collect()
}

/// Asks the model to reword the stems; keeps a stem only if it is a single
/// question that keeps the stem's notation and does not give the answer away.
fn reword(ctx: &Context, goals: &[Goal], attack: Option<&Attack>, questions: &mut [Question], model: &mut Model) {
    if questions.is_empty() {
        return;
    }
    let found = match attack.and_then(|a| goals.iter().find(|g| g.id == a.goal).map(|g| (a, g))) {
        Some((a, g)) => format!(
            "CPSA found an attack: {} fails. The honest principals' events, in order:\n{}\n",
            g.statement,
            attack_listing(a).iter().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n")
        ),
        None => "CPSA found no attack on the authentication goals.\n".into(),
    };
    let mut asks = String::new();
    for q in questions.iter() {
        let opts = if q.options.is_empty() { String::new() } else { format!(" (options: {})", q.options.join(" | ")) };
        asks.push_str(&format!("  \"{}\": {}{}\n", q.kind, q.stem, opts));
    }
    let prompt = format!(
        "{}Edit multiple-choice questions in the style of a security certification exam about this protocol.\n\n\
         {found}\nBelow are question stems. Do NOT answer them. Rewrite each stem so it reads naturally, keeping its \
         meaning, the principals' names, and any message in parentheses exactly as written. Do not add options and do \
         not hint at which option is right. Each rewritten stem is one or two sentences and ends with a question mark \
         (the definition stem keeps its message line and may end with a period).\n\n{asks}\nFor example, the stem \
         \"Which message lets the attacker in?\" could become \"During this exchange, which message lets the attacker \
         slip in?\"\n\nOutput only JSON mapping each key above to its rewritten stem, for example {{\"step\": \"Which ...?\"}}.\n",
        crate::analysis::shared_prompt(ctx),
    );
    let Some((call, text)) = model.ask("question stems", &prompt, 350, 0) else { return };
    let Some(v) = extract_json(&text) else {
        model.judge(call, vec!["no JSON object".into()]);
        return;
    };
    let mut problems = Vec::new();
    for q in questions.iter_mut() {
        let Some(stem) = v.get(&q.kind).and_then(|s| s.as_str()) else {
            problems.push(format!("{}: missing", q.kind));
            continue;
        };
        let words = stem.split_whitespace().count();
        let gives_away = q.correct.and_then(|i| q.options.get(i)).is_some_and(|o| {
            let o = o.to_lowercase();
            o.len() > 12 && stem.to_lowercase().contains(o[o.find(':').map(|i| i + 1).unwrap_or(0)..].trim())
        });
        let ends = stem.trim_end().ends_with('?') || (q.kind == "definition" && stem.trim_end().ends_with('.'));
        let keeps = q.keep.iter().all(|k| stem.contains(k.as_str()));
        if !(6..=70).contains(&words) || !ends || gives_away || !keeps {
            problems.push(format!("{}: rejected stem", q.kind));
            continue;
        }
        q.stem = stem.trim().to_string();
        q.stem_by_model = true;
    }
    model.judge(call, problems);
}

pub struct Generated {
    pub questions: Vec<Question>,
    pub fix_trials: Vec<FixTrial>,
}

#[allow(clippy::too_many_arguments)]
pub fn generate(
    base: &Translation,
    ctx: &Context,
    goals: &[Goal],
    runs: &[runner::Run],
    attack: Option<&Attack>,
    cpsa: &Path,
    dir: &Path,
    time: u64,
    model: &mut Model,
    log: &mut dyn FnMut(&str),
) -> Generated {
    let mut qs = Vec::new();
    let mut trials = Vec::new();
    match attack.and_then(|a| goals.iter().find(|g| g.id == a.goal).map(|g| (a, g))) {
        Some((attack, goal)) => {
            if let Some(q) = step_question(attack, goal) {
                qs.push(q);
            }
            let shape = goal.run.zip(goal.shape).and_then(|(r, i)| runs.get(r)?.shapes.get(i));
            qs.push(violated_question(ctx, goals, goal, shape));
            let (q, t) = fix_question(base, ctx, goal, cpsa, dir, time, log);
            trials = t;
            if let Some(q) = q {
                qs.push(q);
            }
        }
        None => {
            if let Some(q) = holding_question(goals) {
                qs.push(q);
            }
        }
    }
    if let Some(q) = secrecy_question(ctx, goals) {
        qs.push(q);
    }
    if let Some(q) = definition_question(ctx, attack) {
        qs.push(q);
    }
    reword(ctx, goals, attack, &mut qs, model);
    Generated { questions: qs, fix_trials: trials }
}
