//! The attack CPSA found, read off a shape, for the question generator.
//!
//! 1. **Trace.** Take the shape that shows the first failing authentication
//!    goal. Its regular nodes are events. Where a strand receives a message
//!    that no strand sent in exactly that form, the adversary built it: an
//!    adversary event is inserted before the receive. Events are numbered
//!    e1 … en in an order the shape allows.
//! 2. **Key step.** Among the adversary events, the one that reuses an
//!    honest principal's earlier message (one that precedes it in the shape)
//!    with the fewest names changed, or unchanged but delivered to someone
//!    else. For Lowe's attack on Needham–Schroeder this is the adversary
//!    re-encrypting A's message 3 for B; for SPLICE/AS it is the adversary
//!    changing S to S' in message 1.
//!
//! Everything here is read off CPSA's output; no language model is involved.

use crate::analysis::{Context, Goal, GoalKind, Verdict};
use crate::runner::{Run, Shape};
use cpsa_z3_checker::model::{AnnKind, Sort};
use serde::Serialize;
use spore_translator::project::var_name;
use std::collections::{BTreeMap, BTreeSet};

pub const ADVERSARY: &str = "adversary";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EvKind {
    Send,
    Recv,
    /// The adversary delivers a message it built.
    Adversary,
}

#[derive(Clone, Debug, Serialize)]
pub struct Ev {
    pub id: String,
    pub kind: EvKind,
    /// The term naming who acts: `c`, `s-0`, or `adversary`.
    pub actor: String,
    /// Who the message goes to (send, adversary) or, by the protocol, comes
    /// from (recv).
    pub peer: String,
    pub message: String,
    pub role: Option<String>,
    /// SPORE message number.
    pub step: Option<usize>,
}

/// The adversary step that matters: an honest message, reused.
#[derive(Clone, Debug, Serialize)]
pub struct KeyStep {
    /// The adversary event.
    pub event: String,
    /// The receive it feeds.
    pub receive: String,
    /// The honest send whose message it reuses.
    pub original: String,
    /// Atoms replaced, as (in the original, in the delivered message).
    pub changes: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Attack {
    pub goal: String,
    pub skeleton: String,
    /// 1-based, as in the summary.
    pub shape: usize,
    pub events: Vec<Ev>,
    /// Names whose private or long-term keys the shape does not assume secret.
    pub exposed: Vec<String>,
    /// Fresh (uniquely originating) values of the honest strands.
    pub fresh: Vec<String>,
    pub key: Option<KeyStep>,
}

impl Attack {
    pub fn event(&self, id: &str) -> Option<&Ev> {
        self.events.iter().find(|e| e.id == id)
    }
}

type Node = (usize, usize);

/// The attack on the first failing authentication goal, if any.
pub fn find(ctx: &Context, runs: &[Run], goals: &[Goal]) -> Option<Attack> {
    let goal = goals.iter().find(|g| {
        g.verdict == Verdict::Fails && matches!(g.kind, GoalKind::Authentication { .. }) && g.run.is_some() && g.shape.is_some()
    })?;
    let run = runs.get(goal.run?)?;
    let shape = run.shapes.get(goal.shape?)?;
    Some(build(ctx, run, shape, goal))
}

fn build(ctx: &Context, run: &Run, shape: &Shape, goal: &Goal) -> Attack {
    // Regular nodes.
    let mut info: BTreeMap<Node, Ev> = BTreeMap::new();
    let mut edges: BTreeSet<(Node, Node)> = BTreeSet::new();
    for (s, st) in shape.strands.iter().enumerate() {
        let Some(role) = &st.role else { continue };
        let ri = ctx.role(role);
        for (i, (dir, msg)) in st.trace.iter().enumerate() {
            let step = ri.and_then(|r| r.steps.get(i)).copied();
            let spec_step = step.and_then(|n| ctx.spec.steps.iter().find(|x| x.label == n));
            let me = ri.map(|r| r.me.clone()).unwrap_or_default();
            let actor = st.bindings.get(&me).cloned().unwrap_or(me);
            let peer_var = spec_step.map(|x| var_name(if dir == "send" { &x.to } else { &x.from })).unwrap_or_default();
            let peer = st.bindings.get(&peer_var).cloned().unwrap_or(peer_var);
            info.insert(
                (s, i),
                Ev {
                    id: String::new(),
                    kind: if dir == "send" { EvKind::Send } else { EvKind::Recv },
                    actor,
                    peer,
                    message: msg.clone(),
                    role: Some(role.clone()),
                    step,
                },
            );
            if i > 0 {
                edges.insert(((s, i - 1), (s, i)));
            }
        }
    }
    for (a, b) in &shape.precedes {
        let (a, b) = ((a.strand as usize, a.index as usize), (b.strand as usize, b.index as usize));
        if info.contains_key(&a) && info.contains_key(&b) {
            edges.insert((a, b));
        }
    }
    // Adversary events: a receive whose message no strand sent verbatim.
    // Adversary nodes use index usize::MAX - i so they sort just before
    // their receive on the same strand.
    let recvs: Vec<Node> = info.iter().filter(|(_, e)| e.kind == EvKind::Recv).map(|(n, _)| *n).collect();
    for r in recvs {
        let msg = info[&r].message.clone();
        let sources: Vec<Node> = edges.iter().filter(|(_, b)| *b == r).map(|(a, _)| *a).filter(|a| a.0 != r.0).collect();
        if sources.iter().any(|a| info[a].kind == EvKind::Send && info[a].message == msg) {
            continue;
        }
        let adv = (r.0, usize::MAX - r.1);
        let to = info[&r].actor.clone();
        info.insert(
            adv,
            Ev { id: String::new(), kind: EvKind::Adversary, actor: ADVERSARY.into(), peer: to, message: msg, role: None, step: info[&r].step },
        );
        for a in sources {
            edges.remove(&(a, r));
            edges.insert((a, adv));
        }
        edges.insert((adv, r));
    }
    // Topological order; ties follow the protocol's message order, then the
    // strand, with an adversary event just before the receive it feeds.
    let step_of = |n: &Node| info[n].step.unwrap_or(usize::MAX);
    let key = |n: &Node| {
        if n.1 > usize::MAX / 2 {
            (step_of(n), n.0, usize::MAX - n.1, 0)
        } else {
            (step_of(n), n.0, n.1, 1)
        }
    };
    let mut indeg: BTreeMap<Node, usize> = info.keys().map(|n| (*n, 0)).collect();
    for (_, b) in &edges {
        *indeg.get_mut(b).unwrap() += 1;
    }
    let mut ready: BTreeSet<((usize, usize, usize, usize), Node)> = indeg.iter().filter(|(_, d)| **d == 0).map(|(n, _)| (key(n), *n)).collect();
    let mut order: Vec<Node> = Vec::new();
    while let Some((_, n)) = ready.pop_first() {
        order.push(n);
        for (a, b) in &edges {
            if *a == n {
                let d = indeg.get_mut(b).unwrap();
                *d -= 1;
                if *d == 0 {
                    ready.insert((key(b), *b));
                }
            }
        }
    }
    let ids: BTreeMap<Node, String> = order.iter().enumerate().map(|(i, n)| (*n, format!("e{}", i + 1))).collect();
    let events: Vec<Ev> = order.iter().map(|n| Ev { id: ids[n].clone(), ..info[n].clone() }).collect();

    // Names in the shape, and which of them the adversary may act as.
    let mut names: Vec<String> = Vec::new();
    for e in &events {
        for x in [&e.actor, &e.peer] {
            if x != ADVERSARY && !x.is_empty() && !names.contains(x) {
                names.push(x.clone());
            }
        }
    }
    let mut fresh: Vec<String> = Vec::new();
    for st in &shape.strands {
        let Some(role) = &st.role else { continue };
        for (v, img) in &st.bindings {
            if ctx.var_sort(role, v) == Some(Sort::Name) && !img.starts_with('(') && !names.contains(img) {
                names.push(img.clone());
            }
        }
        if let Some(r) = ctx.protocol.role(role) {
            for a in r.annotations.iter().filter(|a| a.kind == AnnKind::UniqOrig) {
                if let Some(img) = st.bindings.get(&a.term.to_string()) {
                    if !fresh.contains(img) {
                        fresh.push(img.clone());
                    }
                }
            }
        }
    }
    let exposed: Vec<String> = names
        .iter()
        .filter(|n| !shape.non_orig.iter().any(|k| k == &format!("(privk {n})") || (k.starts_with("(ltk") && k.split_whitespace().any(|w| w.trim_end_matches(')') == n.as_str()))))
        .cloned()
        .collect();

    // Key step.
    let ids_rev: BTreeMap<&String, Node> = ids.iter().map(|(n, id)| (id, *n)).collect();
    let precedes = |a: Node, b: Node| -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![a];
        while let Some(x) = stack.pop() {
            for (p, q) in &edges {
                if *p == x && seen.insert(*q) {
                    if *q == b {
                        return true;
                    }
                    stack.push(*q);
                }
            }
        }
        false
    };
    let mut best: Option<(usize, usize, KeyStep)> = None;
    for (pos, a) in events.iter().enumerate().filter(|(_, e)| e.kind == EvKind::Adversary) {
        let receive = events.get(pos + 1).filter(|r| r.kind == EvKind::Recv).map(|r| r.id.clone()).unwrap_or_default();
        for h in events.iter().filter(|e| e.kind == EvKind::Send) {
            if !precedes(ids_rev[&h.id], ids_rev[&a.id]) {
                continue;
            }
            let Some((diffs, changes)) = substitution(&h.message, &a.message) else { continue };
            if diffs == 0 && h.peer == a.peer {
                continue;
            }
            if best.as_ref().is_none_or(|(d, p, _)| (diffs, pos) < (*d, *p)) {
                best = Some((diffs, pos, KeyStep { event: a.id.clone(), receive: receive.clone(), original: h.id.clone(), changes }));
            }
        }
    }

    Attack {
        goal: goal.id.clone(),
        skeleton: run.skeleton.title.clone(),
        shape: goal.shape.unwrap_or(0) + 1,
        events,
        exposed,
        fresh,
        key: best.map(|(_, _, k)| k),
    }
}

/// Splits a CPSA term into parentheses and atoms.
pub fn atoms(m: &str) -> Vec<String> {
    m.replace('(', " ( ").replace(')', " ) ").split_whitespace().map(String::from).collect()
}

/// If `new` is `old` with some atoms replaced, the number of replaced
/// positions and the distinct replacements.
fn substitution(old: &str, new: &str) -> Option<(usize, Vec<(String, String)>)> {
    let (a, b) = (atoms(old), atoms(new));
    if a.len() != b.len() {
        return None;
    }
    let mut diffs = 0;
    let mut changes: Vec<(String, String)> = Vec::new();
    for (x, y) in a.iter().zip(&b) {
        if x == y {
            continue;
        }
        if x == "(" || x == ")" || y == "(" || y == ")" || matches!(x.as_str(), "enc" | "cat" | "pubk" | "privk" | "ltk" | "hash") {
            return None;
        }
        diffs += 1;
        let c = (x.clone(), y.clone());
        if !changes.contains(&c) {
            changes.push(c);
        }
    }
    Some((diffs, changes))
}

pub fn describe(e: &Ev) -> String {
    let step = e.step.map(|s| format!(" message {s}")).unwrap_or_default();
    match e.kind {
        EvKind::Send => format!("{} sends{step} to {}: {}", e.actor, e.peer, e.message),
        EvKind::Recv => format!("{} receives{step}, apparently from {}: {}", e.actor, e.peer, e.message),
        EvKind::Adversary => format!("the adversary delivers{step} to {}: {}", e.peer, e.message),
    }
}
