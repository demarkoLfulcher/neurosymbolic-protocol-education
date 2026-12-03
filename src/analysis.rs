//! Reading the shapes: which security goals hold.
//!
//! Goals come from the specification, so a student's model can be judged on
//! the same goals as the reference:
//!
//! * **Authentication.** For each role R and each role R' that sends R an
//!   encrypted message: whenever R completes its run, some R' strand agrees
//!   with it on who the two of them are (R's and R''s own name variables,
//!   as far as R''s messages to R mention them: non-injective agreement on
//!   the participants), and every certificate key
//!   R accepted belongs to the principal R takes it for. CPSA's
//!   point-of-view shapes for R are all the essentially different ways R's
//!   run can complete, so the goal holds exactly when every shape satisfies
//!   this.
//! * **Secrecy.** For each freshly generated value: the leak-check skeleton
//!   has no shape, i.e. the adversary can never learn it.
//!
//! A run CPSA could not finish is inconclusive unless a shape it did find
//! already shows a violation.

use crate::runner::{Outcome, Run, Shape};
use crate::skeletons::SkelKind;
use crate::checker::model::{Protocol, Sort};
use serde::Serialize;
use crate::translator::project::var_name;
use crate::translator::spec::{Spec, Term};

/// What the study session knows about the protocol: CPSA roles, which SPORE
/// principal each one plays, and which message each event comes from.
#[derive(Clone, Debug)]
pub struct Context {
    pub name: String,
    pub spec: Spec,
    pub protocol: Protocol,
    pub roles: Vec<RoleInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RoleInfo {
    pub role: String,
    /// The SPORE principal, e.g. `C`.
    pub principal: String,
    /// The role's own name variable, e.g. `c`.
    pub me: String,
    /// SPORE message number of each trace event.
    pub steps: Vec<usize>,
    /// Certificate keys known only as some key: variable → owner variable.
    pub unbound_keys: Vec<(String, String)>,
}

impl Context {
    pub fn role(&self, name: &str) -> Option<&RoleInfo> {
        self.roles.iter().find(|r| r.role == name)
    }

    pub fn role_of_principal(&self, p: &str) -> Option<&RoleInfo> {
        self.roles.iter().find(|r| r.principal == p)
    }

    /// `N2` for `n2`: the SPORE identifier behind a CPSA variable.
    pub fn spore_name(&self, var: &str) -> String {
        let mut ids = Vec::new();
        for s in &self.spec.steps {
            for t in &s.msg {
                t.idents(&mut ids);
            }
        }
        ids.extend(self.spec.decls.iter().flat_map(|d| d.names.clone()));
        ids.into_iter().find(|i| var_name(i) == var).unwrap_or_else(|| var.to_string())
    }

    pub fn var_sort(&self, role: &str, var: &str) -> Option<Sort> {
        self.protocol.role(role)?.declared_sort(var)
    }
}

/// The opening every model prompt of a session shares, word for word, so
/// the model reads it once: the inference engine keeps the common prefix of
/// consecutive prompts in its KV cache.
pub fn shared_prompt(ctx: &Context) -> String {
    let mut p = format!(
        "You are helping a student learn cryptographic protocol analysis with the CPSA tool.\n\nProtocol: {}\n{}\n",
        ctx.spec.title,
        ctx.spec.listing()
    );
    if !ctx.spec.requirements.trim().is_empty() {
        p.push_str(&format!("Requirements (from SPORE):\n{}\n", ctx.spec.requirements.trim()));
    }
    if !ctx.spec.claimed_attacks.trim().is_empty() {
        p.push_str(&format!("Claimed attacks (from the literature):\n{}\n", ctx.spec.claimed_attacks.trim()));
    }
    p.push_str("\nTASK: ");
    p
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GoalKind {
    Authentication { pov: String, partner: String },
    Secrecy { role: String, value: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Holds,
    Fails,
    Inconclusive,
}

impl Verdict {
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Holds => "holds",
            Verdict::Fails => "fails",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Goal {
    pub id: String,
    pub kind: GoalKind,
    pub statement: String,
    pub verdict: Verdict,
    /// Facts read off the shapes, shown to the student with the verdict.
    pub evidence: Vec<String>,
    /// Index of the run that decides it.
    pub run: Option<usize>,
    /// Index (in that run) of the shape that shows a violation, or of the
    /// first shape.
    pub shape: Option<usize>,
}

/// Goals the specification calls for.
pub fn goals_for(ctx: &Context) -> Vec<GoalKind> {
    let mut out = Vec::new();
    for r in &ctx.roles {
        for s in &ctx.spec.steps {
            if s.to != r.principal || s.from == r.principal {
                continue;
            }
            let mut enc = false;
            for t in &s.msg {
                t.walk(&mut |x| enc |= matches!(x, Term::Enc(..)));
            }
            if let Some(partner) = ctx.role_of_principal(&s.from) {
                let g = GoalKind::Authentication { pov: r.role.clone(), partner: partner.role.clone() };
                if enc && !out.contains(&g) {
                    out.push(g);
                }
            }
        }
    }
    // Secrecy is a goal for fresh values the creator never sends in the
    // clear (a nonce sent in plaintext is a public challenge).
    for r in &ctx.protocol.roles {
        for a in &r.annotations {
            if a.kind == crate::checker::model::AnnKind::UniqOrig {
                if let crate::checker::model::Term::Var(v, _) = &a.term {
                    let in_clear = r.trace.iter().any(|e| e.dir == crate::checker::model::Dir::Send && sent_in_clear(&e.msg, v));
                    if !in_clear {
                        out.push(GoalKind::Secrecy { role: r.name.clone(), value: v.clone() });
                    }
                }
            }
        }
    }
    out
}

fn sent_in_clear(t: &crate::checker::model::Term, v: &str) -> bool {
    use crate::checker::model::Term as T;
    match t {
        T::Var(x, _) => x == v,
        T::Cat(xs, _) => xs.iter().any(|x| sent_in_clear(x, v)),
        _ => false,
    }
}

fn principal(ctx: &Context, role: &str) -> String {
    ctx.role(role).map(|r| r.principal.clone()).unwrap_or_else(|| role.to_string())
}

pub fn statement(ctx: &Context, g: &GoalKind) -> String {
    match g {
        GoalKind::Authentication { pov, partner } => {
            let (p, q) = (principal(ctx, pov), principal(ctx, partner));
            format!("Authentication of {q} to {p}: whenever {p} completes its run, {q} took part, agreeing on who both of them are")
        }
        GoalKind::Secrecy { role, value } => {
            format!("Secrecy of {}: the adversary never learns the {} that {} creates", ctx.spore_name(value), ctx.spore_name(value), principal(ctx, role))
        }
    }
}

/// Variables in the messages R receives from R' (by the SPORE message
/// numbers of R's events).
fn mentioned_by(ctx: &Context, pov: &str, partner: &str) -> Vec<String> {
    let (Some(info), Some(pinfo), Some(role)) = (ctx.role(pov), ctx.role(partner), ctx.protocol.role(pov)) else {
        return vec![];
    };
    let mut out = Vec::new();
    for (i, e) in role.trace.iter().enumerate() {
        let from_partner = info
            .steps
            .get(i)
            .and_then(|n| ctx.spec.steps.iter().find(|s| s.label == *n))
            .is_some_and(|s| s.from == pinfo.principal);
        if e.dir == crate::checker::model::Dir::Recv && from_partner {
            out.extend(e.msg.vars().into_iter().map(|(v, _)| v.to_string()));
        }
    }
    out
}

/// Why one shape violates authentication, or `None` if it does not.
fn authentication_problem(ctx: &Context, shape: &Shape, pov: &str, partner: &str) -> Option<Vec<String>> {
    let me = *shape.input_strands.first().unwrap_or(&0);
    let mine = &shape.strands.get(me)?.bindings;
    let (p, q) = (principal(ctx, pov), principal(ctx, partner));
    let mut problems = Vec::new();
    // Certificate keys bound to the wrong owner.
    if let Some(info) = ctx.role(pov) {
        for (k, owner) in &info.unbound_keys {
            if let (Some(img), Some(o)) = (mine.get(k), mine.get(owner)) {
                if *img != format!("(pubk {o})") {
                    problems.push(format!("{p}'s key {k}, which {p} takes to be {o}'s, is {img}"));
                }
            }
        }
    }
    let partners: Vec<&crate::runner::StrandView> = shape.strands.iter().filter(|s| s.role.as_deref() == Some(partner)).collect();
    if partners.is_empty() {
        problems.push(format!("there is no {partner} strand: {p} completes its run without {q} taking part"));
        return Some(problems);
    }
    let mut best: Option<Vec<String>> = None;
    for s in partners {
        // Agreement on the two principals' own names: who R thinks it talked
        // to, and who R' thinks it talked to. (They may disagree on, say,
        // which key server each used; that is not an authentication failure.)
        // Only identities the partner's messages to R mention can be agreed
        // on: a key server's certificate {KPb, B}KSs never names A.
        let mentioned = mentioned_by(ctx, pov, partner);
        let ids: Vec<String> = [pov, partner]
            .iter()
            .filter_map(|r| ctx.role(r).map(|i| i.me.clone()))
            .filter(|v| mentioned.contains(v))
            .collect();
        let mismatches: Vec<String> = mine
            .iter()
            .filter(|(v, _)| ids.contains(v) && ctx.var_sort(pov, v) == Some(Sort::Name) && ctx.var_sort(partner, v) == Some(Sort::Name))
            .filter_map(|(v, img)| {
                let theirs = s.bindings.get(v)?;
                (theirs != img).then(|| format!("{q}'s strand has {v} = {theirs} where {p}'s has {v} = {img}"))
            })
            .collect();
        if mismatches.is_empty() {
            return if problems.is_empty() { None } else { Some(problems) };
        }
        if best.as_ref().is_none_or(|b| mismatches.len() < b.len()) {
            best = Some(mismatches);
        }
    }
    problems.extend(best.unwrap_or_default());
    Some(problems)
}

/// Does this shape (from `pov`'s point of view) violate the goal?
pub fn shape_violates(ctx: &Context, shape: &Shape, goal: &GoalKind) -> bool {
    match goal {
        GoalKind::Authentication { pov, partner } => authentication_problem(ctx, shape, pov, partner).is_some(),
        GoalKind::Secrecy { .. } => false,
    }
}

/// Evaluates every goal against the runs.
pub fn evaluate(ctx: &Context, runs: &[Run]) -> Vec<Goal> {
    let mut out = Vec::new();
    for (n, g) in goals_for(ctx).into_iter().enumerate() {
        let id = format!("g{}", n + 1);
        let statement = statement(ctx, &g);
        let wanted = match &g {
            GoalKind::Authentication { pov, .. } => SkelKind::PointOfView { role: pov.clone() },
            GoalKind::Secrecy { role, value } => SkelKind::LeakCheck { role: role.clone(), value: value.clone() },
        };
        let Some((ri, run)) = runs.iter().enumerate().find(|(_, r)| r.skeleton.kind == wanted) else {
            out.push(Goal { id, kind: g, statement, verdict: Verdict::Inconclusive, evidence: vec!["no CPSA run".into()], run: None, shape: None });
            continue;
        };
        let finished = run.outcome == Outcome::Complete;
        let limit = match &run.outcome {
            Outcome::Aborted(r) | Outcome::Error(r) => format!("CPSA did not finish ({r})"),
            Outcome::Complete => String::new(),
        };
        let (verdict, evidence, shape) = match &g {
            GoalKind::Authentication { pov, partner } => {
                let bad: Vec<(usize, Vec<String>)> = run
                    .shapes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| authentication_problem(ctx, s, pov, partner).map(|p| (i, p)))
                    .collect();
                if let Some((i, why)) = bad.first() {
                    let label = run.shapes[*i].label.map(|l| format!(" (label {l})")).unwrap_or_default();
                    let mut ev = vec![format!("shape {}{label} of {} violates it", i + 1, run.skeleton.title)];
                    ev.extend(why.iter().cloned());
                    if bad.len() > 1 {
                        ev.push(format!("{} of {} shapes violate it", bad.len(), run.shapes.len()));
                    }
                    (Verdict::Fails, ev, Some(*i))
                } else if finished {
                    let ev = if run.shapes.is_empty() {
                        vec![format!("{} has no shape: the run cannot complete", run.skeleton.title)]
                    } else {
                        vec![format!("all {} shape(s) of {} contain a matching {} strand", run.shapes.len(), run.skeleton.title, partner)]
                    };
                    (Verdict::Holds, ev, (!run.shapes.is_empty()).then_some(0))
                } else {
                    (Verdict::Inconclusive, vec![limit.clone()], None)
                }
            }
            GoalKind::Secrecy { value, .. } => {
                if let Some(s) = run.shapes.first() {
                    let label = s.label.map(|l| format!(" (label {l})")).unwrap_or_default();
                    (Verdict::Fails, vec![format!("{} has a shape{label}: the listener hears {value}", run.skeleton.title)], Some(0))
                } else if finished {
                    (Verdict::Holds, vec![format!("{} has no shape: {value} cannot leak", run.skeleton.title)], None)
                } else {
                    (Verdict::Inconclusive, vec![limit.clone()], None)
                }
            }
        };
        out.push(Goal { id, kind: g, statement, verdict, evidence, run: Some(ri), shape });
    }
    out
}

/// Summary of the combination runs: can the roles run together?
pub fn combinations(runs: &[Run]) -> Vec<String> {
    runs.iter()
        .filter(|r| matches!(r.skeleton.kind, SkelKind::Combination { .. }))
        .map(|r| {
            let what = match (&r.outcome, r.shapes.len()) {
                (Outcome::Complete, 0) => "cannot complete together with shared values".to_string(),
                (Outcome::Complete, n) => format!("can complete together ({n} shape(s))"),
                (o, n) => format!("{n} shape(s) found before CPSA stopped ({o:?})"),
            };
            format!("{}: {what}", r.skeleton.title)
        })
        .collect()
}

/// Builds the context from a translation.
pub fn context(t: &crate::translator::Translation, protocol: Protocol) -> Context {
    let roles = t
        .report
        .roles
        .iter()
        .map(|r| RoleInfo {
            role: r.role.clone(),
            principal: r.principal.clone(),
            me: var_name(&r.principal),
            steps: r.steps.clone(),
            unbound_keys: r
                .unbound_keys
                .iter()
                .filter_map(|k| {
                    // "pk(S)" → owner S; "KPb" → owner from the type table.
                    let owner = k
                        .term
                        .split_once('(')
                        .map(|(_, rest)| rest.trim_end_matches(')').to_string())
                        .or_else(|| match t.report.types.kind(&k.term) {
                            Some(crate::translator::types::Kind::PublicKey { owner }) => Some(owner.clone()),
                            _ => None,
                        })?;
                    Some((k.var.clone(), var_name(&owner)))
                })
                .collect(),
        })
        .collect();
    Context { name: protocol.name.clone(), spec: t.spec.clone(), protocol, roles }
}
