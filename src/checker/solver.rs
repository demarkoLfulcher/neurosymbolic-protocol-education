//! The Z3 back end for model checks.
//!
//! Encoding: CPSA sorts become a Z3 enumeration sort. Every variable `v` of
//! every scope (role or skeleton) gets a constant `sort(v)` of that sort and a
//! Boolean `declared(v)`; heights and strand counts are integers. Each
//! constraint `c` gets a fresh Boolean label `t_c`, and we assert
//! `t_c ⇒ formula(c)`. A check then passes the labels as assumptions, and an
//! unsat core is a set of labels: the constraints that cannot hold together.
//!
//! Algorithm (core-guided error enumeration):
//!
//! 1. `check(active)`. If sat, stop.
//! 2. Take the unsat core and shrink it to a minimal one by deletion: drop
//!    each member in turn and keep it out if the rest is still unsat.
//! 3. Explain the minimal core as one diagnostic.
//! 4. Retract the core's requirements (or, for a core made only of facts,
//!    its latest fact) from `active`, and go to 1.
//!
//! Each round removes at least one constraint, so the loop ends; every error
//! is reported once, with exactly the constraints that cause it.

use crate::checker::constraints::*;
use crate::checker::diagnostics::{Check, Diagnostic, Location};
use crate::checker::model::{AnnKind, Sort};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use z3::ast::{Bool, Datatype, Int};
use z3::{SatResult, Solver, Sort as ZSort, Symbol};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Sat,
    Unsat,
    Unknown,
}

pub struct Outcome {
    /// The verdict on the full constraint set (before any retraction).
    pub status: Status,
    pub diagnostics: Vec<Diagnostic>,
    pub solver_calls: usize,
}

pub(crate) struct Encoder {
    pub solver: Solver,
    sort_consts: Vec<Datatype>,
    sort_vars: HashMap<VarRef, Datatype>,
    decl_vars: HashMap<VarRef, Bool>,
    ints: HashMap<String, Int>,
    zsort: ZSort,
    pub calls: usize,
}

thread_local! {
    /// The `CpsaSort` enumeration. The z3 crate uses one Z3 context per
    /// thread, and a context accepts each datatype declaration only once.
    static CPSA_SORT: (ZSort, Vec<Datatype>) = {
        let names: Vec<Symbol> = Sort::ALL.iter().map(|s| Symbol::String(s.as_str().into())).collect();
        let (zsort, consts, _testers) = ZSort::enumeration(Symbol::String("CpsaSort".into()), &names);
        let consts = consts.iter().map(|c| c.apply(&[]).as_datatype().unwrap()).collect();
        (zsort, consts)
    };
}

impl Encoder {
    pub fn new() -> Encoder {
        let (zsort, sort_consts) = CPSA_SORT.with(|s| s.clone());
        Encoder {
            solver: Solver::new(),
            sort_consts,
            sort_vars: HashMap::new(),
            decl_vars: HashMap::new(),
            ints: HashMap::new(),
            zsort,
            calls: 0,
        }
    }

    fn sort_const(&self, s: Sort) -> Datatype {
        let i = Sort::ALL.iter().position(|x| *x == s).unwrap();
        self.sort_consts[i].clone()
    }

    fn sort_var(&mut self, v: &VarRef) -> Datatype {
        let zsort = &self.zsort;
        self.sort_vars
            .entry(v.clone())
            .or_insert_with(|| Datatype::new_const(format!("sort!{}!{}", v.scope, v.name), zsort))
            .clone()
    }

    fn sort_term(&mut self, t: &SortTerm) -> Datatype {
        match t {
            SortTerm::Var(v) => self.sort_var(v),
            SortTerm::Const(s) => self.sort_const(*s),
        }
    }

    fn int_term(&mut self, t: &IntTerm) -> Int {
        match t {
            IntTerm::Const(n) => Int::from_i64(*n),
            IntTerm::Var(v) => self
                .ints
                .entry(v.clone())
                .or_insert_with(|| Int::new_const(v.as_str()))
                .clone(),
        }
    }

    fn sort_in(&mut self, t: &SortTerm, set: &[Sort]) -> Bool {
        let x = self.sort_term(t);
        let options: Vec<Bool> = set.iter().map(|s| x.eq(self.sort_const(*s))).collect();
        Bool::or(&options)
    }

    pub fn encode(&mut self, p: &Prim) -> Bool {
        match p {
            Prim::SortIn(t, set) => self.sort_in(t, set),
            Prim::SortNotIn(t, set) => self.sort_in(t, set).not(),
            Prim::Declared(v, b) => {
                let d = self
                    .decl_vars
                    .entry(v.clone())
                    .or_insert_with(|| Bool::new_const(format!("declared!{}!{}", v.scope, v.name)))
                    .clone();
                if *b {
                    d
                } else {
                    d.not()
                }
            }
            Prim::Bindable(role, image) => {
                let r = self.sort_term(role);
                let i = self.sort_term(image);
                let mesg = self.sort_const(Sort::Mesg);
                Bool::or(&[r.eq(&mesg), r.eq(&i)])
            }
            Prim::Le(a, b) => self.int_term(a).le(self.int_term(b)),
            Prim::Lt(a, b) => self.int_term(a).lt(self.int_term(b)),
            Prim::IntEq(a, b) => self.int_term(a).eq(self.int_term(b)),
        }
    }

    /// Checks under the given assumption labels.
    pub fn check(&mut self, labels: &[Bool]) -> SatResult {
        self.calls += 1;
        self.solver.check_assumptions(labels)
    }
}

/// Shrinks an unsat set of labelled items to a minimal unsat subset by
/// deletion. `items` must be unsat together.
pub(crate) fn minimize<T: Clone>(enc: &mut Encoder, items: Vec<(T, Bool)>) -> Vec<(T, Bool)> {
    let mut core = items;
    let mut i = 0;
    while i < core.len() {
        let trial: Vec<Bool> = core
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, (_, b))| b.clone())
            .collect();
        if enc.check(&trial) == SatResult::Unsat {
            core.remove(i);
        } else {
            i += 1;
        }
    }
    core
}

/// The solver symbols a constraint mentions: one per variable (its sort and
/// declared flag count as the same symbol) and one per integer.
fn symbols(prims: &[Prim]) -> Vec<String> {
    fn sort_sym(t: &SortTerm) -> Option<String> {
        match t {
            SortTerm::Var(v) => Some(format!("v#{}#{}", v.scope, v.name)),
            SortTerm::Const(_) => None,
        }
    }
    fn int_sym(t: &IntTerm) -> Option<String> {
        match t {
            IntTerm::Var(v) => Some(format!("i#{v}")),
            IntTerm::Const(_) => None,
        }
    }
    prims
        .iter()
        .flat_map(|p| match p {
            Prim::SortIn(t, _) | Prim::SortNotIn(t, _) => vec![sort_sym(t)],
            Prim::Declared(v, _) => vec![Some(format!("v#{}#{}", v.scope, v.name))],
            Prim::Bindable(a, b) => vec![sort_sym(a), sort_sym(b)],
            Prim::Le(a, b) | Prim::Lt(a, b) | Prim::IntEq(a, b) => vec![int_sym(a), int_sym(b)],
        })
        .flatten()
        .collect()
}

/// The result of core-guided enumeration over labelled constraints.
pub(crate) struct CoreRun {
    pub status: Status,
    /// One minimal unsat core per error, as constraint indices in ascending order.
    pub cores: Vec<Vec<usize>>,
    /// The constraints still assumed when the loop stopped (a satisfiable set).
    pub active: BTreeSet<usize>,
    pub labels: Vec<Bool>,
}

/// Asserts `label_i ⇒ ∧ prims_i` for every item, then repeatedly checks,
/// extracts and minimizes a core, and retracts the core's requirements (or,
/// if it has none, its last fact) until the remaining set is satisfiable.
pub(crate) fn enumerate_cores(enc: &mut Encoder, items: &[(Kind, &[Prim])]) -> CoreRun {
    let labels: Vec<Bool> = (0..items.len())
        .map(|i| Bool::new_const(format!("t_{i}")))
        .collect();
    let by_name: HashMap<String, usize> = labels
        .iter()
        .enumerate()
        .map(|(i, b)| (b.to_string(), i))
        .collect();
    for (i, (_, prims)) in items.iter().enumerate() {
        let parts: Vec<Bool> = prims.iter().map(|p| enc.encode(p)).collect();
        enc.solver.assert(labels[i].implies(Bool::and(&parts)));
    }
    let mut active: BTreeSet<usize> = (0..items.len()).collect();
    let mut cores = Vec::new();
    let mut status = None;
    loop {
        let assumptions: Vec<Bool> = active.iter().map(|i| labels[*i].clone()).collect();
        let r = enc.check(&assumptions);
        status.get_or_insert(match r {
            SatResult::Sat => Status::Sat,
            SatResult::Unsat => Status::Unsat,
            SatResult::Unknown => Status::Unknown,
        });
        if r != SatResult::Unsat {
            break;
        }
        let mut core: Vec<usize> = enc
            .solver
            .get_unsat_core()
            .iter()
            .filter_map(|b| by_name.get(&b.to_string()).copied())
            .filter(|i| active.contains(i))
            .collect();
        // Z3's core may explain a conflict through another requirement
        // ("a is used as a name here, so it cannot be a key there") even when
        // a declaration explains it directly. Add the active facts about the
        // same symbols, then delete requirements before facts, so the minimal
        // core keeps the author's declarations whenever they are involved.
        let syms: BTreeSet<String> = core.iter().flat_map(|i| symbols(items[*i].1)).collect();
        for (i, (kind, prims)) in items.iter().enumerate() {
            if *kind == Kind::Fact
                && active.contains(&i)
                && !core.contains(&i)
                && symbols(prims).iter().any(|s| syms.contains(s))
            {
                core.push(i);
            }
        }
        core.sort_by_key(|i| (items[*i].0 == Kind::Fact, *i));
        let candidates: Vec<(usize, Bool)> =
            core.into_iter().map(|i| (i, labels[i].clone())).collect();
        let mut core: Vec<usize> = minimize(enc, candidates)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        core.sort();
        let reqs: Vec<usize> = core
            .iter()
            .copied()
            .filter(|i| items[*i].0 == Kind::Requirement)
            .collect();
        if reqs.is_empty() {
            active.remove(core.iter().max().unwrap());
        } else {
            for r in reqs {
                active.remove(&r);
            }
        }
        cores.push(core);
    }
    CoreRun {
        status: status.unwrap_or(Status::Sat),
        cores,
        active,
        labels,
    }
}

pub fn solve(problem: &Problem) -> Outcome {
    let mut enc = Encoder::new();
    let items: Vec<(Kind, &[Prim])> = problem
        .constraints
        .iter()
        .map(|c| (c.kind, c.prims.as_slice()))
        .collect();
    let run = enumerate_cores(&mut enc, &items);

    let mut diagnostics = Vec::new();
    let mut pending_declare: Vec<(usize, VarRef)> = Vec::new();
    for core in &run.cores {
        let members: Vec<&Constraint> = core.iter().map(|i| problem.get(*i)).collect();
        if let Some(Rule::MustDeclare {
            var,
            role_of_maplet: None,
        }) = members
            .iter()
            .find(|c| c.kind == Kind::Requirement)
            .map(|c| &c.rule)
        {
            pending_declare.push((diagnostics.len(), var.clone()));
        }
        diagnostics.push(explain(problem, &members));
    }

    // Sort inference for undeclared variables: which sorts would satisfy
    // every remaining requirement on them?
    let base: Vec<Bool> = run.active.iter().map(|i| run.labels[*i].clone()).collect();
    for (di, var) in pending_declare {
        let prefer: &[Sort] = if problem.key_uses.contains(&var) {
            &[
                Sort::Skey,
                Sort::Akey,
                Sort::Text,
                Sort::Name,
                Sort::Data,
                Sort::Mesg,
            ]
        } else {
            &[
                Sort::Text,
                Sort::Name,
                Sort::Data,
                Sort::Skey,
                Sort::Akey,
                Sort::Mesg,
            ]
        };
        let mut fits = Vec::new();
        for s in Sort::ALL {
            let probe = Bool::new_const(format!("probe!{}!{}!{}", var.scope, var.name, s));
            let f = enc.encode(&Prim::SortIn(SortTerm::Var(var.clone()), vec![s]));
            enc.solver.assert(probe.implies(&f));
            let mut a = base.clone();
            a.push(probe);
            if enc.check(&a) == SatResult::Sat {
                fits.push(s);
            }
        }
        let pick = prefer.iter().find(|s| fits.contains(s)).or(fits.first());
        if let Some(s) = pick {
            let mut hint = format!("Add ({} {}) to the vars.", var.name, s);
            if fits.len() == 1 {
                hint.push_str(&format!(" Its uses only allow {}.", s.describe()));
            }
            diagnostics[di].hint = Some(hint);
        }
    }

    Outcome {
        status: run.status,
        diagnostics,
        solver_calls: enc.calls,
    }
}

// ---------------------------------------------------------------------------
// Explaining a minimal core.

fn declared_sort(core: &[&Constraint], v: &VarRef) -> Option<Sort> {
    core.iter().find_map(|c| match &c.rule {
        Rule::Decl { var, sort } if var == v => *sort,
        _ => None,
    })
}

/// "na is declared text" / "(cat a b) is a compound message"
fn describe_arg(core: &[&Constraint], arg: &str, var: &Option<VarRef>) -> (String, Option<Sort>) {
    match var {
        Some(v) => match declared_sort(core, v) {
            Some(s) => (format!("{arg} is declared {s}"), Some(s)),
            None => (format!("{arg} has no sort that fits"), None),
        },
        None => {
            let s = constructed(arg);
            (
                format!(
                    "{arg} is {}",
                    s.map(Sort::describe).unwrap_or("not allowed here")
                ),
                s,
            )
        }
    }
}

/// The sort of a printed compound term, from its operator.
fn constructed(text: &str) -> Option<Sort> {
    if text.starts_with('"') {
        return Some(Sort::Tag);
    }
    let op = text.strip_prefix('(')?.split_whitespace().next()?;
    Some(match op {
        "cat" | "enc" | "hash" => Sort::Mesg,
        "pubk" | "privk" | "invk" => Sort::Akey,
        "ltk" | "bltk" => Sort::Skey,
        _ => return None,
    })
}

fn allowed_desc(allowed: &[Sort]) -> String {
    if allowed == Sort::ATOMS {
        return "an atom (name, text, data, skey or akey)".into();
    }
    if allowed == [Sort::Skey, Sort::Akey] {
        return "a key (skey or akey)".into();
    }
    let xs: Vec<&str> = allowed.iter().map(|s| s.describe()).collect();
    xs.join(" or ")
}

fn render(problem: &Problem, c: &Constraint) -> String {
    let show_sort = |t: &SortTerm| match t {
        SortTerm::Var(v) => format!("sort({})", var_display(&problem.scopes, v)),
        SortTerm::Const(s) => s.to_string(),
    };
    let set = |s: &[Sort]| {
        let xs: Vec<&str> = s.iter().map(|s| s.as_str()).collect();
        format!("{{{}}}", xs.join(", "))
    };
    let prims: Vec<String> = c
        .prims
        .iter()
        .map(|p| match p {
            Prim::SortIn(t, s) if s.len() == 1 => format!("{} = {}", show_sort(t), s[0]),
            Prim::SortIn(t, s) => format!("{} ∈ {}", show_sort(t), set(s)),
            Prim::SortNotIn(t, s) => format!("{} ∉ {}", show_sort(t), set(s)),
            Prim::Declared(v, true) => format!("declared({})", var_display(&problem.scopes, v)),
            Prim::Declared(v, false) => format!("¬declared({})", var_display(&problem.scopes, v)),
            Prim::Bindable(a, b) => {
                let a = show_sort(a);
                format!("{a} = mesg ∨ {a} = {}", show_sort(b))
            }
            other => other.to_string(),
        })
        .collect();
    let kind = match c.kind {
        Kind::Fact => "fact",
        Kind::Requirement => "need",
    };
    format!(
        "{kind}: {}   ({}, line {})",
        prims.join(" ∧ "),
        c.loc,
        c.loc.pos.line
    )
}

fn explain(problem: &Problem, core: &[&Constraint]) -> Diagnostic {
    let reqs: Vec<&&Constraint> = core
        .iter()
        .filter(|c| c.kind == Kind::Requirement)
        .collect();
    let core_text: Vec<String> = core.iter().map(|c| render(problem, c)).collect();
    let finish = |d: Diagnostic| Diagnostic {
        core: core_text.clone(),
        ..d
    };

    // A core with no requirement: the facts contradict each other.
    if reqs.is_empty() {
        let decls: Vec<(&VarRef, Option<Sort>, &Location)> = core
            .iter()
            .filter_map(|c| match &c.rule {
                Rule::Decl { var, sort } => Some((var, *sort, &c.loc)),
                _ => None,
            })
            .collect();
        let last = core.iter().max_by_key(|c| c.id).unwrap();
        let msg = match decls.as_slice() {
            [(v, Some(a), _), (_, Some(b), _), ..] => {
                format!("{} is declared twice, as {a} and as {b}", v.name)
            }
            _ => "these declarations contradict each other".into(),
        };
        return finish(
            Diagnostic::error(Check::Declaration, last.loc.clone(), msg)
                .with_hint("Keep one declaration per variable."),
        );
    }

    // Several requirements and no facts: uses of one (undeclared) variable disagree.
    if reqs.len() > 1 {
        let first = reqs[0];
        let uses: Vec<String> = reqs
            .iter()
            .map(|c| match &c.rule {
                Rule::Operand {
                    op, term, allowed, ..
                } => format!("{term} needs {} ({op})", allowed_desc(allowed)),
                Rule::Annotation {
                    kind, arg, allowed, ..
                } => format!("({} {arg}) needs {}", kind.as_str(), allowed_desc(allowed)),
                Rule::Channel { arg, .. } => format!("{arg} is used as a channel"),
                Rule::EncKey { term, key, .. } | Rule::MesgKey { term, key } => format!("{term} uses {key} as a key"),
                Rule::Binding {
                    role_term, image, ..
                } => format!("{image} is bound to {role_term}"),
                _ => format!("{}", c.loc),
            })
            .collect();
        return finish(Diagnostic::error(
            Check::Sort,
            first.loc.clone(),
            format!("no sort fits every use: {}", uses.join("; ")),
        ));
    }

    let req = reqs[0];
    let loc = req.loc.clone();
    match &req.rule {
        Rule::MustDeclare {
            var,
            role_of_maplet,
        } => match role_of_maplet {
            Some(role) => {
                let names: Vec<&str> = problem.scopes[var.scope]
                    .declared
                    .keys()
                    .map(String::as_str)
                    .collect();
                finish(
                    Diagnostic::error(
                        Check::Skeleton,
                        loc,
                        format!("role {role} has no variable {}", var.name),
                    )
                    .with_hint(format!("Its variables are: {}.", names.join(" "))),
                )
            }
            None => finish(Diagnostic::error(
                Check::Declaration,
                loc,
                format!("{} is used but not declared", var.name),
            )),
        },
        Rule::Operand {
            op,
            term,
            arg,
            arg_var,
            allowed,
        } => {
            let (desc, _) = describe_arg(core, arg, arg_var);
            let mut d = Diagnostic::error(
                Check::Sort,
                loc,
                format!("{term}: {op} expects {}, but {desc}", allowed_desc(allowed)),
            );
            d = match (*op, arg_var) {
                ("pubk" | "privk" | "ltk" | "bltk", Some(_)) => {
                    d.with_hint(format!("Key constructors take principal names: declare {arg} as a name, or use the name of the key's owner."))
                }
                ("pubk" | "privk" | "ltk" | "bltk", None) => d.with_hint("Key constructors take principal names, as in (pubk a) or (ltk a s)."),
                ("invk", _) => d.with_hint("invk takes an akey variable, (pubk a) or (privk a)."),
                _ => d,
            };
            finish(d)
        }
        Rule::MesgKey { term, key } => finish(
            Diagnostic::error(Check::Sort, loc, format!("{term} uses the mesg variable {key} as a key"))
                .with_hint("CPSA cannot compute the inverse of a mesg variable. Declare the key with a key sort (skey or akey), or write out its structure."),
        ),
        Rule::EncKey { term, key, key_var } => {
            let sort = match key_var {
                Some(v) => declared_sort(core, v),
                None => constructed(key),
            };
            let d = match sort {
                Some(Sort::Tag) => Diagnostic::error(Check::Course, loc, format!("{term} uses the tag {key} as a key"))
                    .with_hint("Tags are public constants, so the adversary can decrypt this."),
                _ => Diagnostic::error(Check::Course, loc, format!("{term} uses the name {key} as a key"))
                    .with_hint(format!("Did you mean (pubk {key})? Names are public, so the adversary could decrypt this.")),
            };
            finish(d)
        }
        Rule::Channel { arg, arg_var } => {
            let (desc, _) = describe_arg(core, arg, arg_var);
            finish(Diagnostic::error(
                Check::Sort,
                loc,
                format!("{arg} is used as a channel, but {desc}"),
            ))
        }
        Rule::Annotation {
            kind,
            arg,
            arg_var,
            allowed,
            course_only,
        } => {
            let (desc, sort) = describe_arg(core, arg, arg_var);
            let cpsa_accepts =
                *course_only && sort.map(|s| Sort::ATOMS.contains(&s)).unwrap_or(false);
            let check = if cpsa_accepts {
                Check::Course
            } else {
                Check::Sort
            };
            let msg = if cpsa_accepts {
                format!(
                    "({k} {arg}): {k} is for keys the adversary never learns (skey or akey), but {desc}",
                    k = kind.as_str()
                )
            } else {
                format!(
                    "({k} {arg}): {k} takes {}, but {desc}",
                    allowed_desc(allowed),
                    k = kind.as_str()
                )
            };
            let mut d = Diagnostic::error(check, loc, msg);
            d = match (kind, sort) {
                (AnnKind::NonOrig | AnnKind::PenNonOrig, Some(Sort::Text | Sort::Data)) => {
                    d.with_hint(format!("If {arg} is a fresh value, it should be (uniq-orig {arg})."))
                }
                (AnnKind::NonOrig | AnnKind::PenNonOrig, Some(Sort::Name)) => {
                    d.with_hint(format!("Names are public. Did you mean (non-orig (privk {arg}))?"))
                }
                (_, Some(Sort::Mesg)) => d.with_hint(format!(
                    "A mesg variable can stand for any message; declare {arg} with a specific sort such as text."
                )),
                _ => d,
            };
            finish(d)
        }
        Rule::Binding {
            role,
            role_term,
            role_var,
            image,
            image_var,
        } => {
            let rs = match role_var {
                Some(v) => declared_sort(core, v),
                None => constructed(role_term),
            };
            let is = match image_var {
                Some(v) => declared_sort(core, v),
                None => constructed(image),
            };
            let show = |s: Option<Sort>| s.map(|s| s.to_string()).unwrap_or_else(|| "?".into());
            let mut d = Diagnostic::error(
                Check::Skeleton,
                loc,
                format!(
                    "({role_term} {image}) binds {role}'s {} variable {role_term} to {image}, which is {}",
                    show(rs),
                    is.map(|s| s.describe()).unwrap_or("of another sort")
                ),
            );
            if let (Some(rs), Some(_)) = (rs, image_var) {
                d = d.with_hint(format!(
                    "Declare {image} as {rs} in the skeleton's vars, or bind {role_term} to {}.",
                    rs.describe()
                ));
            }
            finish(d)
        }
        Rule::HeightInRange { role, .. } => {
            let h = core.iter().find_map(|c| match &c.rule {
                Rule::Height { height, .. } => Some(*height),
                _ => None,
            });
            let len = core.iter().find_map(|c| match &c.rule {
                Rule::RoleLength { len, .. } => Some(*len),
                _ => None,
            });
            let msg = match (h, len) {
                (Some(h), Some(len)) if h > len as i64 => {
                    format!("height {h} is longer than {role}'s trace, which has {len} events")
                }
                (Some(h), _) => format!("height {h} must be at least 1"),
                _ => "height out of range".into(),
            };
            finish(
                Diagnostic::error(Check::Skeleton, loc, msg).with_hint(format!(
                    "Use (defstrandmax {role} ...) for a strand at full height."
                )),
            )
        }
        Rule::NodeInRange { node, strand_ok } => {
            let count = core.iter().find_map(|c| match &c.rule {
                Rule::StrandCount { count } => Some(*count),
                _ => None,
            });
            let h = core.iter().find_map(|c| match &c.rule {
                Rule::Height { height, .. } => Some(*height),
                _ => None,
            });
            let msg = match h.filter(|_| *strand_ok) {
                None => format!(
                    "node ({} {}) refers to strand {}, but the skeleton has {} strands, numbered from 0",
                    node.strand,
                    node.index,
                    node.strand,
                    count.map(|c| c.to_string()).unwrap_or("fewer".into())
                ),
                Some(h) => format!(
                    "node ({} {}) is out of range: strand {} has height {h}, so its nodes are 0 to {}",
                    node.strand,
                    node.index,
                    node.strand,
                    h - 1
                ),
            };
            finish(Diagnostic::error(Check::Skeleton, loc, msg))
        }
        _ => finish(Diagnostic::error(Check::Sort, loc, "constraints conflict")),
    }
}

/// Summary statistics, for the CLI.
pub fn count_by_kind(problem: &Problem) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for c in &problem.constraints {
        *m.entry(match c.kind {
            Kind::Fact => "facts",
            Kind::Requirement => "requirements",
        })
        .or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x(v: &str) -> IntTerm {
        IntTerm::Var(v.into())
    }
    fn k(n: i64) -> IntTerm {
        IntTerm::Const(n)
    }
    fn run(items: &[(Kind, Vec<Prim>)]) -> CoreRun {
        let refs: Vec<(Kind, &[Prim])> = items.iter().map(|(k, p)| (*k, p.as_slice())).collect();
        enumerate_cores(&mut Encoder::new(), &refs)
    }

    #[test]
    fn one_minimal_core_per_violated_requirement() {
        let items = vec![
            (Kind::Fact, vec![Prim::IntEq(x("x"), k(1))]),     // 0
            (Kind::Requirement, vec![Prim::Lt(x("x"), k(0))]), // 1: violated
            (Kind::Requirement, vec![Prim::Lt(k(5), x("x"))]), // 2: violated
            (Kind::Fact, vec![Prim::IntEq(x("y"), k(2))]),     // 3
            (Kind::Requirement, vec![Prim::Lt(x("y"), k(3))]), // 4: holds
        ];
        let r = run(&items);
        assert_eq!(r.status, Status::Unsat);
        // Z3 decides which conflict it finds first.
        let mut cores = r.cores.clone();
        cores.sort();
        assert_eq!(cores, vec![vec![0, 1], vec![0, 2]]);
        assert_eq!(r.active, [0, 3, 4].into_iter().collect());
    }

    #[test]
    fn contradictory_facts_retract_the_later_fact() {
        let items = vec![
            (Kind::Fact, vec![Prim::IntEq(x("x"), k(1))]),
            (Kind::Fact, vec![Prim::IntEq(x("x"), k(2))]),
            (Kind::Requirement, vec![Prim::Lt(x("x"), k(10))]),
        ];
        let r = run(&items);
        assert_eq!(r.cores, vec![vec![0, 1]]);
        assert_eq!(r.active, [0, 2].into_iter().collect());
    }

    #[test]
    fn a_core_keeps_the_declaration_rather_than_another_use() {
        // a is declared name; one use needs a name, another forbids it.
        // Both {use1, use2} and {decl, use2} are minimal; the explanation
        // should blame the declaration, and the satisfied use must survive.
        let a = SortTerm::Var(VarRef {
            scope: 0,
            name: "a".into(),
        });
        let items = vec![
            (
                Kind::Requirement,
                vec![Prim::SortIn(a.clone(), vec![Sort::Name])],
            ), // 0: (pubk a)
            (
                Kind::Requirement,
                vec![Prim::SortNotIn(a.clone(), vec![Sort::Name])],
            ), // 1: a as key
            (Kind::Fact, vec![Prim::SortIn(a, vec![Sort::Name])]), // 2: (a name)
        ];
        let r = run(&items);
        assert_eq!(r.cores, vec![vec![1, 2]]);
        assert!(r.active.contains(&0));
    }

    #[test]
    fn satisfiable_input_needs_one_check() {
        let mut enc = Encoder::new();
        let items = [(Kind::Fact, vec![Prim::IntEq(x("x"), k(1))])];
        let refs: Vec<(Kind, &[Prim])> = items.iter().map(|(k, p)| (*k, p.as_slice())).collect();
        let r = enumerate_cores(&mut enc, &refs);
        assert_eq!(r.status, Status::Sat);
        assert!(r.cores.is_empty());
        assert_eq!(enc.calls, 1);
    }
}
