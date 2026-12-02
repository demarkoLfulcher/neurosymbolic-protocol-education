//! `check` mode: feedback on a CPSA model a student wrote.
//!
//! 1. The Z3 checker reports sort, declaration, skeleton and origination
//!    errors in plain language; a model with errors stops here.
//! 2. The reference model is translated from the SPORE specification.
//! 3. Each of the student's roles is matched to a reference role (by name,
//!    else by the shape of its trace), and their variables are matched by
//!    walking the two traces side by side.
//! 4. Both models get the same generated skeletons and go through CPSA; the
//!    student's shapes are read with the reference goals, and the verdicts
//!    are compared.

use crate::analysis::{self, Goal, Verdict};
use crate::model::Model;
use crate::runner::Run;
use crate::session::{protocol_of, run_all};
use crate::skeletons::{self, SkelKind};
use cpsa_z3_checker::model::{Protocol, Role, Term};
use cpsa_z3_checker::{check_model, Profile};
use serde::Serialize;
use spore_translator::{translate, Options, Oracle};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Serialize)]
pub struct Comparison {
    pub goal: String,
    pub statement: String,
    pub reference: Verdict,
    pub student: Verdict,
}

#[derive(Serialize)]
pub struct CheckReport {
    pub z3_errors: Vec<String>,
    pub z3_warnings: Vec<String>,
    pub role_map: BTreeMap<String, String>,
    pub unmatched_roles: Vec<String>,
    pub comparisons: Vec<Comparison>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.z3_errors.is_empty() && self.unmatched_roles.is_empty() && self.comparisons.iter().all(|c| c.reference == c.student)
    }
}

fn pattern(r: &Role) -> Vec<String> {
    r.trace.iter().map(|e| e.dir.to_string()).collect()
}

/// Student role → reference role.
fn match_roles(student: &Protocol, reference: &Protocol) -> (BTreeMap<String, String>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut unmatched = Vec::new();
    for r in &student.roles {
        if reference.role(&r.name).is_some() {
            map.insert(r.name.clone(), r.name.clone());
            continue;
        }
        let candidates: Vec<&Role> = reference
            .roles
            .iter()
            .filter(|q| pattern(q) == pattern(r) && !map.values().any(|v| *v == q.name))
            .collect();
        match candidates.as_slice() {
            [q] => {
                map.insert(r.name.clone(), q.name.clone());
            }
            _ => unmatched.push(r.name.clone()),
        }
    }
    (map, unmatched)
}

/// Walks two terms side by side, pairing variables in the same positions.
fn pair_vars(student: &Term, reference: &Term, out: &mut BTreeMap<String, String>) {
    match (student, reference) {
        (Term::Var(a, _), Term::Var(b, _)) => {
            out.entry(a.clone()).or_insert_with(|| b.clone());
        }
        _ => {
            let (xs, ys) = (student.children(), reference.children());
            if xs.len() == ys.len() && std::mem::discriminant(student) == std::mem::discriminant(reference) {
                for (x, y) in xs.into_iter().zip(ys) {
                    pair_vars(x, y, out);
                }
            }
        }
    }
}

/// Student variable → reference variable, for one pair of roles.
fn var_map(student: &Role, reference: &Role) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (a, b) in student.trace.iter().zip(&reference.trace) {
        pair_vars(&a.msg, &b.msg, &mut out);
    }
    out
}

/// Rewrites a student's runs into the reference's role and variable names.
fn rename_runs(runs: &mut [Run], roles: &BTreeMap<String, String>, vars: &BTreeMap<String, BTreeMap<String, String>>) {
    for run in runs.iter_mut() {
        let rv = |role: &str, v: &str| vars.get(role).and_then(|m| m.get(v)).cloned().unwrap_or_else(|| v.to_string());
        run.skeleton.kind = match &run.skeleton.kind {
            SkelKind::PointOfView { role } => SkelKind::PointOfView { role: roles.get(role).cloned().unwrap_or(role.clone()) },
            SkelKind::Combination { roles: rs } => SkelKind::Combination { roles: rs.iter().map(|r| roles.get(r).cloned().unwrap_or(r.clone())).collect() },
            SkelKind::LeakCheck { role, value } => SkelKind::LeakCheck { role: roles.get(role).cloned().unwrap_or(role.clone()), value: rv(role, value) },
        };
        for shape in &mut run.shapes {
            for s in &mut shape.strands {
                if let Some(role) = s.role.clone() {
                    s.bindings = s.bindings.iter().map(|(k, v)| (rv(&role, k), v.clone())).collect();
                    s.role = Some(roles.get(&role).cloned().unwrap_or(role));
                }
            }
        }
    }
}

pub fn check(student_src: &str, spec_src: &str, name: &str, cpsa: &Path, dir: &Path, time: u64, model: &mut Model) -> Result<CheckReport, String> {
    let z3 = check_model(student_src, Profile::Course);
    let z3_errors: Vec<String> = z3.errors().map(|d| d.to_string()).collect();
    let z3_warnings: Vec<String> = z3.warnings().map(|d| d.to_string()).collect();
    let empty = |e, w| CheckReport { z3_errors: e, z3_warnings: w, role_map: BTreeMap::new(), unmatched_roles: vec![], comparisons: vec![] };
    if !z3_errors.is_empty() {
        return Ok(empty(z3_errors, z3_warnings));
    }
    let student = protocol_of(student_src)?;

    let opts = Options { name: Some(name.to_string()), retries: 1, check: true };
    let oracle: Option<&mut dyn Oracle> = model.llm.as_mut().map(|l| l as &mut dyn Oracle);
    let t = translate(spec_src, &opts, oracle, &mut |_| {}).map_err(|e| e.to_string())?;
    let reference = protocol_of(&t.cpsa)?;
    let ctx = analysis::context(&t, reference.clone());

    let (role_map, unmatched) = match_roles(&student, &reference);
    let vars: BTreeMap<String, BTreeMap<String, String>> = role_map
        .iter()
        .filter_map(|(s, r)| Some((s.clone(), var_map(student.role(s)?, reference.role(r)?))))
        .collect();

    let ref_runs = run_all(cpsa, &crate::runner::protocol_text(&t.cpsa)?, &skeletons::generate(&reference), &dir.join("reference"), time);
    let mut student_runs = run_all(cpsa, &crate::runner::protocol_text(student_src)?, &skeletons::generate(&student), &dir.join("yours"), time);
    rename_runs(&mut student_runs, &role_map, &vars);

    let ref_goals = analysis::evaluate(&ctx, &ref_runs);
    let student_goals: Vec<Goal> = analysis::evaluate(&ctx, &student_runs);
    let comparisons = ref_goals
        .iter()
        .map(|g| Comparison {
            goal: g.id.clone(),
            statement: g.statement.clone(),
            reference: g.verdict,
            student: student_goals.iter().find(|h| h.kind == g.kind).map(|h| h.verdict).unwrap_or(Verdict::Inconclusive),
        })
        .collect();
    Ok(CheckReport { z3_errors, z3_warnings, role_map, unmatched_roles: unmatched, comparisons })
}
