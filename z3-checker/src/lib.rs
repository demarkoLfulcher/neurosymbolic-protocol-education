//! Z3 checker for CPSA models (report §2.4.4).
//!
//! Model checking runs in four stages:
//!
//! 1. **Read** the file ([`sexpr`]) and expand `defmacro`s ([`load::expand_macros`]).
//! 2. **Load** protocols, roles and skeletons ([`load`]), reporting malformed
//!    forms, unknown operators, protocols and roles.
//! 3. **Solve** ([`constraints`], [`solver`]): generate one tracked constraint per
//!    declaration and per use, and let Z3 find every conflict, each explained by a
//!    minimal unsat core.
//! 4. **Origination** ([`origination`]): CPSA's per-role conditions on
//!    `uniq-orig`, `non-orig` and `mesg` variables.
//!
//! Z3 never decides whether a protocol is secure; that is CPSA's job.

pub mod constraints;
pub mod diagnostics;
pub mod load;
pub mod model;
pub mod origination;
pub mod sexpr;
pub mod solver;

pub use constraints::Profile;
pub use diagnostics::{Check, Diagnostic, Location, Scope, Severity, Site};
pub use solver::Status;

use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub protocols: usize,
    pub roles: usize,
    pub skeletons: usize,
    pub facts: usize,
    pub requirements: usize,
    pub solver_calls: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// Z3's verdict on the sort, declaration and skeleton constraints.
    pub z3: Status,
    pub diagnostics: Vec<Diagnostic>,
    pub stats: Stats,
}

impl Report {
    /// True when nothing would stop the model from being run through CPSA.
    pub fn ok(&self) -> bool {
        self.errors().next().is_none()
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics.iter().filter(|d| d.is_error())
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics.iter().filter(|d| !d.is_error())
    }

    /// Plain-text rendering in the style of the CLI mock-up.
    pub fn render(&self, with_cores: bool) -> String {
        let z3 = match self.z3 {
            Status::Sat => "sat",
            Status::Unsat => "unsat",
            Status::Unknown => "unknown",
        };
        let s = &self.stats;
        let mut out = format!(
            "Z3: {z3}. {} error(s), {} warning(s); {} role(s), {} skeleton(s), {} constraints, {} solver calls.\n",
            self.errors().count(),
            self.warnings().count(),
            s.roles,
            s.skeletons,
            s.facts + s.requirements,
            s.solver_calls
        );
        for d in &self.diagnostics {
            out.push_str(&format!("{d}\n"));
            if with_cores && !d.core.is_empty() {
                out.push_str("    unsat core:\n");
                for c in &d.core {
                    out.push_str(&format!("      {c}\n"));
                }
            }
        }
        out
    }
}

fn failed(d: Diagnostic) -> Report {
    Report {
        z3: Status::Unknown,
        diagnostics: vec![d],
        stats: Stats::default(),
    }
}

/// Reads, loads and checks a CPSA model.
pub fn check_model(src: &str, profile: Profile) -> Report {
    let forms = match sexpr::parse(src) {
        Ok(f) => f,
        Err(e) => {
            return failed(Diagnostic::error(
                Check::Syntax,
                Location::file(e.pos),
                e.message,
            ))
        }
    };
    let forms = match load::expand_macros(forms) {
        Ok(f) => f,
        Err(d) => return failed(d),
    };
    let (model, mut diagnostics) = load::load(&forms);
    let problem = constraints::generate(&model, profile);
    let outcome = solver::solve(&problem);
    diagnostics.extend(outcome.diagnostics);
    diagnostics.extend(origination::check(&model));
    diagnostics.sort_by_key(|d| (d.location.pos.line, d.location.pos.col));
    // A macro that uses an argument twice (like xor) duplicates any error in
    // it at the same source position; report it once.
    diagnostics.dedup_by(|a, b| a.location == b.location && a.message == b.message);
    let counts = solver::count_by_kind(&problem);
    Report {
        z3: outcome.status,
        diagnostics,
        stats: Stats {
            protocols: model.protocols.len(),
            roles: model.protocols.iter().map(|p| p.roles.len()).sum(),
            skeletons: model.skeletons.len(),
            facts: counts.get("facts").copied().unwrap_or(0),
            requirements: counts.get("requirements").copied().unwrap_or(0),
            solver_calls: outcome.solver_calls,
        },
    }
}
