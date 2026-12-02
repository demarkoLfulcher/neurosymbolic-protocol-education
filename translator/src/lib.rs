//! The front of the pipeline in the project report (Figure 2.3): a protocol
//! spec in SPORE's Alice-and-Bob notation goes through the parser and
//! normalizer, then through the neurosymbolic translator, which emits a CPSA
//! `defprotocol` for the skeleton generator and the Z3 checker.
//!
//! ```text
//! spec ──► parse + normalize ──► type rules ──► project roles ──► defprotocol ──► Z3 check
//!                                    │  ▲
//!                         gaps       ▼  │  answers, validated against the options
//!                               DeepSeek-R1-Distill-Llama-8B
//! ```
//!
//! Rules decide everything they can (report, Table 2.2). The language model
//! is called only for what they cannot decide (undeclared identifiers,
//! unknown function symbols, keys whose owners the name does not reveal,
//! lines the parser cannot read), and its answers pass back through the same
//! rules.

pub mod cpsa;
pub mod gaps;
pub mod llm;
pub mod parse;
pub mod project;
pub mod spec;
pub mod types;

pub use gaps::Resolution;
pub use llm::{Llm, Oracle, Scripted};
pub use parse::{parse_spec, ParseError};

use cpsa_z3_checker::{check_model, Profile};
use serde::Serialize;
use spec::Fix;
use std::collections::BTreeMap;
use types::{Answer, Source, TypeTable};

#[derive(Clone, Debug)]
pub struct Options {
    /// The `defprotocol` name; defaults to one derived from the title.
    pub name: Option<String>,
    /// How many times to re-ask after a rejected answer.
    pub retries: usize,
    /// Run the Z3 checker on the result.
    pub check: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            name: None,
            retries: 1,
            check: true,
        }
    }
}

/// Progress events, for a command-line display.
#[derive(Clone, Debug)]
pub enum Progress {
    Parsed { steps: usize, fixes: usize },
    Classified { identifiers: usize, gaps: usize },
    Asking { gap: String, question: String },
    Answered { gap: String, answer: String, source: Source, seconds: f64, cached: bool, attempts: usize },
    Projected { roles: usize, opaque: usize },
    Checked { status: String, errors: usize },
}

#[derive(Clone, Debug, Serialize)]
pub struct RoleSummary {
    pub principal: String,
    pub role: String,
    pub uniq_orig: Vec<String>,
    pub opaque: Vec<cpsa::Opaque>,
    pub unbound_keys: Vec<cpsa::Opaque>,
    /// The SPORE message number of each event of the role's trace.
    pub steps: Vec<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Z3Summary {
    pub status: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub title: String,
    pub protocol: String,
    pub model: Option<String>,
    pub fixes: Vec<Fix>,
    pub types: TypeTable,
    pub gaps: Vec<Resolution>,
    pub roles: Vec<RoleSummary>,
    pub warnings: Vec<String>,
    pub z3: Option<Z3Summary>,
}

#[derive(Clone, Debug)]
pub struct Translation {
    pub cpsa: String,
    pub report: Report,
    /// The parsed (and normalised) specification.
    pub spec: spec::Spec,
}

/// A CPSA-friendly protocol name from a title or file name.
pub fn protocol_name(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() {
        "protocol".into()
    } else {
        out
    }
}

const MAX_ROUNDS: usize = 4;

/// Translates a SPORE specification into a CPSA `defprotocol`.
pub fn translate(
    src: &str,
    opts: &Options,
    oracle: Option<&mut dyn Oracle>,
    progress: &mut dyn FnMut(Progress),
) -> Result<Translation, ParseError> {
    let spec = parse_spec(src)?;
    progress(Progress::Parsed { steps: spec.steps.len(), fixes: spec.fixes.len() });
    Ok(translate_spec(spec, opts, oracle, progress))
}

/// Translates an already parsed specification (for instance one modified
/// to try a fix).
pub fn translate_spec(
    mut spec: spec::Spec,
    opts: &Options,
    mut oracle: Option<&mut dyn Oracle>,
    progress: &mut dyn FnMut(Progress),
) -> Translation {

    let mut answers: BTreeMap<String, Answer> = BTreeMap::new();
    let mut resolutions: Vec<Resolution> = Vec::new();
    let mut reported_classes = false;
    let mut rounds = 0;
    let table = loop {
        rounds += 1;
        let (table, gaps) = types::classify(&spec, &answers);
        if !reported_classes {
            progress(Progress::Classified { identifiers: table.entries.len() + gaps.len(), gaps: gaps.len() });
            reported_classes = true;
        }
        // Answers can only add aliases, which can raise new gaps; a few
        // rounds always suffice, and the bound guards against a loop.
        if gaps.is_empty() || rounds > MAX_ROUNDS {
            break table;
        }
        // Rewrite informal lines first: they may define identifiers that
        // would otherwise be asked about as undeclared.
        let informal: Vec<types::Gap> = gaps.iter().filter(|g| g.kind == types::GapKind::Informal).cloned().collect();
        let batch = if informal.is_empty() { gaps } else { informal };
        for gap in batch {
            progress(Progress::Asking { gap: gap.id.clone(), question: gap.question.clone() });
            let r = gaps::resolve(&spec, &gap, oracle.as_deref_mut(), opts.retries);
            let last = r.attempts.last();
            progress(Progress::Answered {
                gap: gap.id.clone(),
                answer: r.answer.text.clone(),
                source: r.answer.source.clone(),
                seconds: r.attempts.iter().map(|a| a.seconds).sum(),
                cached: last.is_some_and(|a| a.cached),
                attempts: r.attempts.len(),
            });
            // An informal line rewritten as an alias goes back through the parser.
            if gap.kind == types::GapKind::Informal && r.answer.text.starts_with("alias") {
                let line = gap.id.trim_start_matches("informal:").parse().unwrap_or(0);
                let _ = parse::add_alias(&mut spec, &r.answer.text, line, None);
            }
            answers.insert(gap.id.clone(), r.answer.clone());
            resolutions.push(r);
        }
    };

    let projection = project::project(&spec, &table);
    progress(Progress::Projected {
        roles: projection.roles.len(),
        opaque: projection.roles.iter().map(|r| r.opaque.len()).sum(),
    });

    let name = opts.name.clone().unwrap_or_else(|| protocol_name(&spec.title));
    let model_name = oracle.as_ref().map(|o| o.name());
    let mut header = vec![
        if spec.title.is_empty() { name.clone() } else { spec.title.clone() },
        "Translated from SPORE notation by spore2cpsa.".to_string(),
    ];
    if !spec.fixes.is_empty() {
        header.push(format!("Normalizer: {} repair(s), listed in the report.", spec.fixes.len()));
    }
    for r in &resolutions {
        let by = match r.answer.source {
            Source::Llm => model_name.clone().unwrap_or_else(|| "the model".into()),
            _ => "default (no valid model answer)".into(),
        };
        header.push(format!("{}: {} [{by}]", r.gap.id, r.answer.text));
    }
    let cpsa = cpsa::print_protocol(&name, &projection.roles, &header);

    let z3 = opts.check.then(|| {
        let report = check_model(&cpsa, Profile::Course);
        let status = format!("{:?}", report.z3).to_lowercase();
        progress(Progress::Checked { status: status.clone(), errors: report.errors().count() });
        Z3Summary {
            status,
            errors: report.errors().map(|d| d.to_string()).collect(),
            warnings: report.warnings().map(|d| d.to_string()).collect(),
        }
    });

    let report = Report {
        title: spec.title.clone(),
        protocol: name,
        model: model_name,
        fixes: spec.fixes.clone(),
        types: table,
        gaps: resolutions,
        roles: projection
            .roles
            .iter()
            .map(|r| RoleSummary {
                principal: r.principal.clone(),
                role: r.name.clone(),
                uniq_orig: r.uniq_orig.clone(),
                opaque: r.opaque.clone(),
                unbound_keys: r.unbound_keys.clone(),
                steps: r.events.iter().map(|e| e.step).collect(),
            })
            .collect(),
        warnings: projection.warnings,
        z3,
    };
    Translation { cpsa, report, spec }
}
