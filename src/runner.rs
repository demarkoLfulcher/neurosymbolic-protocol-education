//! Running CPSA, one skeleton at a time, and reading its shapes.
//!
//! Each skeleton gets its own run so that a slow one cannot starve the
//! others and every shape is attributed to its skeleton. Runs use nonce
//! checking (`-c`) and a wall-clock limit: the `-T` option where the CPSA
//! build has it, and in any case a kill after the limit.

use crate::skeletons::Skel;
use crate::checker::model::{InstanceKind, NodeRef};
use crate::checker::{load, sexpr};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Finds the CPSA 4 executable: an explicit path (`--cpsa`), else the local
/// cabal install `~/.cabal/bin/cpsa4`, else `cpsa4` on the `PATH`.
pub fn find_cpsa(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.into());
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".cabal/bin/cpsa4");
        if p.is_file() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join("cpsa4")).find(|p| p.is_file())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "reason", rename_all = "kebab-case")]
pub enum Outcome {
    /// CPSA explored everything: the shapes are all the shapes.
    Complete,
    /// Stopped by the time limit, step limit or strand bound: the shapes
    /// found are real, but there may be more.
    Aborted(String),
    /// CPSA rejected the input or failed.
    Error(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct StrandView {
    /// `None` for a listener.
    pub role: Option<String>,
    pub height: usize,
    /// Role variable → the term it is bound to in the shape.
    pub bindings: BTreeMap<String, String>,
    pub trace: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Shape {
    pub label: Option<i64>,
    pub strands: Vec<StrandView>,
    pub precedes: Vec<(NodeRef, NodeRef)>,
    /// Shape strand of each strand of the input skeleton (CPSA's `maps`).
    pub input_strands: Vec<usize>,
    /// Terms assumed non-originating in the shape.
    pub non_orig: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Run {
    pub skeleton: Skel,
    pub outcome: Outcome,
    pub shapes: Vec<Shape>,
    pub seconds: f64,
    /// Where the input and output were written.
    pub input: PathBuf,
    pub output: PathBuf,
}

/// The protocol part of a model (macros and `defprotocol`s), without its
/// skeletons, printed back as S-expressions.
pub fn protocol_text(model: &str) -> Result<String, String> {
    let forms = sexpr::parse(model).map_err(|e| e.to_string())?;
    let kept: Vec<String> = forms
        .iter()
        .filter(|f| !matches!(f.head(), Some("defskeleton" | "herald" | "comment")))
        .map(|f| f.to_string())
        .collect();
    Ok(kept.join("\n\n"))
}

/// Runs CPSA on one skeleton.
pub fn run_one(cpsa: &Path, protocol: &str, skel: &Skel, dir: &Path, index: usize, time_limit: u64) -> Run {
    let input = dir.join(format!("{:02}-{}.scm", index + 1, skel.name));
    let output = dir.join(format!("{:02}-{}.txt", index + 1, skel.name));
    let start = Instant::now();
    let done = |outcome: Outcome, shapes: Vec<Shape>| Run {
        skeleton: skel.clone(),
        outcome,
        shapes,
        seconds: start.elapsed().as_secs_f64(),
        input: input.clone(),
        output: output.clone(),
    };
    if let Err(e) = std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&input, format!("{protocol}\n\n{}", skel.text))) {
        return done(Outcome::Error(format!("cannot write {}: {e}", input.display())), vec![]);
    }
    let attempt = |with_t: bool| -> Result<(bool, String), String> {
        let mut cmd = Command::new(cpsa);
        cmd.arg("-c");
        if with_t {
            cmd.arg(format!("--time-limit={time_limit}"));
        }
        cmd.arg("-o").arg(&output).arg(&input).stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("cannot run {}: {e}", cpsa.display()))?;
        let deadline = Instant::now() + Duration::from_secs(time_limit + 10);
        loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => {
                    let mut err = String::new();
                    if let Some(mut s) = child.stderr.take() {
                        use std::io::Read;
                        let _ = s.read_to_string(&mut err);
                    }
                    return Ok((status.success(), err));
                }
                None if Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok((false, "Time limit exceeded (process stopped)".into()));
                }
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        }
    };
    let (ok, err) = match attempt(true) {
        // A stock CPSA without the wall-clock patch rejects --time-limit.
        Ok((false, e)) if e.contains("time-limit") && e.contains("nrecognized") => match attempt(false) {
            Ok(r) => r,
            Err(e) => return done(Outcome::Error(e), vec![]),
        },
        Ok(r) => r,
        Err(e) => return done(Outcome::Error(e), vec![]),
    };
    let text = std::fs::read_to_string(&output).unwrap_or_default();
    let shapes = parse_shapes(&text).unwrap_or_default();
    let outcome = if text.contains("Nothing left to do") {
        Outcome::Complete
    } else if let Some(reason) = text.lines().rev().find(|l| l.contains("aborting")) {
        Outcome::Aborted(reason.trim().trim_start_matches("(comment \"").trim_end_matches("\")").to_string())
    } else if !ok && (err.contains("limit") || err.contains("bound")) {
        Outcome::Aborted(err.lines().next().unwrap_or("").to_string())
    } else if !ok {
        Outcome::Error(err.lines().next().unwrap_or("CPSA failed").to_string())
    } else {
        Outcome::Complete
    };
    done(outcome, shapes)
}

/// Reads the shapes from CPSA output.
pub fn parse_shapes(text: &str) -> Result<Vec<Shape>, String> {
    let forms = sexpr::parse(text).map_err(|e| e.to_string())?;
    let forms = load::expand_macros(forms).map_err(|d| d.message)?;
    let (model, _) = load::load(&forms);
    // Skeletons in the model appear in the same order as the raw forms.
    let raw: Vec<&sexpr::SExpr> = forms.iter().filter(|f| f.head() == Some("defskeleton")).collect();
    let mut out = Vec::new();
    for sk in &model.skeletons {
        if !sk.is_shape {
            continue;
        }
        let form = raw.get(sk.index - 1);
        let field = |key: &str| -> Option<&[sexpr::SExpr]> {
            form?.as_list()?.iter().find(|x| x.head() == Some(key)).and_then(|x| x.as_list()).map(|l| &l[1..])
        };
        let input_strands: Vec<usize> = field("maps")
            .and_then(|m| m.first())
            .and_then(|m| m.as_list())
            .and_then(|m| m.first())
            .and_then(|s| s.as_list())
            .map(|ns| ns.iter().filter_map(|n| match n {
                sexpr::SExpr::Num(i, _) => Some(*i as usize),
                _ => None,
            }).collect())
            .unwrap_or_default();
        let non_orig: Vec<String> = field("non-orig").map(|xs| xs.iter().map(|x| x.to_string()).collect()).unwrap_or_default();
        let strands = sk
            .instances
            .iter()
            .enumerate()
            .map(|(i, inst)| {
                let trace = sk.traces.get(i).map(|t| t.iter().map(|(d, m)| (d.to_string(), m.clone())).collect()).unwrap_or_default();
                match &inst.kind {
                    InstanceKind::Listener(t) => StrandView {
                        role: None,
                        height: 2,
                        bindings: [("x".to_string(), t.to_string())].into(),
                        trace,
                    },
                    InstanceKind::Strand { role, height } => StrandView {
                        role: Some(role.clone()),
                        height: height.map(|h| h as usize).unwrap_or(0),
                        bindings: inst.maplets.iter().map(|m| (m.role_term.to_string(), m.image.to_string())).collect(),
                        trace,
                    },
                }
            })
            .collect();
        out.push(Shape {
            label: sk.label,
            strands,
            precedes: sk.precedes.iter().map(|p| (p.before, p.after)).collect(),
            input_strands,
            non_orig,
        });
    }
    Ok(out)
}

/// Draws a run's output with `cpsa4graph` next to the CPSA binary, if it
/// exists. Returns the diagram's path.
pub fn draw(cpsa: &Path, run: &Run) -> Option<PathBuf> {
    let name = cpsa.file_name()?.to_string_lossy().to_string();
    let graph = cpsa.with_file_name(format!("{name}graph"));
    if !graph.is_file() || !run.output.is_file() {
        return None;
    }
    let out = run.output.with_extension("xhtml");
    let status = Command::new(graph).arg("-o").arg(&out).arg(&run.output).stderr(Stdio::null()).status().ok()?;
    status.success().then_some(out)
}
