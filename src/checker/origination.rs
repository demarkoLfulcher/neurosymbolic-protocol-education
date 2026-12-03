//! Origination checks on roles, mirroring CPSA's `roleWellFormed`.
//!
//! These are properties of a single trace (does an atom first appear in a
//! send or a receive?), so they are computed directly rather than with the
//! solver. CPSA rejects a role that fails them, so they are errors; an
//! annotation CPSA silently drops is a warning.

use crate::checker::diagnostics::{Check, Diagnostic, Location, Scope, Site};
use crate::checker::model::*;

pub fn check(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for p in &model.protocols {
        for r in &p.roles {
            check_role(p, r, &mut out);
        }
    }
    out
}

fn check_role(p: &Protocol, r: &Role, out: &mut Vec<Diagnostic>) {
    let scope = Scope::Role {
        protocol: p.name.clone(),
        role: r.name.clone(),
    };
    let msgs: Vec<NTerm> = r.trace.iter().map(|e| e.msg.norm()).collect();
    let occurs_in_trace = |v: &str| {
        msgs.iter().any(|m| m.has_var(v))
            || r.trace
                .iter()
                .any(|e| e.chan.as_ref().is_some_and(|c| c.norm().has_var(v)))
    };
    let ev = |i: usize| format!("event {} {}", i + 1, r.trace[i]);

    for a in &r.annotations {
        let loc = Location {
            scope: scope.clone(),
            site: Site::Annotation {
                annotation: format!("({} {})", a.kind.as_str(), a.term),
            },
            pos: a.term.pos(),
        };
        if !matches!(
            a.kind,
            AnnKind::NonOrig | AnnKind::PenNonOrig | AnnKind::UniqOrig | AnnKind::UniqGen
        ) {
            continue;
        }
        let missing: Vec<&str> = a
            .term
            .vars()
            .into_iter()
            .map(|(v, _)| v)
            .filter(|v| !occurs_in_trace(v))
            .collect();
        if !missing.is_empty() {
            out.push(
                Diagnostic::warning(
                    Check::Origination,
                    loc,
                    format!(
                        "({} {}) has no effect: {} does not occur in {}'s trace, so CPSA drops it",
                        a.kind.as_str(),
                        a.term,
                        missing.join(", "),
                        r.name
                    ),
                )
                .with_hint("Put the annotation on the role whose trace uses the value."),
            );
            continue;
        }
        let t = a.term.norm();
        match a.kind {
            AnnKind::NonOrig => {
                if let Some(i) = msgs.iter().position(|m| m.carries(&t)) {
                    out.push(
                        Diagnostic::error(
                            Check::Origination,
                            loc,
                            format!("non-orig {} is carried by {}, so it cannot be non-originating", a.term, ev(i)),
                        )
                        .with_hint("A non-orig value may only appear as a key or under a hash; anything carried in a message can be learned."),
                    );
                }
            }
            AnnKind::UniqOrig => {
                // CPSA's `originates`: the first event that carries t is a send.
                let first = msgs.iter().position(|m| m.carries(&t));
                match first {
                    Some(i) if r.trace[i].dir == Dir::Send => {}
                    Some(i) => out.push(
                        Diagnostic::error(
                            Check::Origination,
                            loc,
                            format!(
                                "uniq-orig {} doesn't originate in {}: it is first received, at {}",
                                a.term,
                                r.name,
                                ev(i)
                            ),
                        )
                        .with_hint(format!("Declare (uniq-orig {}) on the role that creates it.", a.term)),
                    ),
                    None => out.push(
                        Diagnostic::error(
                            Check::Origination,
                            loc,
                            format!(
                                "uniq-orig {} doesn't originate in {}: no event carries it",
                                a.term, r.name
                            ),
                        )
                        .with_hint("A value only used as a key or under a hash never originates; uniq-orig needs a send that carries it."),
                    ),
                }
            }
            AnnKind::UniqGen => {
                // CPSA's `generates`: the first event containing t is a send.
                let first = msgs.iter().position(|m| m.contains(&t));
                if let Some(i) = first {
                    if r.trace[i].dir != Dir::Send {
                        out.push(Diagnostic::error(
                            Check::Origination,
                            loc,
                            format!("uniq-gen {} doesn't generate in {}: it first occurs in a receive, at {}", a.term, r.name, ev(i)),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    // CPSA's `notListenerPrefix`: a role may not start by sending back
    // exactly what it received.
    if let [first, second, ..] = r.trace.as_slice() {
        if first.dir == Dir::Recv && second.dir == Dir::Send && msgs[0] == msgs[1] && first.chan.is_none() && second.chan.is_none() {
            out.push(
                Diagnostic::error(
                    Check::Origination,
                    Location {
                        scope: scope.clone(),
                        site: Site::Event {
                            number: 2,
                            event: second.to_string(),
                        },
                        pos: second.pos,
                    },
                    format!("{} starts by sending back the message it received, which makes it a listener", r.name),
                )
                .with_hint("CPSA rejects such roles. The adversary can relay a message unchanged, so the send can be left out."),
            );
        }
    }

    // CPSA's `origVarCheck`: a mesg variable must be acquired, i.e. first
    // occur in a receive, at a carried position.
    for d in &r.vars {
        if d.sort != Some(Sort::Mesg) || !occurs_in_trace(&d.name) {
            continue;
        }
        let v = NTerm::Var(d.name.clone());
        let mut verdict = None;
        for (i, m) in msgs.iter().enumerate() {
            if !m.contains(&v) {
                continue;
            }
            verdict = Some(match (r.trace[i].dir, m.carries(&v)) {
                (Dir::Recv, true) => None,
                (Dir::Recv, false) => Some(format!(
                    "{} first occurs at {}, but only inside a key or hash, where {} cannot read it",
                    d.name,
                    ev(i),
                    r.name
                )),
                (Dir::Send, _) => Some(format!("{} first occurs in a send, at {}", d.name, ev(i))),
            });
            break;
        }
        if let Some(Some(why)) = verdict {
            out.push(
                Diagnostic::error(
                    Check::Origination,
                    Location {
                        scope: scope.clone(),
                        site: Site::Vars,
                        pos: d.pos,
                    },
                    format!("mesg variable {} is not acquired: {why}", d.name),
                )
                .with_hint(format!(
                    "A mesg variable must first be received in a readable position. If {} builds this value itself, give {} a specific sort or write out its structure.",
                    r.name, d.name
                )),
            );
        }
    }
}
