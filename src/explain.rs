//! The explainer (report §2.4.5): a plain-language paragraph per goal.
//!
//! The verdicts are computed from the shapes (`analysis`), never by the
//! model. The model writes the paragraphs, tagged `[g1]`, `[g2]`, ...; a
//! paragraph is kept only if it states its goal's verdict and does not
//! contradict it. Otherwise that goal gets a paragraph built from the
//! evidence.

use crate::analysis::{Context, Goal, Verdict};
use crate::model::Model;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Paragraph {
    pub goal: String,
    pub text: String,
    pub by_model: bool,
}

/// Reasoning budget for the explanation: it has to connect evidence to
/// claimed attacks, so it keeps some reasoning, but far less than 512 tokens.
pub const THINK: usize = 256;

pub fn prompt(ctx: &Context, goals: &[Goal]) -> String {
    let mut p = crate::analysis::shared_prompt(ctx);
    p.push_str(
        "Explain to the student, in plain language, what CPSA's analysis says about each security goal. The \
         verdicts were computed from CPSA's shapes and are correct: do not change them.\n",
    );
    p.push_str("\nGoals, verdicts and evidence from the shapes:\n");
    for g in goals {
        p.push_str(&format!("[{}] {} -- {}\n", g.id, g.statement, g.verdict.word().to_uppercase()));
        for e in &g.evidence {
            p.push_str(&format!("    evidence: {e}\n"));
        }
    }
    p.push_str(
        "\nWrite one short paragraph (two to four sentences) per goal, in the order given. Start each paragraph \
         with its tag, for example [g1]. In each paragraph, say whether the goal holds, fails or is inconclusive, \
         exactly as given, and explain why from the evidence. Where a goal fails, say which claimed attack it \
         matches, if one does. Write plain text, no headings. Keep your reasoning brief and write the paragraphs \
         in your answer.\n",
    );
    p
}

/// Problems with one paragraph for one goal.
fn check_paragraph(g: &Goal, text: &str) -> Vec<String> {
    let t = text.to_lowercase();
    let says_fail = ["fail", "violat", "attack", "does not hold", "doesn't hold", "broken"].iter().any(|w| t.contains(w));
    let says_hold = t.contains("holds") || t.contains("is satisfied") || t.contains("is guaranteed");
    let says_unknown = ["inconclusive", "could not", "did not finish", "time limit", "unknown"].iter().any(|w| t.contains(w));
    let mut out = Vec::new();
    match g.verdict {
        Verdict::Fails if !says_fail => out.push(format!("[{}] does not say the goal fails", g.id)),
        Verdict::Holds if !says_hold => out.push(format!("[{}] does not say the goal holds", g.id)),
        Verdict::Holds if says_fail && !t.contains("no attack") && !t.contains("not fail") => {
            out.push(format!("[{}] suggests an attack, but the goal holds", g.id))
        }
        Verdict::Inconclusive if !says_unknown => out.push(format!("[{}] does not say the result is inconclusive", g.id)),
        _ => {}
    }
    if text.split_whitespace().count() < 8 {
        out.push(format!("[{}] is too short", g.id));
    }
    out
}

/// Splits `[g1] ... [g2] ...` into tagged paragraphs.
fn split_tagged(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("[g") {
        let after = &rest[i + 2..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() || !after[digits.len()..].starts_with(']') {
            rest = &rest[i + 2..];
            continue;
        }
        let body_start = i + 2 + digits.len() + 1;
        let next = rest[body_start..].find("[g").map(|j| body_start + j).unwrap_or(rest.len());
        out.push((format!("g{digits}"), rest[body_start..next].trim().trim_start_matches(':').trim().to_string()));
        rest = &rest[next..];
    }
    out
}

pub fn template(g: &Goal) -> String {
    let verdict = match g.verdict {
        Verdict::Holds => "This goal holds.",
        Verdict::Fails => "This goal fails.",
        Verdict::Inconclusive => "The result is inconclusive.",
    };
    format!("{}. {verdict} {}.", g.statement, g.evidence.join("; "))
}

pub fn explain(ctx: &Context, goals: &[Goal], model: &mut Model) -> Vec<Paragraph> {
    let budget = 120 * goals.len() + 100;
    let reply = model.ask("explain shapes", &prompt(ctx, goals), budget, THINK);
    let tagged = reply.as_ref().map(|(_, t)| split_tagged(t)).unwrap_or_default();
    let mut problems = Vec::new();
    let mut out = Vec::new();
    for g in goals {
        match tagged.iter().find(|(id, _)| *id == g.id) {
            Some((_, text)) => {
                let p = check_paragraph(g, text);
                if p.is_empty() {
                    out.push(Paragraph { goal: g.id.clone(), text: text.clone(), by_model: true });
                } else {
                    problems.extend(p);
                    out.push(Paragraph { goal: g.id.clone(), text: template(g), by_model: false });
                }
            }
            None => {
                if reply.is_some() {
                    problems.push(format!("[{}] missing", g.id));
                }
                out.push(Paragraph { goal: g.id.clone(), text: template(g), by_model: false });
            }
        }
    }
    if let Some((call, _)) = reply {
        model.judge(call, problems);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_tags() {
        let t = split_tagged("Intro.\n[g1] First goal fails.\n\n[g2]: Second holds.\n[gx] noise");
        assert_eq!(t[0], ("g1".to_string(), "First goal fails.".to_string()));
        assert_eq!(t[1].0, "g2");
        assert!(t[1].1.starts_with("Second holds."));
    }
}
