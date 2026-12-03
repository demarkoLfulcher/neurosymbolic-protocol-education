//! Filling gaps with the language model.
//!
//! The model never writes CPSA. For each gap it gets the protocol, the
//! question, the lines that use the item, a closed list of options and
//! examples from the few-shot protocols (Needham–Schroeder public key,
//! Needham–Schroeder symmetric key and WEP, report §2.4.1), and answers with
//! one option. The answer is accepted only if it names an option, or, for an
//! informal line, if the parser accepts the rewritten line; otherwise the
//! model is asked again with the reason. If no valid answer comes back, the
//! gap's default option is used and the report says so.

use crate::translator::llm::{final_answer, match_choice, Oracle};
use crate::translator::parse::add_alias;
use crate::translator::spec::Spec;
use crate::translator::types::{Answer, Gap, GapKind, Source};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Attempt {
    pub prompt: String,
    pub reasoning: String,
    pub answer: String,
    pub accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected_because: Option<String>,
    pub forced: bool,
    pub cached: bool,
    pub seconds: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Resolution {
    pub gap: Gap,
    pub answer: Answer,
    pub attempts: Vec<Attempt>,
}

fn examples(kind: GapKind) -> &'static str {
    match kind {
        GapKind::Undeclared | GapKind::UnknownType => {
            "  Needham-Schroeder public key: S sends and receives messages -> principal\n\
             \x20 Needham-Schroeder public key: Na is created by A to test that B is alive -> nonce\n\
             \x20 Needham-Schroeder symmetric key: Kab is created by the server and sent to A and B -> key\n\
             \x20 WEP: v is an initialisation vector sent in clear next to the ciphertext -> nonce\n\
             \x20 WEP: M is the payload that is protected -> data\n"
        }
        GapKind::Function => {
            "  WEP: RC4(v, Kab) derives a keystream from a vector and a key -> hash\n\
             \x20 WEP: C(M) is a checksum of the payload -> hash\n\
             \x20 Needham-Schroeder symmetric key: dec(Nb) is Nb minus one -> successor\n"
        }
        GapKind::KeyOwner => {
            "  Needham-Schroeder symmetric key: Kas encrypts what the server S sends to A -> (ltk a s)\n\
             \x20 Needham-Schroeder symmetric key: Kbs encrypts the ticket the server S makes for B -> (ltk b s)\n\
             \x20 Needham-Schroeder symmetric key: Kab is created by the server during the run -> session\n"
        }
        GapKind::Informal => {
            "  `A computes Xa = h((A,B,Na),Kas), (A,B,Na)` -> alias Xa = h((A,B,Na),Kas), (A,B,Na)\n\
             \x20 `A checks that Na is fresh` -> none\n"
        }
    }
}

/// The user prompt for a gap.
pub fn prompt(spec: &Spec, gap: &Gap) -> String {
    let mut p = String::from(
        "You are helping to translate a security protocol from the Alice-and-Bob notation of the SPORE \
         repository into a model for the CPSA protocol analyzer. Fixed rules translated everything except \
         one item. Decide that item.\n\n",
    );
    p.push_str(&format!("Protocol: {}\n{}\n", spec.title, spec.listing()));
    p.push_str(&format!("Question: {}\n", gap.question));
    if !gap.uses.is_empty() {
        p.push_str("It appears in:\n");
        for u in gap.uses.iter().take(6) {
            p.push_str(&format!("  {u}\n"));
        }
    }
    if gap.kind == GapKind::Informal {
        p.push_str(
            "\nRewrite the line as `alias NAME = TERM` in the same notation as the messages ({m}K is encryption, \
             f(x) applies a declared function, commas concatenate, xor is exclusive-or), using only identifiers \
             that appear above. If the line does not define a value that the messages use, answer `none`.\n",
        );
    } else {
        p.push_str("\nOptions:\n");
        for c in &gap.options {
            p.push_str(&format!("  {} - {}\n", c.label, c.meaning));
        }
    }
    p.push_str(&format!("\nHow similar items were decided in other protocols:\n{}", examples(gap.kind)));
    if gap.kind == GapKind::Informal {
        p.push_str("\nThink briefly. Then end with exactly one line of the form\nANSWER: alias NAME = TERM\nor\nANSWER: none\n");
    } else {
        p.push_str("\nThink briefly. Then end with exactly one line of the form\nANSWER: <option>\n");
    }
    p
}

/// Checks an answer against the rules: an option for a choice gap, a
/// parseable alias (or `none`) for an informal line.
fn validate(spec: &Spec, gap: &Gap, text: &str) -> Result<Answer, String> {
    if gap.kind == GapKind::Informal {
        let t = text.trim().trim_matches('`').trim();
        if t.eq_ignore_ascii_case("none") {
            return Ok(Answer { text: "none".into(), kind: None, source: Source::Llm });
        }
        let line = gap.id.trim_start_matches("informal:").parse().unwrap_or(0);
        let mut trial = spec.clone();
        add_alias(&mut trial, t, line, None).map_err(|e| format!("the parser rejected it: {}", e.message))?;
        let alias = trial.aliases.last().unwrap();
        let mut ids = Vec::new();
        alias.term.idents(&mut ids);
        let known: Vec<String> = spec.decls.iter().flat_map(|d| d.names.clone()).chain(spec.participants()).collect();
        if let Some(bad) = ids.iter().find(|x| !known.contains(x) && !x.chars().all(|c| c.is_ascii_digit())) {
            return Err(format!("{bad} is not declared in the protocol"));
        }
        return Ok(Answer { text: alias.text.clone(), kind: None, source: Source::Llm });
    }
    let labels: Vec<String> = gap.options.iter().map(|c| c.label.clone()).collect();
    // A long-term key may be named in either order: (ltk a s) is (ltk s a).
    let swapped = |t: &str| -> Option<String> {
        let inner = t.trim().trim_start_matches('(').trim_end_matches(')');
        match inner.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["ltk", x, y] => Some(format!("(ltk {y} {x})")),
            _ => None,
        }
    };
    let found = match_choice(text, &labels).or_else(|| swapped(text).and_then(|t| match_choice(&t, &labels)));
    match found {
        Some(i) => Ok(Answer {
            text: gap.options[i].label.clone(),
            kind: gap.options[i].kind.clone(),
            source: Source::Llm,
        }),
        None => Err(format!("\"{text}\" is not one of: {}", labels.join(", "))),
    }
}

fn default_answer(gap: &Gap) -> Answer {
    match gap.options.get(gap.default) {
        Some(c) => Answer { text: c.label.clone(), kind: c.kind.clone(), source: Source::Default },
        None => Answer { text: "none".into(), kind: None, source: Source::Default },
    }
}

/// Resolves one gap: ask, validate, re-ask with the reason (up to `retries`
/// times), fall back to the default.
pub fn resolve<'o>(spec: &Spec, gap: &Gap, oracle: Option<&mut (dyn Oracle + 'o)>, retries: usize) -> Resolution {
    let mut attempts = Vec::new();
    let Some(oracle) = oracle else {
        return Resolution { gap: gap.clone(), answer: default_answer(gap), attempts };
    };
    let base = prompt(spec, gap);
    let mut p = base.clone();
    for _ in 0..=retries {
        let reply = match oracle.ask(gap, &p) {
            Ok(r) => r,
            Err(e) => {
                attempts.push(Attempt {
                    prompt: p.clone(),
                    reasoning: String::new(),
                    answer: String::new(),
                    accepted: false,
                    rejected_because: Some(e),
                    forced: false,
                    cached: false,
                    seconds: 0.0,
                });
                break;
            }
        };
        let text = final_answer(&reply.answer).unwrap_or_default();
        let verdict = validate(spec, gap, &text);
        attempts.push(Attempt {
            prompt: p.clone(),
            reasoning: reply.reasoning,
            answer: reply.answer,
            accepted: verdict.is_ok(),
            rejected_because: verdict.as_ref().err().cloned(),
            forced: reply.forced,
            cached: reply.cached,
            seconds: reply.seconds,
        });
        match verdict {
            Ok(answer) => return Resolution { gap: gap.clone(), answer, attempts },
            Err(why) => {
                p = format!("{base}\nA previous answer was rejected: {why}. Answer again.\n");
            }
        }
    }
    Resolution { gap: gap.clone(), answer: default_answer(gap), attempts }
}
