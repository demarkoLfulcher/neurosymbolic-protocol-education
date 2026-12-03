//! Language-model access. The translator only needs one operation: give the
//! model a prompt, get back its reasoning trace and its final answer.

pub mod cache;
#[cfg(feature = "deepseek")]
pub mod deepseek;

use crate::translator::types::Gap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One model call. DeepSeek-R1 models think inside `<think> ... </think>`
/// before answering; the pipeline keeps the trace for the report but only
/// parses `answer`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Completion {
    pub reasoning: String,
    pub answer: String,
    /// The thinking budget ran out and the answer was forced.
    pub forced: bool,
    pub seconds: f64,
    pub generated_tokens: usize,
    #[serde(default)]
    pub cached: bool,
    /// Prompt length in tokens, and how many of them were already in the
    /// KV cache from the previous call (a shared prefix is not re-read).
    #[serde(default)]
    pub prompt_tokens: usize,
    #[serde(default)]
    pub reused_tokens: usize,
    #[serde(default)]
    pub prompt_seconds: f64,
}

pub trait Llm {
    /// Identifies the model and its settings (part of the cache key).
    fn id(&self) -> String;
    fn complete(&mut self, prompt: &str) -> Result<Completion, String>;
    /// Like `complete`, for a longer answer (explanations, stories, JSON),
    /// with its own reasoning budget: `think_tokens = 0` skips the reasoning
    /// trace entirely, which suits writing tasks.
    fn complete_with(&mut self, prompt: &str, max_answer_tokens: usize, think_tokens: usize) -> Result<Completion, String> {
        let _ = (max_answer_tokens, think_tokens);
        self.complete(prompt)
    }
}

impl<L: Llm + ?Sized> Llm for Box<L> {
    fn id(&self) -> String {
        (**self).id()
    }

    fn complete(&mut self, prompt: &str) -> Result<Completion, String> {
        (**self).complete(prompt)
    }

    fn complete_with(&mut self, prompt: &str, max_answer_tokens: usize, think_tokens: usize) -> Result<Completion, String> {
        (**self).complete_with(prompt, max_answer_tokens, think_tokens)
    }
}

/// What the translator asks when a rule cannot decide. Every [`Llm`] is an
/// oracle; tests use [`Scripted`] instead.
pub trait Oracle {
    fn name(&self) -> String;
    fn ask(&mut self, gap: &Gap, prompt: &str) -> Result<Completion, String>;
}

impl<L: Llm> Oracle for L {
    fn name(&self) -> String {
        self.id()
    }

    fn ask(&mut self, _gap: &Gap, prompt: &str) -> Result<Completion, String> {
        self.complete(prompt)
    }
}

/// Fixed answers by gap id, for tests and for replaying a reviewed run.
#[derive(Default)]
pub struct Scripted {
    pub answers: BTreeMap<String, String>,
    pub asked: Vec<String>,
}

impl Oracle for Scripted {
    fn name(&self) -> String {
        "scripted".into()
    }

    fn ask(&mut self, gap: &Gap, _prompt: &str) -> Result<Completion, String> {
        self.asked.push(gap.id.clone());
        match self.answers.get(&gap.id) {
            Some(a) => Ok(Completion {
                answer: format!("ANSWER: {a}"),
                ..Completion::default()
            }),
            None => Err(format!("no scripted answer for {}", gap.id)),
        }
    }
}

/// The text of the last `ANSWER:` line, cleaned of markdown.
pub fn final_answer(text: &str) -> Option<String> {
    let line = text
        .lines()
        .rev()
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower.find("answer").map(|i| l[i + "answer".len()..].to_string())
        })
        .or_else(|| text.lines().map(str::trim).rfind(|l| !l.is_empty()).map(str::to_string))?;
    let cleaned = line
        .trim()
        .trim_start_matches(|c: char| c == ':' || c == '*' || c.is_whitespace())
        .trim_end_matches('.')
        .trim_matches(|c: char| c == '*' || c == '`' || c == '"' || c == '\'' || c.is_whitespace())
        .trim_end_matches('.')
        .trim()
        .to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn norm(s: &str) -> String {
    s.to_ascii_lowercase()
        .replace(['(', ')', '`', '"', '*'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Index of the option an answer names: exact label, label without
/// brackets, or the only label mentioned in it.
pub fn match_choice(answer: &str, labels: &[String]) -> Option<usize> {
    let a = norm(answer);
    if let Some(i) = labels.iter().position(|l| norm(l) == a) {
        return Some(i);
    }
    let words: Vec<&str> = a.split(' ').collect();
    let hits: Vec<usize> = labels
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            let lw: Vec<String> = norm(l).split(' ').map(str::to_string).collect();
            words.windows(lw.len()).any(|w| w.iter().zip(&lw).all(|(a, b)| *a == b))
        })
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Some(*i),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_matches_answers() {
        assert_eq!(final_answer("blah\n\n**ANSWER:** `timestamp`.").as_deref(), Some("timestamp"));
        assert_eq!(final_answer("Answer: (ltk u a)").as_deref(), Some("(ltk u a)"));
        let labels: Vec<String> = ["(ltk u a)", "(ltk u c)", "session"].iter().map(|s| s.to_string()).collect();
        assert_eq!(match_choice("(ltk u a)", &labels), Some(0));
        assert_eq!(match_choice("ltk u c", &labels), Some(1));
        assert_eq!(match_choice("it is a session key", &labels), Some(2));
        assert_eq!(match_choice("ltk", &labels), None);
    }
}
