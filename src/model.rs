//! Access to the language model for the question generator, which asks it
//! to reword question stems. Every call is logged in `log.json`; callers
//! validate what comes back and fall back to templates.

use serde::Serialize;
use crate::translator::Llm;

#[derive(Clone, Debug, Serialize)]
pub struct Call {
    pub task: String,
    pub prompt: String,
    pub reasoning: String,
    pub output: String,
    pub seconds: f64,
    pub cached: bool,
    pub forced: bool,
    pub prompt_tokens: usize,
    pub reused_tokens: usize,
    pub prompt_seconds: f64,
    pub generated_tokens: usize,
    pub think_budget: usize,
    /// Whether the checks accepted the output; filled in by the caller.
    pub accepted: Option<bool>,
    pub problems: Vec<String>,
}

pub struct Model {
    pub llm: Option<Box<dyn Llm>>,
    pub calls: Vec<Call>,
    pub verbose: bool,
}

impl Model {
    pub fn none() -> Model {
        Model { llm: None, calls: vec![], verbose: false }
    }

    pub fn name(&self) -> Option<String> {
        self.llm.as_ref().map(|l| l.id())
    }

    /// Asks the model; `None` without a model or on failure. The call is
    /// logged and its index returned for [`Model::judge`].
    /// `think` is the reasoning budget in tokens; 0 skips reasoning.
    pub fn ask(&mut self, task: &str, prompt: &str, max_answer_tokens: usize, think: usize) -> Option<(usize, String)> {
        let llm = self.llm.as_mut()?;
        if self.verbose {
            eprint!("      {task} ... ");
        }
        match llm.complete_with(prompt, max_answer_tokens, think) {
            Ok(c) => {
                if self.verbose {
                    if c.cached {
                        eprintln!("cached");
                    } else {
                        eprintln!(
                            "{:.0} s  (prompt {} tokens, {} reused, read in {:.0} s; {} tokens written)",
                            c.seconds, c.prompt_tokens, c.reused_tokens, c.prompt_seconds, c.generated_tokens
                        );
                    }
                }
                self.calls.push(Call {
                    task: task.to_string(),
                    prompt: prompt.to_string(),
                    reasoning: c.reasoning,
                    output: c.answer.clone(),
                    seconds: c.seconds,
                    cached: c.cached,
                    forced: c.forced,
                    prompt_tokens: c.prompt_tokens,
                    reused_tokens: c.reused_tokens,
                    prompt_seconds: c.prompt_seconds,
                    generated_tokens: c.generated_tokens,
                    think_budget: think,
                    accepted: None,
                    problems: vec![],
                });
                Some((self.calls.len() - 1, c.answer))
            }
            Err(e) => {
                if self.verbose {
                    eprintln!("failed: {e}");
                }
                None
            }
        }
    }

    /// Records the checks' verdict on a call.
    pub fn judge(&mut self, call: usize, problems: Vec<String>) {
        if let Some(c) = self.calls.get_mut(call) {
            c.accepted = Some(problems.is_empty());
            c.problems = problems;
        }
    }
}

/// The first JSON object or array in a model's output (which may be wrapped
/// in prose or a code fence).
pub fn extract_json(text: &str) -> Option<serde_json::Value> {
    let starts: Vec<usize> = text.char_indices().filter(|(_, c)| *c == '{' || *c == '[').map(|(i, _)| i).collect();
    for s in starts {
        let open = text[s..].chars().next()?;
        let close = if open == '{' { '}' } else { ']' };
        for (e, _) in text[s..].char_indices().filter(|(_, c)| *c == close).collect::<Vec<_>>().into_iter().rev() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text[s..s + e + 1]) {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_json_in_prose() {
        let v = extract_json("Here you go:\n```json\n[{\"tag\": \"e1\", \"sentence\": \"Hi {there}.\"}]\n```\nDone.").unwrap();
        assert_eq!(v[0]["tag"], "e1");
        assert!(extract_json("no json").is_none());
    }
}
