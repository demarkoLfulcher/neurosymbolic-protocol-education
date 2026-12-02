//! A disk cache for model calls. An 8B model on a laptop CPU takes a minute
//! or two per answer, so every completion is stored under a hash of the
//! model's settings and the prompt, and replayed on later runs.

use super::{Completion, Llm};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub struct Cached<L> {
    pub inner: L,
    pub dir: PathBuf,
}

impl<L: Llm> Cached<L> {
    pub fn new(inner: L, dir: impl Into<PathBuf>) -> Self {
        Cached { inner, dir: dir.into() }
    }

    fn path(&self, prompt: &str) -> PathBuf {
        self.path_for(prompt, None)
    }

    fn path_for(&self, prompt: &str, max_answer: Option<(usize, usize)>) -> PathBuf {
        let mut h = Sha256::new();
        h.update(self.inner.id().as_bytes());
        h.update(b"\n");
        if let Some((n, think)) = max_answer {
            h.update(format!("max-answer={n}\n").as_bytes());
            // The original reasoning budget keeps its old cache keys.
            if think != usize::MAX {
                h.update(format!("think={think}\n").as_bytes());
            }
        }
        h.update(prompt.as_bytes());
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{hex}.json"))
    }
}

impl<L: Llm> Llm for Cached<L> {
    fn id(&self) -> String {
        self.inner.id()
    }

    fn complete(&mut self, prompt: &str) -> Result<Completion, String> {
        let path = self.path(prompt);
        self.cached_call(path, prompt, None)
    }

    fn complete_with(&mut self, prompt: &str, max_answer_tokens: usize, think_tokens: usize) -> Result<Completion, String> {
        let path = self.path_for(prompt, Some((max_answer_tokens, think_tokens)));
        self.cached_call(path, prompt, Some((max_answer_tokens, think_tokens)))
    }
}

impl<L: Llm> Cached<L> {
    fn cached_call(&mut self, path: PathBuf, prompt: &str, max_answer: Option<(usize, usize)>) -> Result<Completion, String> {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(mut c) = serde_json::from_str::<Completion>(&text) {
                c.cached = true;
                return Ok(c);
            }
        }
        let c = match max_answer {
            Some((n, think)) => self.inner.complete_with(prompt, n, think)?,
            None => self.inner.complete(prompt)?,
        };
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("cache dir {}: {e}", self.dir.display()))?;
        let record = serde_json::json!({ "model": self.inner.id(), "prompt": prompt, "completion": &c });
        // Store the completion itself so it deserialises directly; keep the
        // prompt alongside for inspection.
        let mut value = serde_json::to_value(&c).unwrap();
        value["prompt"] = record["prompt"].clone();
        value["model"] = record["model"].clone();
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap())
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        Ok(c)
    }
}
