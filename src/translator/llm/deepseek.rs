//! DeepSeek-R1-Distill-Llama-8B, run in-process with llama.cpp.
//!
//! The model writes a reasoning trace before its answer. To keep a call
//! bounded on a CPU, generation is capped at `think_budget` tokens; if the
//! trace has not closed by then, the engine closes it itself
//! (`</think>\n\nANSWER:`) and lets the model write only the answer. The
//! KV cache is reused across calls for the longest common prompt prefix, so
//! questions about the same protocol share the cost of reading it.

use super::{Completion, Llm};
use llama_cpp_2::context::params::LlamaContextParams;
use llama_cpp_2::context::LlamaContext;
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::LlamaModel;
use llama_cpp_2::sampling::LlamaSampler;
use llama_cpp_2::token::LlamaToken;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Instant;

pub const MODEL_NAME: &str = "DeepSeek-R1-Distill-Llama-8B";
pub const DEFAULT_MODEL_FILE: &str = "models/DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf";

#[derive(Clone, Debug)]
pub struct Config {
    pub model_path: PathBuf,
    pub threads: i32,
    pub n_ctx: u32,
    /// Maximum reasoning tokens before the answer is forced.
    pub think_budget: usize,
    /// Maximum tokens for the answer after the reasoning.
    pub answer_tokens: usize,
    /// DeepSeek recommends 0.5-0.7 for R1 models; greedy decoding loops.
    pub temperature: f32,
    pub top_p: f32,
    pub seed: u32,
}

impl Config {
    pub fn new(model_path: impl Into<PathBuf>) -> Self {
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        Config {
            model_path: model_path.into(),
            threads: (cores / 2).clamp(1, 16) as i32,
            n_ctx: 4096,
            think_budget: 512,
            answer_tokens: 160,
            temperature: 0.6,
            top_p: 0.95,
            seed: 612,
        }
    }
}

pub struct DeepSeek {
    cfg: Config,
    model: &'static LlamaModel,
    ctx: LlamaContext<'static>,
    /// Tokens whose keys and values are in the context, in position order.
    in_cache: Vec<LlamaToken>,
    /// Batch index of the logits to sample from next.
    logits_at: i32,
}

const BOS: &str = "<｜begin▁of▁sentence｜>";
const USER: &str = "<｜User｜>";
const ASSISTANT: &str = "<｜Assistant｜>";

impl DeepSeek {
    /// Loads the model. The model and backend live for the rest of the
    /// process, which is what a command-line run needs.
    pub fn load(cfg: Config) -> Result<Self, String> {
        if !cfg.model_path.exists() {
            return Err(format!(
                "model file {} not found (download it with scripts/download-model.sh)",
                cfg.model_path.display()
            ));
        }
        let mut backend = LlamaBackend::init().map_err(|e| format!("llama.cpp backend: {e}"))?;
        backend.void_logs();
        let backend: &'static LlamaBackend = Box::leak(Box::new(backend));
        let model = LlamaModel::load_from_file(backend, &cfg.model_path, &LlamaModelParams::default())
            .map_err(|e| format!("loading {}: {e}", cfg.model_path.display()))?;
        let model: &'static LlamaModel = Box::leak(Box::new(model));
        let params = LlamaContextParams::default()
            .with_n_ctx(NonZeroU32::new(cfg.n_ctx))
            .with_n_batch(512)
            .with_n_threads(cfg.threads)
            .with_n_threads_batch(cfg.threads);
        let ctx = model.new_context(backend, params).map_err(|e| format!("llama.cpp context: {e}"))?;
        Ok(DeepSeek {
            cfg,
            model,
            ctx,
            in_cache: Vec::new(),
            logits_at: 0,
        })
    }

    fn tokenize(&self, text: &str) -> Vec<LlamaToken> {
        self.model.vocab().tokenize(text.as_bytes(), false, true)
    }

    /// Appends tokens to the context; logits are kept for the last one.
    fn feed(&mut self, toks: &[LlamaToken]) -> Result<(), String> {
        if self.in_cache.len() + toks.len() >= self.cfg.n_ctx as usize {
            return Err(format!("prompt too long for a {}-token context", self.cfg.n_ctx));
        }
        let mut batch = LlamaBatch::new(512, 1);
        for chunk in toks.chunks(512) {
            batch.clear();
            for (i, t) in chunk.iter().enumerate() {
                let pos = self.in_cache.len() as i32;
                batch
                    .add(*t, pos, &[0], i == chunk.len() - 1)
                    .map_err(|e| format!("batch: {e}"))?;
                self.in_cache.push(*t);
            }
            self.ctx.decode(&mut batch).map_err(|e| format!("decode: {e}"))?;
            self.logits_at = batch.n_tokens() - 1;
        }
        Ok(())
    }

    /// Makes the context hold exactly `toks`, reusing the common prefix.
    /// Returns how many tokens were reused.
    fn set_prompt(&mut self, toks: &[LlamaToken]) -> Result<usize, String> {
        let mut common = self.in_cache.iter().zip(toks).take_while(|(a, b)| a == b).count();
        if common == toks.len() {
            common -= 1; // re-feed the last token to get its logits
        }
        self.ctx
            .clear_kv_cache_seq(Some(0), Some(common as u32), None)
            .map_err(|e| format!("kv cache: {e}"))?;
        self.in_cache.truncate(common);
        self.feed(&toks[common..])?;
        Ok(common)
    }

    /// Samples up to `max` tokens, stopping at end of generation or when
    /// `stop` holds for the text so far.
    fn generate(&mut self, sampler: &mut LlamaSampler, max: usize, stop: &dyn Fn(&str) -> bool) -> Result<(String, usize), String> {
        let vocab = self.model.vocab();
        let mut bytes = Vec::new();
        let mut n = 0;
        while n < max {
            let tok = sampler.sample(&self.ctx, self.logits_at);
            sampler.accept(tok);
            if vocab.is_eog(tok) {
                break;
            }
            bytes.extend(vocab.token_to_piece(tok, true, None));
            n += 1;
            self.feed(&[tok])?;
            if stop(&String::from_utf8_lossy(&bytes)) {
                break;
            }
        }
        Ok((String::from_utf8_lossy(&bytes).into_owned(), n))
    }
}

impl Llm for DeepSeek {
    fn id(&self) -> String {
        let file = self.cfg.model_path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        format!(
            "{file} think={} temp={} top_p={} seed={}",
            self.cfg.think_budget, self.cfg.temperature, self.cfg.top_p, self.cfg.seed
        )
    }

    fn complete(&mut self, prompt: &str) -> Result<Completion, String> {
        let (n, think) = (self.cfg.answer_tokens, self.cfg.think_budget);
        self.run(prompt, n, think, true)
    }

    /// `think_tokens = usize::MAX` means the configured budget.
    fn complete_with(&mut self, prompt: &str, max_answer_tokens: usize, think_tokens: usize) -> Result<Completion, String> {
        let think = if think_tokens == usize::MAX { self.cfg.think_budget } else { think_tokens };
        self.run(prompt, max_answer_tokens, think, false)
    }
}

impl DeepSeek {
    /// One call. With `short`, generation stops after an `ANSWER:` line;
    /// otherwise it runs to the end of generation or the token cap.
    fn run(&mut self, prompt: &str, max_answer_tokens: usize, think: usize, short: bool) -> Result<Completion, String> {
        let start = Instant::now();
        // With no reasoning budget, the trace is closed before it starts.
        let opening = if think == 0 { "<think>\n\n</think>\n\n" } else { "<think>\n" };
        let text = format!("{BOS}{USER}{prompt}{ASSISTANT}{opening}");
        let toks = self.tokenize(&text);
        let reused = self.set_prompt(&toks)?;
        let prompt_seconds = start.elapsed().as_secs_f64();
        let mut sampler = LlamaSampler::chain_simple([
            LlamaSampler::top_p(self.cfg.top_p, 1),
            LlamaSampler::temp(self.cfg.temperature),
            LlamaSampler::dist(self.cfg.seed),
        ]);
        let (thought, n1) = if think == 0 {
            ("</think>".to_string(), 0)
        } else {
            self.generate(&mut sampler, think, &|s| s.contains("</think>"))?
        };
        let answered = |s: &str| {
            short && s.lines()
                .any(|l| l.to_ascii_lowercase().contains("answer") && l.contains(':') && l.split(':').nth(1).is_some_and(|r| !r.trim().is_empty()))
                && s.ends_with('\n')
        };
        let (reasoning, answer, forced, n2) = match thought.split_once("</think>") {
            Some((r, rest)) => {
                let (more, n2) = self.generate(&mut sampler, max_answer_tokens, &|s| answered(&format!("{rest}{s}")))?;
                (r.trim().to_string(), format!("{rest}{more}"), false, n2)
            }
            // Out of reasoning budget: close the trace ourselves. A short
            // answer is one ANSWER line; a long one runs to the end.
            None if short => {
                let close = "\n\nI have to answer now.\n</think>\n\nANSWER:";
                let toks = self.tokenize(close);
                self.feed(&toks)?;
                let (more, n2) = self.generate(&mut sampler, max_answer_tokens, &|s| s.trim_start().contains('\n'))?;
                (thought.trim().to_string(), format!("ANSWER:{more}"), true, n2)
            }
            None => {
                let close = "\n\nI have thought enough; now I write the final answer.\n</think>\n\n";
                let toks = self.tokenize(close);
                self.feed(&toks)?;
                let (more, n2) = self.generate(&mut sampler, max_answer_tokens, &|_| false)?;
                (thought.trim().to_string(), more, true, n2)
            }
        };
        Ok(Completion {
            reasoning,
            answer: answer.trim().to_string(),
            forced,
            seconds: start.elapsed().as_secs_f64(),
            generated_tokens: n1 + n2,
            cached: false,
            prompt_tokens: toks.len(),
            reused_tokens: reused,
            prompt_seconds,
        })
    }
}
