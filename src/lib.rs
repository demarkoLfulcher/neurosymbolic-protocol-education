//! cpsa-tutor: from a protocol in SPORE's Alice-and-Bob notation to a CPSA
//! model, practice questions and their answers.
//!
//! ```text
//! spec.txt → translator (rules; the model fills gaps) → skeletons → Z3 checker → CPSA
//!          → goal analysis → explainer → attack trace → questions + answers
//! ```
//!
//! Symbolic components decide everything the student is told is true: the
//! translator's rules, the Z3 checker, CPSA, the goal analysis, the attack
//! trace and the CPSA re-runs behind the "BEST fix" key. The language model
//! (DeepSeek-R1-Distill-Llama-8B) fills translation gaps, explains the
//! verdicts and rewords question stems, and every one of its outputs is
//! checked.
//!
//! | Module | Job |
//! |---|---|
//! | [`translator`] | SPORE parser and normalizer, type rules, gap filling, role projection, CPSA writer; the language model |
//! | [`checker`] | Z3 checker for CPSA models: sorts, declarations, skeletons, origination |
//! | [`skeletons`] | the skeletons every model gets |
//! | [`runner`] | runs CPSA and reads its shapes back |
//! | [`analysis`] | security goals from the spec, verdicts and evidence from the shapes |
//! | [`explain`] | a paragraph per goal, written by the model and checked |
//! | [`attack`] | the attack trace of a failing goal and its key step |
//! | [`questions`] | the questions, options and answer keys |
//! | [`session`] | the whole pipeline, and the output files |
//! | [`model`] | the language model calls of a session, logged |

pub mod analysis;
pub mod attack;
pub mod checker;
pub mod explain;
pub mod model;
pub mod questions;
pub mod runner;
pub mod session;
pub mod skeletons;
pub mod translator;
