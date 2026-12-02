//! cpsa-tutor: the study assistant of the project report. A protocol in
//! SPORE notation goes through the whole pipeline of Figure 2.3:
//!
//! ```text
//! spec → parser + normalizer → neurosymbolic translator → skeleton generator → Z3 checker → cpsa
//!      → explainer → question generator (protocol + attacks found) → study folder
//! ```
//!
//! Symbolic components decide everything a student is told is true: the
//! translator's rules, the Z3 checker, CPSA, the shape analysis (including
//! the attack trace) and the CPSA re-runs behind the "BEST fix" key. The
//! language model fills translation gaps, explains, and rewords question
//! stems, and every one of its outputs is checked.

pub mod analysis;
pub mod attack;
pub mod check;
pub mod explain;
pub mod model;
pub mod questions;
pub mod runner;
pub mod session;
pub mod skeletons;
