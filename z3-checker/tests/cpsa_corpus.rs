//! Soundness against CPSA's own test suite: set `CPSA_TST_DIR` to the
//! `tst/` directory of a CPSA source tree, e.g.
//!
//!     CPSA_TST_DIR=~/src/cpsa-4.4.5/tst cargo test --test cpsa_corpus -- --nocapture
//!
//! Every `.scm` input that uses only the basic algebra must pass in the
//! `Cpsa` profile (the checker must not reject what CPSA accepts). Without
//! the variable the test does nothing.

use cpsa_z3_checker::{check_model, Check, Profile};
use std::path::PathBuf;

fn corpus(ext: &str) -> Vec<PathBuf> {
    let Ok(dir) = std::env::var("CPSA_TST_DIR") else {
        eprintln!("CPSA_TST_DIR not set; skipping");
        return vec![];
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("CPSA_TST_DIR is a directory")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    files.sort();
    files
}

#[test]
fn accepts_every_basic_algebra_input_cpsa_accepts() {
    let (mut checked, mut skipped, mut failed) = (0, 0, vec![]);
    for path in corpus("scm") {
        let src = std::fs::read_to_string(&path).unwrap();
        let r = check_model(&src, Profile::Cpsa);
        if r.diagnostics
            .iter()
            .any(|d| d.check == Check::Unsupported && d.is_error())
        {
            skipped += 1;
            continue;
        }
        checked += 1;
        if !r.ok() {
            failed.push(format!("{}:\n{}", path.display(), r.render(false)));
        }
    }
    eprintln!("checked {checked}, skipped {skipped} (unsupported features)");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
