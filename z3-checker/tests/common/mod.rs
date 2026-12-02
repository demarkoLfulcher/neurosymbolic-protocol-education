#![allow(dead_code)]

use cpsa_z3_checker::{Check, Diagnostic, Report, Scope, Site};

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Replaces the first `from` that follows the first `anchor` in `src`.
/// Panics if either is missing, so a seeded error can't silently not apply.
pub fn mutate(src: &str, anchor: &str, from: &str, to: &str) -> String {
    let a = src
        .find(anchor)
        .unwrap_or_else(|| panic!("anchor {anchor:?} not found"));
    let f = src[a..]
        .find(from)
        .unwrap_or_else(|| panic!("{from:?} not found after {anchor:?}"))
        + a;
    format!("{}{}{}", &src[..f], to, &src[f + from.len()..])
}

/// The single error the report must contain; prints the report otherwise.
pub fn only_error(r: &Report) -> &Diagnostic {
    let errors: Vec<&Diagnostic> = r.errors().collect();
    assert_eq!(
        errors.len(),
        1,
        "expected exactly one error:\n{}",
        r.render(true)
    );
    errors[0]
}

pub fn find<'a>(r: &'a Report, check: Check, text: &str) -> &'a Diagnostic {
    r.diagnostics
        .iter()
        .find(|d| d.check == check && d.message.contains(text))
        .unwrap_or_else(|| {
            panic!(
                "no {check:?} diagnostic containing {text:?}:\n{}",
                r.render(true)
            )
        })
}

pub fn in_role(d: &Diagnostic, role: &str) -> bool {
    matches!(&d.location.scope, Scope::Role { role: r, .. } if r == role)
}

pub fn at_event(d: &Diagnostic, n: usize) -> bool {
    matches!(&d.location.site, Site::Event { number, .. } if *number == n)
}

pub fn in_skeleton(d: &Diagnostic, i: usize) -> bool {
    matches!(&d.location.scope, Scope::Skeleton { index, .. } if *index == i)
}
