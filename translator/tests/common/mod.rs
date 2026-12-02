#![allow(dead_code)]

use spore_translator::{translate, Options, Oracle, Scripted, Translation};
use std::collections::BTreeMap;

pub fn spore(name: &str) -> String {
    let path = format!("{}/../data/spore/{name}.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn corpus() -> Vec<String> {
    let dir = format!("{}/../data/spore", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            (p.extension()? == "txt").then(|| p.file_stem().unwrap().to_string_lossy().into_owned())
        })
        .collect();
    names.sort();
    names
}

/// The reference answers for one protocol's gaps.
pub fn gold(name: &str) -> BTreeMap<String, String> {
    let path = format!("{}/tests/gold_gaps.json", env!("CARGO_MANIFEST_DIR"));
    let all: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    all.get(name)
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect())
        .unwrap_or_default()
}

pub fn opts(name: &str) -> Options {
    Options {
        name: Some(spore_translator::protocol_name(name)),
        ..Options::default()
    }
}

/// Translates with the reference answers standing in for the model.
pub fn translate_gold(name: &str) -> (Translation, Vec<String>) {
    let mut oracle = Scripted {
        answers: gold(name),
        asked: vec![],
    };
    let t = translate(&spore(name), &opts(name), Some(&mut oracle as &mut dyn Oracle), &mut |_| {}).unwrap();
    (t, oracle.asked)
}

/// Translates with no model: every gap gets its default answer.
pub fn translate_rules_only(src: &str, name: &str) -> Translation {
    translate(src, &opts(name), None, &mut |_| {}).unwrap()
}

/// The lines of one `(defrole NAME ...)` block, trimmed.
pub fn role_block(cpsa: &str, role: &str) -> Vec<String> {
    let start = cpsa.find(&format!("(defrole {role}\n")).unwrap_or_else(|| panic!("no role {role} in\n{cpsa}"));
    let rest = &cpsa[start..];
    let end = rest[1..].find("(defrole ").map(|i| i + 1).unwrap_or(rest.len());
    rest[..end].lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
}
