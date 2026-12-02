//! Opt-in: every translated protocol loads in real CPSA. Set `CPSA_BIN` to a
//! CPSA 4 executable:
//!
//!     CPSA_BIN=~/Projects/auto-cpsa/bin/cpsa4 cargo test --no-default-features --test cpsa_load -- --nocapture
//!
//! Each model gets a point-of-view skeleton for every role (the skeleton
//! generator's job in the full pipeline) and a small step limit, so the test
//! checks that CPSA accepts the roles, not how long analysis takes.

mod common;
use common::{corpus, translate_gold};
use std::process::Command;

fn pov_skeletons(name: &str, cpsa: &str) -> String {
    // Re-read each role's vars line and bind every variable to itself.
    let mut out = String::new();
    let mut role = None;
    for line in cpsa.lines().map(str::trim) {
        if let Some(r) = line.strip_prefix("(defrole ") {
            role = Some(r.to_string());
        } else if let (Some(r), Some(vars)) = (&role, line.strip_prefix("(vars ")) {
            // "(a b s name) (na nb text))" -> groups without the closing paren of vars.
            let vars = vars.strip_suffix(')').unwrap();
            let names: Vec<&str> = vars
                .split(") (")
                .flat_map(|group| {
                    let ws: Vec<&str> = group.trim_matches(|c| c == '(' || c == ')').split_whitespace().collect();
                    ws[..ws.len() - 1].to_vec()
                })
                .collect();
            let maplets: Vec<String> = names.iter().map(|v| format!("({v} {v})")).collect();
            out.push_str(&format!(
                "\n(defskeleton {name}\n  (vars {vars})\n  (defstrandmax {r} {}))\n",
                maplets.join(" ")
            ));
            role = None;
        }
    }
    out
}

#[test]
fn every_translation_loads_in_cpsa() {
    let Ok(bin) = std::env::var("CPSA_BIN") else {
        eprintln!("CPSA_BIN not set; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("spore2cpsa-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut failed = Vec::new();
    for name in corpus() {
        let (t, _) = translate_gold(&name);
        let pname = spore_translator::protocol_name(&name);
        let model = format!("{}{}", t.cpsa, pov_skeletons(&pname, &t.cpsa));
        let input = dir.join(format!("{name}.scm"));
        std::fs::write(&input, &model).unwrap();
        let out = Command::new(&bin)
            .args(["--limit=50", "--time-limit=20", "-o"])
            .arg(dir.join(format!("{name}.out")))
            .arg(&input)
            .output()
            .expect("run CPSA");
        if !out.status.success() {
            failed.push(format!("{name}: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }
    eprintln!("CPSA loaded {} of {} models", corpus().len() - failed.len(), corpus().len());
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
