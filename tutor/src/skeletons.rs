//! The skeleton generator (report §2.4.3). It is deterministic and adds the
//! same kinds of skeleton to every model, so neither students nor the
//! language model have to write one:
//!
//! * a **point of view** per role: that role's strand at full height;
//! * a **combination** for every set of two or more roles: their strands
//!   share variables, so they belong to the same session;
//! * a **leak check** per freshly generated value (`uniq-orig`): the
//!   originating role's strand plus a listener for the value.
//!
//! Every skeleton makes the long-term keys of the principals it names
//! `non-orig` (private keys and `ltk`s that the roles never send in readable
//! form).

use cpsa_z3_checker::model::{AnnKind, NTerm, Protocol, Role, Sort, Term};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SkelKind {
    PointOfView { role: String },
    Combination { roles: Vec<String> },
    LeakCheck { role: String, value: String },
}

#[derive(Clone, Debug, Serialize)]
pub struct Skel {
    pub kind: SkelKind,
    /// Short file-friendly name: `pov-c`, `combo-c-server`, `leak-n2`.
    pub name: String,
    pub title: String,
    pub text: String,
}

/// Variables a role uses (CPSA drops declared but unused ones), in
/// declaration order, with their sorts.
fn used_vars(r: &Role) -> Vec<(String, Sort)> {
    let mut used = BTreeSet::new();
    for e in &r.trace {
        for (v, _) in e.msg.vars() {
            used.insert(v.to_string());
        }
        if let Some(c) = &e.chan {
            for (v, _) in c.vars() {
                used.insert(v.to_string());
            }
        }
    }
    r.vars
        .iter()
        .filter(|d| used.contains(&d.name))
        .filter_map(|d| d.sort.map(|s| (d.name.clone(), s)))
        .collect()
}

fn print_vars(vars: &[(String, Sort)]) -> String {
    let mut groups: Vec<(Sort, Vec<&str>)> = Vec::new();
    for (v, s) in vars {
        match groups.iter_mut().find(|(t, _)| t == s) {
            Some((_, vs)) => vs.push(v),
            None => groups.push((*s, vec![v])),
        }
    }
    groups.iter().map(|(s, vs)| format!("({} {s})", vs.join(" "))).collect::<Vec<_>>().join(" ")
}

fn collect_keys(t: &Term, privk: &mut bool, ltks: &mut Vec<(String, String)>) {
    match t {
        Term::Pubk(..) | Term::Privk(..) => *privk = true,
        Term::Ltk(a, b, _) => {
            if let (Term::Var(a, _), Term::Var(b, _)) = (a.as_ref(), b.as_ref()) {
                if !ltks.contains(&(a.clone(), b.clone())) {
                    ltks.push((a.clone(), b.clone()));
                }
            }
        }
        _ => {}
    }
    for c in t.children() {
        collect_keys(c, privk, ltks);
    }
}

/// `non-orig` assumptions for a skeleton over `roles` with `vars`.
fn non_orig(p: &Protocol, roles: &[&Role], vars: &[(String, Sort)]) -> Vec<String> {
    let mut privk = false;
    let mut ltks = Vec::new();
    for r in &p.roles {
        for e in &r.trace {
            collect_keys(&e.msg, &mut privk, &mut ltks);
        }
    }
    let names: Vec<&str> = vars.iter().filter(|(_, s)| *s == Sort::Name).map(|(v, _)| v.as_str()).collect();
    let mut out: Vec<(String, NTerm)> = Vec::new();
    if privk {
        for n in &names {
            out.push((
                format!("(privk {n})"),
                NTerm::Privk(None, Box::new(NTerm::Var(n.to_string()))),
            ));
        }
    }
    for (a, b) in ltks {
        if names.contains(&a.as_str()) && names.contains(&b.as_str()) {
            out.push((
                format!("(ltk {a} {b})"),
                NTerm::Ltk(Box::new(NTerm::Var(a.clone())), Box::new(NTerm::Var(b.clone()))),
            ));
        }
    }
    // A key that some included strand sends in readable form cannot be
    // assumed secret (CPSA would reject the skeleton).
    out.into_iter()
        .filter(|(_, k)| !roles.iter().any(|r| r.trace.iter().any(|e| e.msg.norm().carries(k))))
        .map(|(s, _)| s)
        .collect()
}

fn strand(r: &Role, rename: &dyn Fn(&str) -> String) -> String {
    let maplets: Vec<String> = used_vars(r).iter().map(|(v, _)| format!("({v} {})", rename(v))).collect();
    format!("(defstrandmax {} {})", r.name, maplets.join(" "))
}

fn skeleton(p: &Protocol, comment: &str, roles: &[&Role], extra: &[String]) -> String {
    // Union of the roles' variables; a name used with two sorts gets a
    // role-specific variable.
    let mut vars: Vec<(String, Sort)> = Vec::new();
    let mut strands = Vec::new();
    for r in roles {
        let mine = used_vars(r);
        let clash: BTreeSet<String> = mine
            .iter()
            .filter(|(v, s)| vars.iter().any(|(w, t)| w == v && t != s))
            .map(|(v, _)| v.clone())
            .collect();
        let rn = r.name.clone();
        let rename = move |v: &str| if clash.contains(v) { format!("{v}-{rn}") } else { v.to_string() };
        for (v, s) in &mine {
            let name = rename(v);
            if !vars.iter().any(|(w, _)| *w == name) {
                vars.push((name, *s));
            }
        }
        strands.push(strand(r, &rename));
    }
    let mut out = format!(";; {comment}\n(defskeleton {}\n  (vars {})", p.name, print_vars(&vars));
    for s in strands {
        out.push_str(&format!("\n  {s}"));
    }
    for e in extra {
        out.push_str(&format!("\n  {e}"));
    }
    let nons = non_orig(p, roles, &vars);
    if !nons.is_empty() {
        out.push_str(&format!("\n  (non-orig {})", nons.join(" ")));
    }
    out.push_str(")\n");
    out
}

fn subsets(n: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    for mask in 1u32..(1 << n) {
        let set: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
        if set.len() >= 2 {
            out.push(set);
        }
    }
    out.sort_by_key(|s| (s.len(), s.clone()));
    out
}

/// All skeletons for a protocol, in a fixed order: points of view,
/// combinations, leak checks.
pub fn generate(p: &Protocol) -> Vec<Skel> {
    let mut out = Vec::new();
    for r in &p.roles {
        out.push(Skel {
            kind: SkelKind::PointOfView { role: r.name.clone() },
            name: format!("pov-{}", r.name),
            title: format!("Point of view: {}", r.name),
            text: skeleton(p, &format!("Point of view: {}", r.name), &[r], &[]),
        });
    }
    // With many roles, keep pairs and the whole set only.
    let n = p.roles.len();
    for set in subsets(n) {
        if n > 4 && set.len() != 2 && set.len() != n {
            continue;
        }
        let roles: Vec<&Role> = set.iter().map(|i| &p.roles[*i]).collect();
        let names: Vec<String> = roles.iter().map(|r| r.name.clone()).collect();
        out.push(Skel {
            kind: SkelKind::Combination { roles: names.clone() },
            name: format!("combo-{}", names.join("-")),
            title: format!("Combination: {}", names.join(" + ")),
            text: skeleton(p, &format!("Combination: {}", names.join(" + ")), &roles, &[]),
        });
    }
    for r in &p.roles {
        for a in r.annotations.iter().filter(|a| a.kind == AnnKind::UniqOrig) {
            if let Term::Var(v, _) = &a.term {
                out.push(Skel {
                    kind: SkelKind::LeakCheck { role: r.name.clone(), value: v.clone() },
                    name: format!("leak-{v}"),
                    title: format!("Leak check: {v}"),
                    text: skeleton(p, &format!("Leak check: {v}"), &[r], &[format!("(deflistener {v})")]),
                });
            }
        }
    }
    out
}
