//! CPSA terms and the printer for the generated `defprotocol`.

use serde::Serialize;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Sort {
    Name,
    Text,
    Data,
    Skey,
    Akey,
    Mesg,
}

impl fmt::Display for Sort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Sort::Name => "name",
            Sort::Text => "text",
            Sort::Data => "data",
            Sort::Skey => "skey",
            Sort::Akey => "akey",
            Sort::Mesg => "mesg",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CTerm {
    Var(String, Sort),
    Tag(String),
    Cat(Vec<CTerm>),
    Enc(Vec<CTerm>, Box<CTerm>),
    Hash(Vec<CTerm>),
    Pubk(Box<CTerm>),
    Privk(Box<CTerm>),
    Ltk(Box<CTerm>, Box<CTerm>),
    Xor(Box<CTerm>, Box<CTerm>),
}

impl CTerm {
    /// Variables in order of first appearance.
    pub fn vars(&self, out: &mut Vec<(String, Sort)>) {
        match self {
            CTerm::Var(v, s) => {
                if !out.iter().any(|(x, _)| x == v) {
                    out.push((v.clone(), *s));
                }
            }
            CTerm::Tag(_) => {}
            CTerm::Cat(xs) | CTerm::Hash(xs) => xs.iter().for_each(|x| x.vars(out)),
            CTerm::Enc(xs, k) => {
                xs.iter().for_each(|x| x.vars(out));
                k.vars(out);
            }
            CTerm::Pubk(x) | CTerm::Privk(x) => x.vars(out),
            CTerm::Ltk(a, b) | CTerm::Xor(a, b) => {
                a.vars(out);
                b.vars(out);
            }
        }
    }

    pub fn uses_xor(&self) -> bool {
        match self {
            CTerm::Xor(..) => true,
            CTerm::Var(..) | CTerm::Tag(_) => false,
            CTerm::Cat(xs) | CTerm::Hash(xs) => xs.iter().any(CTerm::uses_xor),
            CTerm::Enc(xs, k) => xs.iter().any(CTerm::uses_xor) || k.uses_xor(),
            CTerm::Pubk(x) | CTerm::Privk(x) => x.uses_xor(),
            CTerm::Ltk(a, b) => a.uses_xor() || b.uses_xor(),
        }
    }

    /// One term for a list: the term itself, or `(cat ...)`.
    pub fn cat(mut xs: Vec<CTerm>) -> CTerm {
        if xs.len() == 1 {
            xs.pop().unwrap()
        } else {
            CTerm::Cat(xs)
        }
    }
}

impl fmt::Display for CTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn all(f: &mut fmt::Formatter<'_>, xs: &[CTerm]) -> fmt::Result {
            for x in xs {
                write!(f, " {x}")?;
            }
            Ok(())
        }
        match self {
            CTerm::Var(v, _) => write!(f, "{v}"),
            CTerm::Tag(t) => write!(f, "{t:?}"),
            CTerm::Cat(xs) => {
                write!(f, "(cat")?;
                all(f, xs)?;
                write!(f, ")")
            }
            // Table 2.2: an explicit cat for multi-part plaintexts.
            CTerm::Enc(xs, k) if xs.len() == 1 => write!(f, "(enc {} {k})", xs[0]),
            CTerm::Enc(xs, k) => write!(f, "(enc {} {k})", CTerm::Cat(xs.clone())),
            CTerm::Hash(xs) if xs.len() == 1 => write!(f, "(hash {})", xs[0]),
            CTerm::Hash(xs) => write!(f, "(hash {})", CTerm::Cat(xs.clone())),
            CTerm::Pubk(x) => write!(f, "(pubk {x})"),
            CTerm::Privk(x) => write!(f, "(privk {x})"),
            CTerm::Ltk(a, b) => write!(f, "(ltk {a} {b})"),
            CTerm::Xor(a, b) => write!(f, "(xor {a} {b})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    Send,
    Recv,
}

#[derive(Clone, Debug)]
pub struct Event {
    pub dir: Dir,
    /// The SPORE message number.
    pub step: usize,
    pub term: CTerm,
}

#[derive(Clone, Debug, Serialize)]
pub struct Opaque {
    pub var: String,
    /// The SPORE term the role receives without being able to read it.
    pub term: String,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub principal: String,
    pub name: String,
    pub events: Vec<Event>,
    pub uniq_orig: Vec<String>,
    pub opaque: Vec<Opaque>,
    /// Public keys the role learns from certificates that do not name the owner.
    pub unbound_keys: Vec<Opaque>,
}

impl Role {
    /// `(vars ...)` entries grouped by sort, in order of first appearance.
    pub fn vars(&self) -> Vec<(Sort, Vec<String>)> {
        let mut all = Vec::new();
        for e in &self.events {
            e.term.vars(&mut all);
        }
        let mut out: Vec<(Sort, Vec<String>)> = Vec::new();
        for sort in [Sort::Name, Sort::Text, Sort::Data, Sort::Skey, Sort::Akey, Sort::Mesg] {
            let vs: Vec<String> = all.iter().filter(|(_, s)| *s == sort).map(|(v, _)| v.clone()).collect();
            if !vs.is_empty() {
                out.push((sort, vs));
            }
        }
        out
    }
}

/// Listing 1 of the report.
pub const XOR_MACRO: &str = "(defmacro (xor a b)\n  (cat (enc a b) (enc b a)))";

/// Prints a `defprotocol` in the layout of the report's Listing 2.
pub fn print_protocol(name: &str, roles: &[Role], header: &[String]) -> String {
    let mut out = String::new();
    for h in header {
        out.push_str(&format!(";; {h}\n"));
    }
    if roles.iter().any(|r| r.events.iter().any(|e| e.term.uses_xor())) {
        out.push_str(XOR_MACRO);
        out.push_str("\n\n");
    }
    out.push_str(&format!("(defprotocol {name} basic"));
    for r in roles {
        out.push_str(&format!("\n  (defrole {}", r.name));
        for o in &r.opaque {
            out.push_str(&format!("\n    ;; {} = {} ({} cannot read it)", o.var, o.term, r.principal));
        }
        for o in &r.unbound_keys {
            out.push_str(&format!(
                "\n    ;; {} = {} as {} receives it: the certificate does not name the owner, so it is just some key",
                o.var, o.term, r.principal
            ));
        }
        let vars: Vec<String> = r
            .vars()
            .into_iter()
            .map(|(s, vs)| format!("({} {s})", vs.join(" ")))
            .collect();
        out.push_str(&format!("\n    (vars {})", vars.join(" ")));
        out.push_str("\n    (trace");
        for e in &r.events {
            let d = match e.dir {
                Dir::Send => "send",
                Dir::Recv => "recv",
            };
            out.push_str(&format!("\n      ({d} {})", e.term));
        }
        out.push(')');
        if !r.uniq_orig.is_empty() {
            out.push_str(&format!("\n    (uniq-orig {})", r.uniq_orig.join(" ")));
        }
        out.push(')');
    }
    out.push_str(")\n");
    out
}
