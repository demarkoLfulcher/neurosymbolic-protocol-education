//! The protocol AST produced by the parser: declarations, aliases and
//! numbered message steps in SPORE's Alice-and-Bob notation.

use serde::Serialize;
use std::fmt;

/// A message term in SPORE notation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Term {
    /// An identifier: `A`, `Na`, `Kab`, `K'ab`, `0`.
    Id(String),
    /// A function application `f(t1, ..., tn)`, e.g. `PK(B)`, `h(Ya)`, `succ(Nb)`.
    App(String, Vec<Term>),
    /// `{t1, ..., tn}k`.
    Enc(Vec<Term>, Box<Term>),
    /// `(t1, ..., tn)`, a parenthesised concatenation.
    Tuple(Vec<Term>),
    /// `a xor b`, `a + b` or `xor(a, b)`.
    Xor(Box<Term>, Box<Term>),
}

impl Term {
    /// Every identifier, including function names.
    pub fn idents(&self, out: &mut Vec<String>) {
        match self {
            Term::Id(x) => out.push(x.clone()),
            Term::App(f, xs) => {
                out.push(f.clone());
                xs.iter().for_each(|x| x.idents(out));
            }
            Term::Enc(xs, k) => {
                xs.iter().for_each(|x| x.idents(out));
                k.idents(out);
            }
            Term::Tuple(xs) => xs.iter().for_each(|x| x.idents(out)),
            Term::Xor(a, b) => {
                a.idents(out);
                b.idents(out);
            }
        }
    }

    /// Calls `f` on every subterm, outermost first.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Term)) {
        f(self);
        match self {
            Term::Id(_) => {}
            Term::App(_, xs) | Term::Tuple(xs) => xs.iter().for_each(|x| x.walk(f)),
            Term::Enc(xs, k) => {
                xs.iter().for_each(|x| x.walk(f));
                k.walk(f);
            }
            Term::Xor(a, b) => {
                a.walk(f);
                b.walk(f);
            }
        }
    }

    /// Replaces identifiers bound by `lookup`, recursively.
    pub fn substitute(&self, lookup: &dyn Fn(&str) -> Option<Term>) -> Term {
        match self {
            Term::Id(x) => lookup(x).unwrap_or_else(|| self.clone()),
            Term::App(f, xs) => Term::App(f.clone(), xs.iter().map(|x| x.substitute(lookup)).collect()),
            Term::Enc(xs, k) => Term::Enc(xs.iter().map(|x| x.substitute(lookup)).collect(), Box::new(k.substitute(lookup))),
            Term::Tuple(xs) => Term::Tuple(xs.iter().map(|x| x.substitute(lookup)).collect()),
            Term::Xor(a, b) => Term::Xor(Box::new(a.substitute(lookup)), Box::new(b.substitute(lookup))),
        }
    }
}

fn list(f: &mut fmt::Formatter<'_>, xs: &[Term]) -> fmt::Result {
    for (i, x) in xs.iter().enumerate() {
        if i > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{x}")?;
    }
    Ok(())
}

impl fmt::Display for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Term::Id(x) => write!(f, "{x}"),
            Term::App(g, xs) => {
                write!(f, "{g}(")?;
                list(f, xs)?;
                write!(f, ")")
            }
            Term::Enc(xs, k) => {
                write!(f, "{{")?;
                list(f, xs)?;
                write!(f, "}}{k}")
            }
            Term::Tuple(xs) => {
                write!(f, "(")?;
                list(f, xs)?;
                write!(f, ")")
            }
            Term::Xor(a, b) => write!(f, "{a} xor {b}"),
        }
    }
}

/// Prints a message (a top-level list of terms) in SPORE notation.
pub fn show_msg(ms: &[Term]) -> String {
    ms.iter().map(Term::to_string).collect::<Vec<_>>().join(", ")
}

/// `A, B, S : principal`
#[derive(Clone, Debug, Serialize)]
pub struct Decl {
    pub names: Vec<String>,
    pub ty: String,
    pub line: usize,
}

/// `alias K = f1(Ns, Na, B, Pa)` or `A computes Xa = h(...), (...)`.
#[derive(Clone, Debug)]
pub struct Alias {
    pub name: String,
    pub term: Term,
    /// The principal of a `computes` line.
    pub owner: Option<String>,
    pub line: usize,
    pub text: String,
}

/// `1. A -> B : msg`
#[derive(Clone, Debug)]
pub struct Step {
    /// Normalised label: 1, 2, 3, ... in order.
    pub label: usize,
    pub raw_label: String,
    pub from: String,
    pub to: String,
    pub msg: Vec<Term>,
    pub line: usize,
    /// The normalised source text of the line.
    pub text: String,
}

/// A line the rules could not read; the LLM is asked to rewrite it.
#[derive(Clone, Debug, Serialize)]
pub struct Informal {
    pub line: usize,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FixKind {
    /// A label such as `1..` was renumbered.
    Relabel,
    /// A wrapped line was joined to the line it continues.
    JoinedLine,
    /// Two terms written next to each other were separated by a comma.
    InsertedComma,
    /// `succNa` was read as `succ(Na)`.
    SplitApplication,
}

/// A repair the normalizer made, reported so that it can be checked.
#[derive(Clone, Debug, Serialize)]
pub struct Fix {
    pub line: usize,
    pub kind: FixKind,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct Spec {
    pub title: String,
    pub decls: Vec<Decl>,
    /// `A knows : A, B, S, Kas`
    pub knows: Vec<(String, Vec<String>)>,
    pub aliases: Vec<Alias>,
    pub informal: Vec<Informal>,
    pub steps: Vec<Step>,
    pub requirements: String,
    pub claimed_attacks: String,
    pub fixes: Vec<Fix>,
}

impl Spec {
    pub fn declared_type(&self, name: &str) -> Option<&str> {
        self.decls
            .iter()
            .rev()
            .find(|d| d.names.iter().any(|n| n == name))
            .map(|d| d.ty.as_str())
    }

    /// Principals that send or receive, in order of first appearance.
    pub fn participants(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in &self.steps {
            for p in [&s.from, &s.to] {
                if !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        out
    }

    /// The source text of the declarations and messages, for prompts.
    pub fn listing(&self) -> String {
        let mut out = String::new();
        for d in &self.decls {
            out.push_str(&format!("  {} : {}\n", d.names.join(", "), d.ty));
        }
        for (p, xs) in &self.knows {
            out.push_str(&format!("  {p} knows : {}\n", xs.join(", ")));
        }
        for a in &self.aliases {
            out.push_str(&format!("  {}\n", a.text));
        }
        for i in &self.informal {
            out.push_str(&format!("  {}\n", i.text));
        }
        for s in &self.steps {
            out.push_str(&format!("  {}. {} -> {} : {}\n", s.label, s.from, s.to, show_msg(&s.msg)));
        }
        out
    }
}
