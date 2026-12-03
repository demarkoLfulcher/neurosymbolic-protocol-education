//! The CPSA model as the checker sees it: protocols, roles, skeletons and
//! message terms of CPSA's basic algebra.

use crate::checker::sexpr::Pos;
use std::fmt;

/// The sorts of CPSA's basic algebra.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Sort {
    Name,
    Text,
    Data,
    Skey,
    Akey,
    Mesg,
    Tag,
    Chan,
    Locn,
}

impl Sort {
    pub const ALL: [Sort; 9] = [
        Sort::Name,
        Sort::Text,
        Sort::Data,
        Sort::Skey,
        Sort::Akey,
        Sort::Mesg,
        Sort::Tag,
        Sort::Chan,
        Sort::Locn,
    ];

    /// Sorts whose values are atoms: what `uniq-orig` and `non-orig` accept.
    pub const ATOMS: [Sort; 5] = [Sort::Name, Sort::Text, Sort::Data, Sort::Skey, Sort::Akey];

    pub fn parse(s: &str) -> Option<Sort> {
        Some(match s {
            "name" => Sort::Name,
            "text" => Sort::Text,
            "data" => Sort::Data,
            "skey" => Sort::Skey,
            "akey" => Sort::Akey,
            "mesg" => Sort::Mesg,
            "tag" => Sort::Tag,
            "chan" => Sort::Chan,
            "locn" => Sort::Locn,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Sort::Name => "name",
            Sort::Text => "text",
            Sort::Data => "data",
            Sort::Skey => "skey",
            Sort::Akey => "akey",
            Sort::Mesg => "mesg",
            Sort::Tag => "tag",
            Sort::Chan => "chan",
            Sort::Locn => "locn",
        }
    }

    /// A phrase for messages: "a name", "an asymmetric key", ...
    pub fn describe(self) -> &'static str {
        match self {
            Sort::Name => "a name",
            Sort::Text => "a text value",
            Sort::Data => "a data value",
            Sort::Skey => "a symmetric key",
            Sort::Akey => "an asymmetric key",
            Sort::Mesg => "a compound message",
            Sort::Tag => "a tag constant",
            Sort::Chan => "a channel",
            Sort::Locn => "a state location",
        }
    }
}

impl fmt::Display for Sort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A message term. Arguments of key constructors are kept as general terms
/// so that a sort error such as `(pubk na)` can be represented and reported
/// by the solver instead of failing at load time.
#[derive(Clone, Debug)]
pub enum Term {
    Var(String, Pos),
    Tag(String, Pos),
    Cat(Vec<Term>, Pos),
    /// `(enc p1 ... pn key)`: the plaintext is the concatenation of the parts.
    Enc(Vec<Term>, Box<Term>, Pos),
    Hash(Vec<Term>, Pos),
    Pubk(Option<String>, Box<Term>, Pos),
    Privk(Option<String>, Box<Term>, Pos),
    Invk(Box<Term>, Pos),
    Ltk(Box<Term>, Box<Term>, Pos),
    Bltk(Box<Term>, Box<Term>, Pos),
}

impl Term {
    pub fn pos(&self) -> Pos {
        match self {
            Term::Var(_, p)
            | Term::Tag(_, p)
            | Term::Cat(_, p)
            | Term::Enc(_, _, p)
            | Term::Hash(_, p)
            | Term::Pubk(_, _, p)
            | Term::Privk(_, _, p)
            | Term::Invk(_, p)
            | Term::Ltk(_, _, p)
            | Term::Bltk(_, _, p) => *p,
        }
    }

    /// The sort a compound term has by construction, or `None` for a
    /// variable, whose sort comes from its declaration.
    pub fn constructed_sort(&self) -> Option<Sort> {
        Some(match self {
            Term::Var(..) => return None,
            Term::Tag(..) => Sort::Tag,
            Term::Cat(..) | Term::Enc(..) | Term::Hash(..) => Sort::Mesg,
            Term::Pubk(..) | Term::Privk(..) | Term::Invk(..) => Sort::Akey,
            Term::Ltk(..) | Term::Bltk(..) => Sort::Skey,
        })
    }

    /// Immediate subterms, keys included.
    pub fn children(&self) -> Vec<&Term> {
        match self {
            Term::Var(..) | Term::Tag(..) => vec![],
            Term::Cat(xs, _) | Term::Hash(xs, _) => xs.iter().collect(),
            Term::Enc(xs, k, _) => xs.iter().chain(std::iter::once(k.as_ref())).collect(),
            Term::Pubk(_, x, _) | Term::Privk(_, x, _) | Term::Invk(x, _) => vec![x],
            Term::Ltk(a, b, _) | Term::Bltk(a, b, _) => vec![a, b],
        }
    }

    /// Every variable occurrence, in left-to-right order.
    pub fn vars(&self) -> Vec<(&str, Pos)> {
        let mut out = Vec::new();
        self.collect_vars(&mut out);
        out
    }

    fn collect_vars<'a>(&'a self, out: &mut Vec<(&'a str, Pos)>) {
        if let Term::Var(v, p) = self {
            out.push((v, *p));
        }
        for c in self.children() {
            c.collect_vars(out);
        }
    }

    /// A position-free normal form used to compare terms. `invk` is pushed
    /// inward the way CPSA does: `(invk (pubk a))` is `(privk a)`.
    pub fn norm(&self) -> NTerm {
        match self {
            Term::Var(v, _) => NTerm::Var(v.clone()),
            Term::Tag(s, _) => NTerm::Tag(s.clone()),
            Term::Cat(xs, _) => NTerm::Cat(xs.iter().map(Term::norm).collect()),
            Term::Enc(xs, k, _) => {
                NTerm::Enc(xs.iter().map(Term::norm).collect(), Box::new(k.norm()))
            }
            Term::Hash(xs, _) => NTerm::Hash(xs.iter().map(Term::norm).collect()),
            Term::Pubk(t, x, _) => NTerm::Pubk(t.clone(), Box::new(x.norm())),
            Term::Privk(t, x, _) => NTerm::Privk(t.clone(), Box::new(x.norm())),
            Term::Invk(x, _) => match x.norm() {
                NTerm::Pubk(t, a) => NTerm::Privk(t, a),
                NTerm::Privk(t, a) => NTerm::Pubk(t, a),
                NTerm::Invk(k) => *k,
                k => NTerm::Invk(Box::new(k)),
            },
            Term::Ltk(a, b, _) => NTerm::Ltk(Box::new(a.norm()), Box::new(b.norm())),
            Term::Bltk(a, b, _) => NTerm::Bltk(Box::new(a.norm()), Box::new(b.norm())),
        }
    }
}

impl fmt::Display for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn list(f: &mut fmt::Formatter<'_>, head: &str, xs: &[&Term]) -> fmt::Result {
            write!(f, "({head}")?;
            for x in xs {
                write!(f, " {x}")?;
            }
            write!(f, ")")
        }
        match self {
            Term::Var(v, _) => write!(f, "{v}"),
            Term::Tag(s, _) => write!(f, "{s:?}"),
            Term::Cat(xs, _) => list(f, "cat", &xs.iter().collect::<Vec<_>>()),
            Term::Enc(xs, k, _) => {
                let mut all: Vec<&Term> = xs.iter().collect();
                all.push(k);
                list(f, "enc", &all)
            }
            Term::Hash(xs, _) => list(f, "hash", &xs.iter().collect::<Vec<_>>()),
            Term::Pubk(Some(t), x, _) => write!(f, "(pubk {t:?} {x})"),
            Term::Pubk(None, x, _) => write!(f, "(pubk {x})"),
            Term::Privk(Some(t), x, _) => write!(f, "(privk {t:?} {x})"),
            Term::Privk(None, x, _) => write!(f, "(privk {x})"),
            Term::Invk(x, _) => write!(f, "(invk {x})"),
            Term::Ltk(a, b, _) => write!(f, "(ltk {a} {b})"),
            Term::Bltk(a, b, _) => write!(f, "(bltk {a} {b})"),
        }
    }
}

/// Position-free term, compared structurally.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NTerm {
    Var(String),
    Tag(String),
    Cat(Vec<NTerm>),
    Enc(Vec<NTerm>, Box<NTerm>),
    Hash(Vec<NTerm>),
    Pubk(Option<String>, Box<NTerm>),
    Privk(Option<String>, Box<NTerm>),
    Invk(Box<NTerm>),
    Ltk(Box<NTerm>, Box<NTerm>),
    Bltk(Box<NTerm>, Box<NTerm>),
}

impl NTerm {
    /// CPSA's `carriedBy t self`: `t` can be extracted from `self` by
    /// splitting concatenations and decrypting with the right key.
    pub fn carries(&self, t: &NTerm) -> bool {
        self == t
            || match self {
                NTerm::Cat(xs) | NTerm::Enc(xs, _) => xs.iter().any(|x| x.carries(t)),
                _ => false,
            }
    }

    /// `t` occurs anywhere in `self`, including under keys and hashes.
    pub fn contains(&self, t: &NTerm) -> bool {
        if self == t {
            return true;
        }
        match self {
            NTerm::Var(_) | NTerm::Tag(_) => false,
            NTerm::Cat(xs) | NTerm::Hash(xs) => xs.iter().any(|x| x.contains(t)),
            NTerm::Enc(xs, k) => xs.iter().any(|x| x.contains(t)) || k.contains(t),
            NTerm::Pubk(_, x) | NTerm::Privk(_, x) | NTerm::Invk(x) => x.contains(t),
            NTerm::Ltk(a, b) | NTerm::Bltk(a, b) => a.contains(t) || b.contains(t),
        }
    }

    pub fn has_var(&self, v: &str) -> bool {
        self.contains(&NTerm::Var(v.to_string()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    Send,
    Recv,
}

impl fmt::Display for Dir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Dir::Send => "send",
            Dir::Recv => "recv",
        })
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub dir: Dir,
    pub chan: Option<Term>,
    pub msg: Term,
    pub pos: Pos,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.chan {
            Some(c) => write!(f, "({} {} {})", self.dir, c, self.msg),
            None => write!(f, "({} {})", self.dir, self.msg),
        }
    }
}

#[derive(Clone, Debug)]
pub struct VarDecl {
    pub name: String,
    /// `None` when the sort name was not recognised (already reported).
    pub sort: Option<Sort>,
    pub pos: Pos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnKind {
    NonOrig,
    PenNonOrig,
    UniqOrig,
    UniqGen,
    Absent,
    Conf,
    Auth,
}

impl AnnKind {
    pub fn parse(s: &str) -> Option<AnnKind> {
        Some(match s {
            "non-orig" => AnnKind::NonOrig,
            "pen-non-orig" => AnnKind::PenNonOrig,
            "uniq-orig" => AnnKind::UniqOrig,
            "uniq-gen" => AnnKind::UniqGen,
            "absent" => AnnKind::Absent,
            "conf" => AnnKind::Conf,
            "auth" => AnnKind::Auth,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AnnKind::NonOrig => "non-orig",
            AnnKind::PenNonOrig => "pen-non-orig",
            AnnKind::UniqOrig => "uniq-orig",
            AnnKind::UniqGen => "uniq-gen",
            AnnKind::Absent => "absent",
            AnnKind::Conf => "conf",
            AnnKind::Auth => "auth",
        }
    }
}

/// One entry of an annotation such as `(non-orig (privk a) (privk b))`.
#[derive(Clone, Debug)]
pub struct Annotation {
    pub kind: AnnKind,
    pub term: Term,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub name: String,
    pub pos: Pos,
    pub vars: Vec<VarDecl>,
    pub trace: Vec<Event>,
    pub annotations: Vec<Annotation>,
}

impl Role {
    pub fn declared_sort(&self, v: &str) -> Option<Sort> {
        self.vars.iter().find(|d| d.name == v).and_then(|d| d.sort)
    }
}

#[derive(Clone, Debug)]
pub struct Protocol {
    pub name: String,
    pub algebra: String,
    pub pos: Pos,
    pub roles: Vec<Role>,
}

impl Protocol {
    pub fn role(&self, name: &str) -> Option<&Role> {
        self.roles.iter().find(|r| r.name == name)
    }
}

#[derive(Clone, Debug)]
pub struct Maplet {
    /// The role-side term (normally a role variable).
    pub role_term: Term,
    /// The skeleton-side term it is bound to.
    pub image: Term,
    pub pos: Pos,
}

#[derive(Clone, Debug)]
pub enum InstanceKind {
    /// `(defstrand role height ...)`; `height` is `None` for `defstrandmax`.
    Strand {
        role: String,
        height: Option<i64>,
    },
    Listener(Term),
}

#[derive(Clone, Debug)]
pub struct Instance {
    pub kind: InstanceKind,
    pub maplets: Vec<Maplet>,
    pub pos: Pos,
    /// The source text, for messages.
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeRef {
    pub strand: i64,
    pub index: i64,
}

#[derive(Clone, Debug)]
pub struct Precedes {
    pub before: NodeRef,
    pub after: NodeRef,
    pub pos: Pos,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Skeleton {
    pub protocol: String,
    /// 1-based position among the file's skeletons.
    pub index: usize,
    pub pos: Pos,
    pub vars: Vec<VarDecl>,
    pub instances: Vec<Instance>,
    pub annotations: Vec<Annotation>,
    pub precedes: Vec<Precedes>,
    /// CPSA output fields, present when the file is CPSA's output.
    pub label: Option<i64>,
    pub is_shape: bool,
    /// `(traces ...)`: instantiated traces, one per instance.
    pub traces: Vec<Vec<(Dir, String)>>,
}

#[derive(Clone, Debug, Default)]
pub struct Model {
    pub protocols: Vec<Protocol>,
    pub skeletons: Vec<Skeleton>,
}

impl Model {
    /// The protocol a skeleton refers to: the latest definition with that
    /// name that precedes it in the file.
    pub fn protocol_for(&self, sk: &Skeleton) -> Option<&Protocol> {
        self.protocols
            .iter()
            .rfind(|p| p.name == sk.protocol && p.pos.line <= sk.pos.line)
            .or_else(|| self.protocols.iter().find(|p| p.name == sk.protocol))
    }
}
