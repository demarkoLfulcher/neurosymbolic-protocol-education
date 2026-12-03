//! From S-expressions to a [`Model`]: macro expansion and the structural
//! checks that need no solver (malformed forms, unknown operators, unknown
//! protocols and roles, unsupported CPSA features).
//!
//! The loader keeps going after an error so that one run reports as much as
//! possible; whatever loads is handed to the Z3 encoder.

use crate::checker::diagnostics::{Check, Diagnostic, Location, Scope, Site};
use crate::checker::model::*;
use crate::checker::sexpr::{Pos, SExpr};
use std::collections::HashMap;

const MAX_MACRO_DEPTH: usize = 200;

struct Macro {
    params: Vec<String>,
    body: SExpr,
}

/// Expands `defmacro` definitions, as CPSA does when it reads a file.
/// Macro definitions are removed from the output.
#[allow(clippy::result_large_err)]
pub fn expand_macros(forms: Vec<SExpr>) -> Result<Vec<SExpr>, Diagnostic> {
    let mut macros: HashMap<String, Macro> = HashMap::new();
    let mut out = Vec::new();
    for form in forms {
        if form.head() == Some("defmacro") {
            let items = form.as_list().unwrap_or(&[]);
            let sig = items.get(1).and_then(SExpr::as_list);
            let name = sig.and_then(|s| s.first()).and_then(SExpr::as_sym);
            let params: Option<Vec<String>> = sig.map(|s| {
                s.iter()
                    .skip(1)
                    .filter_map(|p| p.as_sym().map(str::to_string))
                    .collect()
            });
            match (name, params, items.get(2), items.len()) {
                (Some(name), Some(params), Some(body), 3) => {
                    let body = expand(body, &macros, 0)?;
                    macros.insert(name.to_string(), Macro { params, body });
                }
                _ => {
                    return Err(Diagnostic::error(
                        Check::Syntax,
                        Location::file(form.pos()),
                        "malformed defmacro; expected (defmacro (name params...) body)",
                    ))
                }
            }
        } else {
            match expand(&form, &macros, 0)? {
                SExpr::List(xs, _) if xs.first().and_then(SExpr::as_sym) == Some("^") => {
                    out.extend(xs.into_iter().skip(1))
                }
                e => out.push(e),
            }
        }
    }
    Ok(out)
}

#[allow(clippy::result_large_err)]
fn expand(x: &SExpr, macros: &HashMap<String, Macro>, depth: usize) -> Result<SExpr, Diagnostic> {
    if depth > MAX_MACRO_DEPTH {
        return Err(Diagnostic::error(
            Check::Syntax,
            Location::file(x.pos()),
            "macro expansion does not terminate",
        ));
    }
    let SExpr::List(items, pos) = x else {
        return Ok(x.clone());
    };
    if let Some(m) = x.head().and_then(|h| macros.get(h)) {
        if m.params.len() == items.len() - 1 {
            let args: Vec<SExpr> = items[1..]
                .iter()
                .map(|a| expand(a, macros, depth + 1))
                .collect::<Result<_, _>>()?;
            let subst: HashMap<&str, &SExpr> = m
                .params
                .iter()
                .map(String::as_str)
                .zip(args.iter())
                .collect();
            let body = substitute(&m.body, &subst, *pos);
            return expand(&body, macros, depth + 1);
        }
    }
    // `(^ x y ...)` in an expansion splices x y ... into the enclosing list.
    let mut out = Vec::with_capacity(items.len());
    for i in items {
        let e = expand(i, macros, depth + 1)?;
        match e {
            SExpr::List(xs, _) if xs.first().and_then(SExpr::as_sym) == Some("^") => {
                out.extend(xs.into_iter().skip(1))
            }
            e => out.push(e),
        }
    }
    Ok(SExpr::List(out, *pos))
}

/// Substitutes macro arguments; the expansion takes the position of the call
/// so that diagnostics point at the use, not at the macro definition.
fn substitute(x: &SExpr, subst: &HashMap<&str, &SExpr>, pos: Pos) -> SExpr {
    match x {
        SExpr::Sym(s, _) => match subst.get(s.as_str()) {
            Some(a) => (*a).clone(),
            None => SExpr::Sym(s.clone(), pos),
        },
        SExpr::Str(s, _) => SExpr::Str(s.clone(), pos),
        SExpr::Num(n, _) => SExpr::Num(*n, pos),
        SExpr::List(xs, _) => {
            SExpr::List(xs.iter().map(|i| substitute(i, subst, pos)).collect(), pos)
        }
    }
}

pub struct Loader {
    pub diags: Vec<Diagnostic>,
    unsupported_protocols: Vec<String>,
}

/// Loads a whole file. Returns the model and the structural diagnostics.
pub fn load(forms: &[SExpr]) -> (Model, Vec<Diagnostic>) {
    let mut l = Loader {
        diags: vec![],
        unsupported_protocols: vec![],
    };
    let mut model = Model::default();
    let mut skeleton_count = 0;
    for form in forms {
        match form.head() {
            Some("defprotocol") => {
                if let Some(p) = l.protocol(form) {
                    model.protocols.push(p);
                }
            }
            Some("defskeleton") => {
                skeleton_count += 1;
                if let Some(sk) = l.skeleton(form, skeleton_count, &model) {
                    model.skeletons.push(sk);
                }
            }
            Some("herald") | Some("comment") => {}
            Some("defgoal") | Some("defpreskeleton") | Some("include") => {
                l.diags.push(Diagnostic::warning(
                    Check::Unsupported,
                    Location::file(form.pos()),
                    format!("{} is not checked", form.head().unwrap_or("")),
                ));
            }
            _ => l.diags.push(Diagnostic::error(
                Check::Syntax,
                Location::file(form.pos()),
                format!("unexpected top-level form {}", short(form)),
            )),
        }
    }
    (model, l.diags)
}

fn short(x: &SExpr) -> String {
    let s = x.to_string();
    if s.chars().count() > 60 {
        format!("{}...", s.chars().take(57).collect::<String>())
    } else {
        s
    }
}

/// The value list of the first `(key ...)` entry in an association list.
fn assoc<'a>(items: &'a [SExpr], key: &str) -> Vec<&'a [SExpr]> {
    items
        .iter()
        .filter(|i| i.head() == Some(key))
        .map(|i| &i.as_list().unwrap()[1..])
        .collect()
}

impl Loader {
    fn unsupported_count(&self) -> usize {
        self.diags
            .iter()
            .filter(|d| d.check == Check::Unsupported)
            .count()
    }

    fn err(&mut self, check: Check, loc: Location, msg: impl Into<String>) {
        self.diags.push(Diagnostic::error(check, loc, msg));
    }

    fn protocol(&mut self, form: &SExpr) -> Option<Protocol> {
        let items = form.as_list().unwrap();
        let (Some(name), Some(alg)) = (
            items.get(1).and_then(SExpr::as_sym),
            items.get(2).and_then(SExpr::as_sym),
        ) else {
            self.err(
                Check::Syntax,
                Location::file(form.pos()),
                "malformed defprotocol; expected (defprotocol name basic roles...)",
            );
            return None;
        };
        let loc = Location {
            scope: Scope::Protocol {
                protocol: name.to_string(),
            },
            site: Site::Whole,
            pos: form.pos(),
        };
        if alg != "basic" {
            self.diags.push(Diagnostic::error(
                Check::Unsupported,
                loc,
                format!("algebra {alg} is not supported; only the basic algebra is checked"),
            ));
            self.unsupported_protocols.push(name.to_string());
            return None;
        }
        if items.iter().any(|i| i.head() == Some("lang")) {
            self.diags.push(Diagnostic::error(
                Check::Unsupported,
                loc,
                "custom signatures (lang) are not supported",
            ));
            self.unsupported_protocols.push(name.to_string());
            return None;
        }
        let unsupported_before = self.unsupported_count();
        let mut roles = Vec::new();
        for item in &items[3..] {
            if item.head() == Some("defrole") {
                if let Some(r) = self.role(name, item) {
                    if roles.iter().any(|x: &Role| x.name == r.name) {
                        self.err(
                            Check::Syntax,
                            Location {
                                scope: Scope::Role {
                                    protocol: name.into(),
                                    role: r.name.clone(),
                                },
                                site: Site::Whole,
                                pos: r.pos,
                            },
                            format!("role {} is defined twice", r.name),
                        );
                    }
                    roles.push(r);
                }
            }
        }
        // A role with an unsupported event was loaded without it; checking
        // that truncated role would only produce misleading errors.
        if self.unsupported_count() > unsupported_before {
            self.unsupported_protocols.push(name.to_string());
            return None;
        }
        Some(Protocol {
            name: name.to_string(),
            algebra: alg.to_string(),
            pos: form.pos(),
            roles,
        })
    }

    fn vars(&mut self, decls: &[SExpr], loc: &Location) -> Vec<VarDecl> {
        let mut out = Vec::new();
        for d in decls {
            let names = d.as_list().unwrap_or(&[]);
            let Some((sort_x, vs)) = names.split_last() else {
                self.err(
                    Check::Syntax,
                    Location {
                        pos: d.pos(),
                        ..loc.clone()
                    },
                    format!("malformed declaration {d}"),
                );
                continue;
            };
            let sort = match sort_x.as_sym() {
                Some(s) => match Sort::parse(s) {
                    Some(s) => Some(s),
                    None => {
                        self.err(
                            Check::Syntax,
                            Location { pos: sort_x.pos(), ..loc.clone() },
                            format!("unknown sort {s} in {d}; the basic algebra has name, text, data, skey, akey, mesg, tag, chan, locn"),
                        );
                        None
                    }
                },
                None => {
                    self.err(
                        Check::Syntax,
                        Location {
                            pos: d.pos(),
                            ..loc.clone()
                        },
                        format!("malformed declaration {d}"),
                    );
                    None
                }
            };
            if vs.is_empty() {
                self.err(
                    Check::Syntax,
                    Location {
                        pos: d.pos(),
                        ..loc.clone()
                    },
                    format!("declaration {d} names no variables"),
                );
            }
            for v in vs {
                match v.as_sym() {
                    Some(name) => out.push(VarDecl {
                        name: name.to_string(),
                        sort,
                        pos: v.pos(),
                    }),
                    None => self.err(
                        Check::Syntax,
                        Location {
                            pos: v.pos(),
                            ..loc.clone()
                        },
                        format!("{v} is not a variable name"),
                    ),
                }
            }
        }
        out
    }

    pub fn term(&mut self, x: &SExpr, loc: &Location) -> Option<Term> {
        let here = |p: Pos| Location {
            pos: p,
            ..loc.clone()
        };
        match x {
            SExpr::Sym(s, p) => Some(Term::Var(s.clone(), *p)),
            SExpr::Str(s, p) => Some(Term::Tag(s.clone(), *p)),
            SExpr::Num(n, p) => {
                self.err(
                    Check::Syntax,
                    here(*p),
                    format!("the number {n} is not a term of the basic algebra"),
                );
                None
            }
            SExpr::List(items, p) => {
                let p = *p;
                let Some(op) = x.head() else {
                    self.err(Check::Syntax, here(p), format!("malformed term {x}"));
                    return None;
                };
                let args = &items[1..];
                let sub = |l: &mut Loader, xs: &[SExpr]| -> Option<Vec<Term>> {
                    let ts: Vec<Option<Term>> = xs.iter().map(|a| l.term(a, loc)).collect();
                    ts.into_iter().collect()
                };
                let arity = |l: &mut Loader, ok: bool, want: &str| -> bool {
                    if !ok {
                        l.err(
                            Check::Syntax,
                            here(p),
                            format!("malformed {op} in {x}; expected {want}"),
                        );
                    }
                    ok
                };
                match op {
                    "cat" => {
                        if !arity(self, !args.is_empty(), "(cat t1 t2 ...)") {
                            return None;
                        }
                        Some(Term::Cat(sub(self, args)?, p))
                    }
                    "enc" => {
                        if !arity(self, args.len() >= 2, "(enc t1 ... key)") {
                            return None;
                        }
                        let mut ts = sub(self, args)?;
                        let key = ts.pop().unwrap();
                        Some(Term::Enc(ts, Box::new(key), p))
                    }
                    "hash" => {
                        if !arity(self, !args.is_empty(), "(hash t1 ...)") {
                            return None;
                        }
                        Some(Term::Hash(sub(self, args)?, p))
                    }
                    "pubk" | "privk" => {
                        let (tag, arg) = match args {
                            [a] => (None, a),
                            [SExpr::Str(t, _), a] => (Some(t.clone()), a),
                            _ => {
                                arity(
                                    self,
                                    false,
                                    &format!("({op} name) or ({op} \"label\" name)"),
                                );
                                return None;
                            }
                        };
                        let a = Box::new(self.term(arg, loc)?);
                        Some(if op == "pubk" {
                            Term::Pubk(tag, a, p)
                        } else {
                            Term::Privk(tag, a, p)
                        })
                    }
                    "invk" => {
                        if !arity(self, args.len() == 1, "(invk key)") {
                            return None;
                        }
                        Some(Term::Invk(Box::new(self.term(&args[0], loc)?), p))
                    }
                    "ltk" | "bltk" => {
                        if !arity(self, args.len() == 2, &format!("({op} name name)")) {
                            return None;
                        }
                        let a = Box::new(self.term(&args[0], loc)?);
                        let b = Box::new(self.term(&args[1], loc)?);
                        Some(if op == "ltk" {
                            Term::Ltk(a, b, p)
                        } else {
                            Term::Bltk(a, b, p)
                        })
                    }
                    "gen" | "exp" | "mul" | "rec" | "one" => {
                        self.err(Check::Unsupported, here(p), format!("{op} belongs to the Diffie-Hellman algebra, which is not supported"));
                        None
                    }
                    _ => {
                        self.err(Check::Syntax, here(p), format!("unknown operator {op} in {x}; the basic algebra has cat, enc, hash, pubk, privk, invk, ltk, bltk"));
                        None
                    }
                }
            }
        }
    }

    fn annotations(&mut self, items: &[SExpr], loc: &Location) -> Vec<Annotation> {
        let mut out = Vec::new();
        for item in items {
            let Some(kind) = item.head().and_then(AnnKind::parse) else {
                continue;
            };
            let aloc = Location {
                site: Site::Annotation {
                    annotation: kind.as_str().to_string(),
                },
                pos: item.pos(),
                ..loc.clone()
            };
            for x in &item.as_list().unwrap()[1..] {
                let entries: Vec<&SExpr> = match (kind, x) {
                    // (non-orig (2 k)) gives a position; (absent (x y)) a pair.
                    (AnnKind::NonOrig | AnnKind::PenNonOrig, SExpr::List(xs, _))
                        if xs.len() == 2 && matches!(xs[0], SExpr::Num(..)) =>
                    {
                        vec![&xs[1]]
                    }
                    (AnnKind::Absent, SExpr::List(xs, _)) if xs.len() == 2 => xs.iter().collect(),
                    _ => vec![x],
                };
                for e in entries {
                    if let Some(term) = self.term(e, &aloc) {
                        out.push(Annotation { kind, term });
                    }
                }
            }
        }
        out
    }

    fn role(&mut self, protocol: &str, form: &SExpr) -> Option<Role> {
        let items = form.as_list().unwrap();
        let name = items.get(1).and_then(SExpr::as_sym);
        let vars = items.get(2).filter(|x| x.head() == Some("vars"));
        let trace = items.get(3).filter(|x| x.head() == Some("trace"));
        let (Some(name), Some(vars), Some(trace)) = (name, vars, trace) else {
            self.err(
                Check::Syntax,
                Location {
                    scope: Scope::Protocol {
                        protocol: protocol.into(),
                    },
                    site: Site::Whole,
                    pos: form.pos(),
                },
                "malformed defrole; expected (defrole name (vars ...) (trace ...) ...)",
            );
            return None;
        };
        let loc = Location {
            scope: Scope::Role {
                protocol: protocol.into(),
                role: name.into(),
            },
            site: Site::Vars,
            pos: form.pos(),
        };
        let vars = self.vars(&vars.as_list().unwrap()[1..], &loc);
        let mut events = Vec::new();
        let evs = &trace.as_list().unwrap()[1..];
        if evs.is_empty() {
            self.err(
                Check::Syntax,
                Location {
                    site: Site::Whole,
                    ..loc.clone()
                },
                "a role trace needs at least one event",
            );
        }
        for (i, ev) in evs.iter().enumerate() {
            let eloc = Location {
                site: Site::Event {
                    number: i + 1,
                    event: ev.to_string(),
                },
                pos: ev.pos(),
                ..loc.clone()
            };
            let dir = match ev.head() {
                Some("send") => Dir::Send,
                Some("recv") => Dir::Recv,
                Some(h @ ("init" | "tran" | "obsv" | "load" | "stor" | "cheq")) => {
                    self.err(
                        Check::Unsupported,
                        eloc,
                        format!("state event {h} is not supported"),
                    );
                    continue;
                }
                _ => {
                    self.err(
                        Check::Syntax,
                        eloc,
                        format!("expected (send ...) or (recv ...), found {}", short(ev)),
                    );
                    continue;
                }
            };
            let args = &ev.as_list().unwrap()[1..];
            let (chan, msg) = match args {
                [m] => (None, m),
                [c, m] => (Some(c), m),
                _ => {
                    self.err(
                        Check::Syntax,
                        eloc,
                        format!("malformed event {}", short(ev)),
                    );
                    continue;
                }
            };
            let chan = match chan {
                Some(c) => match self.term(c, &eloc) {
                    Some(t) => Some(t),
                    None => continue,
                },
                None => None,
            };
            if let Some(msg) = self.term(msg, &eloc) {
                events.push(Event {
                    dir,
                    chan,
                    msg,
                    pos: ev.pos(),
                });
            }
        }
        let annotations = self.annotations(&items[4..], &loc);
        Some(Role {
            name: name.to_string(),
            pos: form.pos(),
            vars,
            trace: events,
            annotations,
        })
    }

    fn skeleton(&mut self, form: &SExpr, index: usize, model: &Model) -> Option<Skeleton> {
        let items = form.as_list().unwrap();
        let protocol = items
            .get(1)
            .and_then(SExpr::as_sym)
            .unwrap_or("?")
            .to_string();
        let loc = Location {
            scope: Scope::Skeleton {
                protocol: protocol.clone(),
                index,
            },
            site: Site::Whole,
            pos: form.pos(),
        };
        let vars_form = items.get(2).filter(|x| x.head() == Some("vars"));
        let Some(vars_form) = vars_form else {
            self.err(
                Check::Syntax,
                loc,
                "malformed defskeleton; expected (defskeleton protocol (vars ...) ...)",
            );
            return None;
        };
        if self.unsupported_protocols.contains(&protocol) {
            return None;
        }
        let Some(prot) = model.protocols.iter().rev().find(|p| p.name == protocol) else {
            self.err(
                Check::Skeleton,
                loc,
                format!("no protocol named {protocol} is defined before this skeleton"),
            );
            return None;
        };
        let vars = self.vars(
            &vars_form.as_list().unwrap()[1..],
            &Location {
                site: Site::Vars,
                ..loc.clone()
            },
        );
        let rest = &items[3..];
        let mut instances = Vec::new();
        for item in rest {
            let head = item.head();
            if !matches!(head, Some("defstrand" | "defstrandmax" | "deflistener")) {
                continue;
            }
            let n = instances.len();
            let sloc = Location {
                site: Site::Strand {
                    strand: n,
                    form: short(item),
                },
                pos: item.pos(),
                ..loc.clone()
            };
            let args = &item.as_list().unwrap()[1..];
            let inst = match head {
                Some("deflistener") => {
                    let [t] = args else {
                        self.err(
                            Check::Syntax,
                            sloc,
                            "malformed deflistener; expected (deflistener term)",
                        );
                        continue;
                    };
                    let Some(t) = self.term(t, &sloc) else {
                        continue;
                    };
                    Instance {
                        kind: InstanceKind::Listener(t),
                        maplets: vec![],
                        pos: item.pos(),
                        text: item.to_string(),
                    }
                }
                _ => {
                    let max = head == Some("defstrandmax");
                    let role = args.first().and_then(SExpr::as_sym);
                    let height = if max {
                        Some(None)
                    } else {
                        match args.get(1) {
                            Some(SExpr::Num(h, _)) => Some(Some(*h)),
                            _ => None,
                        }
                    };
                    let (Some(role), Some(height)) = (role, height) else {
                        let want = if max {
                            "(defstrandmax role maplets...)"
                        } else {
                            "(defstrand role height maplets...)"
                        };
                        self.err(
                            Check::Syntax,
                            sloc,
                            format!("malformed strand; expected {want}"),
                        );
                        continue;
                    };
                    if prot.role(role).is_none() {
                        let names: Vec<&str> = prot.roles.iter().map(|r| r.name.as_str()).collect();
                        self.diags.push(
                            Diagnostic::error(
                                Check::Skeleton,
                                sloc,
                                format!("protocol {protocol} has no role {role}"),
                            )
                            .with_hint(format!("Its roles are: {}.", names.join(", "))),
                        );
                        continue;
                    }
                    let first_maplet = if max { 1 } else { 2 };
                    let mut maplets = Vec::new();
                    for m in &args[first_maplet..] {
                        match m.as_list() {
                            Some([d, r]) => {
                                if let (Some(d), Some(r)) =
                                    (self.term(d, &sloc), self.term(r, &sloc))
                                {
                                    maplets.push(Maplet {
                                        role_term: d,
                                        image: r,
                                        pos: m.pos(),
                                    });
                                }
                            }
                            _ => self.err(
                                Check::Syntax,
                                Location {
                                    pos: m.pos(),
                                    ..sloc.clone()
                                },
                                format!("malformed maplet {m}; expected (role-variable term)"),
                            ),
                        }
                    }
                    Instance {
                        kind: InstanceKind::Strand {
                            role: role.to_string(),
                            height,
                        },
                        maplets,
                        pos: item.pos(),
                        text: item.to_string(),
                    }
                }
            };
            instances.push(inst);
        }
        let written = rest
            .iter()
            .filter(|x| matches!(x.head(), Some("defstrand" | "defstrandmax" | "deflistener")))
            .count();
        if written == 0 {
            self.err(
                Check::Skeleton,
                loc.clone(),
                "a skeleton needs at least one strand",
            );
        }
        let annotations = self.annotations(rest, &loc);
        let mut precedes = Vec::new();
        for pairs in assoc(rest, "precedes") {
            for pair in pairs {
                let node = |x: &SExpr| -> Option<NodeRef> {
                    match x.as_list()? {
                        [SExpr::Num(s, _), SExpr::Num(i, _)] => Some(NodeRef {
                            strand: *s,
                            index: *i,
                        }),
                        _ => None,
                    }
                };
                let ploc = Location {
                    site: Site::Precedes {
                        pair: pair.to_string(),
                    },
                    pos: pair.pos(),
                    ..loc.clone()
                };
                match pair.as_list() {
                    Some([a, b]) => match (node(a), node(b)) {
                        (Some(a), Some(b)) if a.strand == b.strand => {
                            self.err(
                                Check::Skeleton,
                                ploc,
                                "an ordering pair must relate nodes on different strands",
                            );
                        }
                        (Some(before), Some(after)) => precedes.push(Precedes {
                            before,
                            after,
                            pos: pair.pos(),
                            text: pair.to_string(),
                        }),
                        _ => self.err(
                            Check::Syntax,
                            ploc,
                            "malformed ordering pair; expected ((s i) (s' j))",
                        ),
                    },
                    _ => self.err(
                        Check::Syntax,
                        ploc,
                        "malformed ordering pair; expected ((s i) (s' j))",
                    ),
                }
            }
        }
        let label = assoc(rest, "label")
            .first()
            .and_then(|xs| match xs.first() {
                Some(SExpr::Num(n, _)) => Some(*n),
                _ => None,
            });
        let is_shape = rest.iter().any(|x| x.head() == Some("shape"));
        let traces = assoc(rest, "traces")
            .first()
            .map(|ts| {
                ts.iter()
                    .map(|t| {
                        t.as_list()
                            .unwrap_or(&[])
                            .iter()
                            .filter_map(|ev| {
                                let dir = match ev.head()? {
                                    "send" => Dir::Send,
                                    "recv" => Dir::Recv,
                                    _ => return None,
                                };
                                let args = &ev.as_list()?[1..];
                                Some((dir, args.last()?.to_string()))
                            })
                            .collect()
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Skeleton {
            protocol,
            index,
            pos: form.pos(),
            vars,
            instances,
            annotations,
            precedes,
            label,
            is_shape,
            traces,
        })
    }
}
