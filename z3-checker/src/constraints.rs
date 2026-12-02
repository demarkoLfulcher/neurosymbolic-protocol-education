//! Constraint generation: the model becomes a list of tracked constraints.
//!
//! Each constraint is either a **fact** (something the author stated, such
//! as a declaration `(na text)` or a strand height) or a **requirement**
//! (something a use demands, such as "the argument of `pubk` is a name").
//! The solver looks for an assignment that satisfies all of them; when there
//! is none, a minimal unsat core names the facts and requirements that
//! conflict, and that core becomes the diagnostic.
//!
//! This module is independent of Z3: it only builds the constraint list, so
//! it can be read (and tested) as the specification of the checks.

use crate::diagnostics::{Location, Scope, Site};
use crate::model::*;
use crate::sexpr::Pos;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Which rule set to enforce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Profile {
    /// The course rules from the project report: everything CPSA rejects,
    /// plus modelling mistakes CPSA accepts silently (a name or tag used as
    /// a key; `non-orig` on something other than a key).
    #[default]
    Course,
    /// Only what CPSA itself rejects.
    Cpsa,
}

pub type ScopeId = usize;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarRef {
    pub scope: ScopeId,
    pub name: String,
}

/// The sort of a term: a variable's (unknown until solved) or a constructor's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SortTerm {
    Var(VarRef),
    Const(Sort),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntTerm {
    Var(String),
    Const(i64),
}

/// Primitive formulas; a constraint is a conjunction of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prim {
    /// sort(t) ∈ set
    SortIn(SortTerm, Vec<Sort>),
    /// sort(t) ∉ set
    SortNotIn(SortTerm, Vec<Sort>),
    /// declared(v) = b
    Declared(VarRef, bool),
    /// sort(role-side) = mesg ∨ sort(role-side) = sort(image)
    Bindable(SortTerm, SortTerm),
    /// a ≤ b
    Le(IntTerm, IntTerm),
    /// a < b
    Lt(IntTerm, IntTerm),
    /// a = b
    IntEq(IntTerm, IntTerm),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fact,
    Requirement,
}

/// Why a constraint exists. The explainer turns a core into a message by
/// looking at the rules of its members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    // ---- facts ----
    /// `(v sort)` appears in a vars list.
    Decl { var: VarRef, sort: Option<Sort> },
    /// `v` is used in this scope but appears in no vars list.
    NotDeclared { var: VarRef },
    /// The role's trace has `len` events.
    RoleLength { role: String, len: usize },
    /// Strand `strand` has height `height`.
    Height {
        strand: usize,
        role: String,
        height: i64,
    },
    /// The skeleton has `count` strands.
    StrandCount { count: usize },

    // ---- requirements ----
    /// A variable must be declared where it is used.
    MustDeclare {
        var: VarRef,
        role_of_maplet: Option<String>,
    },
    /// An operator argument must have one of `allowed` sorts.
    Operand {
        op: &'static str,
        term: String,
        arg: String,
        arg_var: Option<VarRef>,
        allowed: Vec<Sort>,
    },
    /// The key of an encryption must not be public (course rule).
    EncKey {
        term: String,
        key: String,
        key_var: Option<VarRef>,
    },
    /// A variable used as a key is not a `mesg` variable.
    MesgKey { term: String, key: String },
    /// A channel position needs a `chan`.
    Channel {
        arg: String,
        arg_var: Option<VarRef>,
    },
    /// An annotation entry needs one of `allowed` sorts.
    Annotation {
        kind: AnnKind,
        arg: String,
        arg_var: Option<VarRef>,
        allowed: Vec<Sort>,
        course_only: bool,
    },
    /// A maplet binds a role variable to a skeleton term of a compatible sort.
    Binding {
        role: String,
        role_term: String,
        role_var: Option<VarRef>,
        image: String,
        image_var: Option<VarRef>,
    },
    /// `1 ≤ height ≤ |trace|`.
    HeightInRange { strand: usize, role: String },
    /// A node reference `(s i)` names an existing node.
    NodeInRange { node: NodeRef, strand_ok: bool },
}

#[derive(Clone, Debug)]
pub struct Constraint {
    pub id: usize,
    pub kind: Kind,
    pub prims: Vec<Prim>,
    pub rule: Rule,
    pub loc: Location,
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let k = match self.kind {
            Kind::Fact => "fact",
            Kind::Requirement => "requires",
        };
        write!(f, "{k}: ")?;
        for (i, p) in self.prims.iter().enumerate() {
            if i > 0 {
                write!(f, " ∧ ")?;
            }
            write!(f, "{p}")?;
        }
        write!(f, "  [{} @ {}]", self.loc, self.loc.pos)
    }
}

pub struct ScopeInfo {
    pub scope: Scope,
    /// Variables declared in this scope, with every declared sort.
    pub declared: BTreeMap<String, Vec<(Option<Sort>, Pos)>>,
}

/// Names a variable for display: `bob.na` or `sk2.na`.
pub fn var_display(scopes: &[ScopeInfo], v: &VarRef) -> String {
    match &scopes[v.scope].scope {
        Scope::Role { role, .. } => format!("{role}.{}", v.name),
        Scope::Skeleton { index, .. } => format!("sk{index}.{}", v.name),
        _ => v.name.clone(),
    }
}

impl fmt::Display for SortTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SortTerm::Var(v) => write!(f, "sort(#{}.{})", v.scope, v.name),
            SortTerm::Const(s) => write!(f, "{s}"),
        }
    }
}

impl fmt::Display for IntTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntTerm::Var(v) => write!(f, "{v}"),
            IntTerm::Const(n) => write!(f, "{n}"),
        }
    }
}

fn set(s: &[Sort]) -> String {
    let xs: Vec<&str> = s.iter().map(|s| s.as_str()).collect();
    format!("{{{}}}", xs.join(","))
}

impl fmt::Display for Prim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Prim::SortIn(t, s) => write!(f, "{t} ∈ {}", set(s)),
            Prim::SortNotIn(t, s) => write!(f, "{t} ∉ {}", set(s)),
            Prim::Declared(v, true) => write!(f, "declared(#{}.{})", v.scope, v.name),
            Prim::Declared(v, false) => write!(f, "¬declared(#{}.{})", v.scope, v.name),
            Prim::Bindable(a, b) => write!(f, "{a} = mesg ∨ {a} = {b}"),
            Prim::Le(a, b) => write!(f, "{a} ≤ {b}"),
            Prim::Lt(a, b) => write!(f, "{a} < {b}"),
            Prim::IntEq(a, b) => write!(f, "{a} = {b}"),
        }
    }
}

/// The generated problem.
pub struct Problem {
    pub scopes: Vec<ScopeInfo>,
    pub constraints: Vec<Constraint>,
    /// Ways each variable is used, for suggesting a sort for undeclared ones.
    pub key_uses: BTreeSet<VarRef>,
}

impl Problem {
    pub fn get(&self, id: usize) -> &Constraint {
        &self.constraints[id]
    }
}

struct Gen<'a> {
    profile: Profile,
    model: &'a Model,
    scopes: Vec<ScopeInfo>,
    constraints: Vec<Constraint>,
    /// Variables mentioned per scope, with the first mention.
    mentioned: BTreeMap<VarRef, (Location, Option<String>)>,
    key_uses: BTreeSet<VarRef>,
    role_scopes: BTreeMap<(String, String), ScopeId>,
}

pub fn generate(model: &Model, profile: Profile) -> Problem {
    let mut g = Gen {
        profile,
        model,
        scopes: vec![],
        constraints: vec![],
        mentioned: BTreeMap::new(),
        key_uses: BTreeSet::new(),
        role_scopes: BTreeMap::new(),
    };
    for p in &model.protocols {
        for r in &p.roles {
            g.role(p, r);
        }
    }
    for sk in &model.skeletons {
        g.skeleton(sk);
    }
    g.declaration_facts();
    Problem {
        scopes: g.scopes,
        constraints: g.constraints,
        key_uses: g.key_uses,
    }
}

impl Gen<'_> {
    fn push(&mut self, kind: Kind, prims: Vec<Prim>, rule: Rule, loc: Location) {
        let id = self.constraints.len();
        self.constraints.push(Constraint {
            id,
            kind,
            prims,
            rule,
            loc,
        });
    }

    fn new_scope(&mut self, scope: Scope, vars: &[VarDecl]) -> ScopeId {
        let mut declared: BTreeMap<String, Vec<(Option<Sort>, Pos)>> = BTreeMap::new();
        for d in vars {
            declared
                .entry(d.name.clone())
                .or_default()
                .push((d.sort, d.pos));
        }
        self.scopes.push(ScopeInfo { scope, declared });
        self.scopes.len() - 1
    }

    fn sort_of(&self, scope: ScopeId, t: &Term) -> SortTerm {
        match t {
            Term::Var(v, _) => SortTerm::Var(VarRef {
                scope,
                name: v.clone(),
            }),
            _ => SortTerm::Const(t.constructed_sort().unwrap()),
        }
    }

    fn var_of(scope: ScopeId, t: &Term) -> Option<VarRef> {
        match t {
            Term::Var(v, _) => Some(VarRef {
                scope,
                name: v.clone(),
            }),
            _ => None,
        }
    }

    fn mention(&mut self, scope: ScopeId, t: &Term, loc: &Location, maplet_role: Option<&str>) {
        for (v, p) in t.vars() {
            let key = VarRef {
                scope,
                name: v.to_string(),
            };
            self.mentioned.entry(key).or_insert_with(|| {
                (
                    Location {
                        pos: p,
                        ..loc.clone()
                    },
                    maplet_role.map(str::to_string),
                )
            });
        }
    }

    /// Requirements for every operator application inside `t`.
    fn term(&mut self, scope: ScopeId, t: &Term, loc: &Location) {
        let require = |g: &mut Gen, op: &'static str, arg: &Term, allowed: Vec<Sort>| {
            let prims = vec![Prim::SortIn(g.sort_of(scope, arg), allowed.clone())];
            g.push(
                Kind::Requirement,
                prims,
                Rule::Operand {
                    op,
                    term: t.to_string(),
                    arg: arg.to_string(),
                    arg_var: Gen::var_of(scope, arg),
                    allowed,
                },
                Location {
                    pos: t.pos(),
                    ..loc.clone()
                },
            );
        };
        match t {
            Term::Pubk(_, a, _) => require(self, "pubk", a, vec![Sort::Name]),
            Term::Privk(_, a, _) => require(self, "privk", a, vec![Sort::Name]),
            Term::Invk(a, _) => require(self, "invk", a, vec![Sort::Akey]),
            Term::Ltk(a, b, _) => {
                require(self, "ltk", a, vec![Sort::Name]);
                require(self, "ltk", b, vec![Sort::Name]);
            }
            Term::Bltk(a, b, _) => {
                require(self, "bltk", a, vec![Sort::Name]);
                require(self, "bltk", b, vec![Sort::Name]);
            }
            Term::Enc(_, k, _) => {
                if let Some(v) = Gen::var_of(scope, k) {
                    self.key_uses.insert(v.clone());
                    // CPSA cannot invert a mesg variable ("Algebra.inv: Cannot
                    // invert a variable of sort mesg"), in either profile.
                    let prims = vec![Prim::SortNotIn(self.sort_of(scope, k), vec![Sort::Mesg])];
                    self.push(
                        Kind::Requirement,
                        prims,
                        Rule::MesgKey {
                            term: t.to_string(),
                            key: k.to_string(),
                        },
                        Location {
                            pos: t.pos(),
                            ..loc.clone()
                        },
                    );
                }
                if self.profile == Profile::Course {
                    let prims = vec![Prim::SortNotIn(
                        self.sort_of(scope, k),
                        vec![Sort::Name, Sort::Tag],
                    )];
                    self.push(
                        Kind::Requirement,
                        prims,
                        Rule::EncKey {
                            term: t.to_string(),
                            key: k.to_string(),
                            key_var: Gen::var_of(scope, k),
                        },
                        Location {
                            pos: t.pos(),
                            ..loc.clone()
                        },
                    );
                }
            }
            _ => {}
        }
        for c in t.children() {
            self.term(scope, c, loc);
        }
    }

    fn annotation(&mut self, scope: ScopeId, a: &Annotation, loc: &Location) {
        let aloc = Location {
            site: Site::Annotation {
                annotation: format!("({} {})", a.kind.as_str(), a.term),
            },
            pos: a.term.pos(),
            ..loc.clone()
        };
        self.mention(scope, &a.term, &aloc, None);
        self.term(scope, &a.term, &aloc);
        let keys = vec![Sort::Skey, Sort::Akey];
        let (allowed, course_only) = match (a.kind, self.profile) {
            (AnnKind::NonOrig, Profile::Course) => (keys, true),
            (AnnKind::NonOrig | AnnKind::PenNonOrig | AnnKind::UniqOrig | AnnKind::UniqGen, _) => {
                (Sort::ATOMS.to_vec(), false)
            }
            (AnnKind::Conf | AnnKind::Auth, _) => (vec![Sort::Chan], false),
            (AnnKind::Absent, _) => return,
        };
        let prims = vec![Prim::SortIn(self.sort_of(scope, &a.term), allowed.clone())];
        self.push(
            Kind::Requirement,
            prims,
            Rule::Annotation {
                kind: a.kind,
                arg: a.term.to_string(),
                arg_var: Gen::var_of(scope, &a.term),
                allowed,
                course_only,
            },
            aloc,
        );
    }

    fn role(&mut self, p: &Protocol, r: &Role) {
        let scope = Scope::Role {
            protocol: p.name.clone(),
            role: r.name.clone(),
        };
        let sid = self.new_scope(scope.clone(), &r.vars);
        self.role_scopes
            .insert((p.name.clone(), r.name.clone()), sid);
        for (i, ev) in r.trace.iter().enumerate() {
            let loc = Location {
                scope: scope.clone(),
                site: Site::Event {
                    number: i + 1,
                    event: ev.to_string(),
                },
                pos: ev.pos,
            };
            self.mention(sid, &ev.msg, &loc, None);
            self.term(sid, &ev.msg, &loc);
            if let Some(c) = &ev.chan {
                self.mention(sid, c, &loc, None);
                self.term(sid, c, &loc);
                let prims = vec![Prim::SortIn(self.sort_of(sid, c), vec![Sort::Chan])];
                self.push(
                    Kind::Requirement,
                    prims,
                    Rule::Channel {
                        arg: c.to_string(),
                        arg_var: Gen::var_of(sid, c),
                    },
                    loc,
                );
            }
        }
        let loc = Location {
            scope,
            site: Site::Whole,
            pos: r.pos,
        };
        for a in &r.annotations {
            self.annotation(sid, a, &loc);
        }
    }

    fn skeleton(&mut self, sk: &Skeleton) {
        let Some(prot) = self.model.protocol_for(sk) else {
            return;
        };
        let scope = Scope::Skeleton {
            protocol: sk.protocol.clone(),
            index: sk.index,
        };
        let sid = self.new_scope(scope.clone(), &sk.vars);
        let skloc = Location {
            scope: scope.clone(),
            site: Site::Whole,
            pos: sk.pos,
        };
        let count_var = format!("strands!sk{}", sk.index);
        self.push(
            Kind::Fact,
            vec![Prim::IntEq(
                IntTerm::Var(count_var.clone()),
                IntTerm::Const(sk.instances.len() as i64),
            )],
            Rule::StrandCount {
                count: sk.instances.len(),
            },
            skloc.clone(),
        );
        let mut heights: Vec<Option<String>> = Vec::new();
        for (n, inst) in sk.instances.iter().enumerate() {
            let loc = Location {
                site: Site::Strand {
                    strand: n,
                    form: inst.text.clone(),
                },
                pos: inst.pos,
                ..skloc.clone()
            };
            let hvar = format!("height!sk{}!{}", sk.index, n);
            match &inst.kind {
                InstanceKind::Listener(t) => {
                    self.mention(sid, t, &loc, None);
                    self.term(sid, t, &loc);
                    self.push(
                        Kind::Fact,
                        vec![Prim::IntEq(IntTerm::Var(hvar.clone()), IntTerm::Const(2))],
                        Rule::Height {
                            strand: n,
                            role: "listener".into(),
                            height: 2,
                        },
                        loc.clone(),
                    );
                    heights.push(Some(hvar));
                }
                InstanceKind::Strand { role, height } => {
                    let r = prot.role(role).expect("loader checked the role exists");
                    let rsid = self.role_scopes[&(prot.name.clone(), role.clone())];
                    let len_var = format!("len!{}!{}", prot.name, role);
                    let len = r.trace.len();
                    let h = height.unwrap_or(len as i64);
                    self.push(
                        Kind::Fact,
                        vec![Prim::IntEq(IntTerm::Var(hvar.clone()), IntTerm::Const(h))],
                        Rule::Height {
                            strand: n,
                            role: role.clone(),
                            height: h,
                        },
                        loc.clone(),
                    );
                    if height.is_some() {
                        self.push(
                            Kind::Fact,
                            vec![Prim::IntEq(
                                IntTerm::Var(len_var.clone()),
                                IntTerm::Const(len as i64),
                            )],
                            Rule::RoleLength {
                                role: role.clone(),
                                len,
                            },
                            Location {
                                scope: Scope::Role {
                                    protocol: prot.name.clone(),
                                    role: role.clone(),
                                },
                                site: Site::Whole,
                                pos: r.pos,
                            },
                        );
                        self.push(
                            Kind::Requirement,
                            vec![
                                Prim::Le(IntTerm::Const(1), IntTerm::Var(hvar.clone())),
                                Prim::Le(IntTerm::Var(hvar.clone()), IntTerm::Var(len_var)),
                            ],
                            Rule::HeightInRange {
                                strand: n,
                                role: role.clone(),
                            },
                            loc.clone(),
                        );
                    }
                    heights.push(Some(hvar));
                    for m in &inst.maplets {
                        let mloc = Location {
                            pos: m.pos,
                            ..loc.clone()
                        };
                        self.mention(rsid, &m.role_term, &mloc, Some(role));
                        self.mention(sid, &m.image, &mloc, None);
                        self.term(rsid, &m.role_term, &mloc);
                        self.term(sid, &m.image, &mloc);
                        let prims = vec![Prim::Bindable(
                            self.sort_of(rsid, &m.role_term),
                            self.sort_of(sid, &m.image),
                        )];
                        self.push(
                            Kind::Requirement,
                            prims,
                            Rule::Binding {
                                role: role.clone(),
                                role_term: m.role_term.to_string(),
                                role_var: Gen::var_of(rsid, &m.role_term),
                                image: m.image.to_string(),
                                image_var: Gen::var_of(sid, &m.image),
                            },
                            mloc,
                        );
                    }
                }
            }
        }
        for a in &sk.annotations {
            self.annotation(sid, a, &skloc);
        }
        for p in &sk.precedes {
            let ploc = Location {
                site: Site::Precedes {
                    pair: p.text.clone(),
                },
                pos: p.pos,
                ..skloc.clone()
            };
            for node in [p.before, p.after] {
                let s = IntTerm::Const(node.strand);
                let mut prims = vec![
                    Prim::Le(IntTerm::Const(0), s.clone()),
                    Prim::Lt(s, IntTerm::Var(count_var.clone())),
                ];
                let strand_ok = node.strand >= 0 && (node.strand as usize) < heights.len();
                if strand_ok {
                    let h = heights[node.strand as usize].clone().unwrap();
                    prims.push(Prim::Le(IntTerm::Const(0), IntTerm::Const(node.index)));
                    prims.push(Prim::Lt(IntTerm::Const(node.index), IntTerm::Var(h)));
                }
                self.push(
                    Kind::Requirement,
                    prims,
                    Rule::NodeInRange { node, strand_ok },
                    ploc.clone(),
                );
            }
        }
    }

    /// Facts about declarations, and one "must be declared" requirement per
    /// mentioned variable.
    fn declaration_facts(&mut self) {
        let mentioned = std::mem::take(&mut self.mentioned);
        let mut facts = Vec::new();
        for (sid, info) in self.scopes.iter().enumerate() {
            for (name, decls) in &info.declared {
                for (sort, pos) in decls {
                    let var = VarRef {
                        scope: sid,
                        name: name.clone(),
                    };
                    let mut prims = vec![Prim::Declared(var.clone(), true)];
                    if let Some(s) = sort {
                        prims.push(Prim::SortIn(SortTerm::Var(var.clone()), vec![*s]));
                    }
                    facts.push((
                        prims,
                        Rule::Decl { var, sort: *sort },
                        Location {
                            scope: info.scope.clone(),
                            site: Site::Vars,
                            pos: *pos,
                        },
                    ));
                }
            }
        }
        for (prims, rule, loc) in facts {
            self.push(Kind::Fact, prims, rule, loc);
        }
        for (var, (loc, maplet_role)) in mentioned {
            if !self.scopes[var.scope].declared.contains_key(&var.name) {
                self.push(
                    Kind::Fact,
                    vec![Prim::Declared(var.clone(), false)],
                    Rule::NotDeclared { var: var.clone() },
                    Location {
                        site: Site::Vars,
                        ..loc.clone()
                    },
                );
            }
            self.push(
                Kind::Requirement,
                vec![Prim::Declared(var.clone(), true)],
                Rule::MustDeclare {
                    var,
                    role_of_maplet: maplet_role,
                },
                loc,
            );
        }
    }
}
