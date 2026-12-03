//! Role projection: each message line `A -> B : m` becomes a `send` in A's
//! role and a `recv` in B's, as each principal sees it.
//!
//! A principal can only read what its knowledge lets it decrypt. Each role
//! keeps a knowledge set and processes its events in order:
//!
//! * **Receive.** Learn everything reachable through concatenation,
//!   decryptable encryptions and `xor` with a known operand, until nothing
//!   changes. Then render the message: a part the role can neither decrypt
//!   nor build itself (a ticket, a hash of someone else's secret) becomes a
//!   `mesg` variable, which is what lets CPSA find type-flaw attacks.
//! * **Send.** Render the message from the role's knowledge, reusing the
//!   `mesg` variable for any part it is forwarding. A value the role does not
//!   know yet is created here; a nonce or session key created and sent in a
//!   readable position gets `uniq-orig`.
//!
//! Initial knowledge: all names, numerals, public keys, the role's own
//! private and long-term keys, anything listed in an `X knows :` line, and
//! secrets that are never sent in readable form (such as passwords inside
//! hashes) for the roles that use them.

use crate::translator::cpsa::{CTerm, Dir, Event, Opaque, Role, Sort};
use crate::translator::spec::{Spec, Term};
use crate::translator::types::{Kind, TypeTable};
use std::collections::{BTreeMap, BTreeSet};

/// The CPSA variable for a SPORE identifier: `Na` → `na`, `K'ab` → `kab-prime`.
pub fn var_name(x: &str) -> String {
    let primes = x.matches('\'').count();
    let base: String = x.chars().filter(|c| *c != '\'').collect::<String>().to_ascii_lowercase();
    match primes {
        0 => base,
        1 => format!("{base}-prime"),
        n => format!("{base}-prime{n}"),
    }
}

/// Role names follow the report: A → alice, B → bob, S → server.
pub fn role_name(principal: &str) -> String {
    match principal {
        "A" => "alice".into(),
        "B" => "bob".into(),
        "S" => "server".into(),
        p => var_name(p),
    }
}

const MAX_ALIAS_DEPTH: usize = 32;

/// Replaces alias names by their definitions.
pub fn expand_aliases(spec: &Spec, t: &Term) -> Term {
    let defs: BTreeMap<&str, &Term> = spec.aliases.iter().map(|a| (a.name.as_str(), &a.term)).collect();
    let mut t = t.clone();
    for _ in 0..MAX_ALIAS_DEPTH {
        let next = t.substitute(&|x| defs.get(x).map(|d| (*d).clone()));
        if next == t {
            break;
        }
        t = next;
    }
    t
}

/// Atoms that are carried (readable given the right keys) somewhere in `t`.
fn carried(t: &Term, table: &TypeTable, out: &mut BTreeSet<String>) {
    match t {
        Term::Id(x) => {
            out.insert(x.clone());
        }
        Term::Tuple(xs) | Term::Enc(xs, _) => xs.iter().for_each(|x| carried(x, table, out)),
        Term::Xor(a, b) => {
            carried(a, table, out);
            carried(b, table, out);
        }
        Term::App(f, xs) if table.kind(f) == Some(&Kind::Successor) => xs.iter().for_each(|x| carried(x, table, out)),
        Term::App(..) => {}
    }
}

struct View<'a> {
    me: String,
    table: &'a TypeTable,
    known: BTreeSet<String>,
    /// Terms received without being readable, and their variables.
    opaque: Vec<(Term, String)>,
    generated: Vec<String>,
    sent_carried: BTreeSet<String>,
    warnings: Vec<String>,
    step: usize,
    /// Public keys learned from a certificate that does not name their
    /// owner: the role only knows them as some key (an akey variable).
    unbound: Vec<(Term, String)>,
}

impl View<'_> {
    fn kind(&self, x: &str) -> Option<&Kind> {
        self.table.kind(x)
    }

    fn knows_atom(&self, x: &str) -> bool {
        if self.known.contains(x) {
            return true;
        }
        match self.kind(x) {
            Some(Kind::Principal | Kind::Constant | Kind::PublicKey { .. }) => true,
            Some(Kind::PrivateKey { owner }) => *owner == self.me,
            Some(Kind::LongTermKey { a, b }) => *a == self.me || *b == self.me,
            _ => false,
        }
    }

    fn unbound_var(&self, t: &Term) -> Option<&String> {
        self.unbound.iter().find(|(o, _)| o == t).map(|(_, v)| v)
    }

    /// The owner of a public-key term: `pk(S)` → S, `KPb` → B.
    fn public_key_owner(&self, t: &Term) -> Option<String> {
        match t {
            Term::App(f, xs) if self.kind(f) == Some(&Kind::PublicKeyFn) => match xs.as_slice() {
                [Term::Id(o)] => Some(o.clone()),
                _ => None,
            },
            Term::Id(k) => match self.kind(k) {
                Some(Kind::PublicKey { owner }) => Some(owner.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    fn opaque_var(&self, t: &Term) -> Option<&String> {
        self.opaque.iter().find(|(o, _)| o == t).map(|(_, v)| v)
    }

    fn constructible(&self, t: &Term) -> bool {
        if self.opaque_var(t).is_some() {
            return true;
        }
        match t {
            Term::Id(x) => self.knows_atom(x),
            Term::App(f, xs) => match self.kind(f) {
                Some(Kind::PublicKeyFn) => true,
                Some(Kind::PrivateKeyFn) => xs.len() == 1 && xs[0] == Term::Id(self.me.clone()),
                Some(Kind::SharedKeyFn) => xs.contains(&Term::Id(self.me.clone())),
                _ => xs.iter().all(|x| self.constructible(x)),
            },
            Term::Enc(xs, k) => xs.iter().all(|x| self.constructible(x)) && self.constructible(k),
            Term::Tuple(xs) => xs.iter().all(|x| self.constructible(x)),
            Term::Xor(a, b) => self.constructible(a) && self.constructible(b),
        }
    }

    /// Can the role decrypt `{...}k`?
    fn can_decrypt(&self, k: &Term) -> bool {
        match k {
            Term::Id(x) => match self.kind(x) {
                Some(Kind::PublicKey { owner }) => *owner == self.me,
                Some(Kind::PrivateKey { .. }) => true,
                _ => self.constructible(k),
            },
            Term::App(f, xs) => match self.kind(f) {
                Some(Kind::PublicKeyFn) => xs.len() == 1 && xs[0] == Term::Id(self.me.clone()),
                Some(Kind::PrivateKeyFn) => true,
                _ => self.constructible(k),
            },
            _ => self.constructible(k),
        }
    }

    fn learn(&mut self, t: &Term) {
        match t {
            Term::Id(x) => {
                if !self.knows_atom(x) {
                    self.known.insert(x.clone());
                }
            }
            Term::Tuple(xs) => xs.iter().for_each(|x| self.learn(x)),
            Term::Enc(xs, k) => {
                if self.can_decrypt(k) {
                    // A certificate that carries someone else's public key
                    // without naming them does not tell the role whose key it
                    // is (SPLICE/AS message 2): the role knows it only as a key.
                    for x in xs {
                        if let Some(o) = self.public_key_owner(x) {
                            if o != self.me && !xs.contains(&Term::Id(o.clone())) && self.unbound_var(x).is_none() {
                                let name = match x {
                                    Term::App(f, _) => format!("{}-{}", var_name(f), var_name(&o)),
                                    Term::Id(kx) => var_name(kx),
                                    _ => unreachable!(),
                                };
                                self.unbound.push((x.clone(), name));
                            }
                        }
                    }
                    xs.iter().for_each(|x| self.learn(x));
                }
            }
            Term::Xor(a, b) => {
                if self.constructible(a) {
                    self.learn(b);
                } else if self.constructible(b) {
                    self.learn(a);
                }
            }
            Term::App(f, xs) if self.kind(f) == Some(&Kind::Successor) => xs.iter().for_each(|x| self.learn(x)),
            Term::App(..) => {}
        }
    }

    fn atom(&self, x: &str) -> CTerm {
        let v = var_name(x);
        match self.kind(x) {
            Some(Kind::Principal) => CTerm::Var(v, Sort::Name),
            Some(Kind::Nonce | Kind::Timestamp) => CTerm::Var(v, Sort::Text),
            Some(Kind::Data) => CTerm::Var(v, Sort::Data),
            Some(Kind::SessionKey) => CTerm::Var(v, Sort::Skey),
            Some(Kind::LongTermKey { a, b }) => {
                CTerm::Ltk(Box::new(CTerm::Var(var_name(a), Sort::Name)), Box::new(CTerm::Var(var_name(b), Sort::Name)))
            }
            Some(Kind::PublicKey { owner }) => CTerm::Pubk(Box::new(CTerm::Var(var_name(owner), Sort::Name))),
            Some(Kind::PrivateKey { owner }) => CTerm::Privk(Box::new(CTerm::Var(var_name(owner), Sort::Name))),
            Some(Kind::Constant) => CTerm::Tag(x.to_string()),
            // Untyped leftovers are treated as text so the model still loads.
            _ => CTerm::Var(v, Sort::Text),
        }
    }

    /// Function applications, for both directions.
    fn app(&mut self, f: &str, xs: &[Term], render: &mut dyn FnMut(&mut Self, &Term) -> CTerm) -> CTerm {
        let args: Vec<CTerm> = xs.iter().map(|x| render(self, x)).collect();
        match self.kind(f) {
            Some(Kind::PublicKeyFn) if args.len() == 1 => CTerm::Pubk(Box::new(args.into_iter().next().unwrap())),
            Some(Kind::PrivateKeyFn) if args.len() == 1 => CTerm::Privk(Box::new(args.into_iter().next().unwrap())),
            Some(Kind::SharedKeyFn) if args.len() == 2 => {
                let mut it = args.into_iter();
                CTerm::Ltk(Box::new(it.next().unwrap()), Box::new(it.next().unwrap()))
            }
            Some(Kind::Successor) => {
                let mut parts = args;
                parts.push(CTerm::Tag("1".into()));
                CTerm::Cat(parts)
            }
            Some(Kind::XorFn) if args.len() == 2 => {
                let mut it = args.into_iter();
                CTerm::Xor(Box::new(it.next().unwrap()), Box::new(it.next().unwrap()))
            }
            _ => CTerm::Hash(args),
        }
    }

    fn opaque(&mut self, t: &Term) -> CTerm {
        if let Some(v) = self.opaque_var(t) {
            return CTerm::Var(v.clone(), Sort::Mesg);
        }
        let v = format!("x{}", self.opaque.len() + 1);
        self.opaque.push((t.clone(), v.clone()));
        CTerm::Var(v, Sort::Mesg)
    }

    fn render_recv(&mut self, t: &Term) -> CTerm {
        if let Some(v) = self.unbound_var(t) {
            return CTerm::Var(v.clone(), Sort::Akey);
        }
        if let Some(v) = self.opaque_var(t) {
            return CTerm::Var(v.clone(), Sort::Mesg);
        }
        match t {
            Term::Id(x) => self.atom(x),
            Term::Tuple(xs) => CTerm::Cat(xs.iter().map(|x| self.render_recv(x)).collect()),
            Term::Enc(xs, k) => {
                if self.can_decrypt(k) || self.constructible(t) {
                    let body = xs.iter().map(|x| self.render_recv(x)).collect();
                    let key = self.render_key(k);
                    CTerm::Enc(body, Box::new(key))
                } else {
                    self.opaque(t)
                }
            }
            Term::Xor(a, b) => {
                if self.constructible(a) || self.constructible(b) {
                    let a = self.render_operand(a);
                    let b = self.render_operand(b);
                    CTerm::Xor(Box::new(a), Box::new(b))
                } else {
                    self.opaque(t)
                }
            }
            Term::App(f, xs) => match self.kind(f) {
                Some(Kind::Hash) | None if !self.constructible(t) => self.opaque(t),
                _ => self.app(f, xs, &mut |s, x| s.render_recv(x)),
            },
        }
    }

    /// A term written out in full, ignoring opaque variables and without
    /// treating unknown values as created by the role.
    fn render_explicit(&mut self, t: &Term) -> CTerm {
        if let Some(v) = self.unbound_var(t) {
            return CTerm::Var(v.clone(), Sort::Akey);
        }
        match t {
            Term::Id(x) => self.atom(x),
            Term::Tuple(xs) => CTerm::Cat(xs.iter().map(|x| self.render_explicit(x)).collect()),
            Term::Enc(xs, k) => {
                let body = xs.iter().map(|x| self.render_explicit(x)).collect();
                CTerm::Enc(body, Box::new(self.render_explicit(k)))
            }
            Term::Xor(a, b) => {
                let a = self.render_explicit(a);
                let b = self.render_explicit(b);
                CTerm::Xor(Box::new(a), Box::new(b))
            }
            Term::App(f, xs) => self.app(f, xs, &mut |s, x| s.render_explicit(x)),
        }
    }

    /// A key, or an operand of xor (which the xor macro uses as a key).
    /// CPSA cannot invert a `mesg` variable, so a key the role cannot read
    /// is written out in full instead of becoming an opaque variable.
    fn render_key(&mut self, k: &Term) -> CTerm {
        if let Some(v) = self.unbound_var(k) {
            return CTerm::Var(v.clone(), Sort::Akey);
        }
        // Names and key constructors (PK(A), SK(A), shared(A, S)) are never
        // opaque; only compound terms can be.
        let compound = match k {
            Term::Id(_) => false,
            Term::App(f, _) => !matches!(self.kind(f), Some(Kind::PublicKeyFn | Kind::PrivateKeyFn | Kind::SharedKeyFn)),
            _ => true,
        };
        if compound && (!self.constructible(k) || self.opaque_var(k).is_some()) {
            self.warnings.push(format!(
                "{} cannot read {k} in message {}, but it is used as a key (or xor operand), so it is written out in full; CPSA cannot use a mesg variable as a key",
                self.me, self.step
            ));
            return self.render_explicit(k);
        }
        match k {
            Term::Id(x) => self.atom(x),
            Term::App(f, xs) => self.app(f, xs, &mut |s, x| s.render_key(x)),
            _ => self.render_explicit(k),
        }
    }

    /// An xor operand in a received message.
    fn render_operand(&mut self, t: &Term) -> CTerm {
        if self.constructible(t) && self.opaque_var(t).is_none() {
            self.render_recv(t)
        } else {
            self.render_key(t)
        }
    }

    fn render_send(&mut self, t: &Term) -> CTerm {
        if let Some(v) = self.unbound_var(t) {
            return CTerm::Var(v.clone(), Sort::Akey);
        }
        if let Some(v) = self.opaque_var(t) {
            return CTerm::Var(v.clone(), Sort::Mesg);
        }
        match t {
            Term::Id(x) => {
                if !self.knows_atom(x) {
                    match self.kind(x) {
                        Some(Kind::LongTermKey { .. } | Kind::PrivateKey { .. }) => self.warnings.push(format!(
                            "{} uses {x} in message {} but does not hold that key",
                            self.me, self.step
                        )),
                        _ => self.generated.push(x.clone()),
                    }
                    self.known.insert(x.clone());
                }
                self.atom(x)
            }
            Term::Tuple(xs) => CTerm::Cat(xs.iter().map(|x| self.render_send(x)).collect()),
            Term::Enc(xs, k) => {
                let body = xs.iter().map(|x| self.render_send(x)).collect();
                let key = if self.opaque_var(k).is_some() { self.render_key(k) } else { self.render_send(k) };
                CTerm::Enc(body, Box::new(key))
            }
            Term::Xor(a, b) => {
                let a = if self.opaque_var(a).is_some() { self.render_key(a) } else { self.render_send(a) };
                let b = if self.opaque_var(b).is_some() { self.render_key(b) } else { self.render_send(b) };
                CTerm::Xor(Box::new(a), Box::new(b))
            }
            Term::App(f, xs) => self.app(f, xs, &mut |s, x| s.render_send(x)),
        }
    }

    fn receive(&mut self, msg: &[Term]) -> CTerm {
        loop {
            let before = (self.known.len(), self.opaque.len());
            msg.iter().for_each(|t| self.learn(t));
            if (self.known.len(), self.opaque.len()) == before {
                break;
            }
        }
        CTerm::cat(msg.iter().map(|t| self.render_recv(t)).collect())
    }

    fn send(&mut self, msg: &[Term]) -> CTerm {
        let term = CTerm::cat(msg.iter().map(|t| self.render_send(t)).collect());
        for t in msg {
            if self.opaque_var(t).is_none() {
                carried(t, self.table, &mut self.sent_carried);
            }
        }
        term
    }
}

pub struct Projection {
    pub roles: Vec<Role>,
    pub warnings: Vec<String>,
}

/// Projects every participant's role.
pub fn project(spec: &Spec, table: &TypeTable) -> Projection {
    let steps: Vec<(usize, String, String, Vec<Term>)> = spec
        .steps
        .iter()
        .map(|s| (s.label, s.from.clone(), s.to.clone(), s.msg.iter().map(|t| expand_aliases(spec, t)).collect()))
        .collect();

    // Secrets never sent in readable form (passwords inside hashes, ...).
    let mut carried_anywhere = BTreeSet::new();
    let mut mentioned = BTreeSet::new();
    for (_, _, _, m) in &steps {
        for t in m {
            carried(t, table, &mut carried_anywhere);
            let mut ids = Vec::new();
            t.idents(&mut ids);
            mentioned.extend(ids);
        }
    }
    let secrets: BTreeSet<String> = mentioned
        .into_iter()
        .filter(|x| matches!(table.kind(x), Some(Kind::Nonce | Kind::Data)) && !carried_anywhere.contains(x))
        .collect();

    let mut roles = Vec::new();
    let mut warnings = Vec::new();
    for p in spec.participants() {
        let mut v = View {
            me: p.clone(),
            table,
            known: BTreeSet::new(),
            opaque: vec![],
            generated: vec![],
            sent_carried: BTreeSet::new(),
            warnings: vec![],
            step: 0,
            unbound: vec![],
        };
        for (who, xs) in &spec.knows {
            if *who == p {
                v.known.extend(xs.iter().cloned());
            }
        }
        for (_, from, to, m) in &steps {
            if *from == p || *to == p {
                for t in m {
                    let mut ids = Vec::new();
                    t.idents(&mut ids);
                    v.known.extend(ids.into_iter().filter(|x| secrets.contains(x)));
                }
            }
        }
        let mut events = Vec::new();
        for (label, from, to, m) in &steps {
            v.step = *label;
            if from == to {
                warnings.push(format!("message {label}: {from} sends to itself; skipped"));
                continue;
            }
            if *from == p {
                events.push(Event { dir: Dir::Send, step: *label, term: v.send(m) });
            } else if *to == p {
                events.push(Event { dir: Dir::Recv, step: *label, term: v.receive(m) });
            }
        }
        if let Some(k) = repeated_prefix(&events) {
            let steps: Vec<String> = events[k..].iter().map(|e| e.step.to_string()).collect();
            warnings.push(format!(
                "{p}'s messages {} repeat its first {k} with other names; the {} role keeps one copy",
                steps.join(", "),
                role_name(&p)
            ));
            events.truncate(k);
        }
        // CPSA rejects a role that starts by echoing what it received (it
        // would be a listener). The adversary can relay a message unchanged
        // anyway, so the echo is dropped.
        if events.len() >= 2 && events[0].dir == Dir::Recv && events[1].dir == Dir::Send && events[0].term == events[1].term {
            warnings.push(format!(
                "{p} relays message {} unchanged as message {}; CPSA rejects a role that starts with such an echo, so the {} role omits the send (the adversary can relay it)",
                events[0].step,
                events[1].step,
                role_name(&p)
            ));
            events.remove(1);
        }
        let mut uniq_orig: Vec<String> = Vec::new();
        for x in &v.generated {
            let fresh = matches!(table.kind(x), Some(Kind::Nonce | Kind::SessionKey));
            let name = var_name(x);
            if fresh && v.sent_carried.contains(x) && !uniq_orig.contains(&name) {
                uniq_orig.push(name);
            }
        }
        warnings.append(&mut v.warnings);
        roles.push(Role {
            principal: p.clone(),
            name: role_name(&p),
            events,
            uniq_orig,
            opaque: v.opaque.iter().map(|(t, var)| Opaque { var: var.clone(), term: t.to_string() }).collect(),
            unbound_keys: v.unbound.iter().map(|(t, var)| Opaque { var: var.clone(), term: t.to_string() }).collect(),
        });
    }
    Projection { roles, warnings }
}

/// Is `b` the same as `a` up to a one-to-one renaming of variables of the
/// same sort?
fn renaming(a: &CTerm, b: &CTerm, map: &mut BTreeMap<String, String>) -> bool {
    match (a, b) {
        (CTerm::Var(x, s), CTerm::Var(y, t)) => {
            if s != t {
                return false;
            }
            match map.get(x) {
                Some(z) => z == y,
                None => {
                    if map.values().any(|z| z == y) {
                        return false;
                    }
                    map.insert(x.clone(), y.clone());
                    true
                }
            }
        }
        (CTerm::Tag(x), CTerm::Tag(y)) => x == y,
        (CTerm::Cat(xs), CTerm::Cat(ys)) | (CTerm::Hash(xs), CTerm::Hash(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| renaming(x, y, map))
        }
        (CTerm::Enc(xs, k), CTerm::Enc(ys, l)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| renaming(x, y, map)) && renaming(k, l, map)
        }
        (CTerm::Pubk(x), CTerm::Pubk(y)) | (CTerm::Privk(x), CTerm::Privk(y)) => renaming(x, y, map),
        (CTerm::Ltk(a1, b1), CTerm::Ltk(a2, b2)) | (CTerm::Xor(a1, b1), CTerm::Xor(a2, b2)) => {
            renaming(a1, a2, map) && renaming(b1, b2, map)
        }
        _ => false,
    }
}

/// If a role's trace is one exchange repeated with renamed variables (the
/// key server in Needham–Schroeder answers A, then B), keeps the first
/// copy: CPSA instantiates as many strands of a role as an execution needs.
/// Returns the number of events kept.
pub fn repeated_prefix(events: &[Event]) -> Option<usize> {
    let n = events.len();
    (1..n).filter(|k| n % k == 0 && *k < n).find(|&k| {
        events.chunks(k).skip(1).all(|chunk| {
            let mut map = BTreeMap::new();
            chunk.iter().zip(&events[..k]).all(|(e, f)| e.dir == f.dir && renaming(&f.term, &e.term, &mut map))
        })
    })
}
