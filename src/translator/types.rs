//! The type table: what every identifier of the specification stands for in
//! CPSA, decided by rule (report, Table 2.2) where possible and recorded as
//! a [`Gap`] where not.

use crate::translator::spec::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// What an identifier means in the CPSA model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Kind {
    /// A participant's name: `name`.
    Principal,
    /// A nonce or number: `text`, `uniq-orig` in the role that creates it.
    Nonce,
    /// A timestamp, time or lifetime: `text`, never `uniq-orig`.
    Timestamp,
    /// User data or a payload: `data`.
    Data,
    /// A key distributed in a message: an `skey` variable.
    SessionKey,
    /// A long-term key shared by two principals: `(ltk a b)`.
    LongTermKey { a: String, b: String },
    /// `(pubk owner)`.
    PublicKey { owner: String },
    /// `(privk owner)`.
    PrivateKey { owner: String },
    /// `PK(A)` → `(pubk a)`.
    PublicKeyFn,
    /// `SK(A)` → `(privk a)`.
    PrivateKeyFn,
    /// `shared(A, S)` → `(ltk a s)`.
    SharedKeyFn,
    /// A one-way function: `(hash ...)`.
    Hash,
    /// `succ(N)` → `(cat n "1")`.
    Successor,
    /// `xor(a, b)` → the `xor` macro.
    XorFn,
    /// A numeric constant: a tag `"0"`.
    Constant,
    /// Defined by an alias; replaced by its definition.
    Alias,
}

impl Kind {
    pub fn is_key(&self) -> bool {
        matches!(self, Kind::SessionKey | Kind::LongTermKey { .. } | Kind::PublicKey { .. } | Kind::PrivateKey { .. })
    }
}

/// Where a table entry came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "by", content = "detail", rename_all = "kebab-case")]
pub enum Source {
    /// A declaration's type, e.g. `nonce`.
    Declared(String),
    /// A usage rule, e.g. "used as a key".
    Rule(String),
    /// The language model's answer to a gap.
    Llm,
    /// A gap no model answered; the default choice was used.
    Default,
}

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    #[serde(flatten)]
    pub kind: Kind,
    pub source: Source,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TypeTable {
    pub entries: BTreeMap<String, Entry>,
}

impl TypeTable {
    pub fn kind(&self, x: &str) -> Option<&Kind> {
        self.entries.get(x).map(|e| &e.kind)
    }

    fn set(&mut self, x: &str, kind: Kind, source: Source) {
        self.entries.insert(x.to_string(), Entry { kind, source });
    }

    pub fn principals(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, e)| e.kind == Kind::Principal)
            .map(|(x, _)| x.clone())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GapKind {
    /// A declaration whose type the rules don't know.
    UnknownType,
    /// An identifier used in the messages but never declared.
    Undeclared,
    /// A function symbol the rules don't know.
    Function,
    /// A key used only as a key, whose owners its name doesn't reveal.
    KeyOwner,
    /// A line the parser could not read.
    Informal,
}

/// One option of a gap, with the table entry it stands for.
#[derive(Clone, Debug, Serialize)]
pub struct Choice {
    pub label: String,
    pub meaning: String,
    #[serde(skip)]
    pub kind: Option<Kind>,
}

/// Something the rules could not decide. The translator asks the language
/// model; the answer must be one of `options` (or, for an informal line, a
/// line the parser accepts), so it passes back through the rules.
#[derive(Clone, Debug, Serialize)]
pub struct Gap {
    pub id: String,
    pub kind: GapKind,
    pub subject: String,
    pub question: String,
    /// Message lines that use the subject.
    pub uses: Vec<String>,
    pub options: Vec<Choice>,
    /// Index of the option used when no model answers.
    pub default: usize,
}

/// A resolved gap.
#[derive(Clone, Debug, Serialize)]
pub struct Answer {
    /// The chosen option's label, or the rewritten line for an informal gap.
    pub text: String,
    #[serde(skip)]
    pub kind: Option<Kind>,
    pub source: Source,
}

fn choice(label: &str, meaning: &str, kind: Kind) -> Choice {
    Choice {
        label: label.into(),
        meaning: meaning.into(),
        kind: Some(kind),
    }
}

/// The options for "what kind of value is X?".
/// "key" is offered only for identifiers that are used as a key somewhere.
pub fn value_choices(used_as_key: bool) -> Vec<Choice> {
    let mut v = vec![
        choice("principal", "the name of a protocol participant", Kind::Principal),
        choice("nonce", "a fresh random number, counter or initialisation value", Kind::Nonce),
        choice("timestamp", "a time, date, validity period or lifetime (SPORE names these T, Ta, Ts, T1, ...)", Kind::Timestamp),
        choice("data", "application data, a payload or a password-like value", Kind::Data),
        choice("key", "a cryptographic key that is sent inside messages", Kind::SessionKey),
    ];
    if !used_as_key {
        v.pop();
    }
    v
}

/// The options for "what does function f compute?".
/// The options for a function with the given argument counts: successor
/// takes one argument and xor two, so only arities that fit are offered.
pub fn function_choices(arities: &BTreeSet<usize>) -> Vec<Choice> {
    let mut v = vec![choice("hash", "a one-way function (hash, MAC, checksum, keystream, key derivation)", Kind::Hash)];
    let only = |n: usize| !arities.is_empty() && arities.iter().all(|a| *a == n);
    if only(1) {
        v.push(choice("successor", "an arithmetic change of a number, such as N+1 or N-1", Kind::Successor));
    }
    if only(2) {
        v.push(choice("xor", "bitwise exclusive-or of two arguments", Kind::XorFn));
    }
    v
}

/// Argument count from a declared signature such as `number, number -> number`.
fn declared_arity(ty: &str) -> Option<usize> {
    let (args, _) = ty.split_once("->")?;
    Some(args.split(',').filter(|a| !a.trim().is_empty()).count())
}

/// Table 2.2: a declared type to a kind. `None` means the rules don't know.
fn kind_of_type(ty: &str) -> Option<Kind> {
    let t = ty.to_ascii_lowercase();
    let words: Vec<&str> = t.split_whitespace().filter(|w| *w != "fresh").collect();
    Some(match words.join(" ").as_str() {
        "principal" | "agent" => Kind::Principal,
        "nonce" | "number" => Kind::Nonce,
        "timestamp" | "time" | "generalizedtimestamp" | "lifetime" => Kind::Timestamp,
        "userdata" | "data" | "message" | "text" => Kind::Data,
        _ => return None,
    })
}

fn is_key_type(ty: &str) -> bool {
    let t = ty.to_ascii_lowercase();
    let words: Vec<&str> = t.split_whitespace().filter(|w| *w != "fresh").collect();
    matches!(words.join(" ").as_str(), "key" | "symkey" | "skey" | "symmetric key" | "shared key")
}

/// Rule for function names the rules recognise.
fn function_by_name(name: &str, ty: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase();
    if ty.contains("one-way") || matches!(n.as_str(), "h" | "hash" | "h1" | "h2" | "mac" | "prf") {
        return Some(Kind::Hash);
    }
    if matches!(n.as_str(), "succ" | "suc" | "inc" | "dec" | "pred") {
        return Some(Kind::Successor);
    }
    if n == "xor" {
        return Some(Kind::XorFn);
    }
    None
}

/// Splits `as` in `Kas` into principals `A`, `S`. Returns every way to read
/// the suffix as a sequence of principal names.
fn split_owners(suffix: &str, principals: &[String]) -> Vec<Vec<String>> {
    if suffix.is_empty() {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in principals {
        let pl = p.to_ascii_lowercase();
        if suffix.to_ascii_lowercase().starts_with(&pl) {
            for mut rest in split_owners(&suffix[pl.len()..], principals) {
                rest.insert(0, p.clone());
                out.push(rest);
            }
        }
    }
    out
}

/// Owners of a key from its name: `Kas` → (A, S), `Kbb` → (B, B).
pub fn key_owners(name: &str, principals: &[String]) -> Vec<String> {
    let base: String = name.chars().filter(|c| *c != '\'').collect();
    let suffix = base.strip_prefix('K').or_else(|| base.strip_prefix('k')).unwrap_or("");
    let readings = split_owners(suffix, principals);
    readings.into_iter().find(|r| r.len() == 2).unwrap_or_default()
}

/// The common suffix naming the owner of a key pair: `KPa`/`KSa` → `a`.
fn pair_owner(public: &str, private: &str, principals: &[String]) -> Option<String> {
    let n = public.chars().rev().zip(private.chars().rev()).take_while(|(a, b)| a == b).count();
    let suffix = &public[public.len() - n..];
    principals.iter().find(|p| p.eq_ignore_ascii_case(suffix)).cloned()
}

#[derive(Default)]
struct Usage {
    /// Appears outside a key position (sent as content).
    as_content: BTreeSet<String>,
    as_key: BTreeSet<String>,
    as_function: BTreeSet<String>,
    arity: BTreeMap<String, BTreeSet<usize>>,
    lines: BTreeMap<String, Vec<String>>,
}

fn usage(spec: &Spec) -> Usage {
    let mut u = Usage::default();
    // `key`: in a key position; `hidden`: under a function application, so
    // not readable from the message (a key inside a hash is not sent).
    fn visit(t: &Term, key: bool, hidden: bool, u: &mut Usage, line: &str) {
        match t {
            Term::Id(x) => {
                if key {
                    u.as_key.insert(x.clone());
                } else if !hidden {
                    u.as_content.insert(x.clone());
                }
                let ls = u.lines.entry(x.clone()).or_default();
                if !ls.iter().any(|l| l == line) {
                    ls.push(line.to_string());
                }
            }
            Term::App(f, xs) => {
                u.as_function.insert(f.clone());
                u.arity.entry(f.clone()).or_default().insert(xs.len());
                let ls = u.lines.entry(f.clone()).or_default();
                if !ls.iter().any(|l| l == line) {
                    ls.push(line.to_string());
                }
                xs.iter().for_each(|x| visit(x, false, true, u, line));
            }
            Term::Enc(xs, k) => {
                xs.iter().for_each(|x| visit(x, false, hidden, u, line));
                visit(k, true, hidden, u, line);
            }
            Term::Tuple(xs) => xs.iter().for_each(|x| visit(x, false, hidden, u, line)),
            Term::Xor(a, b) => {
                visit(a, false, hidden, u, line);
                visit(b, false, hidden, u, line);
            }
        }
    }
    for s in &spec.steps {
        let line = format!("{}. {} -> {} : {}", s.label, s.from, s.to, show_msg(&s.msg));
        s.msg.iter().for_each(|t| visit(t, false, false, &mut u, &line));
    }
    for a in &spec.aliases {
        visit(&a.term, false, false, &mut u, &a.text);
    }
    u
}

/// Builds the type table by rule, applies earlier answers, and returns the
/// gaps that remain.
pub fn classify(spec: &Spec, answers: &BTreeMap<String, Answer>) -> (TypeTable, Vec<Gap>) {
    let mut t = TypeTable::default();
    let mut gaps = Vec::new();
    let u = usage(spec);

    // Principals: declared, or appearing as a sender or receiver.
    for d in &spec.decls {
        if kind_of_type(&d.ty) == Some(Kind::Principal) {
            for n in &d.names {
                t.set(n, Kind::Principal, Source::Declared(d.ty.clone()));
            }
        }
    }
    for p in spec.participants() {
        if t.kind(&p).is_none() && spec.declared_type(&p).is_none() {
            t.set(&p, Kind::Principal, Source::Rule("sender or receiver of a message".into()));
        }
    }
    let principals = t.principals();

    for a in &spec.aliases {
        t.set(&a.name, Kind::Alias, Source::Rule(a.text.clone()));
    }

    // Declarations.
    let mut unresolved_keys: Vec<(String, Source)> = Vec::new();
    for d in &spec.decls {
        let ty = d.ty.trim();
        if kind_of_type(ty) == Some(Kind::Principal) {
            continue;
        }
        let src = Source::Declared(ty.to_string());
        if ty.eq_ignore_ascii_case("is a key pair") && d.names.len() == 2 {
            if let Some(o) = pair_owner(&d.names[0], &d.names[1], &principals) {
                t.set(&d.names[0], Kind::PublicKey { owner: o.clone() }, src.clone());
                t.set(&d.names[1], Kind::PrivateKey { owner: o }, src);
                continue;
            }
        }
        if ty.contains("->") && ty.contains("key") && ty.contains("keypair") && d.names.len() == 2 {
            t.set(&d.names[0], Kind::PublicKeyFn, src.clone());
            t.set(&d.names[1], Kind::PrivateKeyFn, src);
            continue;
        }
        if ty.starts_with('(') && ty.replace(' ', "").ends_with(":key") {
            for n in &d.names {
                t.set(n, Kind::SharedKeyFn, src.clone());
            }
            continue;
        }
        for n in &d.names {
            // Already set by a key-pair line, or defined by an alias.
            if matches!(t.kind(n), Some(Kind::PublicKey { .. } | Kind::PrivateKey { .. } | Kind::Alias)) {
                continue;
            }
            let used = u.lines.contains_key(n);
            if n.chars().all(|c| c.is_ascii_digit()) {
                t.set(n, Kind::Constant, src.clone());
            } else if !used && (ty.contains("->") || is_key_type(ty) || kind_of_type(ty).is_none()) {
                // Declared but never used: nothing to decide.
                continue;
            } else if ty.contains("->") {
                let arities: BTreeSet<usize> = match declared_arity(ty) {
                    Some(a) => [a].into(),
                    None => u.arity.get(n).cloned().unwrap_or_default(),
                };
                let options = function_choices(&arities);
                match function_by_name(n, ty) {
                    Some(k) => t.set(n, k, src.clone()),
                    None if options.len() == 1 => t.set(n, Kind::Hash, Source::Rule(arity_rule(n, &arities))),
                    None => gaps.push(Gap {
                        id: format!("function:{n}"),
                        kind: GapKind::Function,
                        subject: n.clone(),
                        question: format!("The function symbol {n} is declared as `{n} : {ty}`. What does it compute?"),
                        uses: u.lines.get(n).cloned().unwrap_or_default(),
                        options,
                        default: 0,
                    }),
                }
            } else if is_key_type(ty) {
                if ty.to_ascii_lowercase().contains("fresh") {
                    t.set(n, Kind::SessionKey, src.clone());
                } else {
                    unresolved_keys.push((n.clone(), src.clone()));
                }
            } else if let Some(k) = kind_of_type(ty) {
                t.set(n, k, src.clone());
            } else {
                gaps.push(Gap {
                    id: format!("type:{n}"),
                    kind: GapKind::UnknownType,
                    subject: n.clone(),
                    question: format!("{n} is declared with the type `{ty}`, which the rules do not know. What kind of value is it?"),
                    uses: u.lines.get(n).cloned().unwrap_or_default(),
                    options: value_choices(u.as_key.contains(n)),
                    default: 1,
                });
            }
        }
    }

    // Undeclared identifiers.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let all: Vec<String> = u.lines.keys().cloned().collect();
    for x in all {
        if t.kind(&x).is_some() || spec.declared_type(&x).is_some() || !seen.insert(x.clone()) {
            continue;
        }
        if gaps.iter().any(|g| g.subject == x) {
            continue;
        }
        let uses = u.lines.get(&x).cloned().unwrap_or_default();
        if x.chars().all(|c| c.is_ascii_digit()) {
            t.set(&x, Kind::Constant, Source::Rule("a numeral".into()));
        } else if u.as_function.contains(&x) {
            let arities = u.arity.get(&x).cloned().unwrap_or_default();
            let options = function_choices(&arities);
            match function_by_name(&x, "") {
                Some(k) => t.set(&x, k, Source::Rule("a known function name".into())),
                None if options.len() == 1 => t.set(&x, Kind::Hash, Source::Rule(arity_rule(&x, &arities))),
                None => gaps.push(Gap {
                    id: format!("function:{x}"),
                    kind: GapKind::Function,
                    subject: x.clone(),
                    question: format!("The function symbol {x} is used but never declared. What does it compute?"),
                    uses,
                    options,
                    default: 0,
                }),
            }
        } else if u.as_key.contains(&x) && x.starts_with('K') {
            unresolved_keys.push((x.clone(), Source::Rule("used as a key".into())));
        } else {
            gaps.push(Gap {
                id: format!("undeclared:{x}"),
                kind: GapKind::Undeclared,
                subject: x.clone(),
                question: format!("The identifier {x} is used in the messages but never declared. What kind of value is it?"),
                uses,
                options: value_choices(u.as_key.contains(&x)),
                default: 1,
            });
        }
    }

    // Keys: sent as content → session key; named after two principals →
    // long-term key; otherwise ask.
    for (k, src) in unresolved_keys {
        // `KPa, KSa : is a key pair` after `KPa, ... : Key` already decided it.
        if t.kind(&k).is_some() {
            continue;
        }
        if u.as_content.contains(&k) {
            t.set(&k, Kind::SessionKey, Source::Rule("a key sent inside a message".into()));
            continue;
        }
        let owners = key_owners(&k, &principals);
        if owners.len() == 2 {
            let src = match src {
                Source::Declared(ty) => Source::Rule(format!("declared {ty}, named after {} and {}", owners[0], owners[1])),
                s => s,
            };
            t.set(&k, Kind::LongTermKey { a: owners[0].clone(), b: owners[1].clone() }, src);
            continue;
        }
        // Candidate pairs: first the principals that exchange messages under
        // the key, then pairs with the principal the name mentions, then the rest.
        let base: String = k.chars().filter(|c| *c != '\'').collect();
        let suffix = base.strip_prefix('K').unwrap_or(&base).to_string();
        // The sender of the first message encrypted under the key made that
        // ciphertext (nobody could have sent it to them), so holds the key.
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut first_encrypter: Option<String> = None;
        for s in &spec.steps {
            let mut uses_key = false;
            for m in &s.msg {
                crate::translator::project::expand_aliases(spec, m).walk(&mut |t| {
                    if let Term::Enc(_, key) = t {
                        if **key == Term::Id(k.clone()) {
                            uses_key = true;
                        }
                    }
                });
            }
            if uses_key {
                first_encrypter.get_or_insert(s.from.clone());
                pairs.push((s.from.clone(), s.to.clone()));
            }
        }
        for a in principals.iter().filter(|p| p.eq_ignore_ascii_case(&suffix)) {
            pairs.extend(principals.iter().map(|b| (a.clone(), b.clone())));
        }
        for a in &principals {
            pairs.extend(principals.iter().map(|b| (a.clone(), b.clone())));
        }
        let mut options: Vec<Choice> = Vec::new();
        for (a, b) in pairs {
            let label = format!("(ltk {} {})", a.to_ascii_lowercase(), b.to_ascii_lowercase());
            let flipped = format!("(ltk {} {})", b.to_ascii_lowercase(), a.to_ascii_lowercase());
            let holds = first_encrypter.as_ref().is_none_or(|f| *f == a || *f == b);
            if a == b || !holds || options.len() >= 8 || options.iter().any(|c| c.label == label || c.label == flipped) {
                continue;
            }
            options.push(choice(&label, &format!("a long-term key shared by {a} and {b}"), Kind::LongTermKey { a, b }));
        }
        options.push(choice("session", "a fresh key created during the run", Kind::SessionKey));
        let default = options.len() - 1;
        gaps.push(Gap {
            id: format!("key:{k}"),
            kind: GapKind::KeyOwner,
            subject: k.clone(),
            question: match &first_encrypter {
                Some(f) => format!(
                    "The key {k} is only ever used to encrypt, and its name does not say which two principals share it. \
                     {f} encrypts with it first, so {f} holds it. Which key is it?"
                ),
                None => format!("The key {k} is only ever used to encrypt, and its name does not say which two principals share it. Which key is it?"),
            },
            uses: u.lines.get(&k).cloned().unwrap_or_default(),
            options,
            default,
        });
    }

    for i in &spec.informal {
        gaps.push(Gap {
            id: format!("informal:{}", i.line),
            kind: GapKind::Informal,
            subject: i.text.clone(),
            question: format!("The line `{}` is not in the notation the parser reads.", i.text),
            uses: vec![],
            options: vec![],
            default: 0,
        });
    }

    // Apply answers.
    gaps.retain(|g| match answers.get(&g.id) {
        Some(a) => {
            if let Some(k) = &a.kind {
                t.set(&g.subject, k.clone(), a.source.clone());
            }
            false
        }
        None => true,
    });
    (t, gaps)
}

fn arity_rule(f: &str, arities: &BTreeSet<usize>) -> String {
    let n: Vec<String> = arities.iter().map(|a| a.to_string()).collect();
    format!("{f} takes {} argument(s), so of hash, successor and xor only hash fits", n.join(" or "))
}
