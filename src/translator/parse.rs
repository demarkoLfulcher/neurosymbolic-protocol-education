//! Parser and normalizer for SPORE's common Alice-and-Bob syntax.
//!
//! Normalisation happens at two levels, and every repair is recorded as a
//! [`Fix`]:
//!
//! * **Lines.** The HeVeA footer is dropped; the file is split into the
//!   specification, `// Requirements` and `// Claimed attacks` sections;
//!   wrapped lines are joined to the line they continue; labels such as
//!   `1..` are renumbered 1, 2, 3, ...
//! * **Terms.** Two terms written side by side (`{A, Nb Kab}Kbs`) are read as
//!   separate items, and a function name glued to its argument (`succNa`) is
//!   read as an application (`succ(Na)`).
//!
//! A body line that is neither a declaration, an alias, a `computes` line,
//! a `knows` line, a message nor a continuation is kept as [`Informal`]; the
//! translator asks the language model to rewrite it.

use crate::translator::spec::*;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

// ---------------------------------------------------------------- lines

#[derive(Debug)]
enum LineKind {
    Decl { names: Vec<String>, ty: String },
    Knows { who: String, items: String },
    Alias { rest: String },
    Computes { who: String, rest: String },
    Message { label: String, from: String, to: String, body: String },
    Other,
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '\'')
}

/// `1.   A -> B  :   A, Na` (labels may be `1`, `1.`, `1..`, `1)`).
fn message_line(s: &str) -> Option<LineKind> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let rest = &s[digits.len()..];
    let punct: String = rest.chars().take_while(|c| matches!(c, '.' | ')' | ':')).collect();
    let rest = rest[punct.len()..].trim_start();
    let (arrow_l, arrow_r) = rest.split_once("->")?;
    let from = arrow_l.trim();
    let (to, body) = arrow_r.split_once(':')?;
    let to = to.trim();
    if !is_ident(from) || !is_ident(to) {
        return None;
    }
    Some(LineKind::Message {
        label: format!("{digits}{punct}"),
        from: from.to_string(),
        to: to.to_string(),
        body: body.trim().to_string(),
    })
}

fn classify(s: &str) -> LineKind {
    if let Some(m) = message_line(s) {
        return m;
    }
    if let Some(rest) = s.strip_prefix("alias ") {
        return LineKind::Alias { rest: rest.trim().to_string() };
    }
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() >= 3 && words[1] == "computes" && is_ident(words[0]) {
        let rest = s.split_once("computes").unwrap().1.trim().to_string();
        return LineKind::Computes { who: words[0].to_string(), rest };
    }
    if words.len() >= 2 && words[1] == "knows" && is_ident(words[0]) {
        if let Some((_, items)) = s.split_once(':') {
            return LineKind::Knows { who: words[0].to_string(), items: items.trim().to_string() };
        }
    }
    if let Some((lhs, ty)) = s.split_once(':') {
        let names: Vec<String> = lhs.split(',').map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect();
        if !names.is_empty() && names.iter().all(|n| is_ident(n) || n.ends_with("...")) && !ty.trim().is_empty() {
            return LineKind::Decl { names, ty: ty.trim().to_string() };
        }
    }
    LineKind::Other
}

/// `B, A, {B,A,Nb}Kab` reads as terms; `A checks that Na is fresh` does not.
fn reads_as_terms(s: &str) -> bool {
    let s = s.trim_start_matches(',').trim_end_matches(',');
    TermParser::new(s, 0, &[], &[]).is_ok_and(|mut p| p.message().is_ok() && p.fixes.is_empty())
}

fn balance(s: &str) -> i32 {
    s.chars().map(|c| match c {
        '{' | '(' => 1,
        '}' | ')' => -1,
        _ => 0,
    }).sum()
}

// ---------------------------------------------------------------- terms

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Plus,
}

fn tokenize(s: &str, line: usize) -> Result<Vec<Tok>, ParseError> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            c if c.is_whitespace() => {
                chars.next();
            }
            '{' => {
                chars.next();
                out.push(Tok::LBrace)
            }
            '}' => {
                chars.next();
                out.push(Tok::RBrace)
            }
            '(' => {
                chars.next();
                out.push(Tok::LParen)
            }
            ')' => {
                chars.next();
                out.push(Tok::RParen)
            }
            ',' => {
                chars.next();
                out.push(Tok::Comma)
            }
            '+' => {
                chars.next();
                out.push(Tok::Plus)
            }
            c if c.is_alphanumeric() || c == '_' || c == '\'' => {
                let mut id = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_alphanumeric() || c == '_' || c == '\'' {
                        id.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push(Tok::Ident(id));
            }
            other => {
                return Err(ParseError {
                    line,
                    message: format!("unexpected character {other:?} in {s:?}"),
                })
            }
        }
    }
    Ok(out)
}

/// Term parser. `functions` and `known` let it split `succNa` into `succ(Na)`.
pub struct TermParser<'a> {
    toks: Vec<Tok>,
    i: usize,
    line: usize,
    functions: &'a [String],
    known: &'a [String],
    pub fixes: Vec<Fix>,
}

impl<'a> TermParser<'a> {
    pub fn new(src: &str, line: usize, functions: &'a [String], known: &'a [String]) -> Result<Self, ParseError> {
        Ok(TermParser {
            toks: tokenize(src, line)?,
            i: 0,
            line,
            functions,
            known,
            fixes: vec![],
        })
    }

    fn err<T>(&self, msg: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError {
            line: self.line,
            message: msg.into(),
        })
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.i).cloned();
        self.i += 1;
        t
    }

    fn expect(&mut self, t: Tok) -> Result<(), ParseError> {
        match self.next() {
            Some(x) if x == t => Ok(()),
            other => self.err(format!("expected {t:?}, found {other:?}")),
        }
    }

    fn starts_item(t: Option<&Tok>) -> bool {
        matches!(t, Some(Tok::Ident(_) | Tok::LBrace | Tok::LParen))
    }

    /// A whole message line: a comma-separated list, to the end of input.
    pub fn message(&mut self) -> Result<Vec<Term>, ParseError> {
        let xs = self.list()?;
        if let Some(t) = self.peek() {
            return self.err(format!("unexpected {t:?} after the message"));
        }
        Ok(xs)
    }

    fn list(&mut self) -> Result<Vec<Term>, ParseError> {
        let mut out = vec![self.item()?];
        loop {
            match self.peek() {
                Some(Tok::Comma) => {
                    self.next();
                    out.push(self.item()?);
                }
                t if Self::starts_item(t) && !matches!(t, Some(Tok::Ident(x)) if x == "xor") => {
                    let prev = out.last().unwrap().to_string();
                    let item = self.item()?;
                    self.fixes.push(Fix {
                        line: self.line,
                        kind: FixKind::InsertedComma,
                        detail: format!("read \"{prev} {item}\" as \"{prev}, {item}\""),
                    });
                    out.push(item);
                }
                _ => return Ok(out),
            }
        }
    }

    fn item(&mut self) -> Result<Term, ParseError> {
        let mut t = self.operand()?;
        loop {
            match self.peek() {
                Some(Tok::Plus) => {
                    self.next();
                }
                Some(Tok::Ident(x)) if x == "xor" && self.toks.get(self.i + 1) != Some(&Tok::LParen) => {
                    self.next();
                }
                _ => return Ok(t),
            }
            let rhs = self.operand()?;
            t = Term::Xor(Box::new(t), Box::new(rhs));
        }
    }

    fn operand(&mut self) -> Result<Term, ParseError> {
        match self.next() {
            Some(Tok::LBrace) => {
                let body = self.list()?;
                self.expect(Tok::RBrace)?;
                let key = self.key()?;
                Ok(Term::Enc(body, Box::new(key)))
            }
            Some(Tok::LParen) => {
                let mut body = self.list()?;
                self.expect(Tok::RParen)?;
                Ok(if body.len() == 1 { body.pop().unwrap() } else { Term::Tuple(body) })
            }
            Some(Tok::Ident(x)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.next();
                    let args = self.list()?;
                    self.expect(Tok::RParen)?;
                    if x == "xor" && args.len() == 2 {
                        let mut it = args.into_iter();
                        return Ok(Term::Xor(Box::new(it.next().unwrap()), Box::new(it.next().unwrap())));
                    }
                    return Ok(Term::App(x, args));
                }
                Ok(self.split_application(x))
            }
            other => self.err(format!("expected a term, found {other:?}")),
        }
    }

    /// `succNa` → `succ(Na)` when `succ` is a declared function and `Na` a
    /// declared identifier, and `succNa` itself is not declared.
    fn split_application(&mut self, x: String) -> Term {
        if self.known.contains(&x) || self.functions.contains(&x) {
            return Term::Id(x);
        }
        for f in self.functions {
            if let Some(arg) = x.strip_prefix(f.as_str()) {
                if self.known.iter().any(|k| k == arg) {
                    self.fixes.push(Fix {
                        line: self.line,
                        kind: FixKind::SplitApplication,
                        detail: format!("read \"{x}\" as \"{f}({arg})\""),
                    });
                    return Term::App(f.clone(), vec![Term::Id(arg.to_string())]);
                }
            }
        }
        Term::Id(x)
    }

    /// The key after `}`: `Kas`, `PK(B)`, `shared(A, S)` or `(...)`.
    fn key(&mut self) -> Result<Term, ParseError> {
        match self.peek() {
            Some(Tok::Ident(_)) | Some(Tok::LParen) => self.operand(),
            other => self.err(format!("expected a key after '}}', found {other:?}")),
        }
    }
}

/// Parses `NAME = list` (the right-hand side of an alias or computes line).
fn binding(src: &str, line: usize, functions: &[String], known: &[String]) -> Result<(String, Term, Vec<Fix>), ParseError> {
    let Some((lhs, rhs)) = src.split_once('=') else {
        return Err(ParseError { line, message: format!("expected NAME = TERM in {src:?}") });
    };
    let name = lhs.trim();
    if !is_ident(name) {
        return Err(ParseError { line, message: format!("{name:?} is not an identifier") });
    }
    let mut p = TermParser::new(rhs, line, functions, known)?;
    let mut xs = p.message()?;
    let term = if xs.len() == 1 { xs.pop().unwrap() } else { Term::Tuple(xs) };
    Ok((name.to_string(), term, p.fixes))
}

/// Names declared with a function type (`nonce -> nonce`,
/// `principal -> key (keypair)`, `(principal, principal):key`).
pub fn function_names(decls: &[Decl]) -> Vec<String> {
    decls
        .iter()
        .filter(|d| d.ty.contains("->") || d.ty.starts_with('('))
        .flat_map(|d| d.names.clone())
        .collect()
}

/// Parses `alias NAME = TERM` (the form the LLM answers informal lines in)
/// and adds it to the spec.
pub fn add_alias(spec: &mut Spec, text: &str, line: usize, owner: Option<String>) -> Result<(), ParseError> {
    let functions = function_names(&spec.decls);
    let known: Vec<String> = spec.decls.iter().flat_map(|d| d.names.clone()).collect();
    let body = text.trim().strip_prefix("alias").unwrap_or(text).trim();
    let (name, term, fixes) = binding(body, line, &functions, &known)?;
    spec.fixes.extend(fixes);
    spec.aliases.push(Alias {
        name,
        term,
        owner,
        line,
        text: format!("alias {body}"),
    });
    Ok(())
}

/// Reads a SPORE file (optionally extended with `// Requirements` and
/// `// Claimed attacks` sections).
pub fn parse_spec(src: &str) -> Result<Spec, ParseError> {
    let mut spec = Spec::default();
    #[derive(PartialEq)]
    enum Section {
        Body,
        Requirements,
        Attacks,
    }
    let mut section = Section::Body;
    // (first line number, joined text) for every logical body line.
    let mut body: Vec<(usize, String)> = Vec::new();
    for (i, raw) in src.lines().enumerate() {
        let n = i + 1;
        let s = raw.trim();
        if s.starts_with("// Security Protocols Open Repository") || s.starts_with("-----") {
            break;
        }
        if let Some(c) = s.strip_prefix("//") {
            let c = c.trim();
            match c.to_ascii_lowercase().as_str() {
                "requirements" => section = Section::Requirements,
                "claimed attacks" => section = Section::Attacks,
                _ if spec.title.is_empty() && section == Section::Body => spec.title = c.to_string(),
                _ => {}
            }
            continue;
        }
        if s.is_empty() {
            continue;
        }
        match section {
            Section::Requirements => {
                spec.requirements.push_str(s);
                spec.requirements.push('\n');
            }
            Section::Attacks => {
                spec.claimed_attacks.push_str(s);
                spec.claimed_attacks.push('\n');
            }
            Section::Body => {
                // A line continues the previous one if the previous one is
                // still open (unclosed brackets, trailing comma), or if it is
                // not a line of its own kind and reads as a list of terms.
                let continues = body.last().is_some_and(|(_, prev)| {
                    let joinable = matches!(
                        classify(prev),
                        LineKind::Message { .. } | LineKind::Computes { .. } | LineKind::Alias { .. }
                    );
                    let open = balance(prev) > 0 || prev.trim_end().ends_with(',');
                    joinable && (open || (matches!(classify(s), LineKind::Other) && reads_as_terms(s)))
                });
                if continues {
                    let (first, prev) = body.last_mut().unwrap();
                    spec.fixes.push(Fix {
                        line: n,
                        kind: FixKind::JoinedLine,
                        detail: format!("joined line {n} to line {first}"),
                    });
                    prev.push(' ');
                    prev.push_str(s);
                } else {
                    body.push((n, s.to_string()));
                }
            }
        }
    }

    let kinds: Vec<(usize, String, LineKind)> = body.into_iter().map(|(n, s)| {
        let k = classify(&s);
        (n, s, k)
    }).collect();
    for (n, _, k) in &kinds {
        if let LineKind::Decl { names, ty } = k {
            if names.iter().any(|x| x.ends_with("...")) {
                continue; // the template line "Var1, Var2,... : type"
            }
            spec.decls.push(Decl { names: names.clone(), ty: ty.clone(), line: *n });
        }
    }
    let functions = function_names(&spec.decls);
    let known: Vec<String> = spec.decls.iter().flat_map(|d| d.names.clone()).collect();

    let mut expected = 1;
    for (n, text, k) in kinds {
        match k {
            LineKind::Decl { .. } => {}
            LineKind::Knows { who, items } => {
                let xs = items.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
                spec.knows.push((who, xs));
            }
            LineKind::Alias { rest } => match binding(&rest, n, &functions, &known) {
                Ok((name, term, fixes)) => {
                    spec.fixes.extend(fixes);
                    spec.aliases.push(Alias { name, term, owner: None, line: n, text });
                }
                Err(_) => spec.informal.push(Informal { line: n, text }),
            },
            LineKind::Computes { who, rest } => match binding(&rest, n, &functions, &known) {
                Ok((name, term, fixes)) => {
                    spec.fixes.extend(fixes);
                    spec.aliases.push(Alias { name, term, owner: Some(who), line: n, text });
                }
                Err(_) => spec.informal.push(Informal { line: n, text }),
            },
            LineKind::Message { label, from, to, body } => {
                if label != format!("{expected}.") {
                    spec.fixes.push(Fix {
                        line: n,
                        kind: FixKind::Relabel,
                        detail: format!("label \"{label}\" read as \"{expected}.\""),
                    });
                }
                let mut p = TermParser::new(&body, n, &functions, &known)?;
                let msg = p.message().map_err(|e| ParseError {
                    line: n,
                    message: format!("message {expected}: {}", e.message),
                })?;
                spec.fixes.extend(p.fixes);
                spec.steps.push(Step {
                    label: expected,
                    raw_label: label,
                    from,
                    to,
                    msg,
                    line: n,
                    text,
                });
                expected += 1;
            }
            LineKind::Other => spec.informal.push(Informal { line: n, text }),
        }
    }
    if spec.steps.is_empty() {
        return Err(ParseError {
            line: 0,
            message: "no message lines (\"1. A -> B : ...\") found".into(),
        });
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(src: &str) -> String {
        let f = vec!["succ".to_string()];
        let k = vec!["Na".to_string(), "Nb".to_string()];
        let mut p = TermParser::new(src, 1, &f, &k).unwrap();
        show_msg(&p.message().unwrap())
    }

    #[test]
    fn terms() {
        assert_eq!(msg("A, {Na, {h(Ya)}SK(A)}PK(B)"), "A, {Na, {h(Ya)}SK(A)}PK(B)");
        assert_eq!(msg("v, ((M,C(M)) xor RC4(v,Kab))"), "v, (M, C(M)) xor RC4(v, Kab)");
        assert_eq!(msg("Kab + {B, 1}Ka"), "Kab xor {B, 1}Ka");
        assert_eq!(msg("xor(f1(Ns, Nb), K)"), "f1(Ns, Nb) xor K");
        assert_eq!(msg("{A,B,Nb}shared(A, S)"), "{A, B, Nb}shared(A, S)");
        assert_eq!(msg("{succNa, Nb}Kab"), "{succ(Na), Nb}Kab");
        assert_eq!(msg("{A, Nb Kab}Kbs"), "{A, Nb, Kab}Kbs");
    }

    #[test]
    fn xor_binds_tighter_than_comma() {
        let f = vec![];
        let mut p = TermParser::new("A, Kab xor h(Na,Kas), B", 1, &f, &f).unwrap();
        let m = p.message().unwrap();
        assert_eq!(m.len(), 3);
        assert!(matches!(m[1], Term::Xor(..)));
    }
}
