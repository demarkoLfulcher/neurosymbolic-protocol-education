//! A small S-expression reader for CPSA input files.
//!
//! CPSA files are lists, symbols, double-quoted strings and integers, with
//! `;` line comments. Every node remembers its line and column so that
//! diagnostics can point back into the source.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SExpr {
    Sym(String, Pos),
    Str(String, Pos),
    Num(i64, Pos),
    List(Vec<SExpr>, Pos),
}

impl SExpr {
    pub fn pos(&self) -> Pos {
        match self {
            SExpr::Sym(_, p) | SExpr::Str(_, p) | SExpr::Num(_, p) | SExpr::List(_, p) => *p,
        }
    }

    pub fn as_sym(&self) -> Option<&str> {
        match self {
            SExpr::Sym(s, _) => Some(s),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[SExpr]> {
        match self {
            SExpr::List(xs, _) => Some(xs),
            _ => None,
        }
    }

    /// The head symbol of a list, e.g. `defrole` for `(defrole ...)`.
    pub fn head(&self) -> Option<&str> {
        self.as_list()
            .and_then(|xs| xs.first())
            .and_then(SExpr::as_sym)
    }
}

impl fmt::Display for SExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SExpr::Sym(s, _) => write!(f, "{s}"),
            SExpr::Str(s, _) => write!(f, "{s:?}"),
            SExpr::Num(n, _) => write!(f, "{n}"),
            SExpr::List(xs, _) => {
                write!(f, "(")?;
                for (i, x) in xs.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{x}")?;
                }
                write!(f, ")")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub pos: Pos,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.pos, self.message)
    }
}

impl std::error::Error for ParseError {}

struct Reader<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    pos: Pos,
}

impl Reader<'_> {
    fn bump(&mut self) -> Option<char> {
        let c = self.chars.next()?;
        if c == '\n' {
            self.pos.line += 1;
            self.pos.col = 1;
        } else {
            self.pos.col += 1;
        }
        Some(c)
    }

    fn skip_space(&mut self) {
        while let Some(&c) = self.chars.peek() {
            if c.is_whitespace() {
                self.bump();
            } else if c == ';' {
                while let Some(c) = self.bump() {
                    if c == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn read(&mut self) -> Result<Option<SExpr>, ParseError> {
        self.skip_space();
        let start = self.pos;
        let Some(&c) = self.chars.peek() else {
            return Ok(None);
        };
        match c {
            '(' => {
                self.bump();
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    match self.chars.peek() {
                        None => {
                            return Err(ParseError {
                                pos: start,
                                message: "unclosed parenthesis".into(),
                            })
                        }
                        Some(')') => {
                            self.bump();
                            return Ok(Some(SExpr::List(items, start)));
                        }
                        Some(_) => items.push(self.read()?.expect("not at end of input")),
                    }
                }
            }
            ')' => Err(ParseError {
                pos: start,
                message: "unexpected ')'".into(),
            }),
            '"' => {
                self.bump();
                let mut s = String::new();
                loop {
                    match self.bump() {
                        None => {
                            return Err(ParseError {
                                pos: start,
                                message: "unterminated string".into(),
                            })
                        }
                        Some('"') => return Ok(Some(SExpr::Str(s, start))),
                        Some('\\') => match self.bump() {
                            Some(c) => s.push(c),
                            None => {
                                return Err(ParseError {
                                    pos: start,
                                    message: "unterminated string".into(),
                                })
                            }
                        },
                        Some(c) => s.push(c),
                    }
                }
            }
            _ => {
                let mut s = String::new();
                while let Some(&c) = self.chars.peek() {
                    if c.is_whitespace() || c == '(' || c == ')' || c == '"' || c == ';' {
                        break;
                    }
                    s.push(c);
                    self.bump();
                }
                match s.parse::<i64>() {
                    Ok(n) => Ok(Some(SExpr::Num(n, start))),
                    Err(_) => Ok(Some(SExpr::Sym(s, start))),
                }
            }
        }
    }
}

/// Reads every top-level S-expression in `src`.
pub fn parse(src: &str) -> Result<Vec<SExpr>, ParseError> {
    let mut r = Reader {
        chars: src.chars().peekable(),
        pos: Pos { line: 1, col: 1 },
    };
    let mut out = Vec::new();
    while let Some(x) = r.read()? {
        out.push(x);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lists_strings_numbers_and_comments() {
        let xs = parse("; header\n(defrole a (vars (x text)) \"s\" 3) (b)").unwrap();
        assert_eq!(xs.len(), 2);
        assert_eq!(xs[0].head(), Some("defrole"));
        assert_eq!(xs[0].to_string(), "(defrole a (vars (x text)) \"s\" 3)");
        assert_eq!(xs[0].pos(), Pos { line: 2, col: 1 });
    }

    #[test]
    fn reports_unbalanced_input() {
        assert!(parse("(a (b)").is_err());
        assert!(parse("a)").is_err());
    }
}
