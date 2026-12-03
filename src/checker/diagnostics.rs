//! Diagnostics: what the checker reports, where, and why.

use crate::checker::sexpr::Pos;
use serde::Serialize;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// Which part of the checker produced a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    /// The file could not be read as CPSA input.
    Syntax,
    /// A CPSA feature outside the basic algebra this checker handles.
    Unsupported,
    /// Z3: an operator or annotation received a term of the wrong sort.
    Sort,
    /// Z3: a variable is used but not declared, or declared inconsistently.
    Declaration,
    /// Z3: a skeleton binding, height or node reference is inconsistent with its protocol.
    Skeleton,
    /// Course rule checked by Z3 (stricter than CPSA itself), e.g. a name used as a key.
    Course,
    /// Origination conditions CPSA imposes on roles (`uniq-orig`, `non-orig`, `mesg` variables).
    Origination,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Scope {
    File,
    Protocol { protocol: String },
    Role { protocol: String, role: String },
    Skeleton { protocol: String, index: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Site {
    Whole,
    Vars,
    /// A trace event, numbered from 1.
    Event {
        number: usize,
        event: String,
    },
    Annotation {
        annotation: String,
    },
    /// A skeleton instance, numbered from 0 as in CPSA's node references.
    Strand {
        strand: usize,
        form: String,
    },
    Precedes {
        pair: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Location {
    pub scope: Scope,
    pub site: Site,
    pub pos: Pos,
}

impl Location {
    pub fn file(pos: Pos) -> Location {
        Location {
            scope: Scope::File,
            site: Site::Whole,
            pos,
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scope {
            Scope::File => write!(f, "Line {}", self.pos.line)?,
            Scope::Protocol { protocol } => write!(f, "Protocol {protocol}")?,
            Scope::Role { role, .. } => write!(f, "Role {role}")?,
            Scope::Skeleton { protocol, index } => write!(f, "Skeleton {index} ({protocol})")?,
        }
        match &self.site {
            Site::Whole => Ok(()),
            Site::Vars => write!(f, ", vars"),
            Site::Event { number, .. } => write!(f, ", event {number}"),
            Site::Annotation { annotation } => write!(f, ", {annotation}"),
            Site::Strand { strand, .. } => write!(f, ", strand {strand}"),
            Site::Precedes { pair } => write!(f, ", precedes {pair}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub check: Check,
    pub location: Location,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// For solver diagnostics: the minimal unsat core, one line per constraint.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub core: Vec<String>,
}

impl Diagnostic {
    pub fn error(check: Check, location: Location, message: impl Into<String>) -> Self {
        Diagnostic {
            severity: Severity::Error,
            check,
            location,
            message: message.into(),
            hint: None,
            core: vec![],
        }
    }

    pub fn warning(check: Check, location: Location, message: impl Into<String>) -> Self {
        Diagnostic {
            severity: Severity::Warning,
            ..Diagnostic::error(check, location, message)
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{tag}: {}: {}", self.location, self.message)?;
        if let Some(h) = &self.hint {
            write!(f, "\n    {h}")?;
        }
        Ok(())
    }
}
