//! Toolbox error taxonomy. One enum for every fallible toolbox operation, so the CLI
//! exit codes, the REST status codes, and the audit log all speak about the same
//! failure the same way.
//!
//! The taxonomy is deliberately small: an operator deciding "retry, fix my input, or
//! give up" needs the class, not 20 variants.

use std::fmt;

/// Every toolbox error, classified by who can fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolboxError {
    /// The feature is switched off in operator settings (`[toolbox] enabled = false`).
    Disabled,
    /// The caller sent something invalid (bad id, bad URL, unknown kind, ...).
    BadInput(String),
    /// No such source, or no such task / install record.
    NotFound(String),
    /// The request conflicts with current state (already installed, still running,
    /// builtin source is not removable, ...).
    Conflict(String),
    /// The operator's policy refuses (custom sources disallowed, built-in deletion).
    Forbidden(String),
    /// `git` is not available or the clone/ls-remote transport failed.
    Git(String),
    /// The filesystem refused (unwritable data dir, read-only volume, ...).
    Io(String),
    /// The operation hit its size limit and was rolled back.
    TooLarge(String),
    /// Something impossible happened (state file corrupt beyond repair, ...).
    Internal(String),
}

impl ToolboxError {
    /// One-line message for logs, task logs and error envelopes.
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => "the toolbox is disabled ([toolbox] enabled = false)".into(),
            Self::BadInput(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Forbidden(m)
            | Self::Git(m)
            | Self::Io(m)
            | Self::TooLarge(m)
            | Self::Internal(m) => m.clone(),
        }
    }

    /// Stable machine code for API responses and the audit log.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::BadInput(_) => "bad_input",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Forbidden(_) => "forbidden",
            Self::Git(_) => "git_error",
            Self::Io(_) => "io_error",
            Self::TooLarge(_) => "too_large",
            Self::Internal(_) => "internal",
        }
    }

    /// CLI exit code, following what the existing commands do: `3` for input the
    /// operator must fix (`main` maps a plain `Err`/`bail!` to 3), `1` for a refusal
    /// or operational failure the same input cannot fix (`exploits run` against a
    /// disabled section, git or disk trouble).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::BadInput(_) | Self::NotFound(_) | Self::Forbidden(_) | Self::Conflict(_) => 3,
            _ => 1,
        }
    }
}

impl fmt::Display for ToolboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for ToolboxError {}

impl From<std::io::Error> for ToolboxError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

pub type TbResult<T> = Result<T, ToolboxError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_input_class_maps_to_cli_exit_3() {
        assert_eq!(ToolboxError::BadInput("x".into()).exit_code(), 3);
        assert_eq!(ToolboxError::NotFound("x".into()).exit_code(), 3);
        // "already installed" is fixable by asking for something else
        assert_eq!(ToolboxError::Conflict("x".into()).exit_code(), 3);
        // a refusal the same input cannot fix behaves like `[exploits] enabled = false`
        assert_eq!(ToolboxError::Disabled.exit_code(), 1);
        assert_eq!(ToolboxError::Git("x".into()).exit_code(), 1);
        assert_eq!(ToolboxError::TooLarge("x".into()).code(), "too_large");
    }
}
