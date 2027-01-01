use std::fmt;

#[derive(Debug)]
pub enum ChangeError {
    Invalid(String),
    Missing(String),
    Refused(String),
    Exists(String),
    Failed(String),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Invalid(reason)
        | Self::Missing(reason)
        | Self::Refused(reason)
        | Self::Exists(reason)
        | Self::Failed(reason)) = self;
        f.write_str(reason)
    }
}

impl From<String> for ChangeError {
    fn from(reason: String) -> Self {
        Self::Invalid(reason)
    }
}

impl From<&str> for ChangeError {
    fn from(reason: &str) -> Self {
        Self::Invalid(reason.to_string())
    }
}
