#[derive(Debug)]
pub enum ConfigError {
    Parse(String),
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse(s) => write!(f, "Could not parse the configuration: {s}"),
            ConfigError::Invalid(s) => write!(f, "Invalid configuration value: {s}"),
            ConfigError::Io(s) => write!(f, "Could not read the configuration file: {s}"),
        }
    }
}

impl std::error::Error for ConfigError {}
