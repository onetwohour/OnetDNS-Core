mod codec;
mod compiled;
mod parsed;
mod rules;
mod seal;

pub use compiled::{
    decode_engine_cache, encode_engine_cache, read_engine_cache, write_engine_cache,
};
pub use parsed::{read_parsed_list, write_parsed_list};

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheError(&'static str);

impl CacheError {
    fn new(message: &'static str) -> Self {
        Self(message)
    }
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for CacheError {}

#[derive(Debug)]
pub enum CacheWriteError {
    Cache(CacheError),
    Io(std::io::Error),
}

impl fmt::Display for CacheWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CacheWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cache(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl From<CacheError> for CacheWriteError {
    fn from(error: CacheError) -> Self {
        Self::Cache(error)
    }
}

impl From<std::io::Error> for CacheWriteError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
