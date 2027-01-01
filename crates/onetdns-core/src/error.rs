pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type BoxResult<T> = std::result::Result<T, BoxError>;

pub trait Context<T> {
    fn with_context<C: std::fmt::Display, F: FnOnce() -> C>(self, f: F) -> BoxResult<T>;
}

impl<T, E: std::error::Error + Send + Sync + 'static> Context<T> for std::result::Result<T, E> {
    fn with_context<C: std::fmt::Display, F: FnOnce() -> C>(self, f: F) -> BoxResult<T> {
        self.map_err(|e| format!("{}: {e}", f()).into())
    }
}

#[macro_export]
macro_rules! anyhow {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {
        $crate::error::BoxError::from(::std::format!($fmt $(, $arg)*))
    };
    ($e:expr) => {
        $crate::error::BoxError::from(::std::format!("{}", $e))
    };
}

#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => {
        return ::std::result::Result::Err($crate::anyhow!($($t)*))
    };
}

#[cfg(test)]
#[path = "../tests/unit/error.rs"]
mod tests;
