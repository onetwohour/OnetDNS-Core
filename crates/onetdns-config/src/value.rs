use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use onetdns_core::json::{array, escape, strings};
use onetdns_core::{HttpsOrigin, IpNet, SecretString};

use crate::toml::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Int,
    String,
    Enum(&'static [&'static str]),
    Strings,
    Ints,
    Table,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Bool => "bool",
            Kind::Int => "int",
            Kind::String => "string",
            Kind::Enum(_) => "enum",
            Kind::Strings | Kind::Ints => "array",
            Kind::Table => "table",
        }
    }
}

/// Follows the key: `: must be a bool`, or `[2].path: must be a string` inside an item.
#[derive(Debug)]
pub(crate) struct Problem(pub(crate) String);

impl Problem {
    pub(crate) fn new(text: impl Display) -> Self {
        Problem(format!(": {text}"))
    }

    pub(crate) fn at(self, index: usize) -> Self {
        Problem(format!("[{index}]{}", self.0))
    }

    pub(crate) fn field(self, name: &str) -> Self {
        Problem(format!(".{name}{}", self.0))
    }
}

pub(crate) fn choose<'v>(value: &'v Value, values: &[&str]) -> Result<&'v str, Problem> {
    let text = value
        .as_str()
        .ok_or_else(|| Problem::new("must be a string"))?;
    if values.contains(&text) {
        Ok(text)
    } else {
        Err(Problem::new(format_args!(
            "unknown value '{text}'; allowed values: {}",
            values.join("|")
        )))
    }
}

pub(crate) struct Object<F>(pub(crate) F);

impl<F: Fn(&mut Shown)> Display for Object<F> {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        let mut shown = Shown {
            written: out.write_str("{"),
            out,
            before: "",
        };
        (self.0)(&mut shown);
        shown.written?;
        out.write_str("}")
    }
}

pub(crate) struct Shown<'a, 'b> {
    out: &'a mut Formatter<'b>,
    before: &'static str,
    written: fmt::Result,
}

impl Shown<'_, '_> {
    pub(crate) fn raw(&mut self, key: &str, json: impl Display) {
        let before = std::mem::replace(&mut self.before, ",");
        if self.written.is_ok() {
            self.written = write!(self.out, "{before}{}:{json}", escape(key));
        }
    }

    pub(crate) fn text(&mut self, key: &str, text: impl Display) {
        self.raw(key, escape(text));
    }

    pub(crate) fn texts<I>(&mut self, key: &str, items: I)
    where
        I: IntoIterator<Item: Display> + Clone,
    {
        self.raw(key, strings(items));
    }
}

pub(crate) trait Setting: Sized {
    const KIND: Kind;
    const SECRET: bool = false;
    const HOLDS_SECRETS: bool = false;
    fn read(value: &Value) -> Result<Self, Problem>;
    fn show(&self, key: &str, out: &mut Shown);
    fn show_none(key: &str, out: &mut Shown) {
        out.raw(key, "null");
    }
}

pub(crate) trait Item: Sized {
    const KIND: Kind;
    const SECRET: bool = false;
    const HOLDS_SECRETS: bool = false;
    const LIST: &'static str = match Self::KIND {
        Kind::Table => "must be an array of tables",
        _ => "must be an array",
    };
    fn read(value: &Value) -> Result<Self, Problem>;
    fn show(items: &[Self], key: &str, out: &mut Shown) {
        out.raw(key, items.len());
    }
}

impl<T: Setting> Setting for Option<T> {
    const KIND: Kind = T::KIND;
    const SECRET: bool = T::SECRET;
    const HOLDS_SECRETS: bool = T::HOLDS_SECRETS;

    fn read(value: &Value) -> Result<Self, Problem> {
        T::read(value).map(Some)
    }

    fn show(&self, key: &str, out: &mut Shown) {
        match self {
            Some(value) => value.show(key, out),
            None => T::show_none(key, out),
        }
    }
}

impl<T: Item> Setting for Vec<T> {
    const KIND: Kind = T::KIND;
    const SECRET: bool = T::SECRET;
    const HOLDS_SECRETS: bool = T::HOLDS_SECRETS;

    fn read(value: &Value) -> Result<Self, Problem> {
        let items = value.as_array().ok_or_else(|| Problem::new(T::LIST))?;
        items
            .iter()
            .enumerate()
            .map(|(index, item)| T::read(item).map_err(|problem| problem.at(index)))
            .collect()
    }

    fn show(&self, key: &str, out: &mut Shown) {
        T::show(self, key, out);
    }
}

impl Setting for bool {
    const KIND: Kind = Kind::Bool;

    fn read(value: &Value) -> Result<Self, Problem> {
        value
            .as_bool()
            .ok_or_else(|| Problem::new("must be a bool"))
    }

    fn show(&self, key: &str, out: &mut Shown) {
        out.raw(key, self);
    }
}

fn int<T: TryFrom<i64>>(value: &Value) -> Result<T, Problem> {
    let int = value
        .as_int()
        .ok_or_else(|| Problem::new("must be an integer"))?;
    T::try_from(int).map_err(|_| Problem::new(format_args!("integer out of range (={int})")))
}

macro_rules! ints {
    ($($int:ty),*) => {$(
        impl Setting for $int {
            const KIND: Kind = Kind::Int;

            fn read(value: &Value) -> Result<Self, Problem> {
                int(value)
            }

            fn show(&self, key: &str, out: &mut Shown) {
                out.raw(key, self);
            }
        }
    )*};
}

ints!(u8, u16, u32, u64, usize);

impl Item for u16 {
    const KIND: Kind = Kind::Ints;

    fn read(value: &Value) -> Result<Self, Problem> {
        int(value)
    }

    fn show(items: &[Self], key: &str, out: &mut Shown) {
        out.raw(key, array(items, |item, out| item.fmt(out)));
    }
}

fn text(value: &Value) -> Result<&str, Problem> {
    value
        .as_str()
        .ok_or_else(|| Problem::new("must be a string"))
}

impl Setting for String {
    const KIND: Kind = Kind::String;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(String::from)
    }

    fn show(&self, key: &str, out: &mut Shown) {
        out.text(key, self);
    }
}

impl Item for String {
    const KIND: Kind = Kind::Strings;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(String::from)
    }

    fn show(items: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, items);
    }
}

impl Setting for PathBuf {
    const KIND: Kind = Kind::String;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(PathBuf::from)
    }

    fn show(&self, key: &str, out: &mut Shown) {
        out.text(key, self.display());
    }
}

impl Item for PathBuf {
    const KIND: Kind = Kind::Strings;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(PathBuf::from)
    }

    fn show(items: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, items.iter().map(|path| path.display()));
    }
}

impl Setting for SecretString {
    const KIND: Kind = Kind::String;
    const SECRET: bool = true;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(SecretString::from)
    }

    fn show(&self, key: &str, out: &mut Shown) {
        out.raw(&format!("{key}_set"), !self.is_empty());
    }

    fn show_none(key: &str, out: &mut Shown) {
        out.raw(&format!("{key}_set"), false);
    }
}

impl Item for SecretString {
    const KIND: Kind = Kind::Strings;
    const SECRET: bool = true;

    fn read(value: &Value) -> Result<Self, Problem> {
        text(value).map(SecretString::from)
    }
}

macro_rules! formatted {
    ($($ty:ty => $expected:literal),* $(,)?) => {$(
        impl Setting for $ty {
            const KIND: Kind = Kind::String;

            fn read(value: &Value) -> Result<Self, Problem> {
                let text = text(value)?;
                text.parse().map_err(|_| {
                    Problem::new(format_args!(concat!("expected ", $expected, " (got {:?})"), text))
                })
            }

            fn show(&self, key: &str, out: &mut Shown) {
                out.text(key, &self.to_string());
            }
        }

        impl Item for $ty {
            const KIND: Kind = Kind::Strings;

            fn read(value: &Value) -> Result<Self, Problem> {
                <$ty as Setting>::read(value)
            }

            fn show(items: &[Self], key: &str, out: &mut Shown) {
                out.texts(key, items);
            }
        }
    )*};
}

formatted! {
    IpNet => "a CIDR or address, for example 192.168.0.0/24",
    IpAddr => "an IP address, for example 192.0.2.1",
    Ipv4Addr => "an IPv4 address",
    Ipv6Addr => "an IPv6 address",
    SocketAddr => "address:port, for example 0.0.0.0:53",
}

impl Item for HttpsOrigin {
    const KIND: Kind = Kind::Strings;

    fn read(value: &Value) -> Result<Self, Problem> {
        let text = text(value)?;
        HttpsOrigin::parse(text).ok_or_else(|| {
            Problem::new(format_args!(
                "expected an HTTPS address with no path, like https://admin.example.com (got {text:?})"
            ))
        })
    }

    fn show(items: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, items);
    }
}

macro_rules! named {
    ($($ty:ty),*) => {$(
        impl Item for (String, $ty) {
            const KIND: Kind = Kind::Table;
            const LIST: &'static str = "must be an array of [name, address] pairs";

            fn read(value: &Value) -> Result<Self, Problem> {
                let pair = value
                    .as_array()
                    .ok_or_else(|| Problem::new("must be a [name, address] array"))?;
                let [name, address] = pair else {
                    return Err(Problem::new("expected [name, address]"));
                };
                let name = text(name).map_err(|_| Problem::new("expected [name, address]"))?;
                let address = <$ty as Setting>::read(address).map_err(|problem| problem.at(1))?;
                Ok((name.to_string(), address))
            }
        }
    )*};
}

named!(Ipv4Addr, Ipv6Addr);

pub(crate) fn table(value: &Value) -> Result<&Value, Problem> {
    match value {
        Value::Table(_) => Ok(value),
        _ => Err(Problem::new("must be a table")),
    }
}
