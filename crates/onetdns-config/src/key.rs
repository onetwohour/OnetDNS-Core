use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use onetdns_core::json::{array, escape, strings};
use onetdns_core::{HttpsOrigin, IpNet, SecretString};

use crate::settings::{
    AclUnlisted, BackendKind, BlockResponseKind, ConfigError, CookieMode, EcsMode, KeyExchange,
    SplitTarget, UpdateChannel, UpstreamStrategy,
};
use crate::toml::Value;
use crate::{Config, Mode};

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

pub struct Key {
    pub name: &'static str,
    pub group: &'static str,
    pub meta: &'static str,
    pub(crate) values: &'static [&'static str],
    pub(crate) kind: Kind,
    pub(crate) secret: bool,
    pub(crate) holds_secrets: bool,
    pub(crate) read: fn(&Value, &mut Config) -> Result<(), Problem>,
    pub(crate) show: fn(&Config, &mut Shown),
}

impl Key {
    pub(crate) const fn new<T: Setting>(
        name: &'static str,
        group: &'static str,
        read: fn(&Value, &mut Config) -> Result<(), Problem>,
        show: fn(&Config, &mut Shown),
    ) -> Self {
        Key {
            name,
            group,
            meta: "",
            values: &[],
            kind: T::KIND,
            secret: T::SECRET,
            holds_secrets: T::HOLDS_SECRETS,
            read,
            show,
        }
    }

    pub fn kind(&self) -> Kind {
        if self.values.is_empty() {
            self.kind
        } else {
            Kind::Enum(self.values)
        }
    }

    pub fn secret(&self) -> bool {
        self.secret
    }

    pub fn sensitive(&self) -> bool {
        self.secret || self.holds_secrets
    }

    pub(crate) fn read(&self, value: &Value, config: &mut Config) -> Result<(), ConfigError> {
        if !self.values.is_empty() {
            choose(value, self.values).map_err(|problem| self.invalid(problem))?;
        }
        (self.read)(value, config).map_err(|problem| self.invalid(problem))
    }

    fn invalid(&self, problem: Problem) -> ConfigError {
        ConfigError::Invalid(format!("{}{}", self.name, problem.0))
    }
}

/// Follows the key: `: must be a bool`, or `[2].path: must be a string` inside an item.
#[derive(Debug)]
pub(crate) struct Problem(String);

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

fn choose<'v>(value: &'v Value, values: &[&str]) -> Result<&'v str, Problem> {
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

macro_rules! choices {
    ($($ty:ty { $($variant:ident = $name:literal),* $(,)? })*) => {$(
        impl Setting for $ty {
            const KIND: Kind = Kind::Enum(&[$($name),*]);

            fn read(value: &Value) -> Result<Self, Problem> {
                match choose(value, &[$($name),*])? {
                    $($name => Ok(<$ty>::$variant),)*
                    _ => unreachable!("choose returns one of the names"),
                }
            }

            fn show(&self, key: &str, out: &mut Shown) {
                out.text(key, match self {
                    $(<$ty>::$variant => $name,)*
                });
            }
        }
    )*};
}

choices! {
    Mode { Personal = "personal", Public = "public" }
    BackendKind { Forward = "forward", Recurse = "recurse", Split = "split" }
    BlockResponseKind {
        Nxdomain = "nxdomain",
        ZeroIp = "zero_ip",
        Refused = "refused",
        Custom = "custom",
    }
    CookieMode { Off = "off", Lenient = "lenient", Strict = "strict" }
    AclUnlisted { Deny = "deny", Drop = "drop" }
    SplitTarget { Forward = "forward", Recurse = "recurse" }
    UpstreamStrategy {
        QueryStatistics = "query_statistics",
        UserOrder = "user_order",
        RoundRobin = "round_robin",
        Parallel = "parallel",
    }
    EcsMode { Off = "off", Strip = "strip", Send = "send" }
    UpdateChannel { Stable = "stable", Alpha = "alpha" }
    KeyExchange { PreferHybrid = "prefer_hybrid", RequireHybrid = "require_hybrid" }
}

/// A row is `field: Type = default`, then `meta`, `values`, `read` or `show` as needed.
macro_rules! keys {
    ($(
        $group:ident {
            $(
                $(#[$doc:meta])*
                $field:ident: $ty:ty = $default:expr $(, $option:ident: $value:expr)*;
            )*
        }
    )*) => {
        #[derive(Debug, Clone)]
        pub struct Config {
            $($(
                $(#[$doc])*
                pub $field: $ty,
            )*)*
        }

        impl Default for Config {
            fn default() -> Self {
                Self {
                    $($($field: $default,)*)*
                }
            }
        }

        pub static KEYS: &[$crate::key::Key] = &[
            $($(
                $crate::key::Key {
                    $($option: $value,)*
                    ..$crate::key::Key::new::<$ty>(
                        stringify!($field),
                        stringify!($group),
                        |value, config| {
                            config.$field = <$ty as $crate::key::Setting>::read(value)?;
                            Ok(())
                        },
                        |config, out| {
                            $crate::key::Setting::show(&config.$field, stringify!($field), out)
                        },
                    )
                },
            )*)*
        ];
    };
}

pub(crate) use keys;
