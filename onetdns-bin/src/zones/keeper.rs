use onetdns_authority::Zone;
use onetdns_config::Config;
use onetdns_proto::Name;

use super::catalog::is_published;
use super::secondary::is_transferred;

/// Told from the zone itself: the config may by now name another file or source for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keeper {
    Config,
    Directory,
    Memory,
    Primary,
    Publisher,
    External,
}

impl Keeper {
    pub(crate) fn of(zone: &Zone) -> Self {
        match (&zone.home().source, &zone.home().file) {
            (None, Some(_)) => Self::Config,
            (None, None) => Self::Memory,
            _ if is_transferred(zone) => Self::Primary,
            _ if is_published(zone) => Self::Publisher,
            (Some(_), Some(_)) => Self::Directory,
            (Some(_), None) => Self::External,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Directory => "directory",
            Self::Memory => "memory",
            Self::Primary => "transfer",
            Self::Publisher => "catalog",
            Self::External => "external",
        }
    }
}

pub(super) fn named_in_config(cfg: &Config, origin: &Name) -> bool {
    let files = cfg.zones.iter().map(|zone| &zone.origin);
    let transferred = cfg
        .secondary
        .iter()
        .chain(&cfg.catalog)
        .map(|zone| &zone.origin);
    files
        .chain(transferred)
        .chain(&cfg.catalog_serve)
        .any(|name| Name::from_str(name).is_ok_and(|name| name.eq_ignore_case(origin)))
}
