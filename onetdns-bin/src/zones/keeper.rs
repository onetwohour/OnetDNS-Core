//! What keeps each zone this server serves, which decides who may change it.

use onetdns_authority::Zone;
use onetdns_config::Config;
use onetdns_proto::Name;

use super::catalog::is_published;
use super::secondary::is_transferred;

/// Told from the zone itself: the config may by now name another file or source for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keeper {
    /// A file `[[zones]]` names.
    Config,
    /// A file in `zones_dir`.
    Directory,
    /// This process alone, until it ends.
    Memory,
    /// The primary it is transferred from.
    Primary,
    /// The task that publishes this server's catalog.
    Publisher,
    /// A database, etcd or LMDB.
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

    /// As the management API names it.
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

/// Whether the config gives the name `origin` to a zone of its own: one in `[[zones]]` or
/// `[[secondary]]`, or a catalog this server follows or publishes.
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
