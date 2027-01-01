use onetdns_authority::Zone;
use onetdns_config::Config;
use onetdns_proto::Name;

pub(super) const SECONDARY_SOURCE: &str = "secondary";
/// The catalog's name follows.
pub(super) const MEMBER_SOURCE: &str = "member of ";
/// So the publisher never replaces a zone another source put at that name.
pub(super) const PUBLISHER: &str = "catalog publisher";

/// Told from the zone itself: the config may by now name another file or source for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeper {
    Config,
    Directory,
    Memory,
    Primary,
    Publisher,
    External,
}

impl Keeper {
    pub fn of(zone: &Zone) -> Self {
        match (&zone.home().source, &zone.home().file) {
            (None, Some(_)) => Self::Config,
            (None, None) => Self::Memory,
            _ if is_transferred(zone) => Self::Primary,
            _ if is_published(zone) => Self::Publisher,
            (Some(_), Some(_)) => Self::Directory,
            (Some(_), None) => Self::External,
        }
    }

    pub fn name(self) -> &'static str {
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

/// A store rebuild carries such a zone over; the refresh task decides about it.
pub(super) fn is_transferred(zone: &Zone) -> bool {
    zone.source_name() == Some(SECONDARY_SOURCE) || is_member(zone)
}

pub(super) fn is_member(zone: &Zone) -> bool {
    zone.source_name()
        .is_some_and(|source| source.starts_with(MEMBER_SOURCE))
}

pub(super) fn is_published(zone: &Zone) -> bool {
    zone.source_name() == Some(PUBLISHER)
}

pub(super) fn config_names(cfg: &Config) -> impl Iterator<Item = Name> + '_ {
    let files = cfg.zones.iter().map(|zone| &zone.origin);
    let transferred = cfg
        .secondary
        .iter()
        .chain(&cfg.catalog)
        .map(|zone| &zone.origin);
    files
        .chain(transferred)
        .chain(&cfg.catalog_serve)
        .filter_map(|name| Name::from_str(name).ok())
}
