mod cache;
mod compact;
mod table;

pub mod engine;
pub mod loader;
pub mod presets;
pub mod regex;
pub mod safesearch;
pub mod services;

pub use cache::{
    decode_engine_cache, encode_engine_cache, read_engine_cache, read_parsed_list,
    write_engine_cache, write_parsed_list, CacheError, CacheWriteError,
};
pub use engine::{
    normalize_str, BlockEngine, ClientPolicy, DomainSet, EngineParts, FilterClient,
    FilterLoadReport, LocalZoneAction, LocalZoneSet, NameKey, RewriteSet, RpzIpRule, RpzNameRule,
    RuleHits, RuleKind, SharedFilter, SourceStat, StaticAnswer, StaticZone,
};
pub use loader::{
    build_from_named, build_from_str, load_lists, load_lists_with, load_parts,
    load_parts_with_store, load_parts_with_subscriptions, max_list_bytes, parse_rpz_text,
    read_list, read_rpz_list, validate_rule, NoRoom, ParsedList, ParsedListStore,
    SubscriptionSource,
};
