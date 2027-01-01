use super::*;

use std::sync::atomic::{AtomicU32, Ordering};

use onetdns_core::test_alloc::Counting;

use crate::cache::testing::{address, keep, query, OLD};

#[global_allocator]
static ALLOCATOR: Counting<std::alloc::System> = Counting(std::alloc::System);

/// A forward base, as a recursive one would send probes to the roots.
fn builder() -> ChainBuilder {
    let block_ttl = Arc::new(AtomicU32::new(10));
    let local_ttl = Arc::new(AtomicU32::new(10));
    ChainBuilder {
        base: ResolverBase {
            forward_slot: crate::backend::ForwardSlot::default(),
            recurse: RecursiveBase {
                block_ttl: block_ttl.clone(),
                filter: Arc::new(SnapshotCell::from_pointee(
                    onetdns_filter::BlockEngine::empty(onetdns_core::BlockResponse::NxDomain),
                )),
                local_ttl: local_ttl.clone(),
                thread_tracker: Arc::default(),
                shutdown: Arc::default(),
            },
        },
        layers: ChainLayers {
            block_ttl,
            dhcp_slot: Arc::default(),
            health_checks: Arc::default(),
            local_ttl,
            local_only_names: Arc::new(layers::LocalOnlyNames::new(true, true, true)),
            zone_store: Arc::new(SnapshotCell::new(Arc::new(
                onetdns_authority::ZoneStore::new(),
            ))),
        },
        cache_slot: Arc::default(),
        recursor_jobs: Arc::default(),
    }
}

fn forward_config() -> Config {
    let mut cfg = Config::default();
    cfg.backend = BackendKind::Forward;
    cfg.listen = vec!["127.0.0.1:5399".parse().unwrap()];
    cfg
}

fn client(net: &str, upstreams: &[&str]) -> onetdns_config::ClientConfig {
    onetdns_config::ClientConfig {
        ids: vec![net.parse().unwrap()],
        upstreams: upstreams.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

#[test]
fn an_answer_is_renewed_early_only_with_prefetch() {
    let request = query("popular.example");
    let due = |prefetch| {
        let mut cfg = forward_config();
        cfg.prefetch = prefetch;
        let layer = response_cache(&ChainPlan::new(&cfg));
        keep(
            &layer,
            &request,
            address(&request, 100, OLD),
            Duration::ZERO,
        );
        layer.handle().due(&request)
    };
    assert_eq!([false, true].map(due), [100, 90]);
}

#[test]
fn answers_are_kept_and_sharded_only_as_set() {
    let request = query("kept.example");
    let layer = |change: fn(&mut Config)| {
        let cfg = changed(&forward_config(), change);
        response_cache(&ChainPlan::new(&cfg))
    };
    let keeps = |layer: crate::cache::CacheLayer| {
        let handle = layer.handle();
        let answer = crate::outcome::ResolveOutcome::Response(address(&request, 100, OLD));
        handle.keep(handle.epoch(), &request, answer);
        handle.stored_outcome(&request).is_some()
    };
    assert!(keeps(layer(|_| ())));
    assert!(!keeps(layer(|cfg| cfg.cache_enabled = false)));

    let shards = |sharded| {
        let layer = layer(if sharded {
            |cfg| (cfg.sharded_cache, cfg.cache_shards) = (true, 4)
        } else {
            |cfg| (cfg.sharded_cache, cfg.cache_shards) = (false, 4)
        });
        layer.handle().shard_count()
    };
    assert_eq!([false, true].map(shards), [1, 4]);
}

#[test]
fn an_expired_answer_waits_for_its_renewal_as_long_as_set() {
    let patience = |refresh, timeout| {
        let mut cfg = forward_config();
        cfg.serve_stale_secs = 60;
        cfg.serve_stale_refresh = refresh;
        cfg.serve_expired_client_timeout_ms = timeout;
        stale_rules(&ChainPlan::new(&cfg)).unwrap().patience
    };
    assert_eq!(patience(false, 0), None);
    assert_eq!(patience(false, 1800), Some(Duration::from_millis(1800)));
    assert_eq!(patience(true, 1800), Some(Duration::ZERO));
}

#[test]
fn preparing_chains_leaves_the_running_ones_alone() {
    let builder = builder();
    let mut cfg = forward_config();
    cfg.clients = vec![client("192.0.2.1/32", &["198.51.100.1"])];
    let prepared = |cfg: &Config| builder.prepare(&ChainPlan::new(cfg));
    let running = builder.install(prepared(&cfg).unwrap());
    let old_jobs = builder.recursor_jobs.restart();
    let refused = |broken: &Config| prepared(broken).err().expect("쓸 수 없는 업스트림");

    let mut broken = cfg.clone();
    broken.fallback_upstreams = vec!["127.0.0.1:5399".to_string()];
    assert!(refused(&broken).contains("fallback_upstreams"));
    broken.fallback_upstreams = vec!["tls://dns.example".to_string()];
    broken.bootstrap.clear();
    assert_eq!(
        refused(&broken),
        "None of the fallback upstream DNS servers could be resolved"
    );
    let mut broken = cfg.clone();
    broken.clients = vec![
        client("192.0.2.1/32", &[]),
        client("192.0.2.2/32", &["invalid-upstream"]),
    ];
    assert_eq!(
        refused(&broken),
        "clients[1].upstreams has no usable DNS server"
    );
    broken.clients[1].upstreams = vec!["127.0.0.1:5399".to_string()];
    assert!(refused(&broken).contains("clients[1].upstreams"));
    drop(prepared(&cfg).unwrap());

    let serves = |chains: &Chains| {
        let kept = builder.cache_slot.kept().unwrap();
        ["192.0.2.1", "198.51.100.1"].iter().all(|source| {
            let chain = chains.of(&from(source, None));
            chain.cache().unwrap().ptr_eq(&kept)
        })
    };
    assert!(serves(&running));
    assert!(!old_jobs.is_raised());

    let installed = builder.install(prepared(&cfg).unwrap());
    assert!(serves(&installed));
    assert!(!serves(&running));
    assert!(old_jobs.is_raised());
}

fn from<'a>(
    source: &str,
    client_id: Option<onetdns_core::ClientId<'a>>,
) -> onetdns_core::ClientInfo<'a> {
    onetdns_core::ClientInfo {
        source_ip: source.parse().unwrap(),
        client_id,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    }
}

fn chains_for(clients: Vec<onetdns_config::ClientConfig>) -> Chains {
    let mut cfg = forward_config();
    cfg.clients = clients;
    let builder = builder();
    builder.install(builder.prepare(&ChainPlan::new(&cfg)).unwrap())
}

#[test]
fn a_client_takes_its_upstreams_from_its_first_profile() {
    let chains = chains_for(vec![
        client("192.0.2.0/25", &[]),
        client("192.0.2.0/24", &["198.51.100.53"]),
    ]);
    let mode = |source: &str| chains.of(&from(source, None)).mode();
    assert_eq!(
        ["192.0.2.1", "192.0.2.200", "198.51.100.1"].map(mode),
        ["backend", "client_route", "backend"]
    );
}

#[test]
fn a_client_route_finds_its_device_by_the_mac_it_names() {
    let mut tv = client("192.0.2.1/32", &["192.0.2.53"]);
    tv.mac = vec!["AA-BB-CC-DD-EE-0F".to_string()];
    let chains = chains_for(vec![tv]);
    let mode = |last: u8| {
        let mac = onetdns_core::mac::MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, last]);
        let device = from("198.51.100.1", Some(onetdns_core::ClientId::Neighbor(mac)));
        chains.of(&device).mode()
    };
    assert_eq!([0x0f, 0x10].map(mode), ["client_route", "backend"]);
}

#[test]
fn clients_with_the_same_upstreams_share_a_chain() {
    let chains = chains_for(vec![
        client("192.0.2.1/32", &["198.51.100.1"]),
        client("192.0.2.2/32", &["198.51.100.2"]),
        client("192.0.2.3/32", &["198.51.100.1"]),
    ]);
    let chain = |source: &str| chains.of(&from(source, None));
    assert!(std::ptr::eq(chain("192.0.2.1"), chain("192.0.2.3")));
    assert!(!std::ptr::eq(chain("192.0.2.1"), chain("192.0.2.2")));
}

#[test]
fn client_routes_answer_through_the_front_of_the_default_chain() {
    let chains = chains_for(vec![client("192.0.2.1/32", &["198.51.100.1"])]);
    let routed = chains.of(&from("192.0.2.1", None));
    assert_eq!(routed.mode(), "client_route");
    assert!(Arc::ptr_eq(&routed.front, &chains.default_chain().front));
}

#[test]
fn installed_chains_minimize_answers_only_when_set() {
    for minimal in [false, true] {
        let mut cfg = forward_config();
        cfg.minimal_responses = minimal;
        let builder = builder();
        let chains = builder.install(builder.prepare(&ChainPlan::new(&cfg)).unwrap());
        assert_eq!(chains.minimal_responses, minimal);
    }
}

#[test]
fn only_what_routes_a_client_rebuilds_the_chains() {
    let mut now = forward_config();
    now.clients = vec![client("192.0.2.1/32", &["198.51.100.1"])];
    let plan = ChainPlan::new(&now);
    let rebuilds = |change: fn(&mut Config)| {
        let mut next = now.clone();
        change(&mut next);
        ChainPlan::new(&next) != plan
    };
    assert!(!rebuilds(|cfg| cfg.clients[0].name = "phone".into()));
    assert!(!rebuilds(|cfg| cfg.clients[0].disable_filtering = true));
    assert!(!rebuilds(|cfg| cfg
        .clients
        .push(client("192.0.2.2/32", &[]))));
    assert!(rebuilds(|cfg| cfg
        .clients
        .insert(0, client("192.0.2.2/32", &[]))));
    assert!(rebuilds(|cfg| cfg.clients[0]
        .ids
        .push("192.0.2.2/32".parse().unwrap())));
    assert!(rebuilds(|cfg| cfg.clients[0]
        .mac
        .push("00:11:22:33:44:55".into())));
    assert!(rebuilds(
        |cfg| cfg.clients[0].upstreams = vec!["198.51.100.2".into()]
    ));
}

fn shared_context(cfg: &Config) -> String {
    let plan = ChainPlan::new(cfg);
    let cachedb = plan.cachedb.as_ref();
    let cachedb = cachedb.expect("the shared cache is configured");
    let kind = plan.client_upstreams.first();
    shared_cache_context(
        &plan,
        cachedb,
        kind.map_or(ChainBase::Planned, ChainBase::Route),
    )
}

#[test]
fn the_shared_scope_follows_upstream_order_and_proxy() {
    let mut cfg = forward_config();
    cfg.cachedb_redis_host = Some("127.0.0.1".to_string());
    cfg.upstreams = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let context = shared_context;
    let mut reversed = cfg.clone();
    reversed.upstreams.reverse();
    assert_eq!(context(&cfg), context(&reversed));
    cfg.upstream_strategy = UpstreamStrategy::UserOrder;
    reversed.upstream_strategy = UpstreamStrategy::UserOrder;
    assert_ne!(
        context(&cfg),
        context(&reversed),
        "다른 순서로 묻는 서버와 답을 나눕니다"
    );

    let mut proxied = cfg.clone();
    proxied.upstream_proxy = Some("192.0.2.80:1080".parse().unwrap());
    let mut other = proxied.clone();
    other.upstream_proxy = Some("192.0.2.81:1080".parse().unwrap());
    assert_ne!(
        context(&proxied),
        context(&other),
        "다른 프록시를 거치는 서버와 답을 나눕니다"
    );
    proxied.upstream_proxy_username = Some("user".into());
    proxied.upstream_proxy_password = Some("proxy-password".into());
    assert!(!context(&proxied).contains("proxy-password"));
}

type Change = (&'static str, fn(&mut Config));

fn changed(cfg: &Config, change: impl FnOnce(&mut Config)) -> Config {
    let mut cfg = cfg.clone();
    change(&mut cfg);
    cfg
}

fn redis_config() -> Config {
    let mut cfg = forward_config();
    cfg.cachedb_redis_host = Some("127.0.0.1".to_string());
    cfg.upstreams = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    cfg
}

const RESOLUTION: [Change; 13] = [
    ("upstreams", |c| {
        c.upstreams = vec!["198.51.100.1".parse().unwrap()]
    }),
    ("upstream_urls", |c| {
        c.upstream_urls = vec!["https://dns.example/dns-query".into()]
    }),
    ("bootstrap", |c| {
        c.bootstrap = vec!["192.0.2.53".parse().unwrap()]
    }),
    ("fallback_upstreams", |c| {
        c.fallback_upstreams = vec!["192.0.2.54".into()]
    }),
    ("backend", |c| c.backend = BackendKind::Recurse),
    ("split_forward", |c| {
        c.backend = BackendKind::Split;
        c.split_forward = vec!["corp.test".into()];
    }),
    ("dnssec", |c| c.dnssec = !c.dnssec),
    ("dnssec_strict", |c| {
        c.dnssec = true;
        c.dnssec_strict = !c.dnssec_strict;
    }),
    ("domain_needed", |c| c.domain_needed = !c.domain_needed),
    ("bogus_priv", |c| c.bogus_priv = !c.bogus_priv),
    ("empty_zones", |c| c.empty_zones = !c.empty_zones),
    ("min_ttl", |c| c.min_ttl += 1),
    ("max_ttl", |c| c.max_ttl -= 1),
];

/// Another value of a setting's type.
trait Other {
    fn other(&self) -> Self;
}

macro_rules! other {
    ($($kind:ty: |$now:ident| $other:expr),+ $(,)?) => {
        $(impl Other for $kind {
            fn other(&self) -> Self {
                let $now = self;
                $other
            }
        })+
    };
}

other! {
    bool: |now| !now,
    u16: |now| now + 1,
    u32: |now| now - 1,
    u64: |now| now + 1,
    usize: |now| now + 1,
    UpstreamStrategy: |now| match now {
        UpstreamStrategy::UserOrder => UpstreamStrategy::RoundRobin,
        _ => UpstreamStrategy::UserOrder,
    },
    onetdns_core::SecretString: |now| format!("{}another", now.as_str()).into(),
    Vec<IpAddr>: |now| now.iter().copied().chain([[192, 0, 2, 53].into()]).collect(),
    Vec<IpNet>: |now| now.iter().copied().chain(["192.0.2.0/24".parse().unwrap()]).collect(),
    Vec<SocketAddr>: |now| now.iter().copied().chain([([127, 0, 0, 1], 5398).into()]).collect(),
    Vec<String>: |now| now.iter().cloned().chain(["another.test".to_string()]).collect(),
}

impl<T: From<String>> Other for Option<T> {
    fn other(&self) -> Self {
        self.is_none().then(|| "another".to_string().into())
    }
}

macro_rules! settings {
    ($($key:ident),+ $(,)?) => {
        [$((stringify!($key), (|cfg| cfg.$key = cfg.$key.other()) as fn(&mut Config))),+]
    };
}

#[test]
fn each_part_of_a_plan_follows_the_settings_it_is_built_from() {
    let mut base = redis_config();
    base.dnssec = true;
    base.fallback_upstreams = vec!["192.0.2.54".into()];
    base.clients = vec![client("198.51.100.1/32", &["192.0.2.9"])];
    base.stub_zones = vec![onetdns_config::StubZone {
        suffix: "corp.test".into(),
        servers: vec!["192.0.2.55".into()],
    }];
    let differs = |base: &Config, changes: &[Change], part: fn(&ChainPlan, &ChainPlan) -> bool| {
        for (key, change) in changes {
            let next = changed(base, change);
            assert!(part(&ChainPlan::new(base), &ChainPlan::new(&next)), "{key}");
        }
    };

    let proxied = changed(&base, |cfg| {
        cfg.upstream_proxy = Some("192.0.2.80:1080".parse().unwrap())
    });
    let servers = settings![
        listen,
        query_timeout_secs,
        upstream_strategy,
        upstream_concurrency
    ];
    differs(&proxied, &servers, |a, b| a.fallback != b.fallback);
    differs(&proxied, &servers, |a, b| {
        a.client_upstreams != b.client_upstreams
    });
    differs(&proxied, &servers, |a, b| a.stub_zones != b.stub_zones);
    let (plan, proxied) = (ChainPlan::new(&base), ChainPlan::new(&proxied));
    assert_ne!(plan.fallback, proxied.fallback);
    assert_ne!(plan.client_upstreams, proxied.client_upstreams);
    assert_eq!(
        plan.stub_zones, proxied.stub_zones,
        "스텁 영역의 서버는 프록시를 거치지 않습니다"
    );

    let validation = settings![
        dnssec,
        dnssec_strict,
        val_permissive_mode,
        ignore_cd_flag,
        domain_insecure,
        root_key_sentinel,
        dnssec_anchor_file,
        val_nsec3_max_iterations,
        query_timeout_secs,
        max_ttl,
    ];
    differs(&base, &validation, |a, b| a.validation != b.validation);

    let cachedb = settings![
        cachedb_redis_host,
        cachedb_redis_port,
        bootstrap,
        cachedb_redis_expire_secs,
        cachedb_redis_secret,
        cachedb_redis_username,
        cachedb_redis_password,
        cachedb_redis_tls,
        cachedb_redis_tls_ca,
        upstreams,
        upstream_urls,
        upstream_strategy,
        query_timeout_secs,
        domain_needed,
        bogus_priv,
        empty_zones,
    ];
    differs(&base, &cachedb, |a, b| a.cachedb != b.cachedb);

    let recursion = settings![
        query_timeout_secs,
        prefer_ip4,
        prefer_ip6,
        do_ip4,
        do_ip6,
        domain_insecure,
        recurse_deny_server,
        recurse_allow_server,
        recurse_opportunistic_encryption,
        qname_minimisation_strict,
        root_key_sentinel,
        val_nsec3_max_iterations,
        ns_cache_size,
        use_caps_for_id,
        lowercase_outgoing,
        dnssec,
        dnssec_strict,
        val_permissive_mode,
        ignore_cd_flag,
        dnssec_anchor_file,
        dnssec_rfc5011,
        trust_anchor_signaling,
        harden_below_nxdomain,
        aggressive_nsec,
        cache_size,
        max_ttl,
        neg_max_ttl,
    ];
    for backend in [BackendKind::Recurse, BackendKind::Split] {
        let base = changed(&base, |cfg| cfg.backend = backend);
        differs(&base, &recursion, |a, b| a.base != b.base);
    }
}

#[test]
fn external_cache_context_follows_the_resolution_context() {
    let base = redis_config();
    let original = shared_context(&base);
    for (key, change) in RESOLUTION {
        assert_ne!(shared_context(&changed(&base, change)), original, "{key}");
    }
    let recurse = changed(&base, |c| c.backend = BackendKind::Recurse);
    let recursion: [Change; 3] = [
        ("harden_below_nxdomain", |c| {
            c.harden_below_nxdomain = !c.harden_below_nxdomain
        }),
        ("aggressive_nsec", |c| {
            c.aggressive_nsec = !c.aggressive_nsec
        }),
        ("qname_minimisation_strict", |c| {
            c.qname_minimisation_strict = !c.qname_minimisation_strict
        }),
    ];
    for (key, change) in recursion {
        let context = shared_context(&changed(&recurse, change));
        assert_ne!(context, shared_context(&recurse), "{key}");
    }
}

#[test]
fn what_leaves_answers_alone_keeps_the_external_cache_context() {
    let base = redis_config();
    let kept: [Change; 5] = [
        ("upstream order", |c| c.upstreams.reverse()),
        ("query_timeout_secs", |c| c.query_timeout_secs += 3),
        ("cache_size", |c| c.cache_size += 1),
        ("cachedb_redis_expire_secs", |c| {
            c.cachedb_redis_expire_secs += 1
        }),
        ("cachedb_redis_port", |c| c.cachedb_redis_port += 1),
    ];
    for (key, change) in kept {
        let context = shared_context(&changed(&base, change));
        assert_eq!(context, shared_context(&base), "{key}");
    }
    let reordered = changed(&base, |c| c.upstreams.reverse());
    assert_eq!(ChainPlan::new(&base), ChainPlan::new(&reordered));

    let recurse = changed(&base, |c| c.backend = BackendKind::Recurse);
    let encrypted = changed(&recurse, |c| c.recurse_opportunistic_encryption = true);
    assert_eq!(shared_context(&encrypted), shared_context(&recurse));
    assert_ne!(ChainPlan::new(&encrypted), ChainPlan::new(&recurse));

    let split = |suffix: &str| {
        shared_context(&changed(&base, |c| {
            c.backend = BackendKind::Split;
            c.split_forward = vec![suffix.into()];
        }))
    };
    assert_eq!(split("corp.test"), split("CORP.test."));
}

#[test]
fn a_client_route_has_an_external_cache_context_of_its_own() {
    let base = redis_config();
    let routed = |cfg: &Config, upstreams: &[&str]| {
        shared_context(&changed(cfg, |c| {
            c.clients = vec![client("198.51.100.1/32", upstreams)]
        }))
    };
    let one = routed(&base, &["192.0.2.9"]);
    assert_ne!(one, shared_context(&base));
    assert_ne!(one, routed(&base, &["192.0.2.10"]));
    let pair = routed(&base, &["192.0.2.9", "192.0.2.10"]);
    let reversed = routed(&base, &["192.0.2.10", "192.0.2.9", "192.0.2.10"]);
    assert_eq!(pair, reversed);

    let validating = changed(&base, |c| {
        c.backend = BackendKind::Recurse;
        c.dnssec = true;
    });
    let stricter = changed(&validating, |c| c.dnssec_strict = !c.dnssec_strict);
    assert_ne!(
        routed(&validating, &["192.0.2.9"]),
        routed(&stricter, &["192.0.2.9"]),
        "the recursive backend validates client route answers too"
    );
}

#[test]
fn without_an_external_cache_its_context_rebuilds_nothing() {
    let local = changed(&redis_config(), |c| c.cachedb_redis_host = None);
    let plan = ChainPlan::new(&local);
    assert!(plan.cachedb.is_none());
    let changes: [Change; 2] = [
        ("upstreams", |c| {
            c.upstreams = vec!["198.51.100.1".parse().unwrap()]
        }),
        ("bogus_priv", |c| c.bogus_priv = !c.bogus_priv),
    ];
    for (key, change) in changes {
        assert_eq!(ChainPlan::new(&changed(&local, change)), plan, "{key}");
    }
}

struct CdRecorder(Mutex<Vec<bool>>);

impl crate::testing::Resolver for CdRecorder {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        self.0.lock_recover().push(request.header.checking_disabled);
        let mut response = request.clone();
        response.header.response = true;
        response.header.rcode = onetdns_proto::ResponseCode::ServFail.0;
        Some(response)
    }
}

fn recorded(common: &Common<'_>, kind: ChainBase<'_>) -> (Chain, Arc<CdRecorder>) {
    let upstream = Arc::new(CdRecorder(Mutex::default()));
    let backend = Backend::One(upstream.clone().into());
    let chain = builder().layers.assemble(common, backend, kind);
    (chain.unwrap(), upstream)
}

#[test]
fn validation_wraps_every_forwarding_base() {
    let cases = [
        (BackendKind::Forward, true, false, true),
        (BackendKind::Split, true, false, true),
        (BackendKind::Recurse, true, false, false),
        (BackendKind::Recurse, true, true, true),
        (BackendKind::Forward, true, true, true),
        (BackendKind::Recurse, false, true, false),
    ];
    let builder = builder();
    for (backend, dnssec, route, validates) in cases {
        let mut cfg = forward_config();
        cfg.backend = backend;
        cfg.dnssec = dnssec;
        cfg.clients = vec![client("198.51.100.1/32", &["192.0.2.9"])];
        let label = format!("{backend:?} dnssec={dnssec} route={route}");
        let plan = ChainPlan::new(&cfg);
        let kind = match route {
            true => ChainBase::Route(&plan.client_upstreams[0]),
            false => ChainBase::Planned,
        };
        let common = builder.layers.common(&plan, None).unwrap();
        let (assembled, upstream) = recorded(&common, kind);
        let query = onetdns_proto::Message::query(
            7,
            onetdns_proto::Name::from_str("example.com.").unwrap(),
            onetdns_proto::RecordType::A,
        );
        assembled.resolve_outcome(&query);
        assert_eq!(
            upstream.0.lock_recover().first().copied(),
            Some(validates),
            "{label}"
        );
    }
}

#[test]
fn split_local_answers_mark_the_cache_of_their_own_chain() {
    let mut cfg = forward_config();
    cfg.backend = BackendKind::Split;
    cfg.local_a = vec![("router.lan".to_string(), "192.168.1.1".parse().unwrap())];
    let plan = ChainPlan::new(&cfg);
    let common = builder().layers.common(&plan, None).unwrap();
    let (chain, _) = recorded(&common, ChainBase::Planned);
    let query = onetdns_proto::Message::query(
        7,
        onetdns_proto::Name::from_str("router.lan.").unwrap(),
        onetdns_proto::RecordType::A,
    );
    assert!(chain.resolve_outcome(&query).into_response().is_some());
    assert!(
        chain.cache().unwrap().remaining_secs(&query).is_some(),
        "로컬 주소 답이 이 체인의 캐시에 표시되지 않았습니다"
    );
}

#[test]
fn local_addresses_answer_only_where_the_names_are_split() {
    let mut cfg = forward_config();
    cfg.backend = BackendKind::Split;
    cfg.dnssec = false;
    let host = "host.corp.example";
    cfg.local_a = vec![(host.to_string(), "192.0.2.1".parse().unwrap())];
    cfg.clients = vec![client("198.51.100.1/32", &["192.0.2.9"])];
    let plan = ChainPlan::new(&cfg);
    let common = builder().layers.common(&plan, None).unwrap();
    let route = ChainBase::Route(&plan.client_upstreams[0]);
    for (kind, asked) in [(ChainBase::Planned, 0), (route, 1)] {
        let (chain, upstream) = recorded(&common, kind);
        chain.resolve_outcome(&query(host));
        assert_eq!(upstream.0.lock_recover().len(), asked);
    }
}

struct Unreachable;

impl crate::testing::Resolver for Unreachable {
    fn resolve(&self, _: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        None
    }
}

#[test]
fn every_chain_asks_the_fallback_upstreams_when_its_own_fail() {
    let answer = Ipv4Addr::new(192, 0, 2, 77);
    let mut cfg = forward_config();
    cfg.dnssec = false;
    cfg.fallback_upstreams =
        vec![onetdns_core::test_sockets::upstream_answering(answer).to_string()];
    cfg.clients = vec![client("198.51.100.1/32", &["192.0.2.9"])];
    let plan = ChainPlan::new(&cfg);
    let common = builder().layers.common(&plan, None).unwrap();
    let route = ChainBase::Route(&plan.client_upstreams[0]);
    for kind in [ChainBase::Planned, route] {
        let own = Backend::One(Arc::new(Unreachable).into());
        let chain = builder().layers.assemble(&common, own, kind).unwrap();
        let outcome = chain.resolve_outcome(&query("host.corp.example"));
        let response = outcome.into_response().unwrap();
        assert_eq!(response.answers[0].rdata, onetdns_proto::RData::A(answer));
    }
}

#[test]
fn every_chain_and_stub_zone_keeps_its_answers_in_one_cache() {
    use onetdns_core::test_sockets::refusing_port;
    use onetdns_core::test_sockets::upstream_answering;
    use onetdns_proto::Message;
    let answers = [[7, 7, 7, 7], [9, 9, 9, 9]].map(std::net::Ipv4Addr::from);
    let upstreams = answers.map(|answer| upstream_answering(answer).to_string());
    let refused = refusing_port();
    let mut cfg = forward_config();
    cfg.clients = vec![
        client("192.0.2.1/32", &[&upstreams[0]]),
        client("198.51.100.1/32", &[&upstreams[1]]),
    ];
    cfg.stub_zones = vec![onetdns_config::StubZone {
        suffix: "corp.test".to_string(),
        servers: vec![format!("tcp://{}", refused.addr)],
    }];
    let builder = builder();
    let chains = builder.install(builder.prepare(&ChainPlan::new(&cfg)).unwrap());
    let request = query("same.onetdns.net");
    let ask = |source: &str, request: &Message| {
        let outcome = chains.of(&from(source, None)).resolve_outcome(request);
        outcome.into_response()
    };
    for _ in 0..2 {
        for (source, expected) in [("192.0.2.1", answers[0]), ("198.51.100.1", answers[1])] {
            let answer = ask(source, &request).unwrap();
            assert_eq!(crate::cache::testing::addresses(&answer), [expected]);
        }
    }
    assert_eq!(builder.cache_slot.clear(), 2);
    let stubbed = query("host.corp.test");
    assert!(ask("192.0.2.1", &stubbed).is_none());
    let default = builder.cache_slot.kept().unwrap();
    assert!(default.stored_outcome(&stubbed).is_none());
    assert_eq!(
        builder.cache_slot.clear(),
        1,
        "스텁 영역의 실패도 같은 캐시가 기억해야 합니다"
    );
}

#[test]
fn an_answer_from_a_stub_zone_is_not_kept() {
    let answer = Ipv4Addr::new(192, 0, 2, 77);
    let mut cfg = forward_config();
    cfg.stub_zones = vec![onetdns_config::StubZone {
        suffix: "corp.test".to_string(),
        servers: vec![onetdns_core::test_sockets::upstream_answering(answer).to_string()],
    }];
    let builder = builder();
    let chains = builder.install(builder.prepare(&ChainPlan::new(&cfg)).unwrap());
    let outcome = chains
        .of(&from("198.51.100.1", None))
        .resolve_outcome(&query("host.corp.test"));
    let response = outcome.into_response().unwrap();
    assert_eq!(response.answers[0].rdata, onetdns_proto::RData::A(answer));
    assert_eq!(builder.cache_slot.clear(), 0);
}

fn with_shared_cache(redis: &crate::cache::redis::testing::FakeRedis) -> Config {
    let mut cfg = forward_config();
    cfg.cachedb_redis_host = Some("127.0.0.1".to_string());
    cfg.cachedb_redis_port = redis.addr.port();
    cfg.cachedb_redis_secret = "0123456789abcdef0123456789abcdef".into();
    cfg.clients = vec![client("198.51.100.1/32", &["192.0.2.9"])];
    cfg
}

#[test]
fn every_chain_uses_the_anchors_that_recursion_updates() {
    let fake = crate::cache::redis::testing::FakeRedis::start(Default::default());
    for (backend, recursor) in [
        (BackendKind::Recurse, true),
        (BackendKind::Split, true),
        (BackendKind::Forward, false),
    ] {
        let mut cfg = with_shared_cache(&fake);
        cfg.backend = backend;
        cfg.dnssec = true;
        let plan = ChainPlan::new(&cfg);
        let updated: Option<TrustAnchors> =
            recursor.then(|| Arc::new(SnapshotCell::from_pointee(Vec::new())));
        let common = builder().layers.common(&plan, updated.clone()).unwrap();
        let (anchors, _) = common.validation.clone().unwrap();
        assert!(updated.is_none_or(|updated| Arc::ptr_eq(&updated, &anchors)));
        let route = ChainBase::Route(&plan.client_upstreams[0]);
        for kind in [ChainBase::Planned, route] {
            let (chain, _) = recorded(&common, kind);
            let shared = chain.cached.source.shared.as_ref().unwrap();
            assert!(Arc::ptr_eq(shared.anchors().unwrap(), &anchors));
        }
    }
}

#[test]
fn routes_share_the_default_chain_shared_cache_client() {
    let fake = crate::cache::redis::testing::FakeRedis::start(Default::default());
    let cfg = with_shared_cache(&fake);
    let plan = ChainPlan::new(&cfg);
    let common = builder().layers.common(&plan, None).unwrap();
    let (_, shared) = common.shared_cache.clone().unwrap();
    shared.wait_until_connected();
    let (default, _) = recorded(&common, ChainBase::Planned);
    let (route, _) = recorded(&common, ChainBase::Route(&plan.client_upstreams[0]));
    for (chain, name) in [(&default, "default.example."), (&route, "route.example.")] {
        chain.resolve_outcome(&query(name));
    }
    shared.wait_for_writes();
    assert_eq!(
        fake.commands.load(Ordering::Acquire),
        2,
        "one lookup per chain"
    );
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);
}

#[test]
fn discarded_recursor_jobs_stop_and_adopted_ones_run() {
    let (discarded, signals) = PendingJobs::new();
    drop(discarded);
    assert!(!signals.installed(), "버린 체인의 작업이 시작했습니다");

    let jobs = JobGroup::default();
    let (adopted, signals) = PendingJobs::new();
    adopted.adopt(&jobs);
    assert!(signals.installed());
    PendingJobs(None).adopt(&jobs);
    assert!(signals.stopped());
}
