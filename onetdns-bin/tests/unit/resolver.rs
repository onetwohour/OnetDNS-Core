use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::cache::testing::{address, keep, query, OLD};

/// A forward base, as a recursive one would send probes to the roots.
fn default_chain() -> DefaultChain {
    let block_ttl = Arc::new(AtomicU32::new(10));
    let local_ttl = Arc::new(AtomicU32::new(10));
    DefaultChain {
        base: ResolverBase {
            forward_slot: native::ForwardSlot::default(),
            recurse: RecursiveBase {
                block_ttl: block_ttl.clone(),
                filter: Arc::new(SharedFilter::from_pointee(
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
fn preparing_a_chain_leaves_the_running_one_alone() {
    let chain = default_chain();
    let cfg = forward_config();
    let running = chain.install(chain.prepare(&ChainPlan::new(&cfg)).unwrap());
    let old_jobs = chain.recursor_jobs.restart();

    let mut broken = cfg.clone();
    broken.fallback_upstreams = vec!["127.0.0.1:5399".to_string()];
    assert!(chain.prepare(&ChainPlan::new(&broken)).is_err());
    broken.fallback_upstreams = vec!["tls://dns.example".to_string()];
    broken.bootstrap.clear();
    assert!(
        chain.prepare(&ChainPlan::new(&broken)).is_err(),
        "예비 업스트림을 하나도 풀지 못했는데 적용됐습니다"
    );
    drop(chain.prepare(&ChainPlan::new(&cfg)).unwrap());

    let slot = chain.cache_slot.get().unwrap();
    assert!(slot.ptr_eq(running.chain.cache().unwrap()));
    assert!(!old_jobs.is_raised());

    let installed = chain.install(chain.prepare(&ChainPlan::new(&cfg)).unwrap());
    let slot = chain.cache_slot.get().unwrap();
    assert!(slot.ptr_eq(installed.chain.cache().unwrap()));
    assert!(!slot.ptr_eq(running.chain.cache().unwrap()));
    assert!(old_jobs.is_raised());
}

fn shared_context(cfg: &Config, kind: &ChainBase) -> String {
    let plan = ChainPlan::new(cfg);
    let cachedb = plan
        .cachedb
        .clone()
        .expect("the shared cache is configured");
    shared_cache_context(&plan, &cachedb, kind)
}

#[test]
fn the_shared_scope_follows_upstream_order_and_proxy() {
    let mut cfg = forward_config();
    cfg.cachedb_redis_host = Some("127.0.0.1".to_string());
    cfg.upstreams = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let context = |cfg: &Config| shared_context(cfg, &ChainBase::Planned(None));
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

#[test]
#[expect(clippy::too_many_lines)]
fn external_cache_context_follows_the_resolution_context() {
    let mut base = forward_config();
    base.cachedb_redis_host = Some("127.0.0.1".to_string());
    base.upstreams = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let context = |cfg: &Config| shared_context(cfg, &ChainBase::Planned(None));
    let original = context(&base);

    let changes: Vec<(&str, fn(&mut Config))> = vec![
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
    for (key, change) in changes {
        let mut changed = base.clone();
        change(&mut changed);
        assert_ne!(context(&changed), original, "{key}");
    }

    let unchanged: Vec<(&str, fn(&mut Config))> = vec![
        ("upstream order", |c| c.upstreams.reverse()),
        ("query_timeout_secs", |c| c.query_timeout_secs += 3),
        ("cache_size", |c| c.cache_size += 1),
        ("cachedb_redis_expire_secs", |c| {
            c.cachedb_redis_expire_secs += 1
        }),
        ("cachedb_redis_port", |c| c.cachedb_redis_port += 1),
    ];
    for (key, change) in unchanged {
        let mut changed = base.clone();
        change(&mut changed);
        assert_eq!(context(&changed), original, "{key}");
    }
    let mut reordered = base.clone();
    reordered.upstreams.reverse();
    assert_eq!(
        ChainPlan::new(&base),
        ChainPlan::new(&reordered),
        "upstream order alone leaves the chain alone"
    );

    let mut recurse = base.clone();
    recurse.backend = BackendKind::Recurse;
    let recursion_changes: Vec<(&str, fn(&mut Config))> = vec![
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
    for (key, change) in recursion_changes {
        let mut changed = recurse.clone();
        change(&mut changed);
        assert_ne!(context(&changed), context(&recurse), "{key}");
    }
    let mut encrypted = recurse.clone();
    encrypted.recurse_opportunistic_encryption = true;
    assert_eq!(
        context(&encrypted),
        context(&recurse),
        "the transport to authorities leaves answers alone"
    );
    assert_ne!(ChainPlan::new(&encrypted), ChainPlan::new(&recurse));

    let mut split = base.clone();
    split.backend = BackendKind::Split;
    split.split_forward = vec!["corp.test".into()];
    let mut split_case = split.clone();
    split_case.split_forward = vec!["CORP.test.".into()];
    assert_eq!(context(&split), context(&split_case));

    let route = |upstreams: &str| ChainBase::Route {
        upstreams: upstreams.to_string(),
        anchors: None,
    };
    let route_a = shared_context(&base, &route("192.0.2.9"));
    assert_ne!(route_a, original, "client route");
    assert_ne!(
        route_a,
        shared_context(&base, &route("192.0.2.10")),
        "route upstreams"
    );
    let mut validating = recurse.clone();
    validating.dnssec = true;
    let mut stricter = validating.clone();
    stricter.dnssec_strict = !stricter.dnssec_strict;
    assert_ne!(
        shared_context(&validating, &route("192.0.2.9")),
        shared_context(&stricter, &route("192.0.2.9")),
        "the recursive backend validates client route answers too"
    );

    let mut local = base;
    local.cachedb_redis_host = None;
    assert!(ChainPlan::new(&local).cachedb.is_none());
    let local_changes: [fn(&mut Config); 2] = [
        |c| c.upstreams = vec!["198.51.100.1".parse().unwrap()],
        |c| c.bogus_priv = !c.bogus_priv,
    ];
    for change in local_changes {
        let mut changed = local.clone();
        change(&mut changed);
        assert_eq!(
            ChainPlan::new(&local),
            ChainPlan::new(&changed),
            "without Redis these settings leave the chain alone"
        );
    }
}

struct CdRecorder(Mutex<Vec<bool>>);

impl native::backend::Resolver for CdRecorder {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        self.0.lock_recover().push(request.header.checking_disabled);
        let mut response = request.clone();
        response.header.response = true;
        response.header.rcode = onetdns_proto::ResponseCode::ServFail.0;
        Some(response)
    }
}

fn recorded(
    layers: &ChainLayers,
    cfg: &Config,
    kind: &ChainBase,
    shared: Option<&Arc<redis::RedisClient>>,
) -> (Chain, Arc<CdRecorder>) {
    let upstream = Arc::new(CdRecorder(Mutex::default()));
    let backend = Backend::One(native::Base::Blocking(upstream.clone()));
    let chain = layers.assemble(&ChainPlan::new(cfg), backend, kind, shared);
    (chain.unwrap(), upstream)
}

#[test]
fn validation_wraps_every_forwarding_base() {
    let route = || ChainBase::Route {
        upstreams: "192.0.2.9".to_string(),
        anchors: None,
    };
    let cases = [
        (BackendKind::Forward, true, ChainBase::Planned(None), true),
        (BackendKind::Split, true, ChainBase::Planned(None), true),
        (BackendKind::Recurse, true, ChainBase::Planned(None), false),
        (BackendKind::Recurse, true, route(), true),
        (BackendKind::Forward, true, route(), true),
        (BackendKind::Recurse, false, route(), false),
    ];
    let chain = default_chain();
    for (backend, dnssec, kind, validates) in cases {
        let mut cfg = forward_config();
        cfg.backend = backend;
        cfg.dnssec = dnssec;
        let label = format!(
            "{backend:?} dnssec={dnssec} route={}",
            matches!(kind, ChainBase::Route { .. })
        );
        let (assembled, upstream) = recorded(&chain.layers, &cfg, &kind, None);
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
    let (chain, _) = recorded(
        &default_chain().layers,
        &cfg,
        &ChainBase::Planned(None),
        None,
    );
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
fn routes_share_the_default_chain_shared_cache_client() {
    let fake = crate::cache::redis::testing::FakeRedis::start(Default::default());
    let mut cfg = forward_config();
    cfg.cachedb_redis_host = Some("127.0.0.1".to_string());
    cfg.cachedb_redis_port = fake.addr.port();
    cfg.cachedb_redis_secret = "0123456789abcdef0123456789abcdef".into();
    let plan = ChainPlan::new(&cfg);
    let chain = default_chain();
    let installed = chain.install(chain.prepare(&plan).unwrap());
    let shared = installed
        .shared_cache
        .clone()
        .expect("the plan uses the shared cache");
    shared.wait_until_connected();
    let kind = ChainBase::Route {
        upstreams: "192.0.2.9".to_string(),
        anchors: None,
    };
    let (route, _) = recorded(&chain.layers, &cfg, &kind, Some(&shared));
    let query = |name: &str| {
        onetdns_proto::Message::query(
            7,
            onetdns_proto::Name::from_str(name).unwrap(),
            onetdns_proto::RecordType::A,
        )
    };
    for (chain, name) in [
        (&installed.chain, "default.example."),
        (&route, "route.example."),
    ] {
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
