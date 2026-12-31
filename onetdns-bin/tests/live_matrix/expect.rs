use std::net::{IpAddr, Ipv4Addr};

use onetdns_config::Config;
use onetdns_proto::{Message, ResponseCode};

use super::client::{addresses, describe};
use super::net::{route_source, PUBLIC_V6};
use super::{PROBE_ADDR, PUBLIC_NAME};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Expect {
    Upstream,
    /// Recursion to the real roots: some answer is enough locally.
    AnyAnswer,
    Public,
    /// Rebinding protection removed the upstream's documentation-range address.
    Rebound,
    /// No upstream passed the revocation check.
    Unverified,
    /// Recursion may use only IPv6, and this host has no IPv6 route.
    NoRoute,
}

impl Expect {
    pub fn name(self) -> &'static str {
        match self {
            Expect::Public | Expect::NoRoute => PUBLIC_NAME,
            Expect::Upstream | Expect::AnyAnswer | Expect::Rebound | Expect::Unverified => {
                "a.probe.test"
            }
        }
    }
}

/// The upstream's certificate is self-signed, so there is no issuer to ask.
pub fn tls_upstream_rejected(cfg: &Config, external: bool) -> bool {
    !external && cfg.tls_revocation != "off" && !cfg.tls_revocation_softfail
}

fn forwards(cfg: &Config, name: &str) -> bool {
    match cfg.backend {
        onetdns_config::BackendKind::Forward => true,
        onetdns_config::BackendKind::Recurse => false,
        onetdns_config::BackendKind::Split => {
            let listed = |list: &[String]| {
                list.iter().any(|suffix| {
                    let suffix = suffix.trim_end_matches('.');
                    name == suffix || name.ends_with(&format!(".{suffix}"))
                })
            };
            if listed(&cfg.split_forward) {
                true
            } else if listed(&cfg.split_recurse) {
                false
            } else {
                cfg.split_default == onetdns_config::SplitTarget::Forward
            }
        }
    }
}

pub fn expect_probe(cfg: &Config, external: bool) -> Expect {
    if external {
        let ipv6_only = !forwards(cfg, PUBLIC_NAME) && !cfg.do_ip4;
        return if ipv6_only && route_source(PUBLIC_V6).is_none() {
            Expect::NoRoute
        } else {
            Expect::Public
        };
    }
    let forwards = forwards(cfg, "a.probe.test");
    let exempt = cfg.rebind_allow.iter().any(|pattern| {
        let suffix = pattern.trim_start_matches("*.").trim_end_matches('.');
        "a.probe.test" == suffix || "a.probe.test".ends_with(&format!(".{suffix}"))
    });
    let reachable = !tls_upstream_rejected(cfg, external)
        || cfg
            .upstream_urls
            .iter()
            .any(|url| url.starts_with("sdns://"));
    match (forwards, reachable, cfg.rebind_protection && !exempt) {
        (false, _, _) => Expect::AnyAnswer,
        (true, false, _) => Expect::Unverified,
        (true, true, true) => Expect::Rebound,
        (true, true, false) => Expect::Upstream,
    }
}

pub fn check_probe(expect: Expect, answer: &Message) -> Result<(), String> {
    match expect {
        Expect::Upstream => {
            if answer.header.rcode == ResponseCode::NoError.0
                && addresses(answer).contains(&IpAddr::V4(PROBE_ADDR))
            {
                Ok(())
            } else {
                Err(format!(
                    "상류 주소 {PROBE_ADDR} 를 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::AnyAnswer => Ok(()),
        Expect::Rebound => {
            if answer.header.rcode == ResponseCode::NXDomain.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "rebind_protection 의 NXDOMAIN 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::Unverified => {
            if answer.header.rcode == ResponseCode::ServFail.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "폐기 여부를 확인할 수 없는 상류만 있어 SERVFAIL 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::NoRoute => {
            if answer.header.rcode == ResponseCode::ServFail.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "IPv6 경로가 없는 호스트에서 IPv6 로만 재귀해 SERVFAIL 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::Public => {
            if answer.header.rcode == ResponseCode::NoError.0 && !addresses(answer).is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "{PUBLIC_NAME} 의 주소를 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
    }
}

/// Encrypted transports may refuse at their own layer instead.
pub fn check_unlisted(
    effect: onetdns_config::AclUnlisted,
    plain: bool,
    result: Result<Message, String>,
) -> Result<(), String> {
    use onetdns_config::AclUnlisted;
    match (effect, result) {
        (AclUnlisted::Deny, Ok(answer))
            if answer.header.rcode == ResponseCode::Refused.0 && answer.answers.is_empty() =>
        {
            Ok(())
        }
        (AclUnlisted::Deny, Err(error)) if plain => Err(format!(
            "허용 목록에 없는 클라이언트에게 REFUSED 를 기대했으나 {error}"
        )),
        (_, Err(_)) => Ok(()),
        (effect, Ok(answer)) => Err(format!(
            "허용 목록에 없는 클라이언트에게 답했습니다 (acl_unlisted {effect:?}): {}",
            describe(&answer)
        )),
    }
}

pub fn expect_refused(result: Result<Message, String>, why: &str) -> Result<(), String> {
    match result {
        Ok(answer) => Err(format!("{why}: {}", describe(&answer))),
        Err(_) => Ok(()),
    }
}

pub fn check_blocked(cfg: &Config, answer: &Message) -> Result<(), String> {
    use onetdns_config::BlockResponseKind as BlockResponse;
    let ok = match cfg.block_response {
        BlockResponse::Nxdomain => answer.header.rcode == ResponseCode::NXDomain.0,
        BlockResponse::Refused => answer.header.rcode == ResponseCode::Refused.0,
        BlockResponse::ZeroIp => addresses(answer) == [IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
        BlockResponse::Custom => {
            let expected = cfg.block_ipv4.map(IpAddr::V4);
            addresses(answer) == expected.into_iter().collect::<Vec<_>>()
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "block_response {:?} 와 다른 차단 응답: {}",
            cfg.block_response,
            describe(answer)
        ))
    }
}
