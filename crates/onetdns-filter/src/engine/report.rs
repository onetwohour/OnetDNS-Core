//! What loading skipped, and the counts the dashboard shows.

use std::collections::{BTreeMap, HashMap};

use super::domain_set::{DomainSet, NO_SOURCE};
use super::BlockEngine;

#[derive(Debug, Default, Clone)]
/// Shown on the dashboard.
pub struct FilterLoadReport {
    pub rules_total: u64,
    pub rules_skipped: u64,

    /// Count per unsupported modifier.
    pub unsupported_modifier: BTreeMap<String, u64>,

    pub invalid_regex: u64,

    pub invalid_pattern: u64,

    /// Rules that mean nothing for DNS blocking.
    pub not_applicable: u64,
}

impl FilterLoadReport {
    pub(crate) fn absorb(&mut self, other: Self) {
        self.rules_total += other.rules_total;
        self.rules_skipped += other.rules_skipped;
        self.invalid_regex += other.invalid_regex;
        self.invalid_pattern += other.invalid_pattern;
        self.not_applicable += other.not_applicable;
        for (modifier, count) in other.unsupported_modifier {
            *self.unsupported_modifier.entry(modifier).or_default() += count;
        }
    }

    pub fn rules_applied(&self) -> u64 {
        self.rules_total.saturating_sub(self.rules_skipped)
    }

    pub fn to_json(&self) -> String {
        let mods: Vec<String> = self
            .unsupported_modifier
            .iter()
            .map(|(k, v)| format!("{}:{}", onetdns_core::json::escape(k), v))
            .collect();
        format!(
            "{{\"rules_total\":{},\"rules_applied\":{},\"rules_skipped\":{},\
             \"skip_reasons\":{{\"unsupported_modifier\":{{{}}},\"invalid_regex\":{},\"invalid_pattern\":{},\"not_applicable\":{}}}}}",
            self.rules_total,
            self.rules_applied(),
            self.rules_skipped,
            mods.join(","),
            self.invalid_regex,
            self.invalid_pattern,
            self.not_applicable
        )
    }
}

#[derive(Debug, Clone)]
pub struct SourceStat {
    pub source: String,
    pub rules: u64,
    pub hits: u64,
}

impl BlockEngine {
    pub fn top_rule_hits(&self, n: usize) -> Vec<(String, u64)> {
        let p = &self.parts;
        let mut out: Vec<(String, u64)> = Vec::new();
        let sets = p.domain_sets().into_iter().chain(p.rpz_qnames.sets());
        for set in sets.chain(self.clients.rule_sets()) {
            for (k, c) in set.hit_entries() {
                if c > 0 {
                    out.push((k.to_string(), c));
                }
            }
        }
        for (zone, c) in p.local_zones.hit_entries() {
            if c > 0 {
                out.push((zone.to_string(), c));
            }
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(n);
        out
    }

    pub fn source_stats(&self) -> Vec<SourceStat> {
        let p = &self.parts;
        let mut agg: HashMap<u32, (u64, u64)> = HashMap::new();
        for set in p.domain_sets() {
            for (src, hits) in set.source_entries() {
                let e = agg.entry(src).or_default();
                e.0 += 1;
                e.1 += hits;
            }
        }
        for hits in p.local_zones.rule_hits().chain(p.rpz_qnames.rule_hits()) {
            let e = agg.entry(NO_SOURCE).or_default();
            e.0 += 1;
            e.1 += hits;
        }

        let mut out: Vec<SourceStat> = agg
            .into_iter()
            .map(|(id, (rules, hits))| {
                let source = if id == NO_SOURCE {
                    "inline".to_string()
                } else {
                    p.sources
                        .get(id as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("source#{id}"))
                };
                SourceStat {
                    source,
                    rules,
                    hits,
                }
            })
            .collect();
        out.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.source.cmp(&b.source)));
        out
    }

    pub fn block_count(&self) -> usize {
        let p = &self.parts;
        p.block_sets()
            .into_iter()
            .map(DomainSet::len)
            .sum::<usize>()
            + p.regex_block.len()
            + p.regex_block_important.len()
            + p.regex_refuse.len()
            + p.regex_nodata.len()
            + p.regex_no_response.len()
            + p.regex_nxdomain.len()
            + p.regex_typed_block.len()
            + p.regex_typed_block_except.len()
            + p.rpz_qnames.block_count()
    }

    pub fn domain_storage_bytes(&self) -> usize {
        self.parts
            .domain_sets()
            .into_iter()
            .chain(self.parts.rpz_qnames.sets())
            .chain(self.clients.rule_sets())
            .map(DomainSet::storage_bytes)
            .sum()
    }

    pub fn allow_count(&self) -> usize {
        let p = &self.parts;
        p.allow_sets()
            .into_iter()
            .map(DomainSet::len)
            .sum::<usize>()
            + p.regex_allow.len()
            + p.regex_allow_important.len()
            + p.regex_typed_allow.len()
            + p.regex_typed_allow_except.len()
            + p.rpz_qnames.allow_count()
    }

    pub fn load_report(&self) -> &FilterLoadReport {
        &self.parts.report
    }
}

#[cfg(test)]
mod tests {
    use onetdns_core::{BlockResponse, ClientInfo, FilterEngine};
    use onetdns_proto::RecordType;

    use crate::engine::testing::{client, engine_with, name};
    use crate::engine::{ClientPolicy, EngineParts};

    #[test]
    fn counts_include_rules_limited_to_record_types() {
        let eng = crate::build_from_str(
            "||a.example^\n||b.example^$dnstype=A\n||c.example^$dnstype=~A\n",
            "||d.example^\n||e.example^$dnstype=A\n||f.example^$dnstype=~A\n",
            BlockResponse::NxDomain,
        );
        assert_eq!((eng.block_count(), eng.allow_count()), (3, 3));
    }

    #[test]
    fn per_rule_hit_counting() {
        let mut parts = EngineParts::default();
        parts.block.add_suffix("ads.example.com");
        parts.block.add_suffix("tracker.net");
        let eng = engine_with(parts).with_hit_tracking(true);
        assert!(eng.hits_enabled());

        for _ in 0..3 {
            eng.verdict(&name("x.ads.example.com."), RecordType::A, &client());
        }
        eng.verdict(&name("tracker.net."), RecordType::A, &client());

        eng.verdict(&name("clean.test."), RecordType::A, &client());
        assert_eq!(
            eng.top_rule_hits(10),
            vec![
                ("ads.example.com".to_string(), 3),
                ("tracker.net".to_string(), 1)
            ]
        );

        eng.explain(&name("x.ads.example.com."), RecordType::A, &client());
        eng.verdict_uncounted(&name("x.ads.example.com."), RecordType::A, &client());
        assert_eq!(eng.top_rule_hits(10)[0], ("ads.example.com".to_string(), 3));

        eng.verdict_with_rule(&name("x.ads.example.com."), RecordType::A, &client());
        assert_eq!(eng.top_rule_hits(10)[0], ("ads.example.com".to_string(), 4));
    }

    #[test]
    fn client_policy_rules_count_their_hits() {
        let net = "10.0.0.0/8".parse().unwrap();
        let policy = ClientPolicy::with_options(
            vec![net],
            vec![],
            vec![],
            &["ads.test".to_string()],
            &["ok.ads.test".to_string()],
            false,
            None,
        );
        let eng = crate::build_from_str("", "", BlockResponse::NxDomain)
            .with_clients(vec![policy])
            .with_hit_tracking(true);
        let member = ClientInfo {
            source_ip: "10.0.0.5".parse().unwrap(),
            ..client()
        };
        for asked in ["x.ads.test.", "ads.test.", "ok.ads.test."] {
            eng.verdict(&name(asked), RecordType::A, &member);
        }
        eng.verdict(&name("x.ads.test."), RecordType::A, &client());
        assert_eq!(
            eng.top_rule_hits(10),
            vec![("ads.test".to_string(), 2), ("ok.ads.test".to_string(), 1)],
            "정책의 차단과 허용 규칙이 그 정책의 클라이언트에게 쓰인 만큼 보여야 합니다"
        );
    }

    #[test]
    /// A `$dnsrewrite` rule that an exception lifts did not answer the query.
    fn a_lifted_dnsrewrite_rule_is_not_counted() {
        let eng = crate::build_from_str(
            "||code.example^$dnsrewrite=REFUSED\n",
            "@@||kept.code.example^$dnsrewrite=REFUSED\n",
            BlockResponse::NxDomain,
        )
        .with_hit_tracking(true);
        eng.verdict(&name("a.code.example."), RecordType::A, &client());
        eng.verdict(&name("kept.code.example."), RecordType::A, &client());
        assert_eq!(
            eng.top_rule_hits(10),
            vec![("code.example".to_string(), 1)],
            "예외로 풀린 질의까지 세었습니다"
        );
    }

    #[test]
    /// Turning it on costs memory and time.
    fn hit_tracking_off_by_default() {
        let mut parts = EngineParts::default();
        parts.block.add_suffix("ads.example.com");
        let eng = engine_with(parts);
        assert!(!eng.hits_enabled());
        eng.verdict(&name("ads.example.com."), RecordType::A, &client());
        assert!(eng.top_rule_hits(10).is_empty(), "추적 꺼지면 카운트 0");
    }
}
