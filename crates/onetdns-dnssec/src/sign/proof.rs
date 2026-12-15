//! Picks from a signed zone's chain the NSEC or NSEC3 records that prove one negative answer, so
//! tests can check a signed zone the way a validator would. Answers take their proofs from the
//! zone's denial index in `onetdns_authority`.

use onetdns_proto::{Name, Record, RecordType};

/// NODATA needs the one NSEC matching the name; NXDOMAIN also needs NSECs covering the possible
/// wildcards, or validators reject the proof. Returns the minimal set, deduplicated by owner, so
/// the response does not expose the whole chain.
pub fn pick_denial_nsecs(nsecs: &[Record], qname: &Name, nxdomain: bool) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    let mut push = |r: &Record| {
        if !out.iter().any(|x| x.name.eq_ignore_case(&r.name)) {
            out.push(r.clone());
        }
    };
    if !nxdomain {
        for r in nsecs {
            if r.name.eq_ignore_case(qname) {
                push(r);
            }
        }
        return out;
    }

    let mut targets = vec![qname.clone()];
    let labels = qname.labels();
    for i in 1..labels.len() {
        let mut wildcard_labels = vec![b"*".to_vec()];
        wildcard_labels.extend(qname.labels().skip(i).map(<[u8]>::to_vec));
        if let Ok(w) = Name::from_labels(wildcard_labels) {
            targets.push(w);
        }
    }
    for t in &targets {
        for r in nsecs {
            if r.rtype != RecordType(47) {
                continue;
            }
            if let Some(n) = crate::Nsec::from_record(r) {
                if crate::nsec_covers(&r.name, &n.next, t) {
                    push(r);
                }
            }
        }
    }
    out
}

/// NXDOMAIN needs three NSEC3s: one matching the closest encloser, one covering the next closer
/// name and one covering the wildcard. The hash parameters come from the first NSEC3 in the chain.
pub fn pick_denial_nsec3(nsec3s: &[Record], qname: &Name, nxdomain: bool) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    let mut push = |r: &Record| {
        if !out.iter().any(|x| x.name.eq_ignore_case(&r.name)) {
            out.push(r.clone());
        }
    };

    let Some(first) = nsec3s.iter().find_map(crate::Nsec3::from_record) else {
        return out;
    };
    let (salt, iters) = (first.salt.clone(), first.iterations);
    let hash_owner = |r: &Record| -> Option<Vec<u8>> {
        r.name
            .labels()
            .first()
            .and_then(onetdns_core::from_base32hex)
    };
    let covers = |name: &Name| -> Option<Record> {
        let q = crate::nsec3_hash(name, &salt, iters);
        for r in nsec3s {
            if r.rtype != RecordType(50) {
                continue;
            }
            let (Some(owner), Some(n3)) = (hash_owner(r), crate::Nsec3::from_record(r)) else {
                continue;
            };
            if crate::hash_covers(&owner, &n3.next_hashed, &q) {
                return Some(r.clone());
            }
        }
        None
    };
    let matches = |name: &Name| -> Option<Record> {
        let q = crate::nsec3_hash(name, &salt, iters);
        nsec3s
            .iter()
            .find(|r| hash_owner(r).as_deref() == Some(q.as_slice()))
            .cloned()
    };

    if !nxdomain {
        if let Some(r) = matches(qname) {
            push(&r);
        }
        return out;
    }

    let labels = qname.labels();
    let mut ce: Option<Name> = None;
    for count in (0..=labels.len()).rev() {
        let cand = qname.suffix(count);
        if matches(&cand).is_some() {
            ce = Some(cand);
            break;
        }
    }

    if let Some(ce) = &ce {
        if let Some(r) = matches(ce) {
            push(&r);
        }

        let ce_n = ce.num_labels();
        if qname.num_labels() > ce_n {
            let nc = qname.suffix(ce_n + 1);
            if let Some(r) = covers(&nc) {
                push(&r);
            }
        }

        let mut wildcard_labels = vec![b"*".to_vec()];
        wildcard_labels.extend(ce.labels().map(<[u8]>::to_vec));
        if let Ok(w) = Name::from_labels(wildcard_labels) {
            if let Some(r) = covers(&w) {
                push(&r);
            }
        }
    }
    out
}
