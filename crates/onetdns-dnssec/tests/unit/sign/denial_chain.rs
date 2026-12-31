use super::*;

#[test]
fn names_of_one_hash_share_one_record() {
    let apex = Name::from_str("example.com").unwrap();
    let params = Nsec3Params::default();
    let mut chain = Nsec3Chain::new(&params, &apex);
    for owner in ["a.example.com", "b.example.com", "a.example.com"] {
        chain.push(&Name::from_str(owner).unwrap().canonical_key(), &[1]);
    }
    let owners: Vec<Name> = chain.into_records(60).map(|record| record.name).collect();
    assert_eq!(owners.len(), 2);
    assert_ne!(owners[0], owners[1]);
}
