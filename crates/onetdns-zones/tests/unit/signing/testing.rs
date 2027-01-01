use super::*;

impl ZoneSigningCtx {
    pub fn nsec(signer: onetdns_dnssec::sign::ZoneSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            mode: onetdns_dnssec::sign::DenialMode::Nsec,
        }
    }
}

impl ZoneSigners {
    pub fn generated(origins: &[&str], seed: u8) -> Self {
        let signer = |origin: &&str| {
            let origin = Name::from_str(origin).unwrap();
            onetdns_dnssec::sign::ZoneSigner::generate(origin, [seed; 32])
        };
        origins
            .iter()
            .map(signer)
            .map(ZoneSigningCtx::nsec)
            .collect()
    }

    pub fn only(&self) -> &ZoneSigningCtx {
        assert_eq!(self.0.len(), 1);
        self.0.values().next().unwrap()
    }
}
