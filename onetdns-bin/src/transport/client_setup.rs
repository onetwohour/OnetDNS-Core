//! What a client needs to reach this server, encoded as DNS stamps and as an Apple configuration
//! profile. Both encoders read one `Endpoints` value built from the running listeners.

mod cms;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_tls::{TrustStore, X509};
use sha2::{Digest, Sha256};

use super::dnscrypt::DnscryptIdentity;

/// Apple devices have no port setting for DNS over TLS.
const DOT_PORT: u16 = 853;

const STAMP_PROP_DNSSEC: u64 = 1;

const NO_HOSTNAME: &str = "The served certificate names no host to connect to";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Transport {
    Plain,
    Dnscrypt,
    /// A DNSCrypt listener with `dnscrypt_relay` on.
    DnscryptRelay,
    Doh,
    Dot,
    Doq,
}

impl Transport {
    /// DoH3 has no stamp type; clients reach it through the DoH listener.
    fn from_listener_kind(kind: &str) -> Option<Self> {
        match kind {
            "do53-udp" | "do53-tcp" => Some(Transport::Plain),
            "dnscrypt" => Some(Transport::Dnscrypt),
            "doh" => Some(Transport::Doh),
            "dot" => Some(Transport::Dot),
            "doq" => Some(Transport::Doq),
            _ => None,
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "dns" => Some(Transport::Plain),
            "dnscrypt" => Some(Transport::Dnscrypt),
            "dnscrypt-relay" => Some(Transport::DnscryptRelay),
            "doh" => Some(Transport::Doh),
            "dot" => Some(Transport::Dot),
            "doq" => Some(Transport::Doq),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Transport::Plain => "dns",
            Transport::Dnscrypt => "dnscrypt",
            Transport::DnscryptRelay => "dnscrypt-relay",
            Transport::Doh => "doh",
            Transport::Dot => "dot",
            Transport::Doq => "doq",
        }
    }

    fn stamp_type(self) -> u8 {
        match self {
            Transport::Plain => 0x00,
            Transport::Dnscrypt => 0x01,
            Transport::Doh => 0x02,
            Transport::Dot => 0x03,
            Transport::Doq => 0x04,
            Transport::DnscryptRelay => 0x81,
        }
    }

    /// The port a stamp implies when it names none.
    fn stamp_default_port(self) -> u16 {
        match self {
            Transport::Plain => 53,
            _ => 443,
        }
    }
}

/// Signs with the key of the served leaf and returns a DER signature; `scheme` is the TLS signature
/// scheme.
#[derive(Clone)]
pub(crate) struct Signer {
    pub(crate) scheme: u16,
    pub(crate) sign: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>,
}

/// Read from the running server.
pub(crate) struct Served {
    /// Listener registry entries: kind, configured address, bound address.
    pub(crate) listeners: Vec<(&'static str, String, String)>,
    /// What the encrypted listeners present, leaf first; empty without one.
    pub(crate) chain: Vec<Vec<u8>>,
    /// Holds the key of `chain[0]`.
    pub(crate) signer: Option<Signer>,
    /// A `tls_self_signed_host` certificate that is not kept in a file, so the next start replaces
    /// it.
    pub(crate) chain_changes_on_restart: bool,
    pub(crate) dnscrypt: Option<DnscryptIdentity>,
}

struct ServedCertificate {
    der: Vec<Vec<u8>>,
    parsed: Vec<X509>,
    /// Whether this machine's trust store accepts the chain for the chosen hostname.
    trusted: bool,
    /// Replaced at the next start; see `Served::chain_changes_on_restart`.
    ephemeral: bool,
    signer: Option<Signer>,
}

pub(crate) struct Endpoints {
    /// Where clients reach the listeners; see `client_address`. Plain DNS and DNSCrypt stamps need
    /// an address, and a listener bound to every address has none of its own. Without one, TLS
    /// stamps leave the client to resolve the hostname.
    address: Option<IpAddr>,
    /// A name the certificate covers; TLS transports need one.
    hostname: Option<String>,
    /// One per transport, port, and bound address, sorted. The address is `None` for a listener
    /// bound to every address.
    listeners: Vec<(Transport, u16, Option<IpAddr>)>,
    doh_path: String,
    dnssec: bool,
    dnscrypt: Option<DnscryptIdentity>,
    certificate: Option<ServedCertificate>,
}

impl Endpoints {
    /// The `requested` hostname must be covered by the certificate; without it, `ddr_name` is used
    /// when the certificate covers it, and otherwise the first non-wildcard name in the
    /// certificate. Without a certificate there is no hostname.
    pub(crate) fn new(
        cfg: &Config,
        served: Served,
        address: Option<IpAddr>,
        requested: Option<&str>,
        store: &TrustStore,
        now: i64,
    ) -> Result<Self, String> {
        let mut listeners: Vec<(Transport, u16, Option<IpAddr>)> = served
            .listeners
            .iter()
            .filter_map(|(kind, _, bound)| {
                let transport = Transport::from_listener_kind(kind)?;
                let bound = bound.parse::<SocketAddr>().ok()?;
                let ip = Some(bound.ip()).filter(|ip| !ip.is_unspecified());
                Some((transport, bound.port(), ip))
            })
            .collect();
        if cfg.dnscrypt_relay {
            let relays: Vec<_> = listeners
                .iter()
                .filter(|(transport, ..)| *transport == Transport::Dnscrypt)
                .map(|&(_, port, ip)| (Transport::DnscryptRelay, port, ip))
                .collect();
            listeners.extend(relays);
        }
        listeners.sort_unstable();
        listeners.dedup();

        let mut hostname = None;
        let mut certificate = None;
        if !served.chain.is_empty() {
            hostname = requested.map(|name| name.trim_end_matches('.').to_ascii_lowercase());
            let parsed = served
                .chain
                .iter()
                .map(|der| X509::parse(der))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("Could not parse the served certificate: {error:?}"))?;
            let leaf = &parsed[0];
            match &hostname {
                Some(name) if !leaf.matches_hostname(name) => {
                    return Err(format!(
                        "The served certificate does not cover this name: {name}"
                    ));
                }
                Some(_) => {}
                None => {
                    let ddr_name = cfg.ddr_name.trim_end_matches('.').to_ascii_lowercase();
                    if !ddr_name.is_empty() && leaf.matches_hostname(&ddr_name) {
                        hostname = Some(ddr_name);
                    }
                }
            }
            if hostname.is_none() {
                hostname = leaf
                    .san_dns
                    .iter()
                    .find(|name| !name.starts_with('*'))
                    .map(|name| name.to_ascii_lowercase());
            }
            let trusted = hostname.as_deref().is_some_and(|name| {
                let chain = served.chain.iter().map(Vec::as_slice);
                onetdns_tls::verify_chain(chain, store, name, now).is_ok()
            });
            certificate = Some(ServedCertificate {
                der: served.chain,
                parsed,
                trusted,
                ephemeral: served.chain_changes_on_restart,
                signer: served.signer,
            });
        }

        Ok(Endpoints {
            address,
            hostname,
            listeners,
            doh_path: cfg.doh_path.clone(),
            dnssec: cfg.dnssec,
            dnscrypt: served.dnscrypt,
            certificate,
        })
    }

    pub(crate) fn address(&self) -> Option<IpAddr> {
        self.address
    }

    pub(crate) fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// Whether the certificate is trusted here, and whether it changes at every start.
    pub(crate) fn certificate_status(&self) -> Option<(bool, bool)> {
        self.certificate
            .as_ref()
            .map(|cert| (cert.trusted, cert.ephemeral))
    }

    /// The URL DoH clients are given for the listener on `port`.
    pub(crate) fn doh_url(&self, port: u16) -> Option<String> {
        let hostname = self.hostname.as_deref()?;
        Some(format!(
            "https://{}{}",
            with_port(hostname, port, 443),
            self.doh_path
        ))
    }

    /// The endpoints that name a client by its path token: only DoH carries one, after its path.
    pub(crate) fn with_token(mut self, token: &str) -> Self {
        self.doh_path = format!("{}/{token}", self.doh_path);
        self.listeners
            .retain(|&(transport, ..)| transport == Transport::Doh);
        self
    }

    /// The address clients use for a listener bound to `bound`, which is `None` for every address.
    /// A listener on a loopback address is reached only there. Any other takes the requested
    /// address, which may be a NAT front for it.
    fn client_address(&self, bound: Option<IpAddr>) -> Option<IpAddr> {
        match bound {
            Some(ip) if ip.is_loopback() => Some(ip),
            bound => self.address.or(bound),
        }
    }

    /// One stamp per open listener, port, and client address. A listener is left out when the
    /// stamp would lack a required part: an address for plain DNS, DNSCrypt and the relay, a
    /// hostname for the TLS transports.
    pub(crate) fn stamps(&self) -> Result<Vec<(Transport, u16, Option<IpAddr>, String)>, String> {
        let mut targets: Vec<(Transport, u16, Option<IpAddr>)> = self
            .listeners
            .iter()
            .map(|&(transport, port, bound)| (transport, port, self.client_address(bound)))
            .collect();
        targets.sort();
        targets.dedup();
        let mut out = Vec::new();
        for (transport, port, address) in targets {
            if let Some(stamp) = self.stamp(transport, port, address)? {
                out.push((transport, port, address, stamp));
            }
        }
        Ok(out)
    }

    fn stamp(
        &self,
        transport: Transport,
        port: u16,
        address: Option<IpAddr>,
    ) -> Result<Option<String>, String> {
        let default_port = transport.stamp_default_port();
        let address = address.map(|ip| with_port(&ip_literal(ip), port, default_port));
        let mut props = 0u64;
        if self.dnssec {
            props |= STAMP_PROP_DNSSEC;
        }
        let mut out = vec![transport.stamp_type()];
        // A relay serves no queries of its own, so its stamp has no properties.
        if transport != Transport::DnscryptRelay {
            out.extend_from_slice(&props.to_le_bytes());
        }
        match transport {
            Transport::Plain | Transport::DnscryptRelay => {
                let Some(address) = address else {
                    return Ok(None);
                };
                push_lp(&mut out, address.as_bytes(), "address")?;
            }
            Transport::Dnscrypt => {
                let (Some(address), Some(identity)) = (address, &self.dnscrypt) else {
                    return Ok(None);
                };
                push_lp(&mut out, address.as_bytes(), "address")?;
                push_lp(&mut out, &identity.public_key, "public key")?;
                push_lp(&mut out, identity.provider_name.as_bytes(), "provider name")?;
            }
            Transport::Doh | Transport::Dot | Transport::Doq => {
                let Some(hostname) = &self.hostname else {
                    return Ok(None);
                };
                push_lp(&mut out, address.unwrap_or_default().as_bytes(), "address")?;
                push_vlp(&mut out, &self.pinned_hashes());
                let host = with_port(hostname, port, default_port);
                push_lp(&mut out, host.as_bytes(), "hostname")?;
                if transport == Transport::Doh {
                    push_lp(&mut out, self.doh_path.as_bytes(), "doh_path")?;
                }
            }
        }
        Ok(Some(format!(
            "sdns://{}",
            crate::tls_material::acme::b64url(&out)
        )))
    }

    /// A client that cannot validate the chain can pin the topmost certificate, which is the
    /// self-signed one when the chain carries its root.
    fn pinned_hashes(&self) -> Vec<[u8; 32]> {
        match &self.certificate {
            Some(cert) if !cert.trusted => cert
                .parsed
                .last()
                .map(|top| Sha256::digest(&top.tbs_raw).into())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    /// A `.mobileconfig` that sets the system DNS on Apple devices to DoH or DoT. It carries the
    /// root certificate when this machine does not trust the chain. With `ssids`, the setting
    /// applies only on those Wi-Fi networks.
    #[expect(clippy::too_many_lines)]
    pub(crate) fn apple_profile(
        &self,
        transport: Transport,
        ssids: &[String],
    ) -> Result<String, String> {
        let cert = self
            .certificate
            .as_ref()
            .ok_or("No DoH or DoT listener is open")?;
        let hostname = self.hostname.as_deref().ok_or(NO_HOSTNAME)?;
        if cert.ephemeral {
            return Err("The tls_self_signed_host certificate could not be kept in a file, so it changes at every start and a profile made from it would stop working after a restart. Run with a config file, or create a certificate with `OnetDNS --cli cert --host <name>` and set tls_cert and tls_key".to_string());
        }
        let leaf = &cert.parsed[0];
        let max_days = onetdns_transport::tls::MAX_VALIDITY_DAYS;
        if leaf.eku_server_auth != Some(true)
            || leaf.not_after - leaf.not_before >= max_days * 86400
        {
            return Err(format!("Apple devices reject the served certificate: it needs the serverAuth extended key usage and a validity of {max_days} days or less. Create one with `OnetDNS --cli cert --host <name>`"));
        }
        for ssid in ssids {
            if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
                return Err(format!(
                    "A Wi-Fi network name must be 1 to 32 bytes without control characters: {ssid:?}"
                ));
            }
        }
        let ports: Vec<u16> = self
            .listeners
            .iter()
            .filter(|(listener, _, _)| *listener == transport)
            .map(|(_, port, _)| *port)
            .collect();
        let (port, dns_settings) = match transport {
            Transport::Doh => {
                let port = if ports.contains(&443) {
                    443
                } else {
                    *ports.first().ok_or("No DoH listener is open")?
                };
                let url = self.doh_url(port).ok_or(NO_HOSTNAME)?;
                (
                    port,
                    plist_entries(&[("DNSProtocol", "HTTPS"), ("ServerURL", &url)]),
                )
            }
            Transport::Dot => {
                if !ports.contains(&DOT_PORT) {
                    return Err(format!(
                        "Apple devices use DNS over TLS on port {DOT_PORT} only, and no DoT listener is open on it"
                    ));
                }
                (
                    DOT_PORT,
                    plist_entries(&[("DNSProtocol", "TLS"), ("ServerName", hostname)]),
                )
            }
            _ => return Err("Apple devices take DoH or DoT only".to_string()),
        };

        let identifier = format!("onetdns.{hostname}");
        let display_name = format!("OnetDNS ({hostname})");
        let mut payloads = String::new();
        if !cert.trusted {
            let top = cert.parsed.last().unwrap_or(leaf);
            if top.verify_self_signed().is_err() {
                return Err("The served chain does not include its root certificate, so the profile cannot carry it. Append the root to the tls_cert file".to_string());
            }
            let der = cert.der.last().map(Vec::as_slice).unwrap_or_default();
            let name = top.subject_label().unwrap_or_else(|| hostname.to_string());
            payloads.push_str("<dict>\n");
            payloads.push_str(&plist_entries(&[(
                "PayloadCertificateFileName",
                &format!("{hostname}.cer"),
            )]));
            payloads.push_str(&format!(
                "<key>PayloadContent</key>\n<data>{}</data>\n",
                &*crate::tls_material::acme::b64_std(der)
            ));
            payloads.push_str(&payload_header(
                &name,
                &format!("{identifier}.root"),
                "com.apple.security.root",
            ));
            payloads.push_str("</dict>\n");
        }

        payloads.push_str("<dict>\n<key>DNSSettings</key>\n<dict>\n");
        payloads.push_str(&dns_settings);
        let address = self
            .listeners
            .iter()
            .filter(|&&(listener, at, _)| listener == transport && at == port)
            .find_map(|&(_, _, bound)| self.client_address(bound));
        if let Some(address) = address {
            payloads.push_str(&format!(
                "<key>ServerAddresses</key>\n<array>\n<string>{address}</string>\n</array>\n"
            ));
        }
        payloads.push_str("</dict>\n");
        if !ssids.is_empty() {
            let names: String = ssids
                .iter()
                .map(|ssid| format!("<string>{}</string>\n", plist_escape(ssid)))
                .collect();
            payloads.push_str(&format!(
                "<key>OnDemandRules</key>\n<array>\n<dict>\n<key>Action</key>\n<string>Connect</string>\n<key>SSIDMatch</key>\n<array>\n{names}</array>\n</dict>\n<dict>\n<key>Action</key>\n<string>Disconnect</string>\n</dict>\n</array>\n"
            ));
        }
        payloads.push_str(&payload_header(
            &display_name,
            &format!("{identifier}.dns"),
            "com.apple.dnsSettings.managed",
        ));
        payloads.push_str("</dict>\n");

        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n<key>PayloadContent</key>\n<array>\n{payloads}</array>\n{}</dict>\n</plist>\n",
            payload_header(&display_name, &identifier, "Configuration")
        ))
    }

    /// `profile` signed with the served certificate, which Apple devices show as verified. None
    /// when this machine does not trust the certificate for the hostname, since a device would not
    /// trust the signature either, or when the key is not ECDSA P-256, the only one CMS signs with.
    pub(crate) fn sign_profile(&self, profile: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let Some(cert) = self.certificate.as_ref().filter(|cert| cert.trusted) else {
            return Ok(None);
        };
        let Some(signer) = cert
            .signer
            .as_ref()
            .filter(|signer| signer.scheme == onetdns_tls::msg::consts::ECDSA_SECP256R1_SHA256)
        else {
            return Ok(None);
        };
        cms::signed_data(profile, &cert.der, signer.scheme, &*signer.sign).map(Some)
    }
}

/// The address clients connect to. A port is refused: each stamp takes its listener's port.
pub(crate) fn parse_address(text: &str) -> Result<IpAddr, String> {
    if text.parse::<SocketAddr>().is_ok() {
        return Err(format!("Enter the IP address without a port: {text}"));
    }
    let ip: IpAddr = text
        .parse()
        .map_err(|_| format!("Invalid IP address: {text}"))?;
    if ip.is_unspecified() {
        return Err(format!("0.0.0.0 and :: mean every address on this machine, so clients cannot connect to them. Enter the address clients reach this server at, such as its public IP, instead of {text}"));
    }
    Ok(ip)
}

/// IPv6 goes in brackets even without a port.
fn ip_literal(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn with_port(host: &str, port: u16, default_port: u16) -> String {
    if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn push_lp(out: &mut Vec<u8>, value: &[u8], what: &str) -> Result<(), String> {
    let len = u8::try_from(value.len()).map_err(|_| format!("Too long for a DNS stamp: {what}"))?;
    out.push(len);
    out.extend_from_slice(value);
    Ok(())
}

/// Every length but the last has its top bit set; an empty set is a single zero.
fn push_vlp(out: &mut Vec<u8>, hashes: &[[u8; 32]]) {
    if hashes.is_empty() {
        out.push(0);
        return;
    }
    for (index, hash) in hashes.iter().enumerate() {
        let more = if index + 1 < hashes.len() { 0x80 } else { 0 };
        out.push(more | hash.len() as u8);
        out.extend_from_slice(hash);
    }
}

fn plist_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn plist_entries(entries: &[(&str, &str)]) -> String {
    entries
        .iter()
        .map(|(key, value)| {
            format!(
                "<key>{key}</key>\n<string>{}</string>\n",
                plist_escape(value)
            )
        })
        .collect()
}

/// A reinstalled profile replaces the one with the same identifier; the UUID is new each time.
fn payload_header(display_name: &str, identifier: &str, payload_type: &str) -> String {
    format!(
        "{}<key>PayloadVersion</key>\n<integer>1</integer>\n",
        plist_entries(&[
            ("PayloadDisplayName", display_name),
            ("PayloadIdentifier", identifier),
            ("PayloadType", payload_type),
            ("PayloadUUID", &random_uuid()),
        ])
    )
}

fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    onetdns_core::fill_random(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
#[path = "../../tests/unit/transport/client_setup.rs"]
mod tests;
