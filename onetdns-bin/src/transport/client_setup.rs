mod cms;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_tls::{Identity, TrustStore, X509};
use sha2::{Digest, Sha256};

use super::dnscrypt::DnscryptIdentity;
use super::listeners::OpenAddress;

/// Apple devices have no port setting for DNS over TLS.
const DOT_PORT: u16 = 853;

const STAMP_PROP_DNSSEC: u64 = 1;

const NO_HOSTNAME: &str = "The served certificate names no host to connect to";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Transport {
    Plain,
    Dnscrypt,
    DnscryptRelay,
    Doh,
    Dot,
    Doq,
}

impl Transport {
    /// DoH3 has no stamp type; clients reach it through the DoH listener.
    fn of_listener(transport: onetdns_core::Transport) -> Option<Self> {
        use onetdns_core::Transport as Listener;
        match transport {
            Listener::Do53Udp | Listener::Do53Tcp => Some(Transport::Plain),
            Listener::DnsCrypt => Some(Transport::Dnscrypt),
            Listener::DoH => Some(Transport::Doh),
            Listener::DoT => Some(Transport::Dot),
            Listener::DoQ => Some(Transport::Doq),
            Listener::DoH3 => None,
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

    fn stamp_default_port(self) -> u16 {
        match self {
            Transport::Plain => 53,
            _ => 443,
        }
    }
}

pub(crate) struct Served {
    pub(crate) listeners: Vec<OpenAddress>,
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) chain_changes_on_restart: bool,
    pub(crate) dnscrypt: Option<DnscryptIdentity>,
}

struct ServedCertificate {
    identity: Arc<Identity>,
    parsed: Vec<X509>,
    trusted: bool,
    ephemeral: bool,
}

impl ServedCertificate {
    fn accepted_by_apple(&self) -> Result<(), String> {
        if self.ephemeral {
            return Err("The tls_self_signed_host certificate could not be kept in a file, so it changes at every start and a profile made from it would stop working after a restart. Run with a config file, or create a certificate with `OnetDNS --cli cert --host <name>` and set tls_cert and tls_key".to_string());
        }
        let leaf = &self.parsed[0];
        let max_days = onetdns_tls::issue::MAX_VALIDITY_DAYS;
        if leaf.eku_server_auth == Some(true) && leaf.not_after - leaf.not_before < max_days * 86400
        {
            return Ok(());
        }
        Err(format!("Apple devices reject the served certificate: it needs the serverAuth extended key usage and a validity of {max_days} days or less. Create one with `OnetDNS --cli cert --host <name>`"))
    }

    fn root_payload(&self, hostname: &str, identifier: &str) -> Result<String, String> {
        let top = &self.parsed[self.parsed.len() - 1];
        if top.verify_self_signed().is_err() {
            return Err("The served chain does not include its root certificate, so the profile cannot carry it. Append the root to the tls_cert file".to_string());
        }
        let chain = self.identity.chain();
        let name = top.subject_label().unwrap_or_else(|| hostname.to_string());
        Ok(format!(
            "<dict>\n{}<key>PayloadContent</key>\n<data>{}</data>\n{}</dict>\n",
            plist_entries(&[("PayloadCertificateFileName", &format!("{hostname}.cer"))]),
            onetdns_core::to_base64(&chain[chain.len() - 1]),
            payload_header(
                &name,
                &format!("{identifier}.root"),
                "com.apple.security.root"
            ),
        ))
    }
}

/// Without a network name the profile applies everywhere.
fn on_demand_rules(ssids: &[String]) -> Result<String, String> {
    let mut names = String::new();
    for ssid in ssids {
        if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
            return Err(format!(
                "A Wi-Fi network name must be 1 to 32 bytes without control characters: {ssid:?}"
            ));
        }
        names.push_str(&format!("<string>{}</string>\n", plist_escape(ssid)));
    }
    if names.is_empty() {
        return Ok(names);
    }
    Ok(format!(
        "<key>OnDemandRules</key>\n<array>\n<dict>\n<key>Action</key>\n<string>Connect</string>\n<key>SSIDMatch</key>\n<array>\n{names}</array>\n</dict>\n<dict>\n<key>Action</key>\n<string>Disconnect</string>\n</dict>\n</array>\n"
    ))
}

pub(crate) struct Endpoints {
    /// Plain DNS and DNSCrypt stamps need one.
    address: Option<IpAddr>,
    hostname: Option<String>,
    /// None for a listener bound to every address.
    listeners: Vec<(Transport, u16, Option<IpAddr>)>,
    doh_path: String,
    dnssec: bool,
    dnscrypt: Option<DnscryptIdentity>,
    certificate: Option<ServedCertificate>,
}

impl Endpoints {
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
            .filter_map(|open| {
                let ip = Some(open.bound.ip()).filter(|ip| !ip.is_unspecified());
                Some((
                    Transport::of_listener(open.transport)?,
                    open.bound.port(),
                    ip,
                ))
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
        if let Some(identity) = served.identity {
            hostname = requested.map(|name| name.trim_end_matches('.').to_ascii_lowercase());
            let parsed = identity
                .chain()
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
                let chain = identity.chain().iter().map(Vec::as_slice);
                onetdns_tls::verify_chain(chain, store, name, now).is_ok()
            });
            certificate = Some(ServedCertificate {
                identity,
                parsed,
                trusted,
                ephemeral: served.chain_changes_on_restart,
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

    pub(crate) fn certificate_status(&self) -> Option<(bool, bool)> {
        self.certificate
            .as_ref()
            .map(|cert| (cert.trusted, cert.ephemeral))
    }

    pub(crate) fn doh_url(&self, port: u16) -> Option<String> {
        let hostname = self.hostname.as_deref()?;
        Some(format!(
            "https://{}{}",
            with_port(hostname, port, 443),
            self.doh_path
        ))
    }

    pub(crate) fn with_token(mut self, token: &str) -> Self {
        self.doh_path = format!("{}/{token}", self.doh_path);
        self.listeners
            .retain(|&(transport, ..)| transport == Transport::Doh);
        self
    }

    /// The requested address may be a NAT front for the listener.
    fn client_address(&self, bound: Option<IpAddr>) -> Option<IpAddr> {
        match bound {
            Some(ip) if ip.is_loopback() => Some(ip),
            bound => self.address.or(bound),
        }
    }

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
        Ok(Some(format!("sdns://{}", onetdns_core::to_base64url(&out))))
    }

    /// Pins the topmost certificate, for clients that cannot validate the chain.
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
        cert.accepted_by_apple()?;
        let on_demand = on_demand_rules(ssids)?;
        let (port, dns_settings) = self.apple_dns_settings(transport, hostname)?;

        let identifier = format!("onetdns.{hostname}");
        let display_name = format!("OnetDNS ({hostname})");
        let root = if cert.trusted {
            String::new()
        } else {
            cert.root_payload(hostname, &identifier)?
        };
        let open = self.listeners.iter();
        let address = open
            .filter(|&&(listener, at, _)| listener == transport && at == port)
            .find_map(|&(_, _, bound)| self.client_address(bound))
            .map(|address| {
                format!(
                    "<key>ServerAddresses</key>\n<array>\n<string>{address}</string>\n</array>\n"
                )
            });
        let dns = payload_header(
            &display_name,
            &format!("{identifier}.dns"),
            "com.apple.dnsSettings.managed",
        );
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n<key>PayloadContent</key>\n<array>\n{root}\
             <dict>\n<key>DNSSettings</key>\n<dict>\n{dns_settings}{}</dict>\n{on_demand}{dns}</dict>\n\
             </array>\n{}</dict>\n</plist>\n",
            address.unwrap_or_default(),
            payload_header(&display_name, &identifier, "Configuration")
        ))
    }

    fn apple_dns_settings(
        &self,
        transport: Transport,
        hostname: &str,
    ) -> Result<(u16, String), String> {
        let open = self.listeners.iter();
        let mut ports = open.filter_map(|&(at, port, _)| (at == transport).then_some(port));
        match transport {
            Transport::Doh => {
                let first = ports.next().ok_or("No DoH listener is open")?;
                let port = ports.find(|port| *port == 443).unwrap_or(first);
                let url = self.doh_url(port).ok_or(NO_HOSTNAME)?;
                let settings = [("DNSProtocol", "HTTPS"), ("ServerURL", url.as_str())];
                Ok((port, plist_entries(&settings)))
            }
            Transport::Dot if ports.any(|port| port == DOT_PORT) => {
                let settings = [("DNSProtocol", "TLS"), ("ServerName", hostname)];
                Ok((DOT_PORT, plist_entries(&settings)))
            }
            Transport::Dot => Err(format!(
                "Apple devices use DNS over TLS on port {DOT_PORT} only, and no DoT listener is open on it"
            )),
            _ => Err("Apple devices take DoH or DoT only".to_string()),
        }
    }

    /// A device would not trust a signature from a certificate that is not trusted.
    pub(crate) fn sign_profile(&self, profile: &[u8]) -> Option<Vec<u8>> {
        let cert = self.certificate.as_ref().filter(|cert| cert.trusted)?;
        cms::signed_data(profile, &cert.identity)
    }
}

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

/// Every length but the last has its top bit set; an empty set is one zero.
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

/// A reinstalled profile replaces the one with the same identifier.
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
