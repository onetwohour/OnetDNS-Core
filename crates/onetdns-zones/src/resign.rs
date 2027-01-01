use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::Zone;
use onetdns_core::signal::Signal;
use onetdns_core::{ChangeError, MutexExt};
use onetdns_dnssec::sign::made_by_signing;
use onetdns_proto::Name;

use super::ledger::ZoneLedger;
use super::signing::ZoneSigningCtx;
use super::ZoneState;

pub fn spawn_resign_timer(
    zones: ZoneState,
    shutdown: Arc<Signal>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dnssec-resign".into())
        .spawn(move || {
            while !shutdown.sleep(Duration::from_secs(86_400)) {
                resign_zones(&zones);
            }
        })
}

/// A zone with no signature due stays under the serial its secondaries hold.
fn resign_zones(zones: &ZoneState) {
    let settings = zones.settings.load();
    let origins: Vec<Name> = settings.zone_signers.zones().cloned().collect();
    for origin in origins {
        // Read before the lock, old content or keys could overwrite a change made meanwhile.
        let mut ledger = zones.ledger.lock_recover();
        let store = zones.store.load();
        let Some(zone) = store.zone_exact(&origin) else {
            continue;
        };
        let Some(ctx) = zones.signer_of(zone) else {
            continue;
        };
        let resigned = resign_zone(zones, &mut ledger, zone, &ctx);
        drop(ledger);
        match resigned {
            Ok(false) => {}
            Ok(true) => {
                onetdns_core::info!(event = "dnssec.resigned", zone = %origin.to_ascii_lower(), "Re-signed RRSIGs and bumped the zone serial");
            }
            Err(error) => {
                onetdns_core::error!(event = "dnssec.resign_failed", zone = %origin.to_ascii_lower(), %error, "DNSSEC re-signing failed; keeping the existing signatures");
            }
        }
    }
}

fn resign_zone(
    zones: &ZoneState,
    ledger: &mut ZoneLedger,
    zone: &Zone,
    ctx: &ZoneSigningCtx,
) -> Result<bool, ChangeError> {
    if ctx.is_up_to_date(zone)? {
        return Ok(false);
    }
    let held = (zone.unpack(made_by_signing)?, zone.home().clone());
    zones.apply(&mut ledger.journals, held, Some(zone), "dnssec resign")?;
    Ok(true)
}

#[cfg(test)]
#[path = "../tests/unit/resign.rs"]
mod tests;
