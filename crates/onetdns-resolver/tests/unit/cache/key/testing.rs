use super::*;

impl FlightKey {
    pub fn from_request(request: &Message) -> Option<Self> {
        NormalizedRequestKey::from_request(request).map(NormalizedRequestKey::into_owned)
    }
}
