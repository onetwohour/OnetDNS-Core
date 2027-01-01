use super::*;

use std::path::Path;

use crate::builds::FilterBuilds;

impl SourceStore {
    pub fn offline(dir: &Path) -> Arc<Self> {
        Self::new(Some(dir.to_path_buf()), Arc::new(|_, _| Ok(Vec::new())))
    }

    pub fn save(self: &Arc<Self>, source: &Source, list: &str) {
        let claim = self.claim(source).unwrap();
        receive(&claim, &ok("\"1\"", list)).unwrap();
    }
}

pub fn receive(claim: &Claim, answer: &str) -> Result<bool, String> {
    let sent = claim.validators();
    let response = onetdns_http::Resp::parsed(answer.as_bytes());
    let download = claim.receive(sent, response)?;
    claim.commit(&FilterBuilds::default().idle_turn(), download)
}

pub fn ok(etag: &str, list: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{list}",
        list.len()
    )
}
