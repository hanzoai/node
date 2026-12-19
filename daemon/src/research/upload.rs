// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! One completed measurement may span credential rotation. Only repeat the
//! rejected POST, once, after a 401 and a new credential for this same lease.
//! An uncertain reply goes through the ordinary receipt checks instead.

use crate::me;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) struct Upload<F> {
    credential: String,
    refresh: Option<F>,
}

fn matches_lease(current: &str, next: &str, now: i64) -> bool {
    next != current
        && me::expiry(current).is_some()
        && me::expiry(next).is_some_and(|expiry| expiry > now + 30)
        && me::lease_binding(current) == me::lease_binding(next)
}

impl<F: FnOnce() -> Option<String>> Upload<F> {
    pub(super) fn new(bearer: &str, refresh: F) -> Self {
        Self {
            credential: bearer.to_owned(),
            refresh: Some(refresh),
        }
    }

    pub(super) fn header(&self) -> String {
        format!("Bearer {}", self.credential)
    }

    pub(super) fn post(
        &mut self,
        req: ureq::Request,
        body: &str,
    ) -> Result<ureq::Response, ureq::Error> {
        let rejected = match req
            .clone()
            .set("Authorization", &self.header())
            .send_string(body)
        {
            Err(err @ ureq::Error::Status(401, _)) => err,
            other => return other,
        };
        if me::expiry(&self.credential).is_none() {
            return Err(rejected);
        }
        let Some(next) = self.refresh.take().and_then(|f| f()) else {
            return Err(rejected);
        };
        let Some(now) = SystemTime::now().duration_since(UNIX_EPOCH).ok() else {
            return Err(rejected);
        };
        if !matches_lease(&self.credential, &next, now.as_secs() as i64) {
            return Err(rejected);
        }
        drop(rejected);
        self.credential = next;
        req.set("Authorization", &self.header()).send_string(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn token(sub: &str, org: &str, exp: u32) -> String {
        let claims = serde_json::json!({"sub":sub,"org":org,"exp":exp});
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string());
        format!("fixture.{raw}.local")
    }

    #[test]
    fn rotate_only_the_rejected_write_and_keep_the_new_header() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let old = token("test", "lab", 20);
        let next = token("test", "lab", u32::MAX);
        let expected = [old.clone(), next.clone(), next.clone()];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/receipt", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for ((key, status), payload) in expected
                .iter()
                .zip([401, 200, 401])
                .zip(["artifact", "artifact", "run"])
            {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&socket);
                let mut length = None;
                let mut auth = Vec::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = Some(value.trim().parse::<usize>().unwrap());
                        } else if name.eq_ignore_ascii_case("authorization") {
                            auth.push(value.trim().to_owned());
                        }
                    }
                }
                assert_eq!(auth, [format!("Bearer {key}")]);
                let mut bytes = vec![0; length.unwrap()];
                reader.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, payload.as_bytes());
                write!(
                    socket,
                    "HTTP/1.1 {status} Local\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let mut upload = Upload::new(&old, || Some(next.clone()));
        let request = || ureq::post(&url).timeout(std::time::Duration::from_secs(3));
        upload.post(request(), "artifact").unwrap();
        assert_eq!(upload.header(), format!("Bearer {next}"));
        assert!(matches!(
            upload.post(request(), "run"),
            Err(ureq::Error::Status(401, _))
        ));
        server.join().unwrap();
    }

    #[test]
    fn only_a_different_live_credential_for_the_same_lease() {
        let first = token("a", "org", 100);
        let next = token("a", "org", 300);
        assert!(matches_lease(&first, &next, 105));
        for bad in [
            token("b", "org", 300),
            token("a", "other", 300),
            token("a", "org", 135),
            first.clone(),
            "opaque".into(),
        ] {
            assert!(!matches_lease(&first, &bad, 105));
        }
        assert!(!matches_lease(&next, &next, 105));
        assert!(!matches_lease("opaque", &next, 105));
    }
}
