//! Client profile: everything a client needs, in one file.
//!
//! Format: a header block of `key=value` lines, a blank line, then the server
//! certificate in PEM form.
use crate::keys::{from_hex, to_hex};
use anyhow::{Result, anyhow, bail};
use std::fmt;

const HEADER: &str = "vegvisir-profile 1";

#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    pub server: String,
    pub sni: String,
    pub id: [u8; 8],
    pub secret: [u8; 32],
    pub cert_pem: String,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("server", &self.server)
            .field("sni", &self.sni)
            .field("id", &to_hex(&self.id))
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Profile {
    pub fn render(&self) -> String {
        format!(
            "{HEADER}\nserver={}\nsni={}\nid={}\nsecret={}\n\n{}\n",
            self.server,
            self.sni,
            to_hex(&self.id),
            to_hex(&self.secret),
            self.cert_pem.trim()
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let text = text.replace("\r\n", "\n");
        let (head, cert) = text
            .split_once("\n\n")
            .ok_or_else(|| anyhow!("missing certificate section"))?;
        let mut lines = head.lines();
        if lines.next() != Some(HEADER) {
            bail!("not a vegvisir profile, or unsupported version");
        }
        let (mut server, mut sni, mut id, mut secret) = (None, None, None, None);
        for l in lines {
            let (k, v) = l
                .split_once('=')
                .ok_or_else(|| anyhow!("bad line in profile"))?;
            let v = v.trim();
            match k.trim() {
                "server" => server = Some(v.to_string()),
                "sni" => sni = Some(v.to_string()),
                "id" => id = Some(from_hex::<8>(v)?),
                "secret" => secret = Some(from_hex::<32>(v)?),
                _ => {}
            }
        }
        let cert = cert.trim();
        if !cert.starts_with("-----BEGIN CERTIFICATE-----") {
            bail!("profile has no certificate");
        }
        Ok(Self {
            server: server.ok_or_else(|| anyhow!("missing server"))?,
            sni: sni.ok_or_else(|| anyhow!("missing sni"))?,
            id: id.ok_or_else(|| anyhow!("missing id"))?,
            secret: secret.ok_or_else(|| anyhow!("missing secret"))?,
            cert_pem: format!("{cert}\n"),
        })
    }
}
