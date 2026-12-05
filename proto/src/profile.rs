// proto/src/profile.rs
//! Client profile: everything a client needs, in one file.
//!
//! Format: a header block of `key=value` lines, a blank line, then the server
//! certificate in PEM form. Version 2 adds an optional bridge: four extra
//! header keys and a second certificate (the bridge's) after the first.
use crate::keys::{from_hex, to_hex};
use anyhow::{Result, anyhow, bail};
use std::fmt;

const HEADER: &str = "vegvisir-profile 1";
const HEADER_BRIDGE: &str = "vegvisir-profile 2";
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// First hop of a bridged connection. The client talks TLS to this server,
/// which relays to the exit server named in the enclosing `Profile`.
#[derive(Clone, PartialEq, Eq)]
pub struct Bridge {
    pub server: String,
    pub sni: String,
    pub id: [u8; 8],
    pub secret: [u8; 32],
    pub cert_pem: String,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge")
            .field("server", &self.server)
            .field("sni", &self.sni)
            .field("id", &to_hex(&self.id))
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    pub server: String,
    pub sni: String,
    pub id: [u8; 8],
    pub secret: [u8; 32],
    pub cert_pem: String,
    pub bridge: Option<Bridge>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("server", &self.server)
            .field("sni", &self.sni)
            .field("id", &to_hex(&self.id))
            .field("secret", &"<redacted>")
            .field("bridge", &self.bridge)
            .finish()
    }
}

fn split_certs(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        if !rest.starts_with(BEGIN) {
            bail!("profile has no certificate");
        }
        let end = rest
            .find(END)
            .ok_or_else(|| anyhow!("truncated certificate in profile"))?
            + END.len();
        out.push(format!("{}\n", &rest[..end]));
        rest = rest[end..].trim();
    }
    if out.is_empty() {
        bail!("profile has no certificate");
    }
    Ok(out)
}

impl Profile {
    /// Address the client actually dials: the bridge if present, else the exit.
    pub fn first_hop(&self) -> &str {
        match &self.bridge {
            Some(b) => &b.server,
            None => &self.server,
        }
    }

    pub fn render(&self) -> String {
        let header = if self.bridge.is_some() {
            HEADER_BRIDGE
        } else {
            HEADER
        };
        let mut s = format!(
            "{header}\nserver={}\nsni={}\nid={}\nsecret={}\n",
            self.server,
            self.sni,
            to_hex(&self.id),
            to_hex(&self.secret),
        );
        if let Some(b) = &self.bridge {
            s.push_str(&format!(
                "bridge={}\nbridge_sni={}\nbridge_id={}\nbridge_secret={}\n",
                b.server,
                b.sni,
                to_hex(&b.id),
                to_hex(&b.secret),
            ));
        }
        s.push('\n');
        s.push_str(self.cert_pem.trim());
        s.push('\n');
        if let Some(b) = &self.bridge {
            s.push_str(b.cert_pem.trim());
            s.push('\n');
        }
        s
    }

    pub fn parse(text: &str) -> Result<Self> {
        let text = text.replace("\r\n", "\n");
        let (head, cert) = text
            .split_once("\n\n")
            .ok_or_else(|| anyhow!("missing certificate section"))?;
        let mut lines = head.lines();
        let bridged = match lines.next() {
            Some(HEADER) => false,
            Some(HEADER_BRIDGE) => true,
            _ => bail!("not a vegvisir profile, or unsupported version"),
        };
        let (mut server, mut sni, mut id, mut secret) = (None, None, None, None);
        let (mut b_server, mut b_sni, mut b_id, mut b_secret) = (None, None, None, None);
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
                "bridge" => b_server = Some(v.to_string()),
                "bridge_sni" => b_sni = Some(v.to_string()),
                "bridge_id" => b_id = Some(from_hex::<8>(v)?),
                "bridge_secret" => b_secret = Some(from_hex::<32>(v)?),
                _ => {}
            }
        }
        let mut certs = split_certs(cert)?.into_iter();
        let exit_cert = certs.next().expect("split_certs returns at least one");
        let bridge = if bridged {
            let bridge_cert = certs
                .next()
                .ok_or_else(|| anyhow!("bridge profile needs a second certificate"))?;
            Some(Bridge {
                server: b_server.ok_or_else(|| anyhow!("missing bridge"))?,
                sni: b_sni.ok_or_else(|| anyhow!("missing bridge_sni"))?,
                id: b_id.ok_or_else(|| anyhow!("missing bridge_id"))?,
                secret: b_secret.ok_or_else(|| anyhow!("missing bridge_secret"))?,
                cert_pem: bridge_cert,
            })
        } else {
            None
        };
        if certs.next().is_some() {
            bail!("profile has more certificates than expected");
        }
        Ok(Self {
            server: server.ok_or_else(|| anyhow!("missing server"))?,
            sni: sni.ok_or_else(|| anyhow!("missing sni"))?,
            id: id.ok_or_else(|| anyhow!("missing id"))?,
            secret: secret.ok_or_else(|| anyhow!("missing secret"))?,
            cert_pem: exit_cert,
            bridge,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C1: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const C2: &str = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";

    fn plain() -> Profile {
        Profile {
            server: "203.0.113.5:8443".into(),
            sni: "exit.example".into(),
            id: [1; 8],
            secret: [2; 32],
            cert_pem: C1.into(),
            bridge: None,
        }
    }

    fn bridged() -> Profile {
        Profile {
            bridge: Some(Bridge {
                server: "198.51.100.7:8443".into(),
                sni: "bridge.example".into(),
                id: [3; 8],
                secret: [4; 32],
                cert_pem: C2.into(),
            }),
            ..plain()
        }
    }

    #[test]
    fn plain_roundtrip_stays_version_1() {
        let p = plain();
        let text = p.render();
        assert!(text.starts_with("vegvisir-profile 1\n"));
        assert_eq!(Profile::parse(&text).unwrap(), p);
        assert_eq!(p.first_hop(), "203.0.113.5:8443");
    }

    #[test]
    fn bridge_roundtrip_is_version_2() {
        let p = bridged();
        let text = p.render();
        assert!(text.starts_with("vegvisir-profile 2\n"));
        let q = Profile::parse(&text).unwrap();
        assert_eq!(q, p);
        assert_eq!(q.first_hop(), "198.51.100.7:8443");
        assert_eq!(q.cert_pem, C1);
        assert_eq!(q.bridge.unwrap().cert_pem, C2);
    }

    #[test]
    fn bridge_profile_with_one_cert_is_rejected() {
        let text = bridged().render().replace(C2.trim(), "");
        assert!(Profile::parse(&text).is_err());
    }

    #[test]
    fn extra_cert_in_plain_profile_is_rejected() {
        let text = format!("{}{}", plain().render(), C2);
        assert!(Profile::parse(&text).is_err());
    }

    #[test]
    fn debug_hides_both_secrets() {
        let s = format!("{:?}", bridged());
        assert!(!s.contains(&to_hex(&[2u8; 32])));
        assert!(!s.contains(&to_hex(&[4u8; 32])));
    }
}
