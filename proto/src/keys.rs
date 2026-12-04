//! Per-client keys in a small text file.
//! Line format: `<id 16 hex> <secret 64 hex> <active|revoked> <name>`
use anyhow::{Result, anyhow, bail};
use rand::RngCore;
use std::{
    collections::HashMap,
    fmt, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::SystemTime,
};

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn from_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 {
        bail!("bad hex length");
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let part = s.get(i * 2..i * 2 + 2).ok_or_else(|| anyhow!("bad hex"))?;
        *o = u8::from_str_radix(part, 16)?;
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClientKey {
    pub id: [u8; 8],
    pub secret: [u8; 32],
    pub name: String,
    pub revoked: bool,
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKey")
            .field("id", &to_hex(&self.id))
            .field("name", &self.name)
            .field("revoked", &self.revoked)
            .field("secret", &"<redacted>")
            .finish()
    }
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn parse(line: &str) -> Result<ClientKey> {
    let mut p = line.splitn(4, ' ');
    let id = from_hex::<8>(p.next().ok_or_else(|| anyhow!("missing id"))?)?;
    let secret = from_hex::<32>(p.next().ok_or_else(|| anyhow!("missing secret"))?)?;
    let revoked = match p.next() {
        Some("active") => false,
        Some("revoked") => true,
        _ => bail!("bad status"),
    };
    let name = p.next().ok_or_else(|| anyhow!("missing name"))?.to_string();
    if !valid_name(&name) {
        bail!("bad client name");
    }
    Ok(ClientKey {
        id,
        secret,
        name,
        revoked,
    })
}

pub fn load(path: &Path) -> Result<Vec<ClientKey>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(parse)
        .collect()
}

fn save(path: &Path, keys: &[ClientKey]) -> Result<()> {
    let mut text = String::from("# vegvisir clients: id secret status name\n");
    for k in keys {
        let status = if k.revoked { "revoked" } else { "active" };
        text.push_str(&format!(
            "{} {} {} {}\n",
            to_hex(&k.id),
            to_hex(&k.secret),
            status,
            k.name
        ));
    }
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn list(path: &Path) -> Result<Vec<ClientKey>> {
    load(path)
}

pub fn add_client(path: &Path, name: &str) -> Result<ClientKey> {
    if !valid_name(name) {
        bail!("name must be 1-32 chars of A-Z a-z 0-9 - _");
    }
    let mut keys = load(path)?;
    if keys.iter().any(|k| k.name == name) {
        bail!("client {name} already exists");
    }
    let mut rng = rand::thread_rng();
    let mut id = [0u8; 8];
    loop {
        rng.fill_bytes(&mut id);
        if !keys.iter().any(|k| k.id == id) {
            break;
        }
    }
    let mut secret = [0u8; 32];
    rng.fill_bytes(&mut secret);
    let key = ClientKey {
        id,
        secret,
        name: name.to_string(),
        revoked: false,
    };
    keys.push(key.clone());
    save(path, &keys)?;
    Ok(key)
}

/// Returns false if no client has that name.
pub fn revoke(path: &Path, name: &str) -> Result<bool> {
    let mut keys = load(path)?;
    let mut found = false;
    for k in keys.iter_mut().filter(|k| k.name == name) {
        k.revoked = true;
        found = true;
    }
    if found {
        save(path, &keys)?;
    }
    Ok(found)
}

struct State {
    sig: Option<(SystemTime, u64)>,
    loaded: bool,
    keys: HashMap<[u8; 8], ClientKey>,
}

/// Read-side view of the key file. Reloads itself when the file changes,
/// so `revoke` takes effect on the next connection without a restart.
pub struct KeyStore {
    path: PathBuf,
    state: Mutex<State>,
}

impl KeyStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let s = Self {
            path: path.into(),
            state: Mutex::new(State {
                sig: None,
                loaded: false,
                keys: HashMap::new(),
            }),
        };
        s.refresh()?;
        Ok(s)
    }

    fn refresh(&self) -> Result<()> {
        let sig = fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
        let mut st = self.state.lock().unwrap();
        if st.loaded && st.sig == sig {
            return Ok(());
        }
        let keys = load(&self.path)?;
        st.keys = keys.into_iter().map(|k| (k.id, k)).collect();
        st.sig = sig;
        st.loaded = true;
        Ok(())
    }

    /// Active (not revoked) key for this id, if any.
    pub fn lookup(&self, id: &[u8; 8]) -> Option<ClientKey> {
        let _ = self.refresh();
        let st = self.state.lock().unwrap();
        st.keys.get(id).filter(|k| !k.revoked).cloned()
    }
}
