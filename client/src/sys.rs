//! Linux system integration for `up`: routes, firewall kill switch, DNS.
use anyhow::{Context, Result, bail};
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    process::{Command, Stdio},
};

const STATE: &str = "/run/vegvisir-client.state";
const RESOLV: &str = "/run/vegvisir-resolv.conf";

fn run(prog: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("cannot run `{prog}` (is it installed?)"))?;
    if !out.status.success() {
        bail!(
            "`{prog} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_stdin(prog: &str, args: &[&str], input: &str) -> Result<()> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run `{prog}` (is it installed?)"))?;
    child.stdin.take().unwrap().write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "`{prog} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn quiet(prog: &str, args: &[&str]) {
    let _ = Command::new(prog)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .map(|l| l.split_whitespace().nth(2) == Some("0"))
        })
        .unwrap_or(false)
}

/// Parses `ip -4 route get` output into (gateway, device).
pub fn parse_route(out: &str) -> Result<(Option<String>, String)> {
    let t: Vec<&str> = out.split_whitespace().collect();
    let after = |k: &str| {
        t.iter()
            .position(|x| *x == k)
            .and_then(|i| t.get(i + 1))
            .map(|s| s.to_string())
    };
    let dev = after("dev").context("no device in route output")?;
    Ok((after("via"), dev))
}

pub fn route_for(ip: Ipv4Addr) -> Result<(Option<String>, String)> {
    parse_route(&run("ip", &["-4", "route", "get", &ip.to_string()])?)
}

/// nftables kill switch: only loopback, the TUN, the server and DHCP may leave.
pub fn ruleset(
    tun: &str,
    server: Ipv4Addr,
    port: u16,
    bypass: &[Ipv4Addr],
    allow_lan: bool,
) -> String {
    let mut r = String::from(
        "table inet vegvisir {\n  chain output {\n    type filter hook output priority 0; policy drop;\n",
    );
    r.push_str("    oifname \"lo\" accept\n");
    r.push_str(&format!("    oifname \"{tun}\" accept\n"));
    r.push_str(&format!("    ip daddr {server} tcp dport {port} accept\n"));
    for b in bypass {
        r.push_str(&format!("    ip daddr {b} accept\n"));
    }
    r.push_str("    udp sport 68 udp dport 67 accept\n");
    if allow_lan {
        r.push_str(
            "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept\n",
        );
    }
    r.push_str("  }\n}\n");
    r
}

enum Dns {
    Resolved(String),
    ResolvConf,
}

pub struct Session {
    tun: String,
    routes: Vec<String>,
    tun_routes: bool,
    nft: bool,
    dns: Option<Dns>,
}

impl Session {
    pub fn new(tun: &str) -> Self {
        Self {
            tun: tun.to_string(),
            routes: Vec::new(),
            tun_routes: false,
            nft: false,
            dns: None,
        }
    }

    fn save(&self) {
        let mut s = format!("tun {}\n", self.tun);
        for r in &self.routes {
            s.push_str(&format!("route {r}\n"));
        }
        if self.tun_routes {
            s.push_str("tunroutes\n");
        }
        if self.nft {
            s.push_str("nft\n");
        }
        match &self.dns {
            Some(Dns::Resolved(l)) => s.push_str(&format!("dns resolved {l}\n")),
            Some(Dns::ResolvConf) => s.push_str("dns resolvconf\n"),
            None => {}
        }
        let _ = fs::write(STATE, s);
    }

    fn from_state() -> Option<Self> {
        let text = fs::read_to_string(STATE).ok()?;
        let mut s = Session::new("vv0");
        for l in text.lines() {
            let mut p = l.split_whitespace();
            match (p.next(), p.next(), p.next()) {
                (Some("tun"), Some(n), _) => s.tun = n.to_string(),
                (Some("route"), Some(r), _) => s.routes.push(r.to_string()),
                (Some("tunroutes"), _, _) => s.tun_routes = true,
                (Some("nft"), _, _) => s.nft = true,
                (Some("dns"), Some("resolved"), Some(l)) => s.dns = Some(Dns::Resolved(l.into())),
                (Some("dns"), Some("resolvconf"), _) => s.dns = Some(Dns::ResolvConf),
                _ => {}
            }
        }
        Some(s)
    }

    /// Keep traffic to `ip` on the normal path (server, Tor bridge, ...).
    pub fn add_bypass(&mut self, ip: Ipv4Addr) -> Result<()> {
        let (gw, dev) = route_for(ip)?;
        let cidr = format!("{ip}/32");
        let mut a = vec!["route", "add", cidr.as_str()];
        if let Some(g) = &gw {
            a.extend(["via", g.as_str()]);
        }
        a.extend(["dev", dev.as_str()]);
        run("ip", &a)?;
        self.routes.push(cidr);
        self.save();
        Ok(())
    }

    pub fn killswitch(&mut self, rules: &str) -> Result<()> {
        quiet("nft", &["delete", "table", "inet", "vegvisir"]);
        self.nft = true;
        self.save();
        run_stdin("nft", &["-f", "-"], rules)
    }

    pub fn route_all(&mut self) -> Result<()> {
        self.tun_routes = true;
        self.save();
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            run("ip", &["route", "add", net, "dev", &self.tun])?;
        }
        Ok(())
    }

    pub fn dns(&mut self, dns_ip: Ipv4Addr, phys: &str) -> Result<()> {
        let ip = dns_ip.to_string();
        let stub = fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_default()
            .contains("127.0.0.53");
        if stub && run("resolvectl", &["status"]).is_ok() {
            self.dns = Some(Dns::Resolved(phys.to_string()));
            self.save();
            run("resolvectl", &["dns", &self.tun, &ip])?;
            run("resolvectl", &["domain", &self.tun, "~."])?;
            run("resolvectl", &["default-route", &self.tun, "yes"])?;
            run("resolvectl", &["default-route", phys, "no"])?;
            quiet("resolvectl", &["flush-caches"]);
        } else {
            fs::write(RESOLV, format!("nameserver {ip}\n"))?;
            self.dns = Some(Dns::ResolvConf);
            self.save();
            run("mount", &["--bind", RESOLV, "/etc/resolv.conf"])?;
        }
        Ok(())
    }

    /// Best-effort and idempotent.
    pub fn teardown(&mut self) {
        match self.dns.take() {
            Some(Dns::Resolved(phys)) => {
                quiet("resolvectl", &["default-route", &phys, "yes"]);
                quiet("resolvectl", &["flush-caches"]);
            }
            Some(Dns::ResolvConf) => quiet("umount", &["/etc/resolv.conf"]),
            None => {}
        }
        if std::mem::take(&mut self.tun_routes) {
            for net in ["0.0.0.0/1", "128.0.0.0/1"] {
                quiet("ip", &["route", "del", net, "dev", &self.tun]);
            }
        }
        if std::mem::take(&mut self.nft) {
            quiet("nft", &["delete", "table", "inet", "vegvisir"]);
        }
        for r in self.routes.drain(..) {
            quiet("ip", &["route", "del", &r]);
        }
        let _ = fs::remove_file(STATE);
        let _ = fs::remove_file(RESOLV);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Removes anything a previous (crashed) session left behind.
pub fn cleanup_stale() {
    if let Some(mut s) = Session::from_state() {
        s.teardown();
    }
    quiet("nft", &["delete", "table", "inet", "vegvisir"]);
}

pub fn down() -> Result<()> {
    if !is_root() {
        bail!("run `down` with sudo");
    }
    cleanup_stale();
    println!("normal networking restored");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gateway_and_device() {
        let (gw, dev) =
            parse_route("1.1.1.1 via 192.168.122.1 dev enp1s0 src 192.168.122.15 uid 0\n    cache")
                .unwrap();
        assert_eq!(gw.as_deref(), Some("192.168.122.1"));
        assert_eq!(dev, "enp1s0");
    }

    #[test]
    fn parses_on_link_route_without_gateway() {
        let (gw, dev) = parse_route("192.168.122.9 dev enp1s0 src 192.168.122.15 uid 0").unwrap();
        assert_eq!(gw, None);
        assert_eq!(dev, "enp1s0");
        assert!(parse_route("garbage").is_err());
    }

    #[test]
    fn ruleset_is_fail_closed_and_allows_only_expected_paths() {
        let r = ruleset(
            "vv0",
            Ipv4Addr::new(203, 0, 113, 10),
            443,
            &[Ipv4Addr::new(198, 51, 100, 7)],
            false,
        );
        assert!(r.contains("policy drop"));
        assert!(r.contains("oifname \"vv0\" accept"));
        assert!(r.contains("ip daddr 203.0.113.10 tcp dport 443 accept"));
        assert!(r.contains("ip daddr 198.51.100.7 accept"));
        assert!(!r.contains("192.168.0.0/16"));
        let lan = ruleset("vv0", Ipv4Addr::new(203, 0, 113, 10), 443, &[], true);
        assert!(lan.contains("192.168.0.0/16"));
    }
}
