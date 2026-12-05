# Vegvisir

**Vegvisir** (Old Norse for "wayfinder") is a small private tunnel written in Rust. It sends your internet traffic through an encrypted connection to a server you control, and that server passes it on through the **Tor** network. A website you visit sees a Tor exit address. Your internet provider only sees an ordinary encrypted connection to your server.

> **Status:** a research project. The protocol is custom and has **not** been independently audited. Do not rely on it where your safety depends on it. Check the laws that apply to you before using any tunnel or Tor.

***

## Contents

1. [What it does, in plain words](#what-it-does-in-plain-words)
2. [How it works](#how-it-works)
3. [What you need](#what-you-need)
4. [Quick start on one computer](#quick-start-on-one-computer)
5. [Setting up a real server (VPS)](#setting-up-a-real-server-vps)
6. [Managing clients: many keys, revoking](#managing-clients-many-keys-revoking)
7. [Using the client](#using-the-client)
8. [Command reference](#command-reference)
9. [Privacy and security: what is and is not protected](#privacy-and-security-what-is-and-is-not-protected)
10. [Troubleshooting](#troubleshooting)
11. [FAQ](#faq)
12. [Development](#development)

***

## What it does, in plain words

Imagine a website is not reachable from where you are. Vegvisir gives you a path around the problem:

1. You run the **server** on a small rented computer (a VPS) in a place with open internet.
2. You run the **client** on your own computer or laptop.
3. The client builds an encrypted link to your server. Everything you do goes through that link, then through Tor, then to the website.

The server can serve **many people**. Each person gets their own **profile file** (a small key file). You can create as many as you like and cancel any single one at any time.

If a stranger or an automatic scanner visits your server, they do not see a tunnel. They see an ordinary-looking website, the **decoy**.

***

## How it works

```
 your computer                                   your VPS
┌──────────────────────┐                  ┌────────────────────────────────┐
│ apps (browser, curl) │                  │                                │
│        │             │   encrypted      │  vegvisir-server               │
│        ▼             │   TLS 1.3        │     │ valid key?               │
│  vegvisir-client ════╪══════════════════╪═════╪─── yes ──► Tor ──► website
│                      │                  │     └─── no  ──► decoy website │
└──────────────────────┘                  └────────────────────────────────┘
```

### Step by step, for one connection

1. An application wants to open `example.com`. The client opens a fresh TLS 1.3 connection to your server.
2. The client sends **one request** saying where it wants to go. The request carries the client's key ID, the time, a random one-time number (a *nonce*), some random padding, and a signature made with that client's secret key (an HMAC).
3. The server checks four things: the key exists and is not revoked, the signature is right, the time is within 60 seconds, and the one-time number has not been used before. That last check stops anyone from recording a request and replaying it.
4. If all checks pass, the server asks Tor to connect to the destination and replies with a one-byte status. Data then flows both ways.
5. If any check fails, the visitor is silently handed to the **decoy website**, exactly as if they had visited an ordinary site.

The server also refuses destinations on its own machine and private networks, so a client cannot use it to reach things inside the server's network.

### Three ways to use the client

| Mode | Command | What it covers | Needs admin rights |
|---|---|---|---|
| SOCKS proxy | `connect` | Only apps you point at the proxy | No |
| TUN device | `tun` | Only traffic you route in by hand (testing) | Special permission |
| Everything | `up` | All IPv4 traffic on the computer | Yes (`sudo`) |

**SOCKS proxy.** The client listens on `127.0.0.1:1080`. A program configured to use that SOCKS5 proxy sends its traffic through the tunnel. Domain names are passed on unresolved, so they are looked up by Tor and not by your computer. It is the simplest and safest mode.

**TUN device.** A TUN device is a virtual network card. The client creates one called `vv0`. Raw network packets that arrive on it are turned back into normal TCP connections, and each connection becomes a tunnel. This is what makes "no per-app setup" possible. The `tun` command only creates the device and changes nothing else.

**Everything (`up`).** This builds on the TUN device and adds four things:

1. **Routes.** All IPv4 traffic is sent into `vv0`. The path to your server is kept on the normal route so the tunnel does not try to travel through itself.
2. **Fake DNS.** Normally an app asks DNS for the address of `example.com`, and that lookup would reveal where you go. Instead, the client answers locally with a made-up address such as `198.19.0.1`. When the app connects to that address, the client recognises it, sends the real name `example.com` through the tunnel, and Tor looks it up. Your computer and your server never resolve it.
3. **Kill switch.** A firewall rule drops all traffic that is not going through the tunnel. If the tunnel breaks, the internet simply stops, so nothing leaks outside the tunnel. IPv6 is blocked completely while `up` runs.
4. **Cleanup.** Press Ctrl+C and routes, DNS, and firewall rules are put back. After a crash, run `sudo vegvisir-client down`.

### Why every client has its own key

If everyone shared one password, losing one phone would mean changing the password for everyone. Here, each device gets its own key. A lost or leaked profile is cancelled with one command, and all other devices keep working.

***

## What you need

**For the server (a VPS)**

- A Linux VPS with a public IPv4 address (Debian or Ubuntu are the easiest).
- **Tor** installed on that VPS.
- A tiny web server (nginx) for the decoy page.
- One open TCP port, usually `443`.

**For the client**

- Linux for all modes. The `connect` SOCKS mode needs nothing else.
- For `up`: `sudo`, and the `ip` and `nft` commands (the packages `iproute2` and `nftables`).

**To build**

- The Rust toolchain from <https://rustup.rs>.

```bash
git clone <your repository> vegvisir
cd vegvisir
cargo build --release
```

The programs appear in `target/release/`: `vegvisir-server` and `vegvisir-client`.

***

## Quick start on one computer

This tries everything on a single machine, with no VPS. You need Tor running locally on `127.0.0.1:9050`.

Open three terminals in the project folder.

**Terminal 1: a decoy site**

```bash
mkdir -p /tmp/decoy
python3 -m http.server 8080 --bind 127.0.0.1 --directory /tmp/decoy
```

**Terminal 2: the server**

```bash
S=target/release/vegvisir-server
$S --dir /tmp/vv init --host 127.0.0.1 --port 8443
$S --dir /tmp/vv add-client lab --out /tmp/lab.vegvisir
$S --dir /tmp/vv run --listen 127.0.0.1:8443
```

**Terminal 3: the client**

```bash
C=target/release/vegvisir-client
$C import /tmp/lab.vegvisir
$C test
$C connect
```

`test` prints `tunnel works` when the whole chain is good. While `connect` is running, use it from any program:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://check.torproject.org/api/ip
```

The answer should contain `"IsTor":true`.

***

## Setting up a real server (VPS)

These steps are for Debian or Ubuntu with `sudo` access. They follow the files in the `deploy/` folder. Replace `YOUR_VPS_IP` with the server's real public IPv4 address.

### 1. Open the port

Allow TCP port `443` (and your SSH port) in the VPS provider's firewall panel and in any local firewall. The port you choose here must be the same in steps 5 and 6. Any port works, but `443` looks like ordinary HTTPS and passes through the most networks.

### 2. Install Tor and nginx

```bash
sudo apt update
sudo apt install tor nginx nftables
sudo systemctl enable --now tor
```

By default Tor offers a SOCKS port on `127.0.0.1:9050`, which is what the server uses.

### 3. Create the decoy website

Put something believable at `/var/www/decoy/index.html`, for example a simple personal page. Then copy `deploy/decoy.conf` to `/etc/nginx/conf.d/decoy.conf` and reload nginx:

```bash
sudo mkdir -p /var/www/decoy
sudo cp deploy/decoy.conf /etc/nginx/conf.d/decoy.conf
sudo nginx -t && sudo systemctl reload nginx
```

The decoy listens only on `127.0.0.1:8080`, so the internet can reach it only through Vegvisir.

### 4. Install the server program and a service user

Copy `target/release/vegvisir-server` to the VPS, then:

```bash
sudo install -m 755 vegvisir-server /usr/local/bin/vegvisir-server
sudo useradd --system --home /var/lib/vegvisir --shell /usr/sbin/nologin vegvisir
sudo install -d -o vegvisir -g vegvisir -m 700 /var/lib/vegvisir
```

### 5. Create the certificate and the first client

Run admin commands as the service user so the files have the right owner:

```bash
sudo -u vegvisir vegvisir-server --dir /var/lib/vegvisir init --host YOUR_VPS_IP --port 443
sudo -u vegvisir vegvisir-server --dir /var/lib/vegvisir add-client laptop --out /var/lib/vegvisir/laptop.vegvisir
```

### 6. Start the service

```bash
sudo cp deploy/vegvisir.service /etc/systemd/system/vegvisir.service
sudo systemctl daemon-reload
sudo systemctl enable --now vegvisir
sudo systemctl status vegvisir
sudo journalctl -u vegvisir -f
```

### 7. Hand the profile to the client

The profile contains the client's secret key. Move it over a channel you trust, then delete the copies:

```bash
# on the VPS
sudo cp /var/lib/vegvisir/laptop.vegvisir ~/laptop.vegvisir
sudo chown "$USER" ~/laptop.vegvisir
sudo shred -u /var/lib/vegvisir/laptop.vegvisir

# on your own computer
scp you@YOUR_VPS_IP:laptop.vegvisir .

# back on the VPS
shred -u ~/laptop.vegvisir
```

Now follow [Using the client](#using-the-client).

### 8. Optional: stop the server making direct connections

`deploy/nftables-guard.conf` blocks the service user from connecting anywhere except locally. The server is already coded to go only through Tor, so this is a second layer of safety. It applies to the service users `vegvisir` and `vegvisir-tor`. Never run a `--exit direct` server as a guarded user; see [Exit modes](#exit-modes-tor-or-direct). Load it with `sudo nft -f deploy/nftables-guard.conf`, and add it to `/etc/nftables.conf` to make it permanent.

***

## Exit modes: Tor or direct

`vegvisir-server run --exit MODE` decides where tunnel traffic leaves the server.

| Mode | What happens | Privacy |
|---|---|---|
| `tor` (default) | The server hands each destination to Tor. Names are never resolved on the server. | Sites see a Tor exit. The server operator sees destinations. |
| `direct` | The server resolves the name itself and connects straight to the site. | **No anonymity.** Sites see the server's own IP, and the VPS provider sees the traffic pattern. |
| `i2p` | Only `.i2p` names are accepted and handed to your own I2P router's SOCKS proxy (`--i2p`, default `127.0.0.1:4447`). Everything else is refused. | Depends on I2P. Not a way to reach normal websites. |

**One mode per server instance.** An instance never mixes modes. To offer both, run two instances, each with its own data folder, port, and profiles. A profile only works with the instance that issued it.

The direct mode refuses private, loopback, and link-local addresses. It checks the addresses a name resolves to, drops the private ones, and connects only to what is left, so a name cannot be pointed at an internal service. Everything your clients do appears to come from your server, so abuse complaints reach you. Do not run a direct instance for people you do not trust.

### I2P mode (not recommended for general use)

`--exit i2p` only reaches `.i2p` sites and services. It needs an I2P router running on the same machine, for example `i2pd`, with its SOCKS proxy enabled. We do not recommend it for general browsing: people who want I2P are better served by installing an I2P router and browser themselves. Use `deploy/i2p.env.example` with the service user `vegvisir-i2p` and a third port. The nftables guard treats that user like the Tor one, so it can only talk locally.

### Running one instance per mode on a VPS

This replaces steps 4 to 6 above if you want both modes. Use either this setup or the single `vegvisir.service`, not both, because they share port 443.

**1. Create the users and folders**

```bash
sudo useradd --system --home /var/lib/vegvisir/tor --shell /usr/sbin/nologin vegvisir-tor
sudo useradd --system --home /var/lib/vegvisir/direct --shell /usr/sbin/nologin vegvisir-direct
sudo install -d -m 755 /var/lib/vegvisir /etc/vegvisir
sudo install -d -o vegvisir-tor -g vegvisir-tor -m 700 /var/lib/vegvisir/tor
sudo install -d -o vegvisir-direct -g vegvisir-direct -m 700 /var/lib/vegvisir/direct
```

**2. Create each certificate and its first client.** The port in `--port` must match `LISTEN` in step 3.

```bash
sudo -u vegvisir-tor vegvisir-server --dir /var/lib/vegvisir/tor init --host YOUR_VPS_IP --port 443
sudo -u vegvisir-tor vegvisir-server --dir /var/lib/vegvisir/tor add-client laptop --out /var/lib/vegvisir/tor/laptop.vegvisir
sudo -u vegvisir-direct vegvisir-server --dir /var/lib/vegvisir/direct init --host YOUR_VPS_IP --port 8443
sudo -u vegvisir-direct vegvisir-server --dir /var/lib/vegvisir/direct add-client laptop --out /var/lib/vegvisir/direct/laptop.vegvisir
```

**3. Install the settings files, the service template, and the guard**

```bash
sudo install -m 644 deploy/tor.env.example /etc/vegvisir/tor.env
sudo install -m 644 deploy/direct.env.example /etc/vegvisir/direct.env
sudo install -m 644 deploy/vegvisir@.service /etc/systemd/system/vegvisir@.service
sudo nft -f deploy/nftables-guard.conf
sudo systemctl daemon-reload
```

**4. Open the second port, then start both instances**

```bash
sudo ufw allow 8443/tcp
sudo systemctl enable --now vegvisir@tor vegvisir@direct
sudo systemctl status vegvisir@tor vegvisir@direct
sudo journalctl -u vegvisir@direct -f
```

Hand out each profile as in step 7, using its own folder. The direct instance logs a warning at startup that traffic leaves from the server's own IP.

***

## Managing clients: many keys, revoking

All server commands take `--dir` for the data folder (default `./vegvisir-data`). It holds the certificate, the private key, and the client list, with owner-only permissions.

**Create a client.** Do this once for every device or person. Names are 1 to 32 letters, numbers, `-` or `_`, and must be unique.

```bash
vegvisir-server --dir /var/lib/vegvisir add-client laptop --out laptop.vegvisir
vegvisir-server --dir /var/lib/vegvisir add-client phone  --out phone.vegvisir
vegvisir-server --dir /var/lib/vegvisir add-client anna   --out anna.vegvisir
```

**See all clients.**

```bash
vegvisir-server --dir /var/lib/vegvisir list
```

**Cancel a client.** The server reads the list on every new connection, so this takes effect immediately, with no restart:

```bash
vegvisir-server --dir /var/lib/vegvisir revoke phone
```

A revoked client is treated exactly like a stranger: it gets the decoy site. Tunnels that were already open stay up until they close. A revoked name cannot be reused, so give a replacement device a new name.

**Replace the certificate.** `init --force` creates a new certificate. That cancels **every** profile, so you would need to create new ones for everybody.

**Keep your secrets safe.** A `.vegvisir` file is a password. Anyone who has it can use your server as that client. Do not email it or post it in a chat. Send it over `scp`, a password manager, or in person, and delete the copies.

***

## Using the client

### Install a profile (once)

```bash
vegvisir-client import laptop.vegvisir
vegvisir-client info
vegvisir-client test
```

`import` copies the profile to `~/.config/vegvisir/profile.vegvisir` with owner-only permissions. `info` shows which server it points to, without printing the secret. `test` opens a real tunnel and fetches one page, so a success means client, server, and Tor all work.

To use a different profile, add `--profile FILE` to any command.

### Mode 1: SOCKS proxy

```bash
vegvisir-client connect
```

This listens on `127.0.0.1:1080`. In a browser, set a manual SOCKS v5 proxy to `127.0.0.1` port `1080` and turn on **Proxy DNS when using SOCKS v5**, otherwise the browser looks names up itself. On the command line:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://check.torproject.org/api/ip
```

### Mode 2: everything on the computer

```bash
sudo vegvisir-client up
```

Leave it running. All your programs now use the tunnel without any setup. Press **Ctrl+C** to stop and restore normal networking. Check it from a second terminal:

```bash
curl https://check.torproject.org/api/ip
```

Useful options:

- `--allow-lan` keeps your home network reachable. Without it, the kill switch also blocks local devices, and replies to incoming SSH sessions.
- `--bypass IP` keeps one address outside the tunnel. You need it only when Tor runs on the same computer as the client, as in single-machine testing.

If the program is killed hard (`kill -9`, power loss), the kill switch stays on so nothing leaks, and you are offline. Fix it with:

```bash
sudo vegvisir-client down
```

***

## Command reference

**Server:** `vegvisir-server [--dir DIR] COMMAND`

| Command | What it does |
|---|---|
| `init --host IP_OR_NAME [--port N] [--force]` | Creates the certificate and data folder. `--host` and `--port` are written into every profile. |
| `add-client NAME [--out FILE]` | Creates a client key and its profile file. |
| `list` | Lists clients and whether each is active or revoked. |
| `revoke NAME` | Cancels a client for all new connections. |
| `run [--listen ADDR] [--exit MODE] [--tor ADDR] [--i2p ADDR] [--decoy ADDR]` | Runs the server. `MODE` is `tor` (default), `direct`, or `i2p`. Defaults: `0.0.0.0:443`, `127.0.0.1:9050`, `127.0.0.1:8080`. |

**Client:** `vegvisir-client [--profile FILE] COMMAND`

| Command | What it does |
|---|---|
| `import FILE [--force]` | Installs a profile to the default location. |
| `info` | Shows the server a profile points to. |
| `test` | Checks the whole chain by fetching one page. |
| `connect [--listen ADDR]` | Local SOCKS5 proxy (default `127.0.0.1:1080`). |
| `tun [--name NAME] [--address IP]` | Creates a TUN device and carries its TCP traffic (testing). |
| `up [--name NAME] [--address IP] [--bypass IP]... [--allow-lan]` | Sends all IPv4 traffic through the tunnel. Needs `sudo`. |
| `down` | Removes routes, DNS changes, and the kill switch left by `up`. Needs `sudo`. |

**Port rule.** `init --port` (what profiles say), `run --listen` (what the server really uses), and your firewall must all use the same port. If you change it later, issue new profiles or edit the `server=` line in the existing ones.

***

## Privacy and security: what is and is not protected

Vegvisir is honest about its limits. Please read this part.

| Who | What they can see |
|---|---|
| Your internet provider or local network | An encrypted TLS connection to your server's IP address, and how much data moves. Not the websites or the content. |
| Your server (you, or anyone who controls it) | Which **destination names and ports** each client asks for, and when. It cannot read the content of HTTPS pages. Treat the server as trusted, and keep it locked down. |
| The Tor exit | The destination and, for plain HTTP, the content. For HTTPS it sees only the destination. |
| The website | A Tor exit address, not yours. It may ask for extra checks or block Tor entirely. |

Things that are built in:

- Encryption between client and server (TLS 1.3), with the server's certificate carried inside each profile, so no outside certificate authority is needed.
- Per-client keys, a 60-second time limit, and a one-time number on every request, so recorded requests cannot be replayed.
- A decoy website for every failed or unknown visitor.
- Domain names are resolved by Tor, not by your computer or the server.
- The server refuses destinations on its own machine and on private networks.
- The kill switch in `up` blocks leaks if the tunnel fails, including all IPv6.

Things you should know:

- **Not audited.** The protocol is custom. Do not use it where a failure could put you in danger.
- **Tor is slow and TCP only.** Video calls, games, and QUIC (HTTP/3) do not work.
- **Some sites block Tor.** Large social sites often show extra checks or refuse Tor exits. This is a limit of Tor, not a fault of Vegvisir.
- **Traffic analysis.** Padding helps, but a determined observer may still tell that a tunnel exists. It is not a guarantee of invisibility.
- **Browsers with built-in encrypted DNS** can bypass the fake DNS. Turn that feature off in the browser's settings.
- **Browser fingerprints and logins still identify you.** The tunnel hides your address, not who you are on a site where you sign in.

***

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `cannot read profile` | Run `vegvisir-client import FILE` first, or pass `--profile`. |
| `cannot connect to server` | Wrong IP or port, the service is not running, or the firewall blocks the port. On the VPS: `sudo systemctl status vegvisir`. |
| `TLS handshake failed` | The profile came from an older `init`. Create a new profile. |
| `server did not accept this client` | The client was revoked, the profile is wrong, or the clock is off by more than 60 seconds. Check with `list`, and fix the time with `timedatectl`. |
| `test` times out | Tor can take a while. Check Tor on the VPS: `systemctl status tor`. |
| Browser shows the decoy page when you visit the server | That is the decoy working as designed. |
| Internet is dead after `up` crashed | Run `sudo vegvisir-client down`. |
| `cannot bind DNS ... port 53` (with `tun`) | Use `sudo`, or give the program the `cap_net_admin` and `cap_net_bind_service` capabilities. |
| `up` says the profile server must be an IP | Create the server with `init --host <IPv4 address>`. Hostnames are not supported in `up` yet. |
| Local network or SSH stops working during `up` | The kill switch blocks them by design. Use `--allow-lan`, and do not test `up` over an SSH session. |

For more detail, run either program with `RUST_LOG=debug`.

***

## FAQ

**Is this a VPN?** It acts like one in `up` mode, but all traffic leaves through Tor. It is slower than a normal VPN and carries TCP only.

**Why not just use Tor directly?** Some networks block Tor or make it hard to reach. Your connection to your own server looks like an ordinary HTTPS connection, and Tor runs on the server's side.

**Do I need a domain name?** No. The profile carries the server's certificate, so an IP address is enough.

**Can several people share one server?** Yes. Give each person their own profile with `add-client`.

**What if I lose my phone?** Run `revoke phone`. Nothing else changes for anyone.

**Can I make a profile for a Windows or Mac client?** Not yet. The client currently targets Linux.

***

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/smoke.sh
```

`./scripts/smoke.sh` checks all server and client commands offline in a few seconds, with no Tor and no root.

| Folder | Contents |
|---|---|
| `proto/` | Request format, keys and revocation, profiles, the relay |
| `server/` | Command-line tool and TLS server |
| `client/` | SOCKS5 proxy, TUN, fake DNS, system setup |
| `deploy/` | systemd unit, nginx decoy, nftables guard |
| `scripts/` | The offline smoke test |

The automated tests start the real server binary against a fake Tor, and check data flow, unresolved names, refused destinations, the decoy for wrong keys, junk, and replays, and live revocation.
