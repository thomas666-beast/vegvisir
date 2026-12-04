# Vegvisir

Vegvisir (Old Norse for "wayfinder") is a small Rust tunnel. A local SOCKS5 client sends each connection over TLS to a server, and the server relays it through Tor. Visitors that fail authentication, such as scanners, browsers, and replayed requests, see an ordinary decoy website.

## How it works

```
app -> SOCKS5 (127.0.0.1:1080) -> vegvisir-client
    -> TLS 1.3 -> vegvisir-server (port 443)
    -> Tor SOCKS5 (127.0.0.1:9050) -> destination
```

Anything that fails authentication is forwarded to a local web server instead.

## Components

| Crate | Purpose |
|---|---|
| `proto` | Request format, HMAC authentication, replay protection, idle-aware relay |
| `server` | TLS listener, authentication, Tor relay, decoy fallback |
| `client` | Local SOCKS5 listener that tunnels to the server |

## Security model

- TLS 1.3 (rustls) encrypts the link between client and server. Tor encrypts the path from the server to the destination.
- Each request is authenticated with HMAC-SHA256 over the whole request, a 60-second timestamp window, and a nonce cache that rejects replays.
- Failed authentication, timeouts, and junk input are passed to a local decoy site, so the server does not answer like a tunnel.
- Domain names are sent to Tor unresolved, so no DNS lookups happen locally or on the server.
- The server has no direct outbound path. On the VPS, an nftables rule also blocks the service user from any non-local connection.
- The protocol is custom and has not been independently audited. Do not rely on it for high-stakes use.

## Limits

- Tor carries TCP only, so UDP and QUIC are not supported.
- Tor is slow, and some sites (for example Instagram and Facebook) challenge or block Tor exit IPs.
- Only applications configured to use the SOCKS proxy are tunneled. Set "Proxy DNS when using SOCKS v5" in Firefox.
- Hiding the tunnel from deep packet inspection is not guaranteed.

## Build and test

```bash
cargo build --release
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The tests start the real server binary against a mock Tor proxy. They check data flow, unresolved domains, failure status, decoy responses, and replay rejection.

## Configuration

All settings are environment variables.

Server:

| Variable | Default | Meaning |
|---|---|---|
| `VEGVISIR_LISTEN` | `127.0.0.1:8443` | Address to listen on |
| `VEGVISIR_CERT` | `certs/cert.pem` | TLS certificate chain |
| `VEGVISIR_KEY` | `certs/key.pem` | TLS private key |
| `VEGVISIR_SECRET_FILE` | `secret.key` | Shared secret (at least 32 characters) |
| `VEGVISIR_TOR` | `127.0.0.1:9050` | Tor SOCKS5 address |
| `VEGVISIR_DECOY` | `127.0.0.1:8080` | Local web server for failed authentication |

Client:

| Variable | Default | Meaning |
|---|---|---|
| `VEGVISIR_LISTEN` | `127.0.0.1:1080` | Local SOCKS5 address |
| `VEGVISIR_SERVER` | `127.0.0.1:8443` | Server host and port |
| `VEGVISIR_SNI` | `localhost` | TLS server name (your domain) |
| `VEGVISIR_SECRET_FILE` | `secret.key` | Same secret as the server |
| `VEGVISIR_CA` | unset | Extra trusted certificate (development only) |

## Local development

1. Install Tor and start it, so that `127.0.0.1:9050` is listening.
2. Create a development certificate and a secret:

```bash
mkdir -p certs
openssl ecparam -name prime256v1 -genkey -noout -out certs/key.ec.pem
openssl pkcs8 -topk8 -nocrypt -in certs/key.ec.pem -out certs/key.pem
openssl req -new -key certs/key.pem -subj "/CN=localhost" -out certs/req.csr
openssl x509 -req -in certs/req.csr -signkey certs/key.pem -days 30 -out certs/cert.pem \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth")
rm certs/key.ec.pem certs/req.csr
openssl rand -hex 32 > secret.key
```

3. Start a decoy, the server, and the client in three terminals:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory decoy
cargo run -p vegvisir-server
VEGVISIR_CA=certs/cert.pem cargo run -p vegvisir-client
```

4. Test:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://check.torproject.org/api/ip
```

## Deployment

The `deploy/` folder contains:

- `vegvisir.service`: hardened systemd unit for the server
- `server.env.example`: server settings, copied to `/etc/vegvisir/server.env`
- `decoy.conf`: nginx decoy site listening on localhost only
- `nftables-guard.conf`: blocks direct outbound connections by the service user
- `vegvisir-client.service` and `client.env.example`: systemd user unit for the client

Outline for a VPS (Debian or Ubuntu):

1. Point a domain at the VPS and install `tor`, `nginx`, `certbot`, and `nftables`.
2. Build the server and install it to `/usr/local/bin/vegvisir-server`.
3. Create a `vegvisir` system user and the `/etc/vegvisir/` directory.
4. Get a Let's Encrypt certificate, then install the certificate and key into `/etc/vegvisir/` with a renewal hook.
5. Generate a new secret on the server: `openssl rand -hex 32 > /etc/vegvisir/secret.key`.
6. Install the systemd unit and enable the service.
7. Load `nftables-guard.conf` and include it in `/etc/nftables.conf`.
8. Copy the secret to the client over SSH, and set the client's `client.env`.

## License

MIT.
