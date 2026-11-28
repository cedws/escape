# escape

An IP and SOCKS5 tunnel over DNS. `escd` runs on a server you control and acts
as the authoritative name server for a tunnel domain. `escc` runs on the client
and carries traffic to it inside DNS queries and responses, through whatever
resolver the network allows. When it can reach the server directly, it uses
plain UDP or direct DNS instead, which is much faster.

You can use it two ways:

- **SOCKS5 proxy** (no root on the client): point applications at
  `127.0.0.1:1080`, and the server opens the real TCP connections.
- **TUN device** (root on both ends): a point-to-point IP link between client
  and server.

## Build

```sh
cargo build --release        # or: nix develop, then cargo build --release
```

This produces `target/release/escd` and `target/release/escc`.

## Try it locally

No DNS setup or root needed. Run each command in its own terminal:

```sh
escd --listen 127.0.0.1:5300 --domain t.test --no-tun --socks-allow-private
escc --domain t.test --server 127.0.0.1:5300 --socks5-only
curl --socks5-hostname 127.0.0.1:1080 http://example.com/
```

`--socks-allow-private` is only needed here so the server will connect to
loopback and private addresses (for example a test server on `127.0.0.1`).

## Real setup

**1. Delegate a subdomain to your server.** In the DNS zone of a domain you
own, add:

```
t.example.com.    IN NS   tns.example.com.
tns.example.com.  IN A    203.0.113.10      ; your server's public IP
```

**2. Run the server.** It listens on UDP and TCP port 53, so it needs root (or
`CAP_NET_BIND_SERVICE`):

```sh
sudo escd --domain t.example.com --key 'a long shared secret' --no-tun
```

**3. Run the client:**

```sh
escc --domain t.example.com --key 'a long shared secret' --socks5-only
```

With the default `--mode auto`, the client finds the server through the system
resolver (or `--resolver`), probes every path, and picks the fastest that
works, in this order of preference:

1. raw UDP to the server;
2. DNS sent straight to the server;
3. DNS through the resolver.

It logs the path it picked. Pass `--server ip:port` to skip discovery.

## TUN mode

Leave out `--no-tun` and `--socks5-only` on both sides and run both as root:

```sh
sudo escd --domain t.example.com --key '...'      # tun address 10.0.0.1
sudo escc --domain t.example.com --key '...'      # tun address 10.0.0.2
```

Both sides configure the interface's addresses (`ifconfig` on macOS, `ip` on
Linux; skip that with `--no-config`). Routes and NAT are up to you. For
example, on a Linux server, to let the client reach the internet:

```sh
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.0.0.2 -j MASQUERADE
```

The server sends TUN traffic to its most recently active client, so use TUN
mode with one client at a time. SOCKS5 works with many clients, and both modes
can run at once.

## Docker

Tagged releases publish a server image to `ghcr.io/cedws/escape`. It runs
`escd` and suits SOCKS5 mode (TUN needs extra privileges and tools the image
doesn't have):

```sh
docker run -d -p 53:53/udp -p 53:53/tcp ghcr.io/cedws/escape \
  --domain t.example.com --key 'a long shared secret' --no-tun
```

## Useful options

| Option | Where | Purpose |
|---|---|---|
| `--key <secret>` | both | Authenticate and encrypt the tunnel. Must match on both sides. |
| `--socks5 <addr>` | escc | SOCKS5 listen address (default `127.0.0.1:1080`). |
| `--socks5-user`, `--socks5-pass` | escc | Require a SOCKS5 username and password. |
| `--mode <mode>` | escc | Force a wire mode: `fallback`, `txt1232`, `txt4096`, `null1232`, `null4096`, `tcp`, `direct`. |
| `--no-raw` | escc | Never use raw UDP; always speak DNS. |
| `--qps <n>` | escc | Cap queries per second (default 4000). |
| `--socks-allow`, `--socks-deny <cidr>` | escd | Allow or deny SOCKS target ranges (repeatable). |
| `--socks-allow-private` | escd | Allow loopback, private and link-local targets (blocked by default). |
| `--max-sessions`, `--session-idle-secs` | escd | Limit how many client sessions the server keeps, and for how long. |

Run `escc --help` and `escd --help` for the full list. Set `RUST_LOG=debug` for
more logging.

## Security notes

- **Use `--key` on any real network.** Without it, tunnel traffic is plain text
  and anyone can join a session. With it, payloads are encrypted and
  authenticated, but the tunnel's sequence and ACK headers are not, so an
  attacker on the path can still disrupt a session.
- **Choose a long random key.** The key is derived with a single SHA-256, so a
  short passphrase can be brute-forced offline from captured traffic.
- **The SOCKS5 listener binds to loopback by default.** Only expose it on other
  addresses with `--socks5-user`/`--socks5-pass` set.
- **Old builds can't talk to new ones.** Client and server must come from the
  same version.

## Development

```sh
just check                                # fmt check, clippy and tests, as CI runs them
cargo run --release --bin escape-bench    # simulated throughput per wire mode
```

`escc --version` and `escd --version` show the git commit and build time.
Pushing a version tag such as `v0.1.0` builds release binaries with
[cargo-dist](https://github.com/axodotdev/cargo-dist) and publishes the Docker
image.
