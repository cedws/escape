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
`CAP_NET_BIND_SERVICE`). It answers ordinary `A`/`AAAA`/`NS` queries for the
tunnel domain so resolvers can follow the delegation and clients can discover
it. The public address is autodetected through a public DNS service; set
`ESCD_PUBLIC_IP`, pass `--public-ip`, or use `--no-auto-ip` to control it:

```sh
sudo escd --domain t.example.com --key 'a long shared secret' --no-tun \
  --ns-name tns.example.com
```

Use `--public-ip` when the machine is behind NAT or anycast, where the address
it connects out from is not the address clients reach it on.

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

When idle, the client sends one keepalive query every `--idle-ping-secs`
seconds (default 4). The server holds that query and answers it as soon as
downstream data arrives, so a quiet tunnel costs almost no DNS traffic without
adding a full poll interval of latency. `--no-lazy` restores continuous
polling; the most conservative Base32 TXT modes use continuous polling anyway.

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

## Fly.io

`fly.example.toml` shows the configuration for running `escd` as a SOCKS5
exit. Copy it to `fly.toml` (ignored by git), replace the placeholders, then:

```sh
fly apps create <app>
fly ips allocate-v4 -a <app>              # dedicated IPv4, billed; UDP needs it
fly secrets set --stage -a <app> ESCD_KEY="<long random key>"
fly deploy --ha=false                     # one machine: sessions are in memory
```

Delegate your subdomain to the dedicated IPv4 as in [Real setup](#real-setup).
Fly's outbound address is not the dedicated anycast IPv4, so keep `--public-ip`
in `fly.toml` pointing at that address; autodetection would advertise the wrong
one. Fly delivers UDP only to `fly-global-services`, hence `--udp-listen`.

The dedicated IPv4 is anycast. To serve several regions, clone the machine into
them; Fly then routes each client to the nearest healthy one:

```sh
fly machine clone <machine-id> --region lhr --name lhr-1 -a <app>
```

Each tunnel session lives in one machine's memory, so a client that is rerouted
mid-session (for example after a network change or a machine failure) has to
reconnect. Deploys roll one machine at a time, so the anycast address stays
served during an update. Re-clone if a deploy replaces the original machine.

## Useful options

| Option | Where | Purpose |
|---|---|---|
| `--key <secret>` | both | Authenticate and encrypt the tunnel. Must match on both sides. `escd` also reads `ESCD_KEY`. |
| `--udp-listen <host:port>` | escd | Bind UDP somewhere other than `--listen`. |
| `--public-ip <ip>`, `--ns-name <name>`, `--no-auto-ip` | escd | Answer plain `A`/`AAAA`/`NS`/`SOA` queries for the tunnel domain. The address is autodetected unless `--public-ip` or `ESCD_PUBLIC_IP` is set; repeat `--public-ip` for both families. |
| `--socks5 <addr>` | escc | SOCKS5 listen address (default `127.0.0.1:1080`). |
| `--socks5-user`, `--socks5-pass` | escc | Require a SOCKS5 username and password. |
| `--mode <mode>` | escc | Force a wire mode: `fallback`, `txt1232`, `txt4096`, `null1232`, `null4096`, `private1232`, `private4096`, `tcp`, `direct`. UDP responses are capped at 1232 bytes, so the 4096 modes run at that size. |
| `--no-raw` | escc | Never use raw UDP; always speak DNS. |
| `--idle-ping-secs <n>`, `--no-lazy` | escc | Keepalive interval when idle (default 4), or poll continuously. |
| `--max-hostname <len>` | escc | Cap the DNS name length used for tunnel queries (100–255). |
| `--max-fragment <bytes>` | escc | Cap UDP response/fragment size (512–1232; 0 negotiates). |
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
