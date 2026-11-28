# SOCKS5 proxy support plan

## Goal

Let `escc` expose a local SOCKS5 proxy so applications can use the tunnel
without a TUN device or root privileges. The client accepts TCP connections,
multiplexes them through the tunnel, and the server opens the real TCP
connections to the requested destinations.

This is the no-root alternative to the existing TUN mode. Both modes should be
able to run at the same time and should work over every routed path: raw UDP,
direct DNS, or resolver DNS.

## Non-goals for the first version

- SOCKS5 `UDP ASSOCIATE` and `BIND`
- SOCKS4/SOCKS4a
- Transparent proxying or `iptables` redirection
- Encrypted or authenticated tunnel transport
- Multi-client TUN routing

## Why a multiplexing layer is needed

The current tunnel is a single reliable byte stream carrying length-prefixed IP
packets. SOCKS needs many independent TCP streams over that one stream, each
with its own lifetime, flow control, and close semantics. Adding a mux layer is
cleaner than injecting synthetic IP packets and running a userspace TCP stack.

The mux must prevent one slow stream from blocking all others. The reliable
tunnel is still a single ordered stream, so some head-of-line blocking is
unavoidable; per-stream credit windows plus fair scheduling keep it bounded.

## Protocol changes

Bump the frame version (currently `FRAME_VERSION = 1`) to 2. The tunnel byte
stream changes from:

    u16 length | IP packet

to a typed record:

    u8  channel
    u16 length
    payload

Channels:

| Channel | Meaning |
|---|---|
| 0 | IPv4/IPv6 packet for TUN |
| 1 | multiplexed SOCKS stream frame |

Channel 0 keeps the existing TUN behaviour. Channel 1 carries a mux frame:

    u32 stream_id
    u8  msg_type
    u8  flags
    u16 length
    payload

Message types:

| Type | Direction | Payload |
|---|---|---|
| `OPEN` | client -> server | ATYP, address, port, initial credit |
| `OPEN_OK` | server -> client | bound address, port, initial credit |
| `OPEN_ERR` | server -> client | SOCKS reply code, reason |
| `DATA` | both | stream bytes |
| `WINDOW` | both | u32 credit increment |
| `FIN` | both | flags indicate read/write half-close |
| `RST` | both | reason code |

Stream IDs are u32 and allocated by the client. A `u32` ID is enough for a
prototype and keeps the header small. `OPEN` and control messages are
prioritised over `DATA`.

## Flow control

Each stream has independent credit windows per direction, for example 256 KiB
initially. Sending `DATA` consumes credit; `WINDOW` replenishes it. The receiver
grants more credit when its buffer drops below half, or on a timer.

Each stream also has a bounded queue on the sender. If a stream exceeds its
queue limit, its reader stops reading from the local socket until credit is
available. This propagates backpressure to the application.

The mux scheduler:

1. drains control frames first;
2. then serves data streams round-robin, one chunk per stream per pass;
3. caps each mux `DATA` payload at a few KiB so a single frame cannot block
   the tunnel for long.

## Stream lifecycle

`OPEN` -> `OPEN_OK` or `OPEN_ERR` -> `DATA` in both directions -> `FIN` per
direction -> close when both directions are finished. `RST` aborts immediately.
The server maps `OPEN_ERR` to the appropriate SOCKS5 reply code:

| Condition | SOCKS reply |
|---|---|
| success | `0x00` |
| general failure | `0x01` |
| network unreachable | `0x03` |
| host unreachable | `0x04` |
| connection refused | `0x05` |
| TTL expired | `0x06` |
| command not supported | `0x07` |
| address type not supported | `0x08` |
| ACL denied | `0x02` |

## Client

Add a SOCKS5 listener in `crates/cli/src/socks5.rs`:

- defaults to `127.0.0.1:1080`;
- supports no-auth and optional username/password (RFC 1929);
- supports `CONNECT` only;
- accepts IPv4, IPv6, and domain-name address types;
- maps each accepted connection to a mux stream;
- relays bytes with backpressure;
- closes both sides on EOF, error, or idle timeout.

New `escc` flags:

    --socks5 <ADDR>          enable the SOCKS5 listener
    --socks5-bind <ADDR>     default 127.0.0.1:1080
    --socks5-user <USER>
    --socks5-pass <PASS>
    --socks5-only            do not open a TUN device

`--socks5-only` skips `TunDevice::open` and `configure`, so the client can run
as an unprivileged user. Without it, TUN and SOCKS can coexist.

The existing single tunnel loop in `escc` remains the owner of the tunnel.
SOCKS connection tasks talk to it through channels:

- listener task -> main loop: `Open`, `Data`, `Fin`, `Window`
- main loop -> per-stream task: `StreamData`, `StreamFin`, `StreamError`

This avoids locking the endpoint and keeps the mux state single-threaded.

## Server

Add a per-Endpoint stream table. On `OPEN`:

1. validate the target against the ACL;
2. resolve a domain name if needed, with a timeout;
3. connect a real `TcpStream`, with a connect timeout;
4. create the stream state and send `OPEN_OK` or `OPEN_ERR`;
5. relay bytes with credit-based flow control.

New `escd` flags:

    --socks-allow <CIDR>     allow target CIDR (repeatable)
    --socks-deny <CIDR>      deny target CIDR (repeatable)
    --socks-allow-private    allow loopback/private/link-local targets
    --socks-max-streams <N>  default 256
    --socks-idle-secs <N>    default 120

Default policy: allow public targets, deny loopback, private, link-local, and
cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`). This prevents the
tunnel from becoming an SSRF or open-proxy service. Tests use
`--socks-allow-private`.

The server's existing TUN routing is unchanged. SOCKS streams are handled by
the endpoint, not by writing IP packets to the TUN.

## Integration points

| File | Change |
|---|---|
| `crates/proto/src/reliable.rs` | typed records instead of raw IP framing |
| `crates/proto/src/mux.rs` | new mux frame codec, stream IDs, credit |
| `crates/core/src/endpoint.rs` | typed records, dispatch TUN vs mux |
| `crates/core/src/stream.rs` | client/server stream state machines |
| `crates/cli/src/socks5.rs` | SOCKS5 handshake, auth, CONNECT, relay |
| `crates/cli/src/bin/escc.rs` | `--socks5*`, listener, no-TUN mode |
| `crates/cli/src/bin/escd.rs` | stream table, target connect, ACL, limits |
| `crates/cli/tests/socks5.rs` | end-to-end SOCKS tests |
| `crates/sim` | optional mux model for throughput comparison |

Keep `Tunnel::queue_packet`/`next_packet` as thin wrappers for channel 0 so the
existing TUN and simulator code keeps working during the migration.

## Security

- Bind the SOCKS listener to loopback by default.
- Do not expose it on `0.0.0.0` unless the user explicitly asks.
- Authenticate local SOCKS clients if credentials are configured.
- Deny private and metadata targets on the server by default.
- Limit concurrent streams, buffer sizes, and idle time.
- The tunnel itself is still unauthenticated and unencrypted. Add a
  shared-secret handshake before recommending this for hostile networks. That
  is a separate milestone and should not be conflated with SOCKS support.

## Testing

Unit tests:

- mux record encode/decode and truncation handling;
- stream ID allocation and reuse;
- credit accounting and backpressure;
- half-close and reset;
- target ACL matching for IPv4/IPv6/CIDR.

Integration tests, all without root using `--no-tun`:

1. Start a local TCP echo server.
2. Start `escd --no-tun --socks-allow-private`.
3. Start `escc --no-tun --socks5-only --socks5 127.0.0.1:1080`.
4. Perform a SOCKS5 `CONNECT` to the echo server and exchange data.
5. Repeat with `--no-raw` to force DNS mode, and with `--server` to force the
   direct path.
6. Test domain-name ATYP, IPv6, connection refused, ACL denial, concurrent
   streams, and a slow reader that triggers credit exhaustion.

Run the existing `cargo test --workspace` and `cargo clippy --all-targets --
-D warnings` checks after each milestone.

## Performance expectations

SOCKS over DNS is limited by the upstream QNAME capacity: roughly 6-7 Mbps
upstream in the optimistic model. Downstream can be much higher. SOCKS over raw
UDP is symmetric and approached the 32-51 Mbps range with the current default
window and payload settings. The mux adds 8 bytes per data frame plus credit
traffic, which is small relative to DNS overhead.

Head-of-line blocking remains because the tunnel is one ordered stream. The
mitigations are per-stream credits, small data frames, control prioritisation,
and round-robin scheduling. If this is insufficient, a later version can add
multiple independent tunnel streams over separate DNS sessions.

## Milestones

1. Protocol v2 typed records and mux frame codec, with unit tests.
2. Client/server stream state machines and a TCP relay using a test-only API.
3. SOCKS5 CONNECT with no-auth, no TUN required.
4. Flow control, fairness, half-close, and idle timeouts.
5. ACL, limits, username/password auth, and error mapping.
6. Integration tests, loopback benchmark, and documentation of flags.
7. Optional: tunnel authentication before exposing SOCKS beyond loopback.

## Open questions

- Should `UDP ASSOCIATE` be added later? DNS tunnelling is a poor fit for UDP,
  but it is useful for DNS-over-SOCKS and small datagrams.
- Should SOCKS4a be supported for old clients? Low priority.
- Should multiple tunnel streams be used to reduce head-of-line blocking?
- Should the client allow a fallback from SOCKS to TUN automatically? Keep the
  two modes explicit for now.