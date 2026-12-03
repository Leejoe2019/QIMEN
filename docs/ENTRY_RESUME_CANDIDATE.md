# QIMEN opt-in same-connection entry-resume candidate (CI-only)

## Status and scope

This file documents the **Draft PR #7** test candidate based on PR #6. The
`entry_resume` flag is **false by default** and unrelated production QIMEN
transport selectors are unchanged. This implementation is deliberately restricted
to **127.0.0.1** for server relay, client relay, and the target TCP destination.
Do **not** use it as a public listener or deploy it to devices. The production
main branch and PR #4/#5/#6 remain unmerged and unchanged.

The unit/fixture protocol from PR #6 is split into two independent process roles:
the actual `cmd/qimen-client` owns the SOCKS5 TCP socket, and the actual
`cmd/qimen-server` listens on the **same numeric port** for TLS/TCP and
QUIC/UDP. Both roles use an authenticated per-session framed protocol with
monotonic ACK offsets in each direction. They retain the one SOCKS5 TCP socket
and one server-to-target TCP socket across an injected QUIC failure. No HTTP
request is replayed; a failed path after application data transmission is never
passed to the standard connection-level QIMEN selector.

## To reproduce actual command-binary CI

The test has no online proxy or device endpoints. Only `127.0.0.1` is used for
the protocol traffic, HTTPS test target, and SOCKS5 listener; CI may download
Go toolchain/dependencies during setup.

```sh
go mod tidy
go build -o /tmp/qimen-client-e2e ./cmd/qimen-client
go build -o /tmp/qimen-server-e2e ./cmd/qimen-server
python3 scripts/entry_resume_e2e.py
```

The script creates temporary, self-signed test-only certificates and never prints
the private key. It starts the **actual built client and server executable** in
separate processes and uses `curl --socks5-hostname` for HTTPS GET/POST with
HTTP retries disabled. It compares full response SHA-256, target TCP accepts,
HTTP method counts, SOCKS accepts, TLS/TCP fallback selections and ACK offsets.
The fixed payload is 120,000 response bytes and 100,000 POST body bytes.

Validated scenarios: normal GET, normal POST, UDP unavailable at initial
connection (authenticated TLS/TCP fallback), QUIC interruption during GET
response, QUIC interruption during POST upload, simultaneous QUIC/TCP failure,
wrong token, untrusted relay certificate, dropped downstream ACK with exactly
4,096 duplicate bytes suppressed, and real TCP write-half-close with response
on the original SOCKS5 and target connections.

Additional existing isolated regressions validate wrong session identity, changed
destination, rejected replay/offset conflicts, state expiration and resource
reclamation, alongside the non-experimental connect-time fallback regression.

## Configuration safety boundaries

The only new client/server JSON option required to turn on the experiment is
`"entry_resume": true`. When omitted, it is disabled. For this candidate, the
client must use `"transport_mode": "quic"`, a single loopback server,
a loopback SOCKS5 `"listen"`, and disabled `"http_listen": ""`.
The server requires both `"listen": "127.0.0.1:19443"` and
`"udp_listen": "127.0.0.1:19443"`; the port number is arbitrary in CI but
**must match** for TCP and UDP. Certificates are verified through
`tls_ca_pem` and `tls_server_name`, and each framed session is bound to its
token-derived HMAC identity and target address.

Only the CI-only server configuration accepts
`entry_udp_blackhole`, `entry_fault_direction` (up/down/ack-down),
`entry_fault_after`, and `entry_fail_backup` for controlled fault injection.
Their default values leave both channels available.

Current hard limits include 2 MiB application bytes per direction per logical
session, four concurrent retained sessions, at most two TCP resume attempts,
a six-second logical relay deadline, and 4 KiB frames. An expired detached
session cannot be resumed. TLS authentication failure must not trigger a silent
TCP downgrade.

## Known limitations and outstanding real-network checklist

- Windows amd64 can be **cross-compiled** from the same commit as Linux amd64;
  the actual E2E **runs on Linux CI**, not on Windows hardware.
- No public listener, internet traffic, devices, or ColoCrossing deployment.
- No NAT characterization, UDP return-path/port mapping tests, route asymmetry,
  shared bottleneck, real WAN loss/reordering, or CGNAT feasibility measurements.
- No sustained throughput, long-lived connections beyond the lab deadline,
  concurrent production-scale load, security audit, or long soak test.
- Only simple SOCKS5 CONNECT for IPv4 and localhost domain names in this
  experimental role; UDP ASSOCIATE, HTTP CONNECT proxy listener, IPv6 target
  dialing and real-world credential rotation are not enabled.
- No speculative redundant transmissions or multi-path bandwidth bonding.
- Tests prove a one-shot HTTPS request is not retried; this is not a general
  exactly-once guarantee for arbitrary application protocols or side effects.

**Deployment gate remains closed.** To progress beyond this Draft, perform a
separate security review, bound/eviction stress test, Windows runtime verification,
and an explicitly authorized device-side baseline test. Preserve the working
`72ed828` connection-level fallback binaries as the rollback option.
