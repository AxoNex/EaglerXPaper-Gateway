# WebGateway

An independent Paper-side gateway for browser Minecraft clients.

## Intended deployment

The gateway is a separate listener and a separate JVM plugin. It terminates the browser transport, attaches the authenticated client address as trusted forwarding metadata, and opens an ordinary backend connection to the configured HAProxy or Paper server. The backend remains authoritative for account login, encryption, whitelist, permissions, and world state.

Target transport is WebSocket (`ws://` or `wss://`, TLS off by default) and HAProxy PROXY protocol v1/v2 for the backend. Velocity/Bungee forwarding, implicit TLS detection, and transparent port sharing are out of scope.

## Current status

This repository is still at the bootstrap stage. It contains tested, dependency-free building blocks for configuration, trusted forwarding-address resolution, PROXY protocol encoding, a plain TCP backend handoff, reading the actual backend version through Server List Ping, a status-only HTTP listener, and bounded WebSocket upgrade/frame/session primitives. The Eagler protocol terminator, Paper plugin bootstrap, and WebSocket gateway listener are not implemented yet, so this repository does **not** yet provide a runnable server gateway.

## Building blocks

- `TrustedProxies` parses IPv4/IPv6 literal addresses and CIDR ranges. Forwarding headers are accepted only when the immediate socket peer belongs to an explicitly trusted range.
- `ProxyProtocolEncoder` emits HAProxy PROXY protocol v1 and v2 headers for TCP over IPv4 or IPv6.
- `GatewayConfig` validates listener, backend, TLS-file, PROXY-output, trusted-proxy, and status settings. TLS defaults off; PROXY output defaults off. Enabling TLS requires both configured files, but certificate loading is not wired yet. `status.protocol` must be supplied separately; `-1` means unset.
- `BackendConnector` opens an ordinary TCP connection to the configured Paper/HAProxy endpoint. It optionally sends one PROXY v1/v2 header before forwarding bytes. When PROXY is enabled, the caller must supply a validated, resolved browser address and source port of the same address family. A bidirectional relay copies TCP bytes without inspecting Minecraft packets.
- `MinecraftStatus` renders a Minecraft status JSON document from an explicitly supplied running-server version, a separate protocol number, MOTD, player counts, and an optional validated 64x64 PNG icon. Its `version.name` comes only from the supplied server version, not a gateway/plugin version constant.
- `BackendStatusProbe` performs the Server List Ping handshake against the configured Paper/HAProxy endpoint and reads `version.name` and `version.protocol` from its JSON reply. Both values are bounded and validated; the probe never invents a version. A successful result can be passed to `MinecraftStatus`.
- `StatusHttpServer` is a status-only listener: `GET /status` returns the supplied `MinecraftStatus` with `no-store`, other paths and methods are rejected, and provider failures return a generic 503. It does not accept WebSocket upgrades or forward game traffic to Paper; callers supply the status provider.
- `StatusMain` is a small status-only command-line runner: pass a `gateway.properties` path and it serves the probed backend version through `StatusHttpServer`. It rejects TLS configuration, fills player counts with zero, and is not a Minecraft gateway or a Paper plugin. The `StatusMain` path was smoke-tested separately against a loopback fake backend; the documented unit suites below do not include that smoke test.
- `WebSocketHandshake` parses a bounded HTTP/1.1 upgrade head without consuming following bytes, validates a GET upgrade request, and computes the RFC 6455 accept response. `WebSocketFrameCodec` reads bounded, masked client frames and writes unmasked server frames. These are framing primitives only: there is no socket accept loop, path/origin policy, subprotocol negotiation, Eagler handshake, encryption, compression, or Minecraft packet translation.
- `WebSocketConnection` wraps a stream pair after the upgrade, accepts binary messages only, reassembles fragments with a cumulative byte limit, answers pings, echoes close frames, and emits policy close codes for text, malformed fragmentation, and oversized messages. It is an in-memory protocol state machine with no socket binding, authentication, origin/path checks, subprotocol negotiation, or backend forwarding.

These building blocks do **not** make the repository deployable as a plugin. There is no `plugin.yml`, no lifecycle integration, no WebSocket server, and no Eagler handshake implementation. Do not install this repository as a Paper plugin.

## Development

Sources target Java 17. The unit tests have no third-party dependencies:

```bash
javac -d out $(find src/main/java src/test/java -name '*.java')
java -ea -cp out gateway.ProxyProtocolEncoderTest
java -ea -cp out gateway.TrustedProxiesTest
java -ea -cp out gateway.GatewayCoreTest
java -ea -cp out gateway.MinecraftStatusTest
java -ea -cp out gateway.WebSocketProtocolTest
java -ea -cp out gateway.WebSocketConnectionTest
java -ea -cp out gateway.BackendStatusProbeTest
java -ea -cp out gateway.StatusHttpServerTest
```

On Windows, compile with `javac -d out (Get-ChildItem src -Recurse -Filter *.java).FullName` in PowerShell, or use `mvn test` once the Maven build has been added.

No Paper API dependency is declared until the plugin bootstrap and a compatible Paper release are selected. Compatibility with a Paper version will only be claimed after an actual build and runtime test.
