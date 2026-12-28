# WebGateway

An independent Paper plugin for browser-to-Paper WebSocket transport.

## Intended deployment

The gateway is a separate listener in the Paper JVM. It accepts WebSocket connections, resolves an optional forwarded client address only from explicitly trusted peers, and opens an ordinary TCP backend connection to the configured Paper or HAProxy port. The Paper backend remains authoritative for account login, encryption, whitelist, permissions, and world state.

The listener supports plain `ws://` by default and built-in TLS (`wss://`) when enabled. It never guesses TLS on a plaintext port. Optional HAProxy PROXY protocol v1/v2 output attaches a validated client IPv4/IPv6 address and source port before backend bytes. Velocity/BungeeCord forwarding and transparent sharing of Paper's game port are out of scope.

## Current status

The repository builds an installable `target/webgateway-0.1.0.jar` and implements a Paper `JavaPlugin` lifecycle. A live test on Paper 26.3 build 249 (Java 26) loaded and enabled the plugin, bound its separate WebSocket and status listeners, and returned HTTP 200 from `GET /status` with the running server's version `26.3`, protocol `777`, configured MOTD, and player limit `20`. An offline Minecraft client joined the Paper world; the endpoint reported `online: 1` while it was connected and returned to `online: 0` after it left. Stopping Paper disabled the plugin cleanly. After switching the Maven compiler release to Java 25 for this Paper API, the rebuilt `target/webgateway-0.1.0.jar` was installed and the same Paper build was started again: the plugin loaded and enabled, `/status` reported `26.3`/`777`, a real offline client joined and the live count went `0 → 1 → 0`, and `stop` disabled the plugin with exit code 0.

The current WebSocket data path is a bounded binary-message-to-TCP byte relay. It has in-memory and local smoke coverage, but the Eagler handshake, encryption/compression, and Minecraft packet translation are **not** implemented. It is therefore a runnable gateway foundation and status endpoint, not yet certified as a complete replacement for an Eagler server transport. The integration suite generates short-lived test-only TLS material at runtime and verifies a real TLS handshake, certificate/hostname verification, WebSocket upgrade, binary relay, and close over the TLS listener. This is local test coverage, not a production certificate/domain or browser deployment test.

The rebuilt plugin was also exercised locally with HAProxy 3.5.1 in front of Paper `26.3.build.249-stable`. A local Minecraft protocol client rejoined through the gateway with PROXY v2 output enabled: HAProxy accepted the forwarded source address, forwarded the connection to Paper, the client joined, and `/status` went `0 → 1 → 0`. A second local run put HAProxy's HTTP listener in front of the gateway and set `x-real-ip` from the observed peer while overwriting a client-supplied test value; the gateway accepted the header only from the trusted loopback proxy, Paper accepted the login, and `/status` again went `0 → 1 → 0`. These are loopback integration checks with an offline-mode client, not an encrypted online-mode login, a browser Eagler-client session, or a TLS-enabled production deployment. Only Paper `26.3.build.249-stable` is declared and runtime-tested; other Paper versions are not claimed compatible.

## Building and installing

Building requires JDK 25 or newer and Maven 3.9+, plus network access to PaperMC and Maven Central on the first build. Make sure Maven itself runs on JDK 25 or newer: Maven uses `JAVA_HOME`, which can differ from the `java` on `PATH`. The POM sets `maven.compiler.release=25`, producing Java 25 class files (major version 69); a clean build with Oracle JDK 25.0.5 was verified against this source. The earlier live Paper check used JDK 26 for the Paper process, so that runtime result is separate from the build toolchain.

```bash
mvn -B clean package
```

Copy `target/webgateway-0.1.0.jar` into the Paper server's `plugins/` directory and restart Paper. The first enable creates `plugins/WebGateway/gateway.properties`. Omitting `backend.port` makes the plugin use Paper's configured server port; the default configuration listens on `0.0.0.0:8080` and serves status on `127.0.0.1:8081`. If required settings or TLS material fail validation, the plugin logs the failure and disables itself instead of starting a partially configured listener. `onDisable` closes the gateway listeners and active relay sessions.

Check the status endpoint with:

```bash
curl http://127.0.0.1:8081/status
```

`GET /status` returns `application/json; charset=utf-8` with `Cache-Control: no-store`. Version name, protocol, online player count, and maximum players are read from the running Paper server on every request; they are not configuration placeholders. A `503` is returned for provider failures without exposing exception details. Other methods and paths are rejected.

Example TLS and trusted-proxy settings in `plugins/WebGateway/gateway.properties`:

```properties
tls.enabled=true
tls.certificate=cert.pem
tls.private-key=key.pem
trusted-proxies=127.0.0.1/32,10.0.0.0/8
trusted-proxy.header=x-real-ip
proxy-protocol.mode=v2
```

Relative TLS, key, and icon paths resolve against the plugin data folder. TLS requires both files and a valid certificate/private key pair. A configured TLS failure prevents startup; clients must use `wss://`. Trusted forwarding uses the configured header only when the immediate peer matches `trusted-proxies`; an empty trust list ignores forwarded headers. PROXY output is independent, defaults off, and requires a validated source address and port when enabled.

## Components

- `WebSocketGateway`: binds the plain or TLS listener, validates WebSocket upgrades, enforces bounded binary sessions, reads trusted forwarding metadata, opens the backend connection, and exposes status through the injected `StatusSource`. Failed startup closes resources already opened. `close()` stops listeners and session workers.
- `PaperStatusSource`: maps live Paper metrics (`getMinecraftVersion`, `getUnsafe().getProtocolVersion`, `getOnlinePlayers().size`, `getMaxPlayers`) into the status response.
- `WebGatewayPlugin`: Paper lifecycle and configuration entry point. It resolves relative resources, defaults the backend port to Paper's port, and wires the live status source.
- `TrustedProxies`: parses IPv4/IPv6 literals and CIDR ranges and resolves a forwarding header only when the immediate socket peer is explicitly trusted.
- `ProxyProtocolEncoder`: emits HAProxy PROXY v1/v2 headers for IPv4/IPv6 TCP.
- `GatewayConfig`: validates listener, backend, TLS-file, PROXY, trusted-proxy, and status settings. TLS and PROXY output default off.
- `BackendConnector`: connects directly to the Paper/HAProxy endpoint and optionally sends one validated PROXY header before forwarding bytes.
- `WebSocketHandshake`, `WebSocketFrameCodec`, `WebSocketConnection`: bounded HTTP/1.1 upgrade validation, frame serialization with client masking and server unmasked output, fragmentation, ping/pong, close handling, and message-size limits.
- `MinecraftStatus`, `StatusHttpServer`, `StatusMain`: status rendering, bounded status-only HTTP listener, and the earlier status-only command-line runner. `StatusMain` rejects TLS, uses fixed zero player counts, and is not the Paper gateway. The Paper plugin uses `PaperStatusSource` rather than those placeholders.
- `BackendStatusProbe`: bounded Server List Ping client retained for probing a backend's real version/protocol when no in-process Paper metrics are available.

## Tests

Compile the dependency-free test drivers and run every suite explicitly:

```bash
mvn -B -q -DskipTests package
javac -encoding UTF-8 --release 25 -cp target/classes -d out $(find src/test/java -name '*.java')
for t in BackendStatusProbeTest GatewayCoreTest MinecraftStatusTest PaperStatusSourceTest ProxyProtocolEncoderTest StatusHttpServerTest TrustedProxiesTest WebSocketConnectionTest WebSocketGatewayIntegrationTest WebSocketProtocolTest; do
  java -ea -cp "out:target/classes" "gateway.$t" || exit 1
done
```

The suites cover backend status parsing, configuration, PROXY encoding, trusted CIDRs, status HTTP handling, WebSocket primitives, a loopback end-to-end WebSocket-to-TCP relay on both plaintext and TLS, an end-to-end status response with live source updates, and the live-metrics adapter. The TLS integration test runs `keytool` from the active JDK to generate an ephemeral self-signed localhost certificate; no private key is committed or reused from the host. The separate live HAProxy/Paper checks are described under Current status. None of these checks is a substitute for a production certificate/domain, Cloudflare/Internet-facing deployment, encrypted online-mode login, or real-browser acceptance test.
