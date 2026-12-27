package gateway;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Dependency-free tests for configuration and TCP backend handoff. */
public final class GatewayCoreTest {
    public static void main(String[] args) throws Exception {
        defaults();
        validation();
        plainBackendHandoff();
        proxyV1BeforePayload();
        proxyV2BeforePayload();
        System.out.println("GatewayCoreTest: PASS");
    }

    private static void defaults() {
        GatewayConfig config = GatewayConfig.load(new Properties());
        check(config.listenHost().equals("0.0.0.0"), "listen host default");
        check(config.listenPort() == 8080, "listen port default");
        check(config.backendHost().equals("127.0.0.1") && config.backendPort() == 25565, "backend defaults");
        check(!config.tlsEnabled(), "TLS defaults off");
        check(config.proxyMode() == GatewayConfig.ProxyMode.OFF, "PROXY defaults off");
    }

    private static void validation() {
        expectInvalid("listen.port", "65536");
        expectInvalid("backend.timeout-ms", "99");
        expectInvalid("tls.enabled", "maybe");
        expectInvalid("proxy-protocol.mode", "v3");
        Properties incompleteTls = new Properties();
        incompleteTls.setProperty("tls.enabled", "true");
        expectInvalid(incompleteTls);
        Properties completeTls = new Properties();
        completeTls.setProperty("tls.enabled", "true");
        completeTls.setProperty("tls.certificate", "certificate.pem");
        completeTls.setProperty("tls.private-key", "private-key.pem");
        check(GatewayConfig.load(completeTls).tlsEnabled(), "TLS accepts both configured files");
    }

    private static void plainBackendHandoff() throws Exception {
        try (ServerSocket acceptor = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            byte[] probe = "plain-payload".getBytes(StandardCharsets.US_ASCII);
            CompletableFuture<byte[]> received = receiveExactly(acceptor, probe.length);
            GatewayConfig config = configFor(acceptor.getLocalPort(), "off");
            try (Socket backend = new BackendConnector(config).connect(Optional.empty())) {
                // Feed a synthetic browser side through the relay method.
                try (ServerSocket browserAcceptor = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                    CompletableFuture<Socket> accepted = CompletableFuture.supplyAsync(() -> {
                        try { return browserAcceptor.accept(); } catch (Exception ex) { throw new RuntimeException(ex); }
                    });
                    Socket browserSide = new Socket();
                    browserSide.connect(browserAcceptor.getLocalSocketAddress());
                    Socket gatewaySide = accepted.get(2, TimeUnit.SECONDS);
                    CompletableFuture<Void> relay = CompletableFuture.runAsync(() -> {
                        try { BackendConnector.relay(gatewaySide, backend); } catch (Exception ex) { throw new RuntimeException(ex); }
                    });
                    browserSide.getOutputStream().write(probe);
                    browserSide.getOutputStream().flush();
                    check(Arrays.equals(received.get(3, TimeUnit.SECONDS), probe), "plain TCP payload unchanged");
                    browserSide.close();
                    relay.get(3, TimeUnit.SECONDS);
                }
            }
        }
    }

    private static void proxyV1BeforePayload() throws Exception {
        verifyProxy("v1", "PROXY TCP4 ");
    }

    private static void proxyV2BeforePayload() throws Exception {
        verifyProxy("v2", "\r\n\r\n\0\r\nQUIT\n");
    }

    private static void verifyProxy(String mode, String expectedPrefix) throws Exception {
        // Record every byte, including the header, until the backend closes.
        try (ServerSocket acceptor = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<byte[]> actual = CompletableFuture.supplyAsync(() -> {
                try (Socket accepted = acceptor.accept()) {
                    byte[] buffer = new byte[256];
                    int count = 0;
                    accepted.setSoTimeout(2000);
                    while (count < buffer.length) {
                        int n = accepted.getInputStream().read(buffer, count, buffer.length - count);
                        if (n < 0) break;
                        count += n;
                    }
                    return Arrays.copyOf(buffer, count);
                } catch (Exception ex) { throw new RuntimeException(ex); }
            });
            Properties properties = new Properties();
            properties.setProperty("backend.host", "127.0.0.1");
            properties.setProperty("backend.port", Integer.toString(acceptor.getLocalPort()));
            properties.setProperty("proxy-protocol.mode", mode);
            try (Socket backend = new BackendConnector(GatewayConfig.load(properties))
                    .connect(Optional.of(new InetSocketAddress(InetAddress.getByName("192.0.2.44"), 54321)))) {
                byte[] payload = "after-header".getBytes(StandardCharsets.US_ASCII);
                backend.getOutputStream().write(payload);
                backend.getOutputStream().flush();
                backend.shutdownOutput();
                byte[] all = actual.get(4, TimeUnit.SECONDS);
                check(new String(all, StandardCharsets.ISO_8859_1).startsWith(expectedPrefix), mode + " prefix");
                check(new String(all, StandardCharsets.ISO_8859_1).endsWith("after-header"), mode + " payload follows header");
            }
        }
    }

    private static GatewayConfig configFor(int port, String mode) {
        Properties properties = new Properties();
        properties.setProperty("backend.host", "127.0.0.1");
        properties.setProperty("backend.port", Integer.toString(port));
        properties.setProperty("proxy-protocol.mode", mode);
        return GatewayConfig.load(properties);
    }

    private static CompletableFuture<byte[]> receiveExactly(ServerSocket acceptor, int length) {
        return CompletableFuture.supplyAsync(() -> {
            try (Socket accepted = acceptor.accept(); InputStream in = accepted.getInputStream()) {
                return in.readNBytes(length);
            } catch (Exception ex) { throw new RuntimeException(ex); }
        });
    }

    private static void expectInvalid(String key, String value) {
        Properties p = new Properties();
        p.setProperty(key, value);
        expectInvalid(p);
    }

    private static void expectInvalid(Properties p) {
        try {
            GatewayConfig.load(p);
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("configuration should be rejected");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
