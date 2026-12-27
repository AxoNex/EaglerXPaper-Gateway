package gateway;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/** Real-socket tests for relay framing, TLS, PROXY source resolution, and live status. */
public final class WebSocketGatewayIntegrationTest {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    public static void main(String[] args) throws Exception {
        relaysBinaryInBothDirections();
        relaysBinaryOverTls();
        proxyHeaderRejectedFromUntrustedPeer();
        proxyHeaderAcceptedFromTrustedPeer();
        statusReportsProbedVersionProtocolAndPlayers();
        statusReportsLivePaperSourceCounts();
        System.out.println("WebSocketGatewayIntegrationTest PASS");
    }

    private static void relaysBinaryInBothDirections() throws Exception {
        try (ServerSocket backend = new ServerSocket(0, 5, LOOPBACK)) {
            ExecutorService workers = Executors.newCachedThreadPool();
            byte[] payload = new byte[30_000];
            for (int i = 0; i < payload.length; i++) {
                payload[i] = (byte) (i * 31 + 7);
            }
            Future<?> echo = workers.submit(() -> echoOnce(backend));
            Properties p = base(backend.getLocalPort());
            try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(p)).start()) {
                try (Socket client = connectWebSocket(gateway.localPort(), "")) {
                    sendFrame(client.getOutputStream(), 2, payload, true);
                    byte[] expected = concat("ECHO:".getBytes(StandardCharsets.US_ASCII), payload);
                    ByteArrayOutputStream received = new ByteArrayOutputStream();
                    while (received.size() < expected.length) {
                        Frame frame = readFrame(client.getInputStream());
                        expect(frame.opcode == 2, "relay emitted a non-binary frame");
                        expect((frame.firstByte & 0x80) != 0, "server frames must be unfragmented here");
                        received.writeBytes(frame.payload);
                    }
                    expect(Arrays.equals(expected, received.toByteArray()), "bidirectional binary relay changed bytes");
                    sendFrame(client.getOutputStream(), 8, new byte[] { (byte) 0x03, (byte) 0xe8 }, true);
                }
                echo.get(5, TimeUnit.SECONDS);
                workers.shutdownNow();
            } finally {
                workers.shutdownNow();
            }
        }
    }

    private static void relaysBinaryOverTls() throws Exception {
        Path directory = Files.createTempDirectory("gateway-tls-test-");
        try {
            Path certificateFile = directory.resolve("certificate.pem");
            Path privateKeyFile = directory.resolve("private-key.pem");
            createEphemeralTlsMaterial(directory, certificateFile, privateKeyFile);
            try (ServerSocket backend = new ServerSocket(0, 5, LOOPBACK)) {
                ExecutorService workers = Executors.newCachedThreadPool();
                try {
                    Future<?> echo = workers.submit(() -> echoOnce(backend));
                    Properties p = base(backend.getLocalPort());
                    p.setProperty("tls.enabled", "true");
                    p.setProperty("tls.certificate", certificateFile.toString());
                    p.setProperty("tls.private-key", privateKeyFile.toString());
                    try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(p)).start()) {
                        try (Socket client = connectWebSocketTls(gateway.localPort(), certificateFile)) {
                            byte[] payload = "tls-relay-check".getBytes(StandardCharsets.US_ASCII);
                            sendFrame(client.getOutputStream(), 2, payload, true);
                            byte[] expected = concat("ECHO:".getBytes(StandardCharsets.US_ASCII), payload);
                            ByteArrayOutputStream received = new ByteArrayOutputStream();
                            while (received.size() < expected.length) {
                                Frame frame = readFrame(client.getInputStream());
                                expect(frame.opcode == 2, "TLS relay emitted a non-binary frame");
                                received.writeBytes(frame.payload);
                            }
                            expect(Arrays.equals(expected, received.toByteArray()),
                                    "TLS relay changed the binary payload");
                            sendFrame(client.getOutputStream(), 8, new byte[] { (byte) 0x03, (byte) 0xe8 }, true);
                        }
                        echo.get(5, TimeUnit.SECONDS);
                    }
                } finally {
                    workers.shutdownNow();
                }
            }
        } finally {
            try (var paths = Files.walk(directory)) {
                paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException ignored) {
                    }
                });
            }
        }
    }

    /**
     * Generates short-lived, self-signed test material at runtime so no private key is
     * checked into the repository or reused from the host.
     */
    private static void createEphemeralTlsMaterial(Path directory, Path certificateFile,
            Path privateKeyFile) throws Exception {
        Path keytool = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "keytool.exe" : "keytool");
        Path storeFile = directory.resolve("gateway-test.p12");
        String password = UUID.randomUUID().toString().replace("-", "") + "Aa1!";
        Process process = new ProcessBuilder(
                keytool.toString(), "-genkeypair", "-alias", "gateway-test",
                "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                "-validity", "2", "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-storetype", "PKCS12", "-keystore", storeFile.toString(),
                "-storepass", password, "-keypass", password, "-noprompt")
                .redirectErrorStream(true).start();
        byte[] output = process.getInputStream().readAllBytes();
        if (!process.waitFor(30, TimeUnit.SECONDS) || process.exitValue() != 0) {
            process.destroyForcibly();
            throw new IOException("Ephemeral keytool generation failed: "
                    + new String(output, StandardCharsets.UTF_8));
        }
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(storeFile)) {
            store.load(in, password.toCharArray());
        }
        Key key = store.getKey("gateway-test", password.toCharArray());
        java.security.cert.Certificate certificate = store.getCertificate("gateway-test");
        expect(key != null && certificate != null, "ephemeral keytool material was incomplete");
        writePem(certificateFile, "CERTIFICATE", certificate.getEncoded());
        writePem(privateKeyFile, "PRIVATE KEY", key.getEncoded());
    }

    private static void writePem(Path file, String label, byte[] der) throws IOException {
        String body = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        Files.writeString(file, "-----BEGIN " + label + "-----\n" + body
                + "\n-----END " + label + "-----\n", StandardCharsets.US_ASCII);
    }

    private static Socket connectWebSocketTls(int port, Path certificateFile) throws Exception {
        X509Certificate certificate;
        try (InputStream in = Files.newInputStream(certificateFile)) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(in);
        }
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        trustStore.setCertificateEntry("gateway-test", certificate);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm());
        trust.init(trustStore);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), new SecureRandom());
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
        socket.setSoTimeout(3000);
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(parameters);
        socket.connect(new InetSocketAddress("localhost", port), 3000);
        socket.startHandshake();
        return upgradeWebSocket(socket, port, "");
    }

    private static void proxyHeaderRejectedFromUntrustedPeer() throws Exception {
        String seen = runProxyCapture(false, "X-Real-IP: 203.0.113.7\r\n");
        expect(seen.startsWith("PROXY TCP4 127.0.0.1 127.0.0.1 "),
                "untrusted forwarding header must not replace the socket peer: " + seen);
        expect(!seen.contains("203.0.113.7"), "untrusted spoofed address leaked into PROXY header");
    }

    private static void proxyHeaderAcceptedFromTrustedPeer() throws Exception {
        String seen = runProxyCapture(true, "X-Real-IP: 203.0.113.7\r\n");
        expect(seen.startsWith("PROXY TCP4 203.0.113.7 127.0.0.1 "),
                "trusted forwarding header was not attached: " + seen);
        String duplicate = runProxyCapture(true,
                "X-Real-IP: 203.0.113.7\r\nX-Real-IP: 198.51.100.9\r\n");
        expect(duplicate.startsWith("PROXY TCP4 127.0.0.1 127.0.0.1 "),
                "duplicate forwarding headers must be rejected: " + duplicate);
    }

    private static String runProxyCapture(boolean trustLoopback, String extraHeaders) throws Exception {
        try (ServerSocket backend = new ServerSocket(0, 5, LOOPBACK)) {
            ExecutorService workers = Executors.newSingleThreadExecutor();
            Future<String> capture = workers.submit(() -> readUntilMarker(backend, "proxy-check"));
            Properties p = base(backend.getLocalPort());
            p.setProperty("proxy-protocol.mode", "v1");
            p.setProperty("trusted-proxies", trustLoopback ? "127.0.0.1/32" : "198.51.100.0/24");
            p.setProperty("trusted-proxy.header", "x-real-ip");
            try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(p)).start()) {
                try (Socket client = connectWebSocket(gateway.localPort(), extraHeaders)) {
                    sendFrame(client.getOutputStream(), 2, "proxy-check".getBytes(StandardCharsets.US_ASCII), true);
                }
                return capture.get(5, TimeUnit.SECONDS);
            } finally {
                workers.shutdownNow();
            }
        }
    }

    private static void statusReportsProbedVersionProtocolAndPlayers() throws Exception {
        String json = "{\"version\":{\"name\":\"Dynamic Paper 99.7\",\"protocol\":999},"
                + "\"players\":{\"max\":13,\"online\":7},\"description\":{\"text\":\"live\"}}";
        try (ServerSocket backend = new ServerSocket(0, 5, LOOPBACK)) {
            ExecutorService workers = Executors.newSingleThreadExecutor();
            Future<?> answer = workers.submit(() -> answerStatus(backend, json));
            Properties p = base(backend.getLocalPort());
            p.setProperty("status.enabled", "true");
            p.setProperty("status.host", "127.0.0.1");
            p.setProperty("status.port", String.valueOf(freePort()));
            p.setProperty("status.motd", "Gateway status");
            try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(p)).start()) {
                String response;
                try (Socket http = new Socket()) {
                    http.connect(new InetSocketAddress(LOOPBACK, gateway.statusPort()), 3000);
                    http.setSoTimeout(3000);
                    http.getOutputStream().write(("GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    http.getOutputStream().flush();
                    response = new String(http.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                }
                String body = response.substring(response.indexOf("\r\n\r\n") + 4);
                answer.get(5, TimeUnit.SECONDS);
                expect(response.startsWith("HTTP/1.1 200 "), "status endpoint did not return 200");
                expect(body.contains("\"name\":\"Dynamic Paper 99.7\"")
                        && body.contains("\"protocol\":999")
                        && body.contains("\"online\":7")
                        && body.contains("\"max\":13"),
                        "status did not reflect probed backend data: " + body);
            } finally {
                workers.shutdownNow();
            }
        }
    }

    private static Properties base(int backendPort) throws IOException {
        Properties p = new Properties();
        p.setProperty("listen.host", "127.0.0.1");
        p.setProperty("listen.port", String.valueOf(freePort()));
        p.setProperty("backend.host", "127.0.0.1");
        p.setProperty("backend.port", String.valueOf(backendPort));
        p.setProperty("backend.timeout-ms", "2000");
        return p;
    }

    private static void statusReportsLivePaperSourceCounts() throws Exception {
        AtomicInteger online = new AtomicInteger(2);
        try (ServerSocket unusedBackend = new ServerSocket(0, 1, LOOPBACK)) {
            Properties p = base(unusedBackend.getLocalPort());
            p.setProperty("status.enabled", "true");
            p.setProperty("status.port", "0");
            p.setProperty("status.motd", "Live Paper status");
            WebSocketGateway.StatusSource source = () -> new BackendStatusProbe.Result(
                    "Paper 26.3", 777, online.get(), 42);
            try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(p), source).start()) {
                expect(gateway.statusPort() > 0, "status port 0 did not bind an ephemeral port");
                String first = getStatus(gateway.statusPort());
                expect(first.contains("\"name\":\"Paper 26.3\"")
                        && first.contains("\"protocol\":777")
                        && first.contains("\"online\":2")
                        && first.contains("\"max\":42")
                        && first.contains("\"text\":\"Live Paper status\""),
                        "status did not reflect the live source: " + first);
                online.set(5);
                String second = getStatus(gateway.statusPort());
                expect(second.contains("\"online\":5"), "status player count was cached: " + second);
            }
        }
    }

    private static String getStatus(int port) throws IOException {
        try (Socket http = new Socket()) {
            http.connect(new InetSocketAddress(LOOPBACK, port), 3000);
            http.setSoTimeout(3000);
            http.getOutputStream().write(("GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            http.getOutputStream().flush();
            String response = new String(http.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(response.startsWith("HTTP/1.1 200 "), "status endpoint did not return 200: " + response);
            return response.substring(response.indexOf("\r\n\r\n") + 4);
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, LOOPBACK)) {
            return probe.getLocalPort();
        }
    }

    private static Socket connectWebSocket(int port, String extraHeaders) throws IOException {
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(LOOPBACK, port), 3000);
        socket.setSoTimeout(3000);
        return upgradeWebSocket(socket, port, extraHeaders);
    }

    private static Socket upgradeWebSocket(Socket socket, int port, String extraHeaders)
            throws IOException {
        String key = Base64.getEncoder().encodeToString(new byte[] {
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
        });
        String request = "GET / HTTP/1.1\r\nHost: localhost:" + port + "\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n"
                + extraHeaders + "\r\n";
        socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
        socket.getOutputStream().flush();
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        while (matched < 4) {
            int next = socket.getInputStream().read();
            if (next < 0) {
                throw new IOException("gateway closed during upgrade");
            }
            head.write(next);
            byte[] end = {'\r', '\n', '\r', '\n'};
            matched = next == end[matched] ? matched + 1 : (next == '\r' ? 1 : 0);
        }
        expect(head.toString(StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 101 "),
                "gateway rejected WebSocket upgrade: " + head);
        return socket;
    }

    private static void sendFrame(OutputStream out, int opcode, byte[] payload, boolean mask) throws IOException {
        out.write(0x80 | opcode);
        if (payload.length < 126) {
            out.write((mask ? 0x80 : 0) | payload.length);
        } else {
            out.write((mask ? 0x80 : 0) | 126);
            out.write(payload.length >>> 8);
            out.write(payload.length);
        }
        if (mask) {
            byte[] key = { 0x12, 0x34, 0x56, 0x78 };
            out.write(key);
            for (int i = 0; i < payload.length; i++) {
                out.write(payload[i] ^ key[i % 4]);
            }
        } else {
            out.write(payload);
        }
        out.flush();
    }

    private record Frame(int firstByte, int opcode, byte[] payload) {
    }

    private static Frame readFrame(InputStream in) throws IOException {
        int first = in.read();
        int second = in.read();
        if (first < 0 || second < 0) {
            throw new IOException("gateway closed before a WebSocket frame");
        }
        long length = second & 0x7f;
        if (length == 126) {
            length = ((long) readByte(in) << 8) | readByte(in);
        } else if (length == 127) {
            length = 0;
            for (int i = 0; i < 8; i++) {
                length = (length << 8) | readByte(in);
            }
        }
        if (length > 1_000_000) {
            throw new IOException("unexpected frame length " + length);
        }
        byte[] payload = readExact(in, (int) length);
        return new Frame(first, first & 0x0f, payload);
    }

    private static int readByte(InputStream in) throws IOException {
        int value = in.read();
        if (value < 0) {
            throw new IOException("truncated WebSocket frame");
        }
        return value;
    }

    private static byte[] readExact(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(data, offset, length - offset);
            if (read < 0) {
                throw new IOException("truncated stream");
            }
            offset += read;
        }
        return data;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static void echoOnce(ServerSocket listener) {
        try (Socket socket = listener.accept()) {
            socket.setSoTimeout(3000);
            byte[] buffer = new byte[8192];
            boolean first = true;
            while (true) {
                int read;
                try {
                    read = socket.getInputStream().read(buffer);
                } catch (SocketTimeoutException ex) {
                    return;
                }
                if (read < 0) {
                    return;
                }
                byte[] echo = first
                        ? concat("ECHO:".getBytes(StandardCharsets.US_ASCII), Arrays.copyOf(buffer, read))
                        : Arrays.copyOf(buffer, read);
                first = false;
                socket.getOutputStream().write(echo);
                socket.getOutputStream().flush();
            }
        } catch (IOException ignored) {
        }
    }

    private static String readUntilMarker(ServerSocket listener, String marker) throws Exception {
        try (Socket socket = listener.accept()) {
            socket.setSoTimeout(3000);
            ByteArrayOutputStream seen = new ByteArrayOutputStream();
            byte[] markerBytes = marker.getBytes(StandardCharsets.US_ASCII);
            byte[] buffer = new byte[1024];
            while (!contains(seen.toByteArray(), markerBytes)) {
                int read = socket.getInputStream().read(buffer);
                if (read < 0) {
                    break;
                }
                seen.writeBytes(Arrays.copyOf(buffer, read));
            }
            return seen.toString(StandardCharsets.ISO_8859_1);
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static void answerStatus(ServerSocket listener, String json) {
        try (Socket socket = listener.accept()) {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            skipPacket(in);
            skipPacket(in);
            byte[] text = json.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            payload.write(0);
            writeVarInt(payload, text.length);
            payload.writeBytes(text);
            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            writeVarInt(frame, payload.size());
            frame.writeBytes(payload.toByteArray());
            socket.getOutputStream().write(frame.toByteArray());
            socket.getOutputStream().flush();
        } catch (IOException ignored) {
        }
    }

    private static void skipPacket(DataInputStream in) throws IOException {
        int length = 0;
        int shift = 0;
        for (int i = 0; i < 5; i++) {
            int b = in.readUnsignedByte();
            length |= (b & 0x7f) << shift;
            if ((b & 0x80) == 0) {
                break;
            }
            shift += 7;
            if (i == 4) {
                throw new IOException("VarInt too long");
            }
        }
        in.readFully(new byte[length]);
    }

    private static void writeVarInt(ByteArrayOutputStream out, int value) {
        int current = value;
        do {
            int b = current & 0x7f;
            current >>>= 7;
            out.write(current == 0 ? b : b | 0x80);
        } while (current != 0);
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
