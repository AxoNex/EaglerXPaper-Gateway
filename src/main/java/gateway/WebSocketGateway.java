package gateway;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/**
 * Browser-facing WebSocket listener with a fixed TCP backend. Optional TLS terminates at
 * this listener. Each WebSocket binary message is relayed to the backend byte stream and
 * backend bytes are returned as binary messages (the WebCraft raw bridge).
 *
 * <p>This relay does not parse or authenticate the Minecraft/Eagler protocol. Online-mode
 * authentication belongs to the Minecraft server behind it. A trusted forwarding header
 * is honored only when the immediate TCP peer matches {@code trusted-proxies}; the
 * backend still receives PROXY v1/v2 only when explicitly configured.</p>
 */
public final class WebSocketGateway implements AutoCloseable {
    private static final int MAX_HEAD = 8192;
    private static final int MAX_FRAME = 4 * 1024 * 1024;
    private static final int MAX_MESSAGE = 8 * 1024 * 1024;
    private static final int MAX_CHUNK = 16 * 1024;

    private final GatewayConfig config;
    private final StatusSource statusSource;
    private final ServerSocket listener;
    private final StatusHttpServer statusServer;
    private final byte[] statusIcon;
    private final TrustedProxies trustedProxies;
    private final Set<Socket> clients = ConcurrentHashMap.newKeySet();
    private final ExecutorService sessions = Executors.newCachedThreadPool(task -> {
        Thread thread = new Thread(task, "gateway-websocket-session");
        thread.setDaemon(true);
        return thread;
    });
    private final AtomicBoolean running = new AtomicBoolean();

    /** Supplies the live server metrics used by the status response. */
    @FunctionalInterface
    public interface StatusSource {
        BackendStatusProbe.Result sample() throws IOException;
    }

    public WebSocketGateway(GatewayConfig config) throws IOException {
        this(config, backendStatusSource(Objects.requireNonNull(config, "config")));
    }

    public WebSocketGateway(GatewayConfig config, StatusSource statusSource) throws IOException {
        this.config = Objects.requireNonNull(config, "config");
        this.statusSource = Objects.requireNonNull(statusSource, "statusSource");
        SSLContext tlsContext = null;
        if (config.tlsEnabled()) {
            try {
                tlsContext = TlsSupport.serverContext(config.certificateFile(), config.privateKeyFile());
            } catch (GeneralSecurityException ex) {
                throw new IOException("Unable to initialize TLS: " + ex.getMessage(), ex);
            }
        }
        ServerSocket bound = tlsContext == null
                ? new ServerSocket()
                : (ServerSocket) tlsContext.getServerSocketFactory().createServerSocket();
        try {
            bound.setReuseAddress(true);
            bound.bind(new InetSocketAddress(InetAddress.getByName(config.listenHost()), config.listenPort()));
            byte[] icon = config.statusEnabled()
                    ? MinecraftStatus.loadIcon(config.statusIconFile()) : null;
            StatusHttpServer status = config.statusEnabled()
                    ? new StatusHttpServer(InetAddress.getByName(config.statusHost()), config.statusPort(),
                            this::currentStatus)
                    : null;
            TrustedProxies proxies = new TrustedProxies();
            for (String cidr : config.trustedProxies()) {
                proxies.trust(cidr);
            }
            this.listener = bound;
            this.statusIcon = icon;
            this.statusServer = status;
            this.trustedProxies = proxies;
        } catch (IOException | RuntimeException ex) {
            try {
                bound.close();
            } catch (IOException ignored) {
            }
            throw ex;
        }
    }

    private static StatusSource backendStatusSource(GatewayConfig config) {
        return () -> BackendStatusProbe.probe(
                config.backendHost(), config.backendPort(), config.connectTimeoutMillis());
    }

    public int localPort() {
        return listener.getLocalPort();
    }

    /** Actual bound status listener port, or -1 when status is disabled. */
    public int statusPort() {
        return statusServer == null ? -1 : statusServer.localPort();
    }

    /** Current status is sampled from the configured live source on each request. */
    public MinecraftStatus currentStatus() throws IOException {
        BackendStatusProbe.Result backend = statusSource.sample();
        return MinecraftStatus.fromBackend(backend, config.statusMotd(),
                backend.onlinePlayers(), backend.maxPlayers(), statusIcon);
    }

    public synchronized WebSocketGateway start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            throw new IllegalStateException("Gateway already started");
        }
        try {
            if (statusServer != null) {
                statusServer.start();
            }
        } catch (IOException ex) {
            running.set(false);
            try {
                listener.close();
            } catch (IOException ignored) {
            }
            if (statusServer != null) {
                try {
                    statusServer.close();
                } catch (IOException ignored) {
                }
            }
            sessions.shutdownNow();
            throw ex;
        }
        Thread accept = new Thread(this::acceptLoop, "gateway-websocket-accept");
        accept.setDaemon(true);
        accept.start();
        return this;
    }

    private void acceptLoop() {
        while (running.get()) {
            Socket client = null;
            try {
                client = listener.accept();
                clients.add(client);
                Socket accepted = client;
                sessions.execute(() -> serve(accepted));
            } catch (SocketException ex) {
                if (!running.get()) {
                    return;
                }
            } catch (IOException ex) {
                if (!running.get()) {
                    return;
                }
            } catch (RejectedExecutionException ex) {
                if (client != null) {
                    closeQuietly(client);
                    clients.remove(client);
                }
                if (!running.get()) {
                    return;
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: gateway.WebSocketGateway <gateway.properties>");
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(args[0]))) {
            properties.load(in);
        }
        try (WebSocketGateway gateway = new WebSocketGateway(GatewayConfig.load(properties)).start()) {
            System.out.println((gateway.listener instanceof javax.net.ssl.SSLServerSocket ? "Secure" : "Plain")
                    + " WebSocket relay listening on " + gateway.listener.getLocalSocketAddress()
                    + (gateway.statusServer == null ? "" : "; status on port " + gateway.statusServer.localPort()));
            new CountDownLatch(1).await();
        }
    }

    private void serve(Socket client) {
        try {
            try (Socket socket = client) {
                socket.setTcpNoDelay(true);
                socket.setSoTimeout(config.connectTimeoutMillis());
                if (socket instanceof SSLSocket ssl) {
                    ssl.setUseClientMode(false);
                    ssl.startHandshake();
                }
                InputStream input = socket.getInputStream();
                java.io.OutputStream output = socket.getOutputStream();
                WebSocketConnection websocket = WebSocketConnection.upgrade(
                        input, output, MAX_HEAD, MAX_FRAME, MAX_MESSAGE);
                socket.setSoTimeout(0);
                Optional<InetSocketAddress> source = resolveSource(socket, websocket.request());
                try (Socket backend = new BackendConnector(config).connect(source)) {
                    Thread forward = new Thread(() -> forwardBackend(backend, websocket),
                            "gateway-backend-to-websocket");
                    forward.setDaemon(true);
                    forward.start();
                    try {
                        while (true) {
                            byte[] message = websocket.readBinaryMessage();
                            if (message == null) {
                                break;
                            }
                            backend.getOutputStream().write(message);
                            backend.getOutputStream().flush();
                        }
                    } catch (IOException | RuntimeException ignored) {
                        // Either peer going away terminates this session.
                    } finally {
                        closeQuietly(backend);
                    }
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // A failed handshake, TLS negotiation, or backend connection closes only this client.
        } finally {
            clients.remove(client);
            closeQuietly(client);
        }
    }

    private Optional<InetSocketAddress> resolveSource(Socket client, WebSocketHandshake.Request request) {
        InetSocketAddress peer = (InetSocketAddress) client.getRemoteSocketAddress();
        if (peer == null || peer.getAddress() == null || config.trustedProxies().isEmpty()) {
            return Optional.ofNullable(peer);
        }
        Map<String, String> headers = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : request.headers().entrySet()) {
            // Multiple header lines become a comma-containing value, which TrustedProxies rejects.
            headers.put(entry.getKey(), String.join(",", entry.getValue()));
        }
        Optional<InetAddress> forwarded = trustedProxies.resolve(
                peer.getAddress(), headers, config.trustedProxyHeader());
        // HTTP forwarding headers carry the client address, not an authenticated source port.
        // Keep the immediate connection's nonzero port so PROXY v1/v2 remains well formed;
        // the backend uses the forwarded address, never this port for identity.
        return forwarded.isPresent()
                ? Optional.of(new InetSocketAddress(forwarded.get(), peer.getPort()))
                : Optional.of(peer);
    }

    private static void forwardBackend(Socket backend, WebSocketConnection websocket) {
        try {
            byte[] buffer = new byte[MAX_CHUNK];
            int read;
            while ((read = backend.getInputStream().read(buffer)) >= 0) {
                if (read == 0) {
                    continue;
                }
                websocket.sendBinary(Arrays.copyOf(buffer, read));
            }
        } catch (IOException | RuntimeException ignored) {
        } finally {
            try {
                websocket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    @Override
    public synchronized void close() throws IOException {
        running.set(false);
        listener.close();
        if (statusServer != null) {
            statusServer.close();
        }
        for (Socket client : clients) {
            closeQuietly(client);
        }
        clients.clear();
        sessions.shutdownNow();
    }
}
