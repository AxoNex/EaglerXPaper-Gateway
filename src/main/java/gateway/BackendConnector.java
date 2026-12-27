package gateway;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.Optional;

/**
 * Opens ordinary TCP connections to the Paper/HAProxy side and optionally prefixes them
 * with a single PROXY protocol header. No packet content is inspected or modified.
 */
public final class BackendConnector {
    private final String host;
    private final int port;
    private final int timeoutMillis;
    private final GatewayConfig.ProxyMode proxyMode;

    public BackendConnector(GatewayConfig config) {
        Objects.requireNonNull(config, "config");
        this.host = config.backendHost();
        this.port = config.backendPort();
        this.timeoutMillis = config.connectTimeoutMillis();
        this.proxyMode = config.proxyMode();
    }

    /**
     * @param clientAddress the validated browser address and source port, or empty to let
     *                      the backend use the gateway's own socket address (required for
     *                      PROXY output)
     */
    public Socket connect(Optional<InetSocketAddress> clientAddress) throws IOException {
        Objects.requireNonNull(clientAddress, "clientAddress");
        Socket backend = new Socket();
        try {
            backend.connect(new InetSocketAddress(host, port), timeoutMillis);
            backend.setTcpNoDelay(true);
            if (proxyMode != GatewayConfig.ProxyMode.OFF) {
                InetSocketAddress source = clientAddress.orElseThrow(
                        () -> new IOException("A client address is required when PROXY protocol is enabled"));
                InetAddress client = source.getAddress();
                if (client == null || source.getPort() <= 0 || source.getPort() > 65535) {
                    throw new IOException("The PROXY client address must be resolved and include a source port");
                }
                InetAddress local = backend.getLocalAddress();
                InetSocketAddress destination = new InetSocketAddress(local, port);
                if (client instanceof java.net.Inet6Address != local instanceof java.net.Inet6Address) {
                    throw new IOException("PROXY address families differ; a mixed-family header is not emitted");
                }
                byte[] header = proxyMode == GatewayConfig.ProxyMode.V1
                        ? ProxyProtocolEncoder.version1(source, destination)
                        : ProxyProtocolEncoder.version2(source, destination);
                backend.getOutputStream().write(header);
                backend.getOutputStream().flush();
            }
            return backend;
        } catch (IOException | RuntimeException ex) {
            try {
                backend.close();
            } catch (IOException ignored) {
                // Preserve the original connection error.
            }
            throw ex;
        }
    }

    /**
     * Copies bytes in both directions until either peer closes. Client-to-backend bytes
     * are never emitted before the backend connection and optional PROXY header exist.
     */
    public static void relay(Socket client, Socket backend) throws IOException {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(backend, "backend");
        Thread upstream = new Thread(() -> copy(client, backend), "gateway-client-to-backend");
        Thread downstream = new Thread(() -> copy(backend, client), "gateway-backend-to-client");
        upstream.setDaemon(true);
        downstream.setDaemon(true);
        downstream.start();
        upstream.start();
        try {
            upstream.join();
            downstream.join();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IOException("Relay interrupted", ex);
        }
    }

    private static void copy(Socket source, Socket destination) {
        try (InputStream in = source.getInputStream(); OutputStream out = destination.getOutputStream()) {
            in.transferTo(out);
            out.flush();
        } catch (IOException ignored) {
            // A reset or normal close ends only this direction.
        } finally {
            closeQuietly(destination);
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }
}
