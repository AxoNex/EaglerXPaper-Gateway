package gateway;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * A small HTTP server that exposes only {@code GET /status}. It is intentionally
 * status-only: it does not accept WebSocket upgrades or Minecraft connections.
 */
public final class StatusHttpServer implements AutoCloseable {
    private static final int MAX_REQUEST_HEAD_BYTES = 8192;

    @FunctionalInterface
    public interface StatusProvider {
        MinecraftStatus currentStatus() throws IOException;
    }

    private final InetAddress bindAddress;
    private final int port;
    private final StatusProvider provider;
    private final ExecutorService workers = Executors.newCachedThreadPool(runnable -> {
        Thread thread = new Thread(runnable, "gateway-status-http");
        thread.setDaemon(true);
        return thread;
    });
    private volatile ServerSocket listener;
    private Thread acceptThread;

    public StatusHttpServer(InetAddress bindAddress, int port, StatusProvider provider) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port outside 0..65535");
        }
        this.port = port;
        this.provider = Objects.requireNonNull(provider, "provider");
    }

    /** Binds the socket and starts accepting HTTP requests. */
    public synchronized StatusHttpServer start() throws IOException {
        if (listener != null) {
            throw new IllegalStateException("status server already started");
        }
        ServerSocket socket = new ServerSocket();
        socket.setReuseAddress(true);
        socket.bind(new InetSocketAddress(bindAddress, port), 16);
        listener = socket;
        acceptThread = new Thread(this::acceptLoop, "gateway-status-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        return this;
    }

    public int localPort() {
        ServerSocket socket = listener;
        if (socket == null) {
            throw new IllegalStateException("status server is not started");
        }
        return socket.getLocalPort();
    }

    private void acceptLoop() {
        while (true) {
            try {
                Socket client = listener.accept();
                workers.execute(() -> serve(client));
            } catch (SocketException closed) {
                return;
            } catch (IOException | RuntimeException failure) {
                if (listener == null || listener.isClosed()) {
                    return;
                }
            }
        }
    }

    private void serve(Socket client) {
        try (Socket socket = client) {
            socket.setSoTimeout(5000);
            InputStream input = socket.getInputStream();
            OutputStream output = socket.getOutputStream();
            RequestLine request;
            try {
                request = parseRequestLine(readRequestHead(input));
            } catch (IOException malformed) {
                writeResponse(output, 400, "Bad Request", error("bad_request"));
                return;
            }
            if (!"GET".equals(request.method())) {
                writeResponse(output, 405, "Method Not Allowed", error("method_not_allowed"));
                return;
            }
            if (!"/status".equals(request.target())) {
                writeResponse(output, 404, "Not Found", error("not_found"));
                return;
            }
            try {
                byte[] json = provider.currentStatus().toJson().getBytes(StandardCharsets.UTF_8);
                writeResponse(output, 200, "OK", json);
            } catch (IOException | RuntimeException backendFailure) {
                writeResponse(output, 503, "Service Unavailable", error("backend_unavailable"));
            }
        } catch (IOException ignored) {
            // One failed HTTP client must never stop the listener.
        }
    }

    private record RequestLine(String method, String target) {
    }

    private static RequestLine parseRequestLine(byte[] head) throws IOException {
        String text = new String(head, StandardCharsets.ISO_8859_1);
        int lineEnd = text.indexOf("\r\n");
        String requestLine = lineEnd < 0 ? text : text.substring(0, lineEnd);
        String[] parts = requestLine.split(" ", -1);
        if (parts.length != 3 || parts[1].isEmpty() || !parts[1].startsWith("/")
                || !parts[2].startsWith("HTTP/1.")) {
            throw new IOException("Malformed request line");
        }
        return new RequestLine(parts[0], parts[1]);
    }

    private static byte[] readRequestHead(InputStream input) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        while (head.size() < MAX_REQUEST_HEAD_BYTES) {
            int b = input.read();
            if (b < 0) {
                throw new IOException("Incomplete request head");
            }
            head.write(b);
            if ((matched == 0 || matched == 2) && b == '\r') {
                matched++;
            } else if ((matched == 1 || matched == 3) && b == '\n') {
                matched++;
                if (matched == 4) {
                    return head.toByteArray();
                }
            } else {
                matched = b == '\r' ? 1 : 0;
            }
        }
        throw new IOException("Request head too large");
    }

    private static byte[] error(String code) {
        return ("{\"error\":\"" + code + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    private static void writeResponse(OutputStream output, int status, String reason, byte[] body)
            throws IOException {
        String headers = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Cache-Control: no-store\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "Connection: close\r\n\r\n";
        output.write(headers.getBytes(StandardCharsets.ISO_8859_1));
        output.write(body);
        output.flush();
    }

    @Override
    public synchronized void close() throws IOException {
        ServerSocket socket = listener;
        listener = null;
        if (socket != null) {
            socket.close();
        }
        workers.shutdownNow();
    }
}
