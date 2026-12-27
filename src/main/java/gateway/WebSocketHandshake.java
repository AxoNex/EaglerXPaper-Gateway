package gateway;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/** Strict HTTP/1.1 WebSocket upgrade parsing for the browser-facing listener. */
public final class WebSocketHandshake {
    private static final String ACCEPT_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    public static final int DEFAULT_MAX_HEAD_BYTES = 16 * 1024;

    public record Request(String method, String target, String httpVersion, Map<String, List<String>> headers) {
        public Optional<String> singleHeader(String name) {
            List<String> values = headers.get(name.toLowerCase(Locale.ROOT));
            if (values == null || values.size() != 1) {
                return Optional.empty();
            }
            return Optional.of(values.get(0));
        }
    }

    private WebSocketHandshake() {
    }

    /**
     * Reads only the HTTP head. The stream must be positioned at the first request byte;
     * bytes after CRLFCRLF are left unread for the WebSocket frame codec.
     */
    public static byte[] readRequestHead(InputStream input, int maxBytes) throws IOException {
        Objects.requireNonNull(input, "input");
        if (maxBytes < 4) {
            throw new IllegalArgumentException("maxBytes must be at least 4");
        }
        ByteArrayOutputStream head = new ByteArrayOutputStream(512);
        while (true) {
            int next = input.read();
            if (next < 0) {
                throw new java.io.EOFException("HTTP head ended before CRLFCRLF");
            }
            head.write(next);
            if (head.size() > maxBytes) {
                throw new ProtocolException("HTTP head exceeds configured limit");
            }
            byte[] bytes = head.toByteArray();
            int n = bytes.length;
            if (n >= 4 && bytes[n - 4] == '\r' && bytes[n - 3] == '\n'
                    && bytes[n - 2] == '\r' && bytes[n - 1] == '\n') {
                return bytes;
            }
        }
    }

    public static Request parse(byte[] rawHead) throws ProtocolException {
        Objects.requireNonNull(rawHead, "rawHead");
        String head = new String(rawHead, StandardCharsets.ISO_8859_1);
        if (!head.endsWith("\r\n\r\n")) {
            throw new ProtocolException("Incomplete HTTP head");
        }
        String[] lines = head.substring(0, head.length() - 4).split("\r\n", -1);
        if (lines.length == 0) {
            throw new ProtocolException("Missing request line");
        }
        String[] requestLine = lines[0].split(" ", -1);
        if (requestLine.length != 3) {
            throw new ProtocolException("Malformed request line");
        }
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty() || line.charAt(0) == ' ' || line.charAt(0) == '\t') {
                throw new ProtocolException("Obsolete or empty header line");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new ProtocolException("Malformed header");
            }
            String name = line.substring(0, colon);
            if (!name.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) {
                throw new ProtocolException("Invalid header name");
            }
            String value = line.substring(colon + 1).trim();
            headers.computeIfAbsent(name.toLowerCase(Locale.ROOT), ignored -> new ArrayList<>()).add(value);
        }
        return new Request(requestLine[0], requestLine[1], requestLine[2], headers);
    }

    /** Validates the upgrade and returns the complete 101 response, without HTTP bodies. */
    public static String accept(Request request) throws ProtocolException {
        Objects.requireNonNull(request, "request");
        if (!"GET".equals(request.method())) {
            throw new ProtocolException("WebSocket upgrade requires GET");
        }
        if (!request.target().startsWith("/")) {
            throw new ProtocolException("WebSocket request target must be origin-form");
        }
        if (!"HTTP/1.1".equals(request.httpVersion())) {
            throw new ProtocolException("WebSocket upgrade requires HTTP/1.1");
        }
        String host = request.singleHeader("Host").orElse("");
        if (host.isEmpty() || containsControl(host)) {
            throw new ProtocolException("Missing or invalid Host header");
        }
        String upgrade = request.singleHeader("Upgrade").orElse("");
        if (!hasToken(upgrade, "websocket")) {
            throw new ProtocolException("Upgrade header must be websocket");
        }
        String connection = String.join(",", request.headers().getOrDefault("connection", List.of()));
        if (!hasToken(connection, "Upgrade")) {
            throw new ProtocolException("Connection header must include Upgrade");
        }
        if (!"13".equals(request.singleHeader("Sec-WebSocket-Version").orElse(""))) {
            throw new ProtocolException("Unsupported WebSocket version");
        }
        String key = request.singleHeader("Sec-WebSocket-Key").orElse("").trim();
        final byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(key);
        } catch (IllegalArgumentException ex) {
            throw new ProtocolException("Invalid Sec-WebSocket-Key");
        }
        if (decoded.length != 16) {
            throw new ProtocolException("Sec-WebSocket-Key must decode to 16 bytes");
        }
        String accept;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            accept = Base64.getEncoder().encodeToString(
                    sha1.digest((key + ACCEPT_GUID).getBytes(StandardCharsets.ISO_8859_1)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-1 is required by RFC 6455", ex);
        }
        return "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
    }

    private static boolean hasToken(String header, String wanted) {
        for (String token : header.split(",")) {
            if (token.trim().equalsIgnoreCase(wanted)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < 0x20 || value.charAt(i) == 0x7f) {
                return true;
            }
        }
        return false;
    }
}
