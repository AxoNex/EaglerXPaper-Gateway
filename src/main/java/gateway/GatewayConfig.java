package gateway;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Properties;

/** Validated, immutable connection and status settings for a gateway instance. */
public final class GatewayConfig {
    public enum ProxyMode { OFF, V1, V2 }

    private final String listenHost;
    private final int listenPort;
    private final String backendHost;
    private final int backendPort;
    private final int connectTimeoutMillis;
    private final boolean tlsEnabled;
    private final Path certificateFile;
    private final Path privateKeyFile;
    private final ProxyMode proxyMode;
    private final List<String> trustedProxies;
    private final String trustedProxyHeader;
    private final String statusMotd;
    private final int statusProtocol;
    private final Path statusIconFile;
    private final boolean statusEnabled;
    private final String statusHost;
    private final int statusPort;

    private GatewayConfig(Properties properties) {
        listenHost = text(properties, "listen.host", "0.0.0.0");
        listenPort = port(properties, "listen.port", 8080);
        backendHost = text(properties, "backend.host", "127.0.0.1");
        backendPort = port(properties, "backend.port", 25565);
        connectTimeoutMillis = boundedInt(properties, "backend.timeout-ms", 5000, 100, 120000);
        tlsEnabled = bool(properties, "tls.enabled", false);
        certificateFile = tlsEnabled ? requiredPath(properties, "tls.certificate") : optionalPath(properties, "tls.certificate");
        privateKeyFile = tlsEnabled ? requiredPath(properties, "tls.private-key") : optionalPath(properties, "tls.private-key");
        proxyMode = proxyMode(text(properties, "proxy-protocol.mode", "off"));
        trustedProxies = List.copyOf(lines(properties, "trusted-proxies"));
        trustedProxyHeader = httpHeaderName(text(properties, "trusted-proxy.header", "x-real-ip"));
        statusMotd = text(properties, "status.motd", "A Minecraft gateway");
        statusProtocol = boundedInt(properties, "status.protocol", -1, -1, Integer.MAX_VALUE);
        statusIconFile = optionalPath(properties, "status.icon");
        statusEnabled = bool(properties, "status.enabled", false);
        statusHost = text(properties, "status.host", "127.0.0.1");
        statusPort = boundedInt(properties, "status.port", 8081, 0, 65535);
        if ((certificateFile == null) != (privateKeyFile == null) || tlsEnabled && certificateFile == null) {
            throw new IllegalArgumentException("TLS requires both tls.certificate and tls.private-key");
        }
        // PROXY output does not itself require trusted forwarding headers. An explicit
        // empty list is therefore valid: the gateway's own socket peer is the address.
    }

    public static GatewayConfig load(Properties properties) {
        return new GatewayConfig(Objects.requireNonNull(properties, "properties"));
    }

    public String listenHost() { return listenHost; }
    public int listenPort() { return listenPort; }
    public String backendHost() { return backendHost; }
    public int backendPort() { return backendPort; }
    public int connectTimeoutMillis() { return connectTimeoutMillis; }
    public boolean tlsEnabled() { return tlsEnabled; }
    public Path certificateFile() { return certificateFile; }
    public Path privateKeyFile() { return privateKeyFile; }
    public ProxyMode proxyMode() { return proxyMode; }
    public List<String> trustedProxies() { return trustedProxies; }
    public String trustedProxyHeader() { return trustedProxyHeader; }
    public String statusMotd() { return statusMotd; }
    public int statusProtocol() { return statusProtocol; }
    public Path statusIconFile() { return statusIconFile; }
    public boolean statusEnabled() { return statusEnabled; }
    public String statusHost() { return statusHost; }
    public int statusPort() { return statusPort; }

    private static String httpHeaderName(String raw) {
        String value = raw.toLowerCase(Locale.ROOT);
        if (!value.matches("[!#$%&'*+.^_`|~0-9a-z-]+")) {
            throw new IllegalArgumentException("Invalid HTTP header name: trusted-proxy.header");
        }
        return value;
    }

    private static String text(Properties p, String key, String fallback) {
        String raw = p.getProperty(key);
        if (raw == null) {
            return fallback;
        }
        String value = raw.trim();
        if (value.isEmpty() || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("Invalid value for " + key);
        }
        return value;
    }

    private static int port(Properties p, String key, int fallback) {
        return boundedInt(p, key, fallback, 1, 65535);
    }

    private static int boundedInt(Properties p, String key, int fallback, int min, int max) {
        String raw = p.getProperty(key);
        if (raw == null) {
            return fallback;
        }
        final int value;
        try {
            value = Integer.parseInt(raw.trim());
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Not an integer: " + key);
        }
        if (value < min || value > max) {
            throw new IllegalArgumentException("Out of range: " + key);
        }
        return value;
    }

    private static boolean bool(Properties p, String key, boolean fallback) {
        String raw = p.getProperty(key);
        if (raw == null) {
            return fallback;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new IllegalArgumentException("Expected true or false: " + key);
        };
    }

    private static ProxyMode proxyMode(String raw) {
        return switch (raw.toLowerCase(Locale.ROOT)) {
            case "off" -> ProxyMode.OFF;
            case "v1" -> ProxyMode.V1;
            case "v2" -> ProxyMode.V2;
            default -> throw new IllegalArgumentException("proxy-protocol.mode must be off, v1, or v2");
        };
    }

    private static Path optionalPath(Properties p, String key) {
        String raw = p.getProperty(key);
        return raw == null || raw.isBlank() ? null : Path.of(raw.trim());
    }

    private static Path requiredPath(Properties p, String key) {
        Path path = optionalPath(p, key);
        if (path == null) {
            throw new IllegalArgumentException("Missing required setting: " + key);
        }
        return path;
    }

    private static List<String> lines(Properties p, String key) {
        String raw = p.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (String line : raw.split("[,\\r\\n]+")) {
            String value = line.trim();
            if (!value.isEmpty()) {
                if (value.contains(" ")) {
                    throw new IllegalArgumentException("Invalid trusted proxy entry: " + value);
                }
                result.add(value);
            }
        }
        return result;
    }
}
