package gateway;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Objects;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;

/**
 * Builds the JSON returned by a Minecraft status ping. The version name is always the
 * running server's reported version supplied by the platform adapter, never this
 * gateway's own version. The wire protocol number is kept as a separate field.
 */
public final class MinecraftStatus {
    private final String actualServerVersion;
    private final int protocol;
    private final String motd;
    private final int onlinePlayers;
    private final int maxPlayers;
    private final byte[] iconPng;

    public MinecraftStatus(
            String actualServerVersion,
            int protocol,
            String motd,
            int onlinePlayers,
            int maxPlayers,
            byte[] iconPng) {
        this.actualServerVersion = requireText(actualServerVersion, "actualServerVersion");
        if (protocol < 0) {
            throw new IllegalArgumentException("status.protocol must be configured from the running server");
        }
        if (onlinePlayers < 0 || maxPlayers < 0 || onlinePlayers > maxPlayers) {
            throw new IllegalArgumentException("Invalid player counts");
        }
        this.protocol = protocol;
        this.motd = Objects.requireNonNull(motd, "motd");
        this.onlinePlayers = onlinePlayers;
        this.maxPlayers = maxPlayers;
        this.iconPng = iconPng == null ? null : iconPng.clone();
    }

    /** Uses the version and protocol reported by the running backend, not gateway constants. */
    public static MinecraftStatus fromBackend(
            BackendStatusProbe.Result backend,
            String motd,
            int onlinePlayers,
            int maxPlayers,
            byte[] iconPng) {
        Objects.requireNonNull(backend, "backend");
        return new MinecraftStatus(
                backend.name(), backend.protocol(), motd, onlinePlayers, maxPlayers, iconPng);
    }

    /** Loads and validates the configured 64x64 PNG favicon, or returns null when unset. */
    public static byte[] loadIcon(Path configured) throws IOException {
        if (configured == null) {
            return null;
        }
        byte[] bytes = Files.readAllBytes(configured);
        BufferedImage image = ImageIO.read(new java.io.ByteArrayInputStream(bytes));
        if (image == null || image.getWidth() != 64 || image.getHeight() != 64) {
            throw new IOException("status.icon must be a readable 64x64 PNG");
        }
        return bytes;
    }

    public String toJson() {
        StringBuilder out = new StringBuilder(256);
        out.append("{\"version\":{\"name\":").append(quote(actualServerVersion))
                .append(",\"protocol\":").append(protocol).append("},\"players\":{\"max\":")
                .append(maxPlayers).append(",\"online\":").append(onlinePlayers)
                .append("},\"description\":{\"text\":").append(quote(motd)).append('}');
        if (iconPng != null) {
            out.append(",\"favicon\":\"data:image/png;base64,")
                    .append(Base64.getEncoder().encodeToString(iconPng)).append('"');
        }
        return out.append('}').toString();
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name);
        String trimmed = value.trim();
        if (trimmed.isEmpty() || trimmed.indexOf('\n') >= 0 || trimmed.indexOf('\r') >= 0) {
            throw new IllegalArgumentException(name + " must be a non-empty single-line value");
        }
        return trimmed;
    }

    static String quote(String value) {
        StringBuilder out = new StringBuilder(value.length() + 2).append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }
}
