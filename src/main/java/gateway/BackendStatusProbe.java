package gateway;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Reads the version advertised by a running Minecraft server through the Server List Ping
 * handshake. The returned name is the backend's own answer; this class never substitutes a
 * gateway or plugin version.
 */
public final class BackendStatusProbe {
    private static final int MAX_PACKET_BYTES = 1_048_576;
    private static final int MAX_STRING_BYTES = 65_536;

    private BackendStatusProbe() {
    }

    public record Result(String name, int protocol, int onlinePlayers, int maxPlayers) {
        public Result {
            if (name == null || name.trim().isEmpty() || name.indexOf('\n') >= 0 || name.indexOf('\r') >= 0) {
                throw new IllegalArgumentException("Backend returned an invalid version name");
            }
            if (protocol < 0) {
                throw new IllegalArgumentException("Backend returned an invalid protocol number");
            }
            if (onlinePlayers < 0 || maxPlayers < 0 || onlinePlayers > maxPlayers) {
                throw new IllegalArgumentException("Backend returned invalid player counts");
            }
            name = name.trim();
        }

        public Result(String name, int protocol) {
            this(name, protocol, 0, 0);
        }
    }

    public static Result probe(String host, int port, int timeoutMillis) throws IOException {
        if (host == null || host.trim().isEmpty()) {
            throw new IllegalArgumentException("host must not be empty");
        }
        if (port < 1 || port > 65_535) {
            throw new IllegalArgumentException("port is outside 1..65535");
        }
        if (timeoutMillis < 100) {
            throw new IllegalArgumentException("timeout must be at least 100 ms");
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host.trim(), port), timeoutMillis);
            socket.setSoTimeout(timeoutMillis);
            OutputStream out = socket.getOutputStream();
            writePacket(out, handshake(host.trim(), port));
            writePacket(out, new byte[] { 0 });
            out.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            String json = readStatusJson(in);
            return parseVersion(json);
        }
    }

    private static byte[] handshake(String host, int port) throws IOException {
        byte[] hostBytes = host.getBytes(StandardCharsets.UTF_8);
        if (hostBytes.length > 255) {
            throw new IllegalArgumentException("host name is too long for the status handshake");
        }
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        writeVarInt(payload, 0);
        writeVarInt(payload, -1);
        writeVarInt(payload, hostBytes.length);
        payload.write(hostBytes);
        payload.write((port >>> 8) & 0xff);
        payload.write(port & 0xff);
        writeVarInt(payload, 1);
        return payload.toByteArray();
    }

    private static void writePacket(OutputStream out, byte[] payload) throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        writeVarInt(frame, payload.length);
        frame.write(payload);
        out.write(frame.toByteArray());
    }

    static void writeVarInt(ByteArrayOutputStream out, int value) {
        int current = value;
        do {
            int b = current & 0x7f;
            current >>>= 7;
            if (current != 0) {
                b |= 0x80;
            }
            out.write(b);
        } while (current != 0);
    }

    private static String readStatusJson(DataInputStream in) throws IOException {
        int packetLength = readVarInt(in);
        if (packetLength < 2 || packetLength > MAX_PACKET_BYTES) {
            throw new IOException("Invalid status packet length");
        }
        byte[] packet = new byte[packetLength];
        in.readFully(packet);
        int[] cursor = { 0 };
        int packetId = readVarInt(packet, cursor);
        if (packetId != 0) {
            throw new IOException("Unexpected status packet id " + packetId);
        }
        int stringLength = readVarInt(packet, cursor);
        if (stringLength < 2 || stringLength > MAX_STRING_BYTES || cursor[0] + stringLength > packet.length) {
            throw new IOException("Invalid status JSON length");
        }
        return new String(packet, cursor[0], stringLength, StandardCharsets.UTF_8);
    }

    private static int readVarInt(DataInputStream in) throws IOException {
        int value = 0;
        for (int i = 0; i < 5; i++) {
            int b = in.readUnsignedByte();
            value |= (b & 0x7f) << (7 * i);
            if ((b & 0x80) == 0) {
                return value;
            }
        }
        throw new IOException("VarInt is too long");
    }

    private static int readVarInt(byte[] data, int[] cursor) throws IOException {
        int value = 0;
        for (int i = 0; i < 5; i++) {
            if (cursor[0] >= data.length) {
                throw new EOFException("Truncated VarInt");
            }
            int b = data[cursor[0]++] & 0xff;
            value |= (b & 0x7f) << (7 * i);
            if ((b & 0x80) == 0) {
                return value;
            }
        }
        throw new IOException("VarInt is too long");
    }

    /** Extracts the backend's top-level version and player counts. */
    static Result parseVersion(String json) throws IOException {
        Objects.requireNonNull(json, "json");
        JsonReader reader = new JsonReader(json);
        reader.skipWhitespace();
        reader.expect('{');
        String name = null;
        Integer protocol = null;
        Integer onlinePlayers = null;
        Integer maxPlayers = null;
        while (reader.consumeIf('}') == false) {
            String key = reader.readString();
            reader.expect(':');
            if ("version".equals(key)) {
                reader.skipWhitespace();
                reader.expect('{');
                while (reader.consumeIf('}') == false) {
                    String field = reader.readString();
                    reader.expect(':');
                    if ("name".equals(field)) {
                        name = reader.readString();
                    } else if ("protocol".equals(field)) {
                        protocol = reader.readInt();
                    } else {
                        reader.skipValue();
                    }
                    if (reader.consumeIf('}') == false) {
                        reader.expect(',');
                    } else {
                        break;
                    }
                }
            } else if ("players".equals(key)) {
                reader.skipWhitespace();
                reader.expect('{');
                while (reader.consumeIf('}') == false) {
                    String field = reader.readString();
                    reader.expect(':');
                    if ("online".equals(field)) {
                        onlinePlayers = reader.readInt();
                    } else if ("max".equals(field)) {
                        maxPlayers = reader.readInt();
                    } else {
                        reader.skipValue();
                    }
                    if (reader.consumeIf('}') == false) {
                        reader.expect(',');
                    } else {
                        break;
                    }
                }
            } else {
                reader.skipValue();
            }
            if (reader.consumeIf('}') == false) {
                reader.expect(',');
            } else {
                break;
            }
        }
        if (name == null || protocol == null) {
            throw new IOException("Backend status omitted version.name or version.protocol");
        }
        if (onlinePlayers == null || maxPlayers == null) {
            throw new IOException("Backend status omitted players.online or players.max");
        }
        if (onlinePlayers < 0 || maxPlayers < 0 || onlinePlayers > maxPlayers) {
            throw new IOException("Backend status returned invalid player counts");
        }
        return new Result(name, protocol, onlinePlayers, maxPlayers);
    }

    private static final class JsonReader {
        private final String text;
        private int pos;

        JsonReader(String text) {
            this.text = text;
        }

        void skipWhitespace() {
            while (pos < text.length() && Character.isWhitespace(text.charAt(pos))) {
                pos++;
            }
        }

        boolean consumeIf(char expected) {
            skipWhitespace();
            if (pos < text.length() && text.charAt(pos) == expected) {
                pos++;
                return true;
            }
            return false;
        }

        void expect(char expected) throws IOException {
            if (!consumeIf(expected)) {
                throw new IOException("Malformed backend status JSON");
            }
        }

        String readString() throws IOException {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (pos < text.length()) {
                char c = text.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c == '\\') {
                    if (pos >= text.length()) {
                        break;
                    }
                    char e = text.charAt(pos++);
                    switch (e) {
                        case '"', '\\', '/' -> out.append(e);
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> {
                            if (pos + 4 > text.length()) {
                                throw new IOException("Truncated unicode escape");
                            }
                            try {
                                out.append((char) Integer.parseInt(text.substring(pos, pos + 4), 16));
                            } catch (NumberFormatException ex) {
                                throw new IOException("Invalid unicode escape", ex);
                            }
                            pos += 4;
                        }
                        default -> throw new IOException("Invalid escape in backend status JSON");
                    }
                } else {
                    out.append(c);
                }
            }
            throw new IOException("Unterminated string in backend status JSON");
        }

        int readInt() throws IOException {
            skipWhitespace();
            int start = pos;
            if (pos < text.length() && text.charAt(pos) == '-') {
                pos++;
            }
            while (pos < text.length() && Character.isDigit(text.charAt(pos))) {
                pos++;
            }
            if (start == pos || (pos == start + 1 && text.charAt(start) == '-')) {
                throw new IOException("Invalid integer in backend status JSON");
            }
            try {
                return Integer.parseInt(text.substring(start, pos));
            } catch (NumberFormatException ex) {
                throw new IOException("Integer out of range in backend status JSON", ex);
            }
        }

        void skipValue() throws IOException {
            skipWhitespace();
            if (pos >= text.length()) {
                throw new IOException("Truncated backend status JSON");
            }
            char c = text.charAt(pos);
            if (c == '"') {
                readString();
            } else if (c == '{') {
                pos++;
                if (consumeIf('}')) {
                    return;
                }
                while (true) {
                    readString();
                    expect(':');
                    skipValue();
                    if (consumeIf('}')) {
                        return;
                    }
                    expect(',');
                }
            } else if (c == '[') {
                pos++;
                if (consumeIf(']')) {
                    return;
                }
                while (true) {
                    skipValue();
                    if (consumeIf(']')) {
                        return;
                    }
                    expect(',');
                }
            } else {
                int start = pos;
                while (pos < text.length() && ",}] \t\r\n".indexOf(text.charAt(pos)) < 0) {
                    pos++;
                }
                if (start == pos) {
                    throw new IOException("Malformed backend status JSON");
                }
            }
        }
    }
}
