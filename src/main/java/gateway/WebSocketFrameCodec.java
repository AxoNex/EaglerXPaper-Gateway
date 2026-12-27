package gateway;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ProtocolException;
import java.util.Objects;

/**
 * Bounded RFC 6455 frame reader/writer. It handles framing only; Eagler handshakes,
 * encryption, compression, and packet translation remain separate layers.
 */
public final class WebSocketFrameCodec {
    public static final int OPCODE_CONTINUATION = 0x0;
    public static final int OPCODE_TEXT = 0x1;
    public static final int OPCODE_BINARY = 0x2;
    public static final int OPCODE_CLOSE = 0x8;
    public static final int OPCODE_PING = 0x9;
    public static final int OPCODE_PONG = 0xA;

    public record Frame(boolean fin, int opcode, byte[] payload) {
    }

    private WebSocketFrameCodec() {
    }

    /**
     * Reads one client frame. Client-to-server frames must be masked and control frames
     * must be unfragmented with a payload of at most 125 bytes. Returns null at clean EOF.
     */
    public static Frame readClientFrame(InputStream input, int maxPayloadBytes) throws IOException {
        Objects.requireNonNull(input, "input");
        if (maxPayloadBytes < 0) {
            throw new IllegalArgumentException("maxPayloadBytes cannot be negative");
        }
        int first = input.read();
        if (first < 0) {
            return null;
        }
        int second = input.read();
        if (second < 0) {
            throw new EOFException("Truncated WebSocket frame header");
        }
        boolean fin = (first & 0x80) != 0;
        if ((first & 0x70) != 0) {
            throw new ProtocolException("RSV bits are unsupported");
        }
        int opcode = first & 0x0F;
        if (opcode != OPCODE_CONTINUATION && opcode != OPCODE_TEXT && opcode != OPCODE_BINARY
                && opcode != OPCODE_CLOSE && opcode != OPCODE_PING && opcode != OPCODE_PONG) {
            throw new ProtocolException("Unknown WebSocket opcode");
        }
        boolean masked = (second & 0x80) != 0;
        if (!masked) {
            throw new ProtocolException("Client WebSocket frames must be masked");
        }
        long length = second & 0x7F;
        if (length == 126) {
            length = ((long) readByte(input) << 8) | readByte(input);
        } else if (length == 127) {
            length = 0;
            for (int i = 0; i < 8; i++) {
                length = (length << 8) | readByte(input);
            }
            if (length < 0) {
                throw new ProtocolException("Invalid WebSocket payload length");
            }
        }
        boolean control = opcode >= 0x8;
        if (control && (!fin || length > 125)) {
            throw new ProtocolException("Invalid fragmented or oversized control frame");
        }
        if (length > maxPayloadBytes) {
            throw new ProtocolException("WebSocket payload exceeds configured limit");
        }
        byte[] mask = input.readNBytes(4);
        if (mask.length != 4) {
            throw new EOFException("Truncated WebSocket mask");
        }
        byte[] payload = input.readNBytes((int) length);
        if (payload.length != length) {
            throw new EOFException("Truncated WebSocket payload");
        }
        for (int i = 0; i < payload.length; i++) {
            payload[i] ^= mask[i & 3];
        }
        return new Frame(fin, opcode, payload);
    }

    /** Writes one unmasked server frame. */
    public static void writeServerFrame(OutputStream output, boolean fin, int opcode, byte[] payload) throws IOException {
        Objects.requireNonNull(output, "output");
        Objects.requireNonNull(payload, "payload");
        if (opcode != OPCODE_CONTINUATION && opcode != OPCODE_TEXT && opcode != OPCODE_BINARY
                && opcode != OPCODE_CLOSE && opcode != OPCODE_PING && opcode != OPCODE_PONG) {
            throw new IllegalArgumentException("Unknown WebSocket opcode");
        }
        if (opcode >= 0x8 && (!fin || payload.length > 125)) {
            throw new IllegalArgumentException("Invalid control frame");
        }
        output.write((fin ? 0x80 : 0) | opcode);
        int length = payload.length;
        if (length <= 125) {
            output.write(length);
        } else if (length <= 0xFFFF) {
            output.write(126);
            output.write((length >>> 8) & 0xFF);
            output.write(length & 0xFF);
        } else {
            output.write(127);
            for (int shift = 56; shift >= 0; shift -= 8) {
                output.write((int) ((long) length >>> shift) & 0xFF);
            }
        }
        output.write(payload);
        output.flush();
    }

    private static int readByte(InputStream input) throws IOException {
        int value = input.read();
        if (value < 0) {
            throw new EOFException("Truncated WebSocket frame header");
        }
        return value;
    }
}
