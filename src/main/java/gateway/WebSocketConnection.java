package gateway;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * A connected WebSocket session after the HTTP upgrade. It accepts binary messages only,
 * reassembles fragments, answers pings, and enforces message-size limits before buffering.
 * Eagler framing and Minecraft packet handling are intentionally outside this class.
 */
public final class WebSocketConnection implements Closeable {
    private final InputStream input;
    private final OutputStream output;
    private final WebSocketHandshake.Request request;
    private final int maxFrameBytes;
    private final int maxMessageBytes;
    private boolean closeSent;

    private WebSocketConnection(InputStream input, OutputStream output, WebSocketHandshake.Request request,
            int maxFrameBytes, int maxMessageBytes) {
        this.input = input;
        this.output = output;
        this.request = request;
        this.maxFrameBytes = maxFrameBytes;
        this.maxMessageBytes = maxMessageBytes;
    }

    public static WebSocketConnection upgrade(InputStream input, OutputStream output,
            int maxHeadBytes, int maxFrameBytes, int maxMessageBytes) throws IOException {
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(output, "output");
        if (maxMessageBytes < 0) {
            throw new IllegalArgumentException("maxMessageBytes cannot be negative");
        }
        WebSocketHandshake.Request request = WebSocketHandshake.parse(
                WebSocketHandshake.readRequestHead(input, maxHeadBytes));
        String response = WebSocketHandshake.accept(request);
        output.write(response.getBytes(StandardCharsets.ISO_8859_1));
        output.flush();
        return new WebSocketConnection(input, output, request, maxFrameBytes, maxMessageBytes);
    }

    /** The accepted HTTP upgrade request, including its headers. */
    public WebSocketHandshake.Request request() {
        return request;
    }

    /** Returns the next complete binary message, or null after a close frame/clean EOF. */
    public byte[] readBinaryMessage() throws IOException {
        ByteArrayOutputStream fragments = null;
        while (true) {
            WebSocketFrameCodec.Frame frame = WebSocketFrameCodec.readClientFrame(input, maxFrameBytes);
            if (frame == null) {
                return null;
            }
            switch (frame.opcode()) {
                case WebSocketFrameCodec.OPCODE_PING -> {
                    sendControl(WebSocketFrameCodec.OPCODE_PONG, frame.payload());
                    continue;
                }
                case WebSocketFrameCodec.OPCODE_PONG -> {
                    continue;
                }
                case WebSocketFrameCodec.OPCODE_CLOSE -> {
                    if (frame.payload().length == 1) {
                        fail(1002, "Invalid close payload");
                    }
                    if (!closeSent) {
                        closeSent = true;
                        WebSocketFrameCodec.writeServerFrame(output, true, WebSocketFrameCodec.OPCODE_CLOSE, frame.payload());
                    }
                    return null;
                }
                case WebSocketFrameCodec.OPCODE_TEXT -> fail(1003, "Binary messages required");
                case WebSocketFrameCodec.OPCODE_BINARY -> {
                    if (fragments != null) {
                        fail(1002, "New data frame during fragmented message");
                    }
                    if (frame.fin()) {
                        if (frame.payload().length > maxMessageBytes) {
                            fail(1009, "Message exceeds configured limit");
                        }
                        return frame.payload();
                    }
                    fragments = new ByteArrayOutputStream(Math.min(frame.payload().length, 8192));
                    append(fragments, frame.payload());
                    continue;
                }
                case WebSocketFrameCodec.OPCODE_CONTINUATION -> {
                    if (fragments == null) {
                        fail(1002, "Unexpected continuation frame");
                    }
                    append(fragments, frame.payload());
                    if (frame.fin()) {
                        return fragments.toByteArray();
                    }
                    continue;
                }
                default -> fail(1002, "Unexpected opcode");
            }
        }
    }

    public synchronized void sendBinary(byte[] payload) throws IOException {
        Objects.requireNonNull(payload, "payload");
        if (closeSent) {
            throw new IOException("WebSocket close has already been sent");
        }
        WebSocketFrameCodec.writeServerFrame(output, true, WebSocketFrameCodec.OPCODE_BINARY, payload);
    }

    /** Sends a normal close and is idempotent. The underlying streams remain owned by the caller. */
    @Override
    public synchronized void close() throws IOException {
        if (!closeSent) {
            closeSent = true;
            WebSocketFrameCodec.writeServerFrame(output, true, WebSocketFrameCodec.OPCODE_CLOSE,
                    new byte[]{0x03, (byte) 0xE8});
        }
    }

    private void append(ByteArrayOutputStream fragments, byte[] payload) throws IOException {
        if ((long) fragments.size() + payload.length > maxMessageBytes) {
            fail(1009, "Message exceeds configured limit");
        }
        fragments.writeBytes(payload);
    }

    private synchronized void sendControl(int opcode, byte[] payload) throws IOException {
        if (!closeSent) {
            WebSocketFrameCodec.writeServerFrame(output, true, opcode, payload);
        }
    }

    private synchronized void fail(int code, String reason) throws IOException {
        if (!closeSent) {
            closeSent = true;
            byte[] text = reason.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            payload.write((code >>> 8) & 0xFF);
            payload.write(code & 0xFF);
            payload.writeBytes(text);
            WebSocketFrameCodec.writeServerFrame(output, true, WebSocketFrameCodec.OPCODE_CLOSE, payload.toByteArray());
        }
        throw new ProtocolException(reason);
    }
}
