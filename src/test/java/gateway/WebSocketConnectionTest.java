package gateway;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** In-memory session tests: no sockets or real browser/Eagler client are involved. */
public final class WebSocketConnectionTest {
    private static final String VALID_HEAD = "GET / HTTP/1.1\r\n"
            + "Host: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    public static void main(String[] args) throws Exception {
        fragmentsPingAndBinary();
        rejectsTextAndUnexpectedContinuation();
        enforcesReassembledMessageLimit();
        echoesClose();
        System.out.println("WebSocketConnectionTest: PASS");
    }

    private static void fragmentsPingAndBinary() throws Exception {
        byte[] wire = concat(bytes(VALID_HEAD),
                masked(false, WebSocketFrameCodec.OPCODE_BINARY, bytes("abc")),
                masked(true, WebSocketFrameCodec.OPCODE_PING, bytes("p")),
                masked(false, WebSocketFrameCodec.OPCODE_CONTINUATION, bytes("def")),
                masked(true, WebSocketFrameCodec.OPCODE_CONTINUATION, bytes("ghi")));
        ByteArrayOutputStream serverOut = new ByteArrayOutputStream();
        WebSocketConnection connection = WebSocketConnection.upgrade(
                new ByteArrayInputStream(wire), serverOut, 4096, 16, 16);
        String response = new String(serverOut.toByteArray(), StandardCharsets.ISO_8859_1);
        check(response.contains(" 101 Switching Protocols\r\n") && response.endsWith("\r\n\r\n"), "upgrade response");

        serverOut.reset();
        check(new String(connection.readBinaryMessage(), StandardCharsets.US_ASCII).equals("abcdefghi"), "fragments reassembled");
        byte[] output = serverOut.toByteArray();
        check(output.length == 3 && (output[0] & 0xFF) == 0x8A && output[1] == 1 && output[2] == 'p', "ping answered with pong");
        check(connection.readBinaryMessage() == null, "clean EOF ends session");
    }

    private static void rejectsTextAndUnexpectedContinuation() throws Exception {
        expectProtocolError(masked(true, WebSocketFrameCodec.OPCODE_TEXT, bytes("text")), 1003);
        expectProtocolError(masked(true, WebSocketFrameCodec.OPCODE_CONTINUATION, bytes("orphan")), 1002);
    }

    private static void enforcesReassembledMessageLimit() throws Exception {
        byte[] wire = concat(bytes(VALID_HEAD),
                masked(false, WebSocketFrameCodec.OPCODE_BINARY, new byte[6]),
                masked(true, WebSocketFrameCodec.OPCODE_CONTINUATION, new byte[5]));
        ByteArrayOutputStream serverOut = new ByteArrayOutputStream();
        WebSocketConnection connection = WebSocketConnection.upgrade(new ByteArrayInputStream(wire), serverOut, 4096, 16, 10);
        serverOut.reset();
        boolean rejected = false;
        try {
            connection.readBinaryMessage();
        } catch (ProtocolException expected) {
            rejected = true;
        }
        check(rejected, "oversized message rejected");
        byte[] close = serverOut.toByteArray();
        check(close.length > 5 && (close[0] & 0xFF) == 0x88 && (close[1] & 0xFF) > 2
                && close[2] == 0x03 && (close[3] & 0xFF) == 0xF1, "1009 close sent before buffering");
    }

    private static void echoesClose() throws Exception {
        byte[] closePayload = {0x03, (byte) 0xE8};
        byte[] wire = concat(bytes(VALID_HEAD), masked(true, WebSocketFrameCodec.OPCODE_CLOSE, closePayload));
        ByteArrayOutputStream serverOut = new ByteArrayOutputStream();
        WebSocketConnection connection = WebSocketConnection.upgrade(new ByteArrayInputStream(wire), serverOut, 4096, 16, 16);
        serverOut.reset();
        check(connection.readBinaryMessage() == null, "close ends session");
        check(Arrays.equals(serverOut.toByteArray(), new byte[]{(byte) 0x88, 2, 0x03, (byte) 0xE8}), "close echoed");
        connection.close();
        check(serverOut.size() == 4, "close is idempotent");
    }

    private static void expectProtocolError(byte[] frame, int closeCode) throws Exception {
        byte[] wire = concat(bytes(VALID_HEAD), frame);
        ByteArrayOutputStream serverOut = new ByteArrayOutputStream();
        WebSocketConnection connection = WebSocketConnection.upgrade(new ByteArrayInputStream(wire), serverOut, 4096, 16, 16);
        serverOut.reset();
        boolean rejected = false;
        try {
            connection.readBinaryMessage();
        } catch (ProtocolException expected) {
            rejected = true;
        }
        check(rejected, "protocol error raised");
        List<Integer> codes = new ArrayList<>();
        byte[] out = serverOut.toByteArray();
        for (int i = 0; i + 3 < out.length; i++) {
            if ((out[i] & 0xFF) == 0x88) {
                codes.add(((out[i + 2] & 0xFF) << 8) | (out[i + 3] & 0xFF));
            }
        }
        check(codes.contains(closeCode), "close code " + closeCode + " emitted");
    }

    private static byte[] masked(boolean fin, int opcode, byte[] payload) {
        byte[] mask = {0x12, 0x34, 0x56, 0x78};
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((fin ? 0x80 : 0) | opcode);
        if (payload.length <= 125) {
            out.write(0x80 | payload.length);
        } else {
            out.write(0x80 | 126);
            out.write((payload.length >>> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        }
        out.writeBytes(mask);
        for (int i = 0; i < payload.length; i++) out.write(payload[i] ^ mask[i & 3]);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.writeBytes(part);
        return out.toByteArray();
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
