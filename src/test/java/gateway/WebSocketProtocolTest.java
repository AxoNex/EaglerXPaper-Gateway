package gateway;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Tests for strict upgrade validation and bounded frame framing. */
public final class WebSocketProtocolTest {
    public static void main(String[] args) throws Exception {
        handshake();
        frameRoundTrip();
        rejectsInvalidFrames();
        System.out.println("WebSocketProtocolTest: PASS");
    }

    private static void handshake() throws Exception {
        String head = "GET / HTTP/1.1\r\n"
                + "Host: example.test\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: keep-alive, Upgrade\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        byte[] wire = (head + "after-head").getBytes(StandardCharsets.ISO_8859_1);
        ByteArrayInputStream input = new ByteArrayInputStream(wire);
        byte[] raw = WebSocketHandshake.readRequestHead(input, 1024);
        String trailing = new String(input.readAllBytes(), StandardCharsets.ISO_8859_1);
        check(trailing.equals("after-head"), "only the HTTP head is consumed");
        WebSocketHandshake.Request request = WebSocketHandshake.parse(raw);
        String response = WebSocketHandshake.accept(request);
        check(response.startsWith("HTTP/1.1 101 Switching Protocols\r\n"), "101 status");
        check(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "RFC accept key");

        expectRejected(head.replace("GET / HTTP/1.1", "POST / HTTP/1.1"));
        expectRejected(head.replace("Connection: keep-alive, Upgrade", "Connection: keep-alive"));
        expectRejected(head.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 8"));
        expectRejected(head.replace("Upgrade: websocket", "Upgrade: h2c"));
        expectRejected(head.replace("dGhlIHNhbXBsZSBub25jZQ==", "not-base64"));
        expectRejected(head.replace("Host: example.test\r\n", ""));
        expectRejected(head + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
    }

    private static void frameRoundTrip() throws Exception {
        byte[] binary = new byte[300];
        for (int i = 0; i < binary.length; i++) binary[i] = (byte) i;
        byte[] masked = maskedFrame(true, WebSocketFrameCodec.OPCODE_BINARY, binary);
        WebSocketFrameCodec.Frame read = WebSocketFrameCodec.readClientFrame(new ByteArrayInputStream(masked), 1024);
        check(read.fin() && read.opcode() == WebSocketFrameCodec.OPCODE_BINARY && Arrays.equals(read.payload(), binary), "masked binary round trip");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WebSocketFrameCodec.writeServerFrame(out, true, WebSocketFrameCodec.OPCODE_PONG, new byte[]{9, 8, 7});
        byte[] wire = out.toByteArray();
        check(wire.length == 5 && (wire[0] & 0xFF) == 0x8A && wire[1] == 3 && wire[4] == 7, "server frame is unmasked");
        check(WebSocketFrameCodec.readClientFrame(new ByteArrayInputStream(new byte[0]), 0) == null, "clean EOF");
    }

    private static void rejectsInvalidFrames() throws Exception {
        expectFrameError(new byte[]{(byte) 0x82, 0x01, 0x41});
        expectFrameError(new byte[]{(byte) 0x09, (byte) 0x80, 1, 2, 3, 4});
        expectFrameError(maskedFrame(true, 0x3, new byte[0]));
        byte[] rsv = maskedFrame(true, WebSocketFrameCodec.OPCODE_TEXT, "x".getBytes(StandardCharsets.UTF_8));
        rsv[0] |= 0x40;
        expectFrameError(rsv);
        expectFrameError(maskedFrame(true, WebSocketFrameCodec.OPCODE_BINARY, new byte[11]));
    }

    private static byte[] maskedFrame(boolean fin, int opcode, byte[] payload) {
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

    private static void expectRejected(String head) throws Exception {
        boolean rejected = false;
        try {
            WebSocketHandshake.accept(WebSocketHandshake.parse(head.getBytes(StandardCharsets.ISO_8859_1)));
        } catch (ProtocolException expected) {
            rejected = true;
        }
        check(rejected, "invalid upgrade should be rejected");
    }

    private static void expectFrameError(byte[] bytes) throws Exception {
        boolean rejected = false;
        try {
            WebSocketFrameCodec.readClientFrame(new ByteArrayInputStream(bytes), 10);
        } catch (ProtocolException expected) {
            rejected = true;
        }
        check(rejected, "invalid frame should be rejected");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
