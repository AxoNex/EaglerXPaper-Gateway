package gateway;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class BackendStatusProbeTest {
    public static void main(String[] args) throws Exception {
        parsesOnlyBackendVersionAndProtocol();
        probesRunningServerListPingEndpoint();
        rejectsMalformedBackendReply();
        System.out.println("BackendStatusProbeTest PASS");
    }

    private static void parsesOnlyBackendVersionAndProtocol() throws Exception {
        String json = "{\"description\":{\"text\":\"hello\"},\"version\":{\"name\":\"Paper 26.3\","
                + "\"protocol\":777},\"players\":{\"max\":20,\"online\":3}}";
        BackendStatusProbe.Result result = BackendStatusProbe.parseVersion(json);
        expect("Paper 26.3".equals(result.name()), "must use backend version name");
        expect(result.protocol() == 777, "must use backend protocol");
        expect(result.onlinePlayers() == 3 && result.maxPlayers() == 20,
                "must use backend player counts");
        boolean rejected = false;
        try {
            BackendStatusProbe.parseVersion("{\"version\":{\"name\":\"Paper 26.3\"}}");
        } catch (IOException expected) {
            rejected = true;
        }
        expect(rejected, "missing protocol must be rejected");
    }

    private static void probesRunningServerListPingEndpoint() throws Exception {
        String response = "{\"version\":{\"name\":\"Paper 26.3\",\"protocol\":777},"
                + "\"players\":{\"max\":20,\"online\":1},\"description\":{\"text\":\"A \\\"quoted\\\" server\"}}";
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<byte[]> request = worker.submit(() -> answerStatus(listener, response));
                BackendStatusProbe.Result result = BackendStatusProbe.probe(
                        InetAddress.getLoopbackAddress().getHostAddress(), listener.getLocalPort(), 1500);
                byte[] received = request.get();
                expect("Paper 26.3".equals(result.name()), "probed name");
                expect(result.protocol() == 777, "probed protocol");
                expect(result.onlinePlayers() == 1 && result.maxPlayers() == 20, "probed player counts");
                String statusJson = MinecraftStatus.fromBackend(result, "Gateway MOTD",
                        result.onlinePlayers(), result.maxPlayers(), null).toJson();
                expect(statusJson.contains("\"name\":\"Paper 26.3\"")
                        && statusJson.contains("\"protocol\":777")
                        && statusJson.contains("\"online\":1")
                        && statusJson.contains("\"max\":20"), "status uses probed backend data");
                expect(received.length >= 2, "handshake and status request were sent");
                expect((received[0] & 0xff) == 0, "first packet id is handshake");
                expect((received[received.length - 2] & 0xff) == 1 && received[received.length - 1] == 0,
                        "last packet is a bounded status request");
            } finally {
                worker.shutdownNow();
            }
        }
    }

    private static void rejectsMalformedBackendReply() throws Exception {
        boolean rejected = false;
        try {
            BackendStatusProbe.parseVersion("{\"version\":{\"name\":\"test\",\"protocol\":\"not-a-number\"}}");
        } catch (IOException expected) {
            rejected = true;
        }
        expect(rejected, "non-numeric protocol must be rejected");
    }

    private static byte[] answerStatus(ServerSocket listener, String json) throws Exception {
        try (Socket socket = listener.accept()) {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            ByteArrayOutputStream seen = new ByteArrayOutputStream();
            for (int i = 0; i < 2; i++) {
                int length = in.readUnsignedByte();
                byte[] packet = new byte[length];
                in.readFully(packet);
                seen.write(packet);
            }
            byte[] text = json.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            payload.write(0);
            BackendStatusProbe.writeVarInt(payload, text.length);
            payload.write(text);
            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            BackendStatusProbe.writeVarInt(frame, payload.size());
            frame.write(payload.toByteArray());
            socket.getOutputStream().write(frame.toByteArray());
            socket.getOutputStream().flush();
            return seen.toByteArray();
        }
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
