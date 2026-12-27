package gateway;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public final class StatusHttpServerTest {
    public static void main(String[] args) throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        MinecraftStatus status = new MinecraftStatus("Paper 26.3", 777, "Gateway MOTD", 1, 20, null);
        try (StatusHttpServer server = new StatusHttpServer(
                InetAddress.getLoopbackAddress(), 0, () -> status).start()) {
            String base = "http://127.0.0.1:" + server.localPort();
            HttpResponse<String> ok = client.send(
                    HttpRequest.newBuilder(URI.create(base + "/status")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            expect(ok.statusCode() == 200, "GET /status returns 200");
            expect(ok.headers().firstValue("content-type").orElse("").startsWith("application/json"),
                    "status content type");
            expect(ok.body().contains("\"name\":\"Paper 26.3\"") && ok.body().contains("\"protocol\":777"),
                    "status returns backend version");
            expect(ok.headers().firstValue("cache-control").orElse("").equals("no-store"),
                    "status is not cached");

            HttpResponse<String> post = client.send(
                    HttpRequest.newBuilder(URI.create(base + "/status"))
                            .POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
            expect(post.statusCode() == 405, "POST is rejected");
            HttpResponse<String> missing = client.send(
                    HttpRequest.newBuilder(URI.create(base + "/other")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            expect(missing.statusCode() == 404, "unknown path is rejected");
        }
        try (StatusHttpServer server = new StatusHttpServer(InetAddress.getLoopbackAddress(), 0, () -> {
            throw new java.io.IOException("backend down");
        }).start()) {
            HttpResponse<String> down = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.localPort() + "/status")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            expect(down.statusCode() == 503, "backend failure maps to 503");
            expect(!down.body().contains("backend down"), "internal failure text is not disclosed");
        }
        System.out.println("StatusHttpServerTest PASS");
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
