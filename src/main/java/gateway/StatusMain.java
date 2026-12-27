package gateway;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;

/**
 * Runs the status-only HTTP endpoint. This is NOT the Minecraft gateway: it does
 * not accept browser game connections or forward to Paper.
 */
public final class StatusMain {
    private StatusMain() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: gateway.StatusMain <gateway.properties>");
            System.exit(2);
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(args[0]))) {
            properties.load(in);
        }
        GatewayConfig config = GatewayConfig.load(properties);
        if (config.tlsEnabled()) {
            throw new IllegalArgumentException("TLS is not wired into StatusMain; use the plain status endpoint only");
        }
        byte[] icon = MinecraftStatus.loadIcon(config.statusIconFile());
        StatusHttpServer.StatusProvider provider = () -> {
            BackendStatusProbe.Result backend = BackendStatusProbe.probe(
                    config.backendHost(), config.backendPort(), config.connectTimeoutMillis());
            return MinecraftStatus.fromBackend(backend, config.statusMotd(),
                    backend.onlinePlayers(), backend.maxPlayers(), icon);
        };
        StatusHttpServer server = new StatusHttpServer(
                InetAddress.getByName(config.listenHost()), config.listenPort(), provider).start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                server.close();
            } catch (IOException ignored) {
            }
        }));
        System.out.println("Status-only endpoint listening on " + config.listenHost() + ":"
                + server.localPort() + " (not a Minecraft gateway)");
        new CountDownLatch(1).await();
    }
}
