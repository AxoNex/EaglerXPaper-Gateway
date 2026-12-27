package gateway.paper;

import gateway.GatewayConfig;
import gateway.PaperStatusSource;
import gateway.WebSocketGateway;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.logging.Level;
import org.bukkit.Server;
import org.bukkit.plugin.java.JavaPlugin;

/** Paper lifecycle entry point. The gateway listener is independent of Paper's game port. */
public final class WebGatewayPlugin extends JavaPlugin {
    private WebSocketGateway gateway;

    @Override
    public void onEnable() {
        try {
            gateway = startGateway();
        } catch (Exception failure) {
            getLogger().log(Level.SEVERE, "WebGateway could not start; disabling plugin", failure);
            getServer().getPluginManager().disablePlugin(this);
        }
    }

    @Override
    public void onDisable() {
        WebSocketGateway running = gateway;
        gateway = null;
        if (running != null) {
            try {
                running.close();
            } catch (IOException failure) {
                getLogger().log(Level.WARNING, "Failed to close WebGateway listener cleanly", failure);
            }
        }
    }

    private WebSocketGateway startGateway() throws IOException {
        File configFile = new File(getDataFolder(), "gateway.properties");
        if (!configFile.isFile()) {
            saveResource("gateway.properties", false);
        }
        Properties properties = new Properties();
        try (BufferedReader reader = Files.newBufferedReader(configFile.toPath(), StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        if (!properties.containsKey("backend.port")) {
            properties.setProperty("backend.port", Integer.toString(getServer().getPort()));
        }
        resolveRelative(properties, "tls.certificate");
        resolveRelative(properties, "tls.private-key");
        resolveRelative(properties, "status.icon");

        GatewayConfig config = GatewayConfig.load(properties);
        WebSocketGateway started = new WebSocketGateway(
                config, new PaperStatusSource(liveMetrics(getServer()))).start();
        getLogger().info("WebSocket gateway listening on port " + started.localPort()
                + (config.tlsEnabled() ? " (TLS)" : " (plain)")
                + (config.statusEnabled() ? "; HTTP status on port " + started.statusPort() : ""));
        return started;
    }

    private static PaperStatusSource.ServerMetrics liveMetrics(Server server) {
        return new PaperStatusSource.ServerMetrics() {
            @Override
            public String minecraftVersion() {
                return server.getMinecraftVersion();
            }

            @Override
            public int protocolVersion() {
                return server.getUnsafe().getProtocolVersion();
            }

            @Override
            public int onlinePlayers() {
                return server.getOnlinePlayers().size();
            }

            @Override
            public int maxPlayers() {
                return server.getMaxPlayers();
            }
        };
    }

    private void resolveRelative(Properties properties, String key) {
        String raw = properties.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return;
        }
        Path configured = Path.of(raw.trim());
        if (!configured.isAbsolute()) {
            properties.setProperty(key, getDataFolder().toPath().resolve(configured).normalize().toString());
        }
    }
}
