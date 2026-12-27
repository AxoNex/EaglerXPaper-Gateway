package gateway;

import java.util.Objects;

/**
 * Samples the live Paper server for status. Version, protocol and player counts are read
 * from the running server on every request; nothing here is a plugin-version constant.
 */
public final class PaperStatusSource implements WebSocketGateway.StatusSource {
    /** Narrow view over Paper's server API so status sampling can be tested without a server. */
    public interface ServerMetrics {
        String minecraftVersion();

        int protocolVersion();

        int onlinePlayers();

        int maxPlayers();
    }

    private final ServerMetrics metrics;

    public PaperStatusSource(ServerMetrics metrics) {
        this.metrics = Objects.requireNonNull(metrics, "metrics");
    }

    @Override
    public BackendStatusProbe.Result sample() {
        return new BackendStatusProbe.Result(
                metrics.minecraftVersion(),
                metrics.protocolVersion(),
                metrics.onlinePlayers(),
                metrics.maxPlayers());
    }
}
