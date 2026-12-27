package gateway;

import java.util.concurrent.atomic.AtomicInteger;

/** Tests the Paper-to-status mapping without starting a Minecraft server. */
public final class PaperStatusSourceTest {
    public static void main(String[] args) {
        AtomicInteger online = new AtomicInteger(3);
        PaperStatusSource sample = new PaperStatusSource(new PaperStatusSource.ServerMetrics() {
            @Override
            public String minecraftVersion() {
                return "Paper 26.3";
            }

            @Override
            public int protocolVersion() {
                return 777;
            }

            @Override
            public int onlinePlayers() {
                return online.get();
            }

            @Override
            public int maxPlayers() {
                return 20;
            }
        });
        BackendStatusProbe.Result first = sample.sample();
        check(first.name().equals("Paper 26.3") && first.protocol() == 777
                && first.onlinePlayers() == 3 && first.maxPlayers() == 20, "live metrics were not mapped");
        online.set(8);
        check(sample.sample().onlinePlayers() == 8, "player count was not sampled live");

        PaperStatusSource invalid = new PaperStatusSource(new PaperStatusSource.ServerMetrics() {
            @Override
            public String minecraftVersion() {
                return "Paper";
            }

            @Override
            public int protocolVersion() {
                return -1;
            }

            @Override
            public int onlinePlayers() {
                return 0;
            }

            @Override
            public int maxPlayers() {
                return 0;
            }
        });
        boolean rejected = false;
        try {
            invalid.sample();
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check(rejected, "invalid protocol must not be served");
        System.out.println("PaperStatusSourceTest: PASS");
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
