package gateway;

import java.net.InetAddress;
import java.util.Map;
import java.util.Optional;

public final class TrustedProxiesTest {
    public static void main(String[] args) throws Exception {
        TrustedProxies proxies = new TrustedProxies();
        proxies.trust("10.0.0.0/8");
        proxies.trust("2001:db8:1::/48");

        assertEquals(true, proxies.isTrusted(InetAddress.getByName("10.2.3.22")), "IPv4 in range");
        assertEquals(true, proxies.isTrusted(InetAddress.getByName("10.3.0.1")), "IPv4 upper part of /8");
        assertEquals(false, proxies.isTrusted(InetAddress.getByName("11.0.0.1")), "IPv4 other range");
        assertEquals(true, proxies.isTrusted(InetAddress.getByName("2001:db8:1:ffff::2")), "IPv6 in range");
        assertEquals(false, proxies.isTrusted(InetAddress.getByName("2001:db8:2::1")), "IPv6 outside range");

        InetAddress edge = InetAddress.getByName("10.2.3.22");
        InetAddress external = InetAddress.getByName("198.51.100.4");
        assertEquals(Optional.of(InetAddress.getByName("203.0.113.9")),
                proxies.resolve(edge, Map.of("x-real-ip", "203.0.113.9"), "X-Real-IP"), "trusted header IPv4");
        assertEquals(Optional.of(InetAddress.getByName("2001:db8::5")),
                proxies.resolve(edge, Map.of("CF-Connecting-IP", "2001:db8::5"), "CF-Connecting-IP"), "trusted header IPv6");
        assertEquals(Optional.empty(),
                proxies.resolve(external, Map.of("X-Real-IP", "203.0.113.9"), "X-Real-IP"), "untrusted peer ignored");
        assertEquals(Optional.empty(),
                proxies.resolve(edge, Map.of("X-Real-IP", "203.0.113.9, 10.0.0.1"), "X-Real-IP"), "multi-value rejected");
        assertEquals(Optional.empty(),
                proxies.resolve(edge, Map.of("X-Real-IP", "example.invalid"), "X-Real-IP"), "hostname rejected");
        assertEquals(Optional.of(InetAddress.getByName("203.0.113.9")),
                proxies.resolve(edge, Map.of("X-Real-IP", "203.0.113.9", "CF-Connecting-IP", "198.51.100.8"), "X-Real-IP"),
                "configured header selected explicitly");
        assertThrows(() -> proxies.trust("10.0.0.0/33"), "invalid prefix");
        assertThrows(() -> proxies.trust("trusted.example/8"), "hostname config rejected");
        System.out.println("TrustedProxiesTest PASS");
    }

    private static void assertThrows(Runnable runnable, String name) {
        try {
            runnable.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException: " + name);
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
            throw new AssertionError(name + ": expected " + expected + ", got " + actual);
        }
    }
}
