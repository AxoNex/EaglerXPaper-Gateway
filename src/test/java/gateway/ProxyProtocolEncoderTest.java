package gateway;

import java.net.InetSocketAddress;
import java.util.Arrays;

public final class ProxyProtocolEncoderTest {
    public static void main(String[] args) {
        byte[] v1 = ProxyProtocolEncoder.version1(
                new InetSocketAddress("203.0.113.7", 51000),
                new InetSocketAddress("192.0.2.10", 25565));
        assertEquals("PROXY TCP4 203.0.113.7 192.0.2.10 51000 25565\r\n",
                new String(v1, java.nio.charset.StandardCharsets.US_ASCII), "v1 IPv4");

        byte[] v2 = ProxyProtocolEncoder.version2(
                new InetSocketAddress("203.0.113.7", 0xc350),
                new InetSocketAddress("192.0.2.10", 0x63dd));
        byte[] expected = {
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
            0x21, 0x11, 0x00, 0x0c,
            (byte) 203, 0, 113, 7, (byte) 192, 0, 2, 10,
            (byte) 0xc3, 0x50, 0x63, (byte) 0xdd
        };
        assertTrue(Arrays.equals(expected, v2), "v2 IPv4 wire format");

        byte[] v6 = ProxyProtocolEncoder.version2(
                new InetSocketAddress("2001:db8::1", 443),
                new InetSocketAddress("2001:db8::2", 8443));
        assertEquals(52, v6.length, "v2 IPv6 header length");
        assertEquals(0x21, v6[13] & 0xff, "v2 IPv6 protocol byte");
        System.out.println("ProxyProtocolEncoderTest PASS");
    }

    private static void assertTrue(boolean condition, String name) {
        if (!condition) {
            throw new AssertionError(name);
        }
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        if (!expected.equals(actual)) {
            throw new AssertionError(name + ": expected " + expected + ", got " + actual);
        }
    }
}
