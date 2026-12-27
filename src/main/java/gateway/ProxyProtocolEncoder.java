package gateway;

import java.io.ByteArrayOutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/** Encodes HAProxy PROXY protocol v1 and v2 headers for stream TCP connections. */
public final class ProxyProtocolEncoder {
    private static final byte[] SIGNATURE = {
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
    };

    private ProxyProtocolEncoder() {
    }

    public static byte[] version1(InetSocketAddress client, InetSocketAddress destination) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(destination, "destination");
        if (client.isUnresolved() || destination.isUnresolved()) {
            throw new IllegalArgumentException("Addresses must be resolved");
        }
        boolean sameFamily = client.getAddress().getAddress().length == destination.getAddress().getAddress().length;
        boolean inet4 = client.getAddress() instanceof Inet4Address && destination.getAddress() instanceof Inet4Address;
        if (!sameFamily || (!inet4 && !(client.getAddress() instanceof Inet6Address))) {
            throw new IllegalArgumentException("Endpoints must both be IPv4 or both be IPv6");
        }
        validatePort(client.getPort());
        validatePort(destination.getPort());
        String line = "PROXY " + (inet4 ? "TCP4 " : "TCP6 ")
                + client.getAddress().getHostAddress() + " "
                + destination.getAddress().getHostAddress() + " "
                + client.getPort() + " " + destination.getPort() + "\r\n";
        return line.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] version2(InetSocketAddress client, InetSocketAddress destination) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(destination, "destination");
        if (client.isUnresolved() || destination.isUnresolved()) {
            throw new IllegalArgumentException("Addresses must be resolved");
        }
        byte[] source = client.getAddress().getAddress();
        byte[] target = destination.getAddress().getAddress();
        if (source.length != target.length || (source.length != 4 && source.length != 16)) {
            throw new IllegalArgumentException("Endpoints must both be IPv4 or both be IPv6");
        }
        validatePort(client.getPort());
        validatePort(destination.getPort());
        boolean inet4 = source.length == 4;
        ByteArrayOutputStream out = new ByteArrayOutputStream(16 + (inet4 ? 12 : 36));
        out.writeBytes(SIGNATURE);
        out.write(0x21); // version 2, PROXY command
        out.write(inet4 ? 0x11 : 0x21); // TCP over IPv4 / TCP over IPv6
        int addressLength = inet4 ? 12 : 36;
        out.write((addressLength >>> 8) & 0xff);
        out.write(addressLength & 0xff);
        out.writeBytes(source);
        out.writeBytes(target);
        writePort(out, client.getPort());
        writePort(out, destination.getPort());
        return out.toByteArray();
    }

    private static void validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port out of range: " + port);
        }
    }

    private static void writePort(ByteArrayOutputStream out, int port) {
        out.write((port >>> 8) & 0xff);
        out.write(port & 0xff);
    }
}

