package gateway;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Resolves a browser address only across explicitly configured trusted hops.
 * Header values are never interpreted as hostnames, lists, or expressions.
 */
public final class TrustedProxies {
    private record Cidr(byte[] network, int prefix) {
    }

    private final List<Cidr> trusted = new ArrayList<>();

    public void trust(String cidr) {
        String value = Objects.requireNonNull(cidr, "cidr").trim();
        int slash = value.indexOf('/');
        String addressPart = slash < 0 ? value : value.substring(0, slash);
        InetAddress address = parseLiteral(addressPart).orElseThrow(
                () -> new IllegalArgumentException("Not an IP literal: " + addressPart));
        byte[] bytes = address.getAddress();
        int maxBits = bytes.length * 8;
        int prefix = slash < 0 ? maxBits : parsePrefix(value.substring(slash + 1), maxBits);
        trusted.add(new Cidr(bytes.clone(), prefix));
    }

    public boolean isTrusted(InetAddress peer) {
        if (peer == null) {
            return false;
        }
        byte[] candidate = peer.getAddress();
        for (Cidr cidr : trusted) {
            if (matches(candidate, cidr)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns a validated client address only if the immediate peer is trusted.
     * A missing, duplicated (comma-separated), or malformed header is rejected.
     */
    public Optional<InetAddress> resolve(InetAddress immediatePeer, Map<String, String> headers, String headerName) {
        Objects.requireNonNull(headers, "headers");
        if (!isTrusted(immediatePeer) || headerName == null || headerName.isBlank()) {
            return Optional.empty();
        }
        String selected = null;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(headerName)) {
                if (selected != null) {
                    return Optional.empty();
                }
                selected = entry.getValue();
            }
        }
        if (selected == null) {
            return Optional.empty();
        }
        String raw = selected.trim();
        if (raw.isEmpty() || raw.indexOf(',') >= 0) {
            return Optional.empty();
        }
        return parseLiteral(raw);
    }

    private static int parsePrefix(String raw, int maxBits) {
        if (raw.isEmpty() || raw.length() > 3 || !raw.chars().allMatch(Character::isDigit)) {
            throw new IllegalArgumentException("Invalid CIDR prefix: " + raw);
        }
        int prefix = Integer.parseInt(raw);
        if (prefix < 0 || prefix > maxBits) {
            throw new IllegalArgumentException("CIDR prefix out of range: " + raw);
        }
        return prefix;
    }

    private static boolean matches(byte[] candidate, Cidr cidr) {
        if (candidate.length != cidr.network.length) {
            return false;
        }
        int fullBytes = cidr.prefix / 8;
        for (int i = 0; i < fullBytes; i++) {
            if (candidate[i] != cidr.network[i]) {
                return false;
            }
        }
        int remainingBits = cidr.prefix % 8;
        if (remainingBits == 0) {
            return true;
        }
        int mask = 0xff << (8 - remainingBits);
        return (candidate[fullBytes] & mask) == (cidr.network[fullBytes] & mask);
    }

    private static Optional<InetAddress> parseLiteral(String raw) {
        boolean ipv4 = raw.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}");
        boolean ipv6 = raw.indexOf(':') >= 0 && raw.matches("[0-9A-Fa-f:.]+");
        if (!ipv4 && !ipv6) {
            return Optional.empty();
        }
        try {
            InetAddress parsed = InetAddress.getByName(raw);
            // Avoid accepting an IPv4-mapped address through the IPv6 rule unless
            // it was written as one; its byte length must match the notation.
            if (ipv4 && parsed.getAddress().length != 4) {
                return Optional.empty();
            }
            if (ipv6 && parsed.getAddress().length != 16) {
                return Optional.empty();
            }
            return Optional.of(parsed);
        } catch (UnknownHostException e) {
            return Optional.empty();
        }
    }
}

