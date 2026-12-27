package gateway;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.imageio.ImageIO;

/** Dependency-free checks for the status document contract. */
public final class MinecraftStatusTest {
    public static void main(String[] args) throws Exception {
        String motd = "Gateway \"test\"\n第二行\\ok\u0001";
        MinecraftStatus status = new MinecraftStatus("Paper 26.3", 777, motd, 2, 20, null);
        String json = status.toJson();
        check(json.startsWith("{\"version\":{\"name\":\"Paper 26.3\",\"protocol\":777},"), "actual version and protocol are separate");
        check(json.contains("\"description\":{\"text\":\"Gateway \\\"test\\\"\\n第二行\\\\ok\\u0001\"}"), "JSON escaping");
        check(!json.contains("favicon"), "favicon is optional");

        mockPngRejected();
        BufferedImage image = new BufferedImage(64, 64, BufferedImage.TYPE_INT_ARGB);
        Graphics2D graphics = image.createGraphics();
        graphics.setColor(Color.BLUE);
        graphics.fillRect(0, 0, 64, 64);
        graphics.dispose();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        check(ImageIO.write(image, "png", bytes), "test PNG encoder available");
        Path icon = Files.createTempFile("gateway-icon-", ".png");
        try {
            Files.write(icon, bytes.toByteArray());
            byte[] loaded = MinecraftStatus.loadIcon(icon);
            check(loaded != null && loaded.length > 0, "valid icon loaded");
            String withIcon = new MinecraftStatus("26.3", 777, "Hello", 0, 20, loaded).toJson();
            check(withIcon.contains("\"favicon\":\"data:image/png;base64,"), "favicon encoded");
        } finally {
            Files.deleteIfExists(icon);
        }

        expectRejected("", 777, "motd", 0, 1);
        expectRejected("26.3", -1, "motd", 0, 1);
        expectRejected("26.3", 777, "motd", 2, 1);
        System.out.println("MinecraftStatusTest: PASS");
    }

    private static void mockPngRejected() throws Exception {
        Path file = Files.createTempFile("gateway-not-icon-", ".png");
        try {
            Files.writeString(file, "not an image");
            boolean rejected = false;
            try {
                MinecraftStatus.loadIcon(file);
            } catch (java.io.IOException expected) {
                rejected = true;
            }
            check(rejected, "invalid icon rejected");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void expectRejected(String version, int protocol, String motd, int online, int max) {
        try {
            new MinecraftStatus(version, protocol, motd, online, max, null);
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("invalid status should be rejected");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
