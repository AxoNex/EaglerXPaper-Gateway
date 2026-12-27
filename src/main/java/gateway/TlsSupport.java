package gateway;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * Builds a server TLS context from an unencrypted PEM certificate chain and private key.
 * PKCS#8 ("PRIVATE KEY") and traditional RSA ("RSA PRIVATE KEY") keys are accepted.
 * Encrypted and EC/SEC1-only private keys are rejected at startup with an actionable error.
 */
public final class TlsSupport {
    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----\\s+([A-Za-z0-9+/=\\s]+?)\\s+-----END \\1-----");
    private static final byte[] RSA_ALGORITHM_ID = {
        0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86,
        (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
    };

    private TlsSupport() {
    }

    public static SSLContext serverContext(Path certificateFile, Path privateKeyFile)
            throws IOException, GeneralSecurityException {
        List<byte[]> certificates = new ArrayList<>();
        List<byte[]> privateKeys = new ArrayList<>();
        List<String> privateKeyTypes = new ArrayList<>();
        collectPem(Files.readString(certificateFile, StandardCharsets.US_ASCII), "certificate", certificates, privateKeys, privateKeyTypes);
        collectPem(Files.readString(privateKeyFile, StandardCharsets.US_ASCII), "private key", certificates, privateKeys, privateKeyTypes);
        if (certificates.isEmpty()) {
            throw new IOException("TLS certificate file contains no CERTIFICATE PEM block");
        }
        if (privateKeys.size() != 1) {
            throw new IOException("TLS private-key file must contain exactly one unencrypted private key");
        }

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        ByteArrayOutputStream chain = new ByteArrayOutputStream();
        for (byte[] encoded : certificates) {
            chain.writeBytes(encoded);
        }
        Collection<? extends Certificate> parsed = factory.generateCertificates(
                new ByteArrayInputStream(chain.toByteArray()));
        if (parsed.isEmpty()) {
            throw new IOException("TLS certificate file contains no usable X.509 certificate");
        }
        X509Certificate[] certs = parsed.toArray(X509Certificate[]::new);

        String type = privateKeyTypes.get(0);
        byte[] pkcs8 = privateKeys.get(0);
        if (type.equals("RSA PRIVATE KEY")) {
            pkcs8 = wrapPkcs1Rsa(pkcs8);
        } else if (!type.equals("PRIVATE KEY")) {
            throw new IOException("Unsupported private key PEM type '" + type
                    + "'; provide an unencrypted PKCS#8 PRIVATE KEY (openssl pkcs8 -topk8 -nocrypt)");
        }
        KeyFactory keyFactory = KeyFactory.getInstance(certs[0].getPublicKey().getAlgorithm());
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        if (!matches(certs[0].getPublicKey(), privateKey)) {
            throw new IOException("TLS certificate and private key do not match");
        }

        char[] password = new char[32];
        byte[] random = new byte[password.length * 2];
        new SecureRandom().nextBytes(random);
        for (int i = 0; i < password.length; i++) {
            password[i] = (char) (0x21 + ((random[i * 2] & 0xff) + (random[i * 2 + 1] & 0xff)) % 94);
        }
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry("gateway", privateKey, password, certs);
            KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            keyManagers.init(keyStore, password);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keyManagers.getKeyManagers(), null, null);
            return context;
        } finally {
            java.util.Arrays.fill(password, '\0');
            java.util.Arrays.fill(random, (byte) 0);
        }
    }

    private static void collectPem(String pem, String source, List<byte[]> certificates,
            List<byte[]> privateKeys, List<String> privateKeyTypes) throws IOException {
        Matcher matcher = PEM_BLOCK.matcher(pem);
        while (matcher.find()) {
            String type = matcher.group(1);
            if (type.contains("ENCRYPTED")) {
                throw new IOException("Encrypted private keys are not supported; decrypt " + source
                        + " before starting the gateway");
            }
            byte[] der;
            try {
                der = Base64.getMimeDecoder().decode(matcher.group(2));
            } catch (IllegalArgumentException ex) {
                throw new IOException("Invalid base64 in " + source + " PEM block " + type, ex);
            }
            if (type.equals("CERTIFICATE")) {
                certificates.add(der);
            } else if (type.equals("PRIVATE KEY") || type.equals("RSA PRIVATE KEY")) {
                privateKeys.add(der);
                privateKeyTypes.add(type);
            } else if (type.contains("PRIVATE KEY")) {
                // Remember the unsupported type so the caller can emit a precise message.
                privateKeys.add(der);
                privateKeyTypes.add(type);
            }
        }
    }

    private static byte[] wrapPkcs1Rsa(byte[] pkcs1) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(new byte[] {0x02, 0x01, 0x00});
        body.writeBytes(RSA_ALGORITHM_ID);
        body.write(0x04);
        writeDerLength(body, pkcs1.length);
        body.writeBytes(pkcs1);
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.write(0x30);
        writeDerLength(result, body.size());
        result.writeBytes(body.toByteArray());
        return result.toByteArray();
    }

    private static void writeDerLength(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
        } else if (length <= 0xff) {
            out.write(0x81);
            out.write(length);
        } else if (length <= 0xffff) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write(length >>> 8);
            out.write(length);
        }
    }

    private static boolean matches(PublicKey publicKey, PrivateKey privateKey)
            throws GeneralSecurityException {
        String signatureName = switch (publicKey.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            case "DSA" -> "SHA256withDSA";
            case "EdDSA" -> privateKey instanceof java.security.interfaces.EdECPrivateKey ed
                    ? ed.getParams().getName() : "Ed25519";
            case "Ed25519", "Ed448" -> publicKey.getAlgorithm();
            default -> throw new GeneralSecurityException(
                    "Unsupported TLS private key algorithm: " + publicKey.getAlgorithm());
        };
        byte[] challenge = "webcraft-gateway-key-pair-check".getBytes(StandardCharsets.US_ASCII);
        Signature signer = Signature.getInstance(signatureName);
        signer.initSign(privateKey);
        signer.update(challenge);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance(signatureName);
        verifier.initVerify(publicKey);
        verifier.update(challenge);
        return verifier.verify(signature);
    }
}
