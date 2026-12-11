package ru.safoev.audit.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * PEM-backed signer supporting Ed25519, ECDSA and RSA keys.
 */
public final class PemAuditSigner implements AuditSigner {

    private final String keyId;
    private final AuditSignatureAlgorithm algorithm;
    private final PrivateKey signingKey;
    private final Map<String, PublicKey> verificationKeys;

    public PemAuditSigner(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            PrivateKey signingKey,
            Map<String, PublicKey> verificationKeys
    ) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        this.keyId = keyId;
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
        this.signingKey = Objects.requireNonNull(signingKey, "signingKey must not be null");
        this.verificationKeys = Map.copyOf(Objects.requireNonNull(
                verificationKeys,
                "verificationKeys must not be null"
        ));
        PublicKey currentPublicKey = this.verificationKeys.get(keyId);
        if (currentPublicKey == null) {
            throw new IllegalArgumentException("verificationKeys must contain the current key id");
        }
        if (!algorithm.supports(signingKey) || !algorithm.supports(currentPublicKey)) {
            throw new IllegalArgumentException("Key type does not match algorithm " + algorithm.id());
        }
        verifyKeyPair(currentPublicKey);
    }

    public static PemAuditSigner fromPem(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            String privateKeyPem,
            Map<String, String> publicKeyPems
    ) {
        Objects.requireNonNull(publicKeyPems, "publicKeyPems must not be null");
        Map<String, PublicKey> keys = new LinkedHashMap<>();
        publicKeyPems.forEach((id, pem) -> keys.put(id, parsePublicKeyAny(pem)));
        return new PemAuditSigner(keyId, algorithm, parsePrivateKey(privateKeyPem, algorithm), keys);
    }

    public static PemAuditSigner fromFiles(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            Path privateKeyFile,
            Map<String, Path> publicKeyFiles
    ) {
        Objects.requireNonNull(publicKeyFiles, "publicKeyFiles must not be null");
        Map<String, String> pems = new LinkedHashMap<>();
        publicKeyFiles.forEach((id, path) -> pems.put(id, read(path)));
        return fromPem(keyId, algorithm, read(privateKeyFile), pems);
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public String algorithm() {
        return algorithm.id();
    }

    @Override
    public byte[] sign(byte[] payload) {
        return algorithm.sign(signingKey, payload);
    }

    @Override
    public Optional<PublicKey> verificationKey(String keyId) {
        return Optional.ofNullable(verificationKeys.get(keyId));
    }

    private void verifyKeyPair(PublicKey publicKey) {
        byte[] probe = "audit-proof-key-check".getBytes(StandardCharsets.UTF_8);
        byte[] signature = algorithm.sign(signingKey, probe);
        if (!algorithm.verify(publicKey, probe, signature)) {
            throw new IllegalArgumentException("Private and public keys do not match for " + algorithm.id());
        }
    }

    private static PrivateKey parsePrivateKey(String pem, AuditSignatureAlgorithm algorithm) {
        try {
            byte[] der = decodePem(pem);
            return KeyFactory.getInstance(algorithm.keyAlgorithm())
                    .generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid " + algorithm.id() + " private key PEM", e);
        }
    }

    public static PublicKey parsePublicKey(String pem, AuditSignatureAlgorithm algorithm) {
        try {
            byte[] der = decodePem(pem);
            return KeyFactory.getInstance(algorithm.keyAlgorithm())
                    .generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid " + algorithm.id() + " public key PEM", e);
        }
    }

    /**
     * Parses a public key without requiring the caller to know its algorithm.
     * This keeps older public keys verifiable during algorithm rotation.
     */
    public static PublicKey parsePublicKeyAny(String pem) {
        byte[] der = decodePem(pem);
        for (String algorithm : new String[]{"Ed25519", "EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(algorithm)
                        .generatePublic(new X509EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // Try the next supported key family.
            }
        }
        throw new IllegalArgumentException("Invalid public key PEM");
    }

    private static String read(Path path) {
        try {
            return Files.readString(Objects.requireNonNull(path, "path must not be null"), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read key file: " + path, e);
        }
    }

    private static byte[] decodePem(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException("PEM must not be blank");
        }
        String base64 = pem
                .replaceAll("-----[^-]+-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }
}
