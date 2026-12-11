package ru.safoev.audit.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Ed25519 key provider backed by PEM-encoded PKCS#8/X.509 keys.
 *
 * <p>The current signing key is used for new checkpoints. The verification
 * map may contain older public keys so checkpoints remain verifiable after a
 * rotation.
 */
public final class PemAuditKeyProvider implements AuditKeyProvider {

    private static final String ALGORITHM = "Ed25519";

    private final String keyId;
    private final PrivateKey signingKey;
    private final Map<String, PublicKey> verificationKeys;

    public PemAuditKeyProvider(
            String keyId,
            PrivateKey signingKey,
            Map<String, PublicKey> verificationKeys
    ) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        this.keyId = keyId;
        this.signingKey = Objects.requireNonNull(signingKey, "signingKey must not be null");
        this.verificationKeys = Map.copyOf(Objects.requireNonNull(
                verificationKeys,
                "verificationKeys must not be null"
        ));
        if (!this.verificationKeys.containsKey(keyId)) {
            throw new IllegalArgumentException("verificationKeys must contain the current key id");
        }
        verifyKeyPair(this.signingKey, this.verificationKeys.get(keyId));
    }

    /**
     * Creates a provider from PEM strings.
     *
     * @param keyId         current signing key id
     * @param privateKeyPem PKCS#8 private key PEM
     * @param publicKeyPems public key PEMs keyed by key id
     * @return provider
     */
    public static PemAuditKeyProvider fromPem(
            String keyId,
            String privateKeyPem,
            Map<String, String> publicKeyPems
    ) {
        Objects.requireNonNull(publicKeyPems, "publicKeyPems must not be null");
        Map<String, PublicKey> keys = new LinkedHashMap<>();
        publicKeyPems.forEach((id, pem) -> keys.put(id, parsePublicKey(pem)));
        return new PemAuditKeyProvider(keyId, parsePrivateKey(privateKeyPem), keys);
    }

    /**
     * Creates a provider from PEM files.
     *
     * @param keyId          current signing key id
     * @param privateKeyFile PKCS#8 private key file
     * @param publicKeyFiles public key files keyed by key id
     * @return provider
     */
    public static PemAuditKeyProvider fromFiles(
            String keyId,
            Path privateKeyFile,
            Map<String, Path> publicKeyFiles
    ) {
        Objects.requireNonNull(publicKeyFiles, "publicKeyFiles must not be null");
        Map<String, String> pems = new LinkedHashMap<>();
        publicKeyFiles.forEach((id, path) -> pems.put(id, read(path)));
        return fromPem(keyId, read(privateKeyFile), pems);
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public PrivateKey signingKey() {
        return signingKey;
    }

    @Override
    public Optional<PublicKey> verificationKey(String keyId) {
        return Optional.ofNullable(verificationKeys.get(keyId));
    }

    private static void verifyKeyPair(PrivateKey signingKey, PublicKey publicKey) {
        byte[] probe = "audit-proof-ed25519-key-check".getBytes(StandardCharsets.UTF_8);
        try {
            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(signingKey);
            signer.update(probe);
            byte[] signature = signer.sign();

            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(probe);
            if (!verifier.verify(signature)) {
                throw new IllegalArgumentException("Ed25519 private and public keys do not match");
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Invalid Ed25519 key pair", e);
        }
    }

    private static String read(Path path) {
        try {
            return Files.readString(Objects.requireNonNull(path, "path must not be null"), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read key file: " + path, e);
        }
    }

    private static PrivateKey parsePrivateKey(String pem) {
        try {
            byte[] der = decodePem(pem);
            return KeyFactory.getInstance(ALGORITHM).generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Ed25519 private key PEM", e);
        }
    }

    private static PublicKey parsePublicKey(String pem) {
        try {
            byte[] der = decodePem(pem);
            return KeyFactory.getInstance(ALGORITHM).generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Ed25519 public key PEM", e);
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
