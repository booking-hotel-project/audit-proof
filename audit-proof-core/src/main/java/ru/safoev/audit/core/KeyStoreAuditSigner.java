package ru.safoev.audit.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.util.Map;
import java.util.Objects;

/**
 * Local signer backed by a PKCS#12 or JKS keystore.
 *
 * <p>The keystore contains the private key and its certificate. The public
 * certificate is used for verification and must match the selected algorithm.
 */
public final class KeyStoreAuditSigner {

    private KeyStoreAuditSigner() {
    }

    public static PemAuditSigner fromKeyStore(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            Path path,
            String type,
            char[] password,
            String alias,
            char[] keyPassword
    ) {
        Objects.requireNonNull(path, "path must not be null");
        if (type == null || type.isBlank()) {
            throw new IllegalArgumentException("keystore type must not be blank");
        }
        if (password == null) {
            throw new IllegalArgumentException("keystore password must not be null");
        }
        if (alias == null || alias.isBlank()) {
            throw new IllegalArgumentException("keystore alias must not be blank");
        }
        char[] effectiveKeyPassword = keyPassword == null ? password : keyPassword;
        try (InputStream input = Files.newInputStream(path)) {
            KeyStore keyStore = KeyStore.getInstance(type);
            keyStore.load(input, password);
            if (!keyStore.isKeyEntry(alias)) {
                throw new IllegalArgumentException("Keystore alias is not a key entry: " + alias);
            }
            Key key = keyStore.getKey(alias, effectiveKeyPassword);
            if (!(key instanceof PrivateKey privateKey)) {
                throw new IllegalArgumentException("Keystore alias does not contain a private key: " + alias);
            }
            Certificate certificate = keyStore.getCertificate(alias);
            if (certificate == null) {
                throw new IllegalArgumentException("Keystore alias has no certificate: " + alias);
            }
            PublicKey publicKey = certificate.getPublicKey();
            return new PemAuditSigner(keyId, algorithm, privateKey, Map.of(keyId, publicKey));
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read keystore: " + path, e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid keystore or key alias: " + path, e);
        }
    }
}
