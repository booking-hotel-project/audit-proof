package ru.safoev.audit.core;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Optional;

/**
 * Supplies signing keys for checkpoint signing and verification.
 *
 * <p>This is the backward-compatible local-key view of {@link AuditSigner}.
 * KMS/HSM implementations should implement {@link AuditSigner} directly when
 * the private key cannot be exported.
 */
public interface AuditKeyProvider extends AuditSigner {

    /**
     * @return id of the key used for signing new checkpoints
     */
    @Override
    String keyId();

    /**
     * @return private key used for signing new checkpoints
     */
    PrivateKey signingKey();

    /**
     * @param keyId key identifier stored in a checkpoint
     * @return public key for verification, or empty when the key is unknown
     */
    @Override
    Optional<PublicKey> verificationKey(String keyId);

    /**
     * Local key providers default to Ed25519.
     */
    @Override
    default String algorithm() {
        return AuditSignatureAlgorithm.ED25519.id();
    }

    @Override
    default byte[] sign(byte[] payload) {
        return AuditSignatureAlgorithm.ED25519.sign(signingKey(), payload);
    }
}
