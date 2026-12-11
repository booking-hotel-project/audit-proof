package ru.safoev.audit.core;

import java.security.PublicKey;
import java.util.Optional;

/**
 * Signs and verifies checkpoint data.
 *
 * <p>Unlike a local private key provider, a KMS/HSM implementation can keep
 * the private key non-exportable and implement only {@link #sign(byte[])}.
 */
public interface AuditSigner {

    /**
     * @return current signing key id
     */
    String keyId();

    /**
     * @return signature algorithm id, for example {@code Ed25519}
     */
    String algorithm();

    /**
     * Signs a canonical checkpoint payload.
     *
     * @param payload payload bytes
     * @return signature bytes
     */
    byte[] sign(byte[] payload);

    /**
     * @param keyId key id stored in a checkpoint
     * @return public key for verification, or empty when the key is unknown
     */
    Optional<PublicKey> verificationKey(String keyId);
}
