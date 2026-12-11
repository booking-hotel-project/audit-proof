package ru.safoev.audit.core;

import java.security.PublicKey;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Verifies signed checkpoint payloads.
 *
 * <p>Legacy payload version 1 is always Ed25519. Payload version 2 binds the
 * algorithm id into the signed bytes, preventing algorithm substitution.
 */
public final class CheckpointVerifier {

    private final AuditSigner keyProvider;

    public CheckpointVerifier(AuditSigner keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
    }

    public boolean verify(AuditCheckpoint checkpoint) {
        Objects.requireNonNull(checkpoint, "checkpoint must not be null");

        Optional<PublicKey> publicKey = keyProvider.verificationKey(checkpoint.keyId());
        if (publicKey.isEmpty()) {
            return false;
        }

        try {
            AuditSignatureAlgorithm algorithm;
            byte[] payload;
            if (checkpoint.payloadVersion() == 1) {
                algorithm = AuditSignatureAlgorithm.ED25519;
                if (!algorithm.id().equalsIgnoreCase(checkpoint.algorithm())) {
                    return false;
                }
                payload = CheckpointPayloadEncoder.encode(
                        checkpoint.chainId(),
                        checkpoint.sequence(),
                        checkpoint.lastHash(),
                        checkpoint.keyId(),
                        checkpoint.createdAt()
                );
            } else if (checkpoint.payloadVersion() == 2) {
                algorithm = AuditSignatureAlgorithm.fromId(checkpoint.algorithm());
                payload = CheckpointPayloadEncoder.encodeV2(
                        checkpoint.chainId(),
                        checkpoint.sequence(),
                        checkpoint.lastHash(),
                        checkpoint.keyId(),
                        checkpoint.algorithm(),
                        checkpoint.createdAt()
                );
            } else {
                return false;
            }

            byte[] signatureBytes = Base64.getDecoder().decode(checkpoint.signature());
            return algorithm.verify(publicKey.get(), payload, signatureBytes);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
