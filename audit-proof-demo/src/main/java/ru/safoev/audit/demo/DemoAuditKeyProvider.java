package ru.safoev.audit.demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import ru.safoev.audit.core.AuditKeyProvider;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Optional;

/**
 * Demo-only key provider.
 *
 * <p>The key pair is generated in memory on every start. In production keep
 * the private key in a KMS or secret manager and persist the public key
 * outside the audit database.
 */
@Component
public class DemoAuditKeyProvider implements AuditKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(DemoAuditKeyProvider.class);

    private final String keyId = "demo-key";
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    public DemoAuditKeyProvider() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
            KeyPair keyPair = generator.generateKeyPair();
            this.privateKey = keyPair.getPrivate();
            this.publicKey = keyPair.getPublic();
            log.info("Demo audit key '{}' public key: {}",
                    keyId,
                    Base64.getEncoder().encodeToString(publicKey.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to generate demo Ed25519 key", e);
        }
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public PrivateKey signingKey() {
        return privateKey;
    }

    @Override
    public Optional<PublicKey> verificationKey(String keyId) {
        return this.keyId.equals(keyId) ? Optional.of(publicKey) : Optional.empty();
    }
}
