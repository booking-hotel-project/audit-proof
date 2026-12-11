package ru.safoev.audit.core;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Optional;

final class TestKeyProvider implements AuditKeyProvider {

    private final String keyId;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    private TestKeyProvider(String keyId, PrivateKey privateKey, PublicKey publicKey) {
        this.keyId = keyId;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
    }

    static TestKeyProvider create() {
        return create("test-key");
    }

    static TestKeyProvider create(String keyId) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
            KeyPair keyPair = generator.generateKeyPair();
            return new TestKeyProvider(keyId, keyPair.getPrivate(), keyPair.getPublic());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot generate Ed25519 key pair", e);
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

    PrivateKey privateKey() {
        return privateKey;
    }
}
