package ru.safoev.audit.starter;

import ru.safoev.audit.core.AuditSignatureAlgorithm;
import ru.safoev.audit.core.AuditSigner;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;
import java.util.Optional;

/**
 * AWS KMS-backed checkpoint signer.
 *
 * <p>The KMS key must support the configured signing algorithm. AWS KMS
 * asymmetric keys use ECDSA/RSA; Ed25519 is not selected by this adapter.
 */
public final class AwsKmsAuditSigner implements AuditSigner {

    private final String keyId;
    private final String kmsKeyId;
    private final AuditSignatureAlgorithm algorithm;
    private final SigningAlgorithmSpec signingAlgorithm;
    private final KmsClient kms;
    private final PublicKey publicKey;

    public AwsKmsAuditSigner(
            String keyId,
            String kmsKeyId,
            AuditSignatureAlgorithm algorithm,
            KmsClient kms
    ) {
        this.keyId = requireText(keyId, "keyId");
        this.kmsKeyId = requireText(kmsKeyId, "kmsKeyId");
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
        this.signingAlgorithm = signingAlgorithm(algorithm);
        this.kms = Objects.requireNonNull(kms, "kms must not be null");
        this.publicKey = loadPublicKey();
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
        SignResponse response = kms.sign(SignRequest.builder()
                .keyId(kmsKeyId)
                .message(SdkBytes.fromByteArray(payload))
                .signingAlgorithm(signingAlgorithm)
                .build());
        return response.signature().asByteArray();
    }

    @Override
    public Optional<PublicKey> verificationKey(String keyId) {
        return this.keyId.equals(keyId) ? Optional.of(publicKey) : Optional.empty();
    }

    private PublicKey loadPublicKey() {
        GetPublicKeyResponse response = kms.getPublicKey(
                GetPublicKeyRequest.builder().keyId(kmsKeyId).build()
        );
        try {
            PublicKey key = KeyFactory.getInstance(algorithm.keyAlgorithm())
                    .generatePublic(new X509EncodedKeySpec(response.publicKey().asByteArray()));
            if (!algorithm.supports(key)) {
                throw new IllegalStateException("KMS key type does not match " + algorithm.id());
            }
            return key;
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("Invalid public key returned by AWS KMS", e);
        }
    }

    private static SigningAlgorithmSpec signingAlgorithm(AuditSignatureAlgorithm algorithm) {
        return switch (algorithm) {
            case ECDSA_P256_SHA256 -> SigningAlgorithmSpec.ECDSA_SHA_256;
            case ECDSA_P384_SHA384 -> SigningAlgorithmSpec.ECDSA_SHA_384;
            case ECDSA_P521_SHA512 -> SigningAlgorithmSpec.ECDSA_SHA_512;
            case RSA_PSS_SHA256 -> SigningAlgorithmSpec.RSASSA_PSS_SHA_256;
            case RSA_PSS_SHA384 -> SigningAlgorithmSpec.RSASSA_PSS_SHA_384;
            case RSA_PSS_SHA512 -> SigningAlgorithmSpec.RSASSA_PSS_SHA_512;
            case ED25519 -> throw new IllegalArgumentException(
                    "AWS KMS adapter does not support Ed25519; use ECDSA/RSA or another signer"
            );
        };
    }

    private static String requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value.trim();
    }
}
