package ru.safoev.audit.starter;

import org.junit.jupiter.api.Test;
import ru.safoev.audit.core.AuditSignatureAlgorithm;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AwsKmsAuditSignerTest {

    @Test
    void signsAndVerifiesThroughKmsPublicKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();
        KmsClient kms = mock(KmsClient.class);
        when(kms.getPublicKey(any(GetPublicKeyRequest.class))).thenReturn(
                GetPublicKeyResponse.builder()
                        .publicKey(SdkBytes.fromByteArray(keyPair.getPublic().getEncoded()))
                        .build()
        );
        when(kms.sign(any(SignRequest.class))).thenAnswer(invocation -> {
            SignRequest request = invocation.getArgument(0);
            byte[] payload = request.message().asByteArray();
            byte[] signature = AuditSignatureAlgorithm.ECDSA_P256_SHA256.sign(
                    keyPair.getPrivate(), payload
            );
            return SignResponse.builder()
                    .signature(SdkBytes.fromByteArray(signature))
                    .build();
        });

        AwsKmsAuditSigner signer = new AwsKmsAuditSigner(
                "audit-key",
                "arn:aws:kms:eu-central-1:123456789012:key/test",
                AuditSignatureAlgorithm.ECDSA_P256_SHA256,
                kms
        );
        byte[] payload = "payload".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        byte[] signature = signer.sign(payload);

        assertThat(signer.algorithm()).isEqualTo("ECDSA_P256_SHA256");
        assertThat(signer.verificationKey("audit-key")).isPresent();
        assertThat(AuditSignatureAlgorithm.ECDSA_P256_SHA256.verify(
                keyPair.getPublic(), payload, signature
        )).isTrue();
    }

    @Test
    void rejectsEd25519ForAwsKms() {
        assertThatThrownBy(() -> new AwsKmsAuditSigner(
                "audit-key",
                "arn:aws:kms:eu-central-1:123456789012:key/test",
                AuditSignatureAlgorithm.ED25519,
                mock(KmsClient.class)
        )).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Ed25519");
    }
}
