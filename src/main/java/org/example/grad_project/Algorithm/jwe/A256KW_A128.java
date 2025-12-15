package org.example.grad_project.Algorithm.jwe;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.AESDecrypter;
import com.nimbusds.jose.crypto.AESEncrypter;
import org.springframework.stereotype.Component;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

@Component
public class A256KW_A128 implements EncryptionStrategy {
    public final SecretKey secretKey;

    public A256KW_A128() {
        this.secretKey = generateKey();
    }

    private SecretKey generateKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256);
            return keyGen.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate key", e);
        }
    }

    @Override
    public String encrypt(String payload) throws Exception {
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.A256KW, EncryptionMethod.A128GCM).build();
        Payload jwePayload = new Payload(payload);
        JWEObject jweObject = new JWEObject(header, jwePayload);
        jweObject.encrypt(new AESEncrypter(secretKey));
        return jweObject.serialize();
    }

    @Override
    public String decrypt(String encryptedPayload) throws Exception {
        JWEObject jweObject = JWEObject.parse(encryptedPayload);
        jweObject.decrypt(new AESDecrypter(secretKey));
        return jweObject.getPayload().toString();
    }
}
