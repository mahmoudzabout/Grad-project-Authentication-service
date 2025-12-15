package org.example.grad_project.Algorithm.jwe;

public interface EncryptionStrategy {
    String encrypt(String payload) throws Exception;
    String decrypt(String encryptedPayload) throws Exception;
}