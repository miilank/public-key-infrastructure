package com.ib.backend.service;

public interface CryptoService {
    String encrypt(String plaintext, String keyBase64);
    String decrypt(String encryptedData, String keyBase64);
    String generateKey();
}