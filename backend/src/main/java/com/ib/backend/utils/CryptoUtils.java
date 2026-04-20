package com.ib.backend.utils;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class CryptoUtils {
    private static byte[] rsaOperation(int cipherMode, Key key, byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(cipherMode, key);
            return cipher.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("RSA operation failed", e);
        }
    }

    public static String encrypt(Key key, String plainText) {
        byte[] cipher = rsaOperation(Cipher.ENCRYPT_MODE, key, plainText.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(cipher);
    }

    public static String decrypt(Key key, String cipherText) {
        byte[] cipherBytes = Base64.getDecoder().decode(cipherText);
        byte[] decrypted = rsaOperation(Cipher.DECRYPT_MODE, key, cipherBytes);
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    public static PublicKey parsePublicKey(String base64Key) {
        try {
            byte[] decoded = Base64.getDecoder().decode(base64Key);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            throw new RuntimeException("Parsing public key failed", e);
        }
    }
}
