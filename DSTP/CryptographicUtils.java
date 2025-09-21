package DSTP;

import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import java.security.MessageDigest;
import java.security.SecureRandom;

public class CryptographicUtils {

    //run in GMC
    public static byte[] encryptGCM(byte[] data, Cipher cipher, SecretKey key) throws Exception {
        byte[] nonce = generateNonce(12); // 12 bytes for GCM

        GCMParameterSpec gcmSpec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);


        byte[] encryptedData = cipher.doFinal(data);

        byte[] combinedData = new byte[encryptedData.length + nonce.length];

        System.arraycopy(encryptedData, 0, combinedData, 0, encryptedData.length);

        System.arraycopy(nonce, 0, combinedData, encryptedData.length, nonce.length);

        return combinedData;
    }

    //run in Chacha20Poly1305
    public static byte[] encryptChaCha20Poly1305(byte[] data, Cipher cipher, SecretKey key) throws Exception {
        byte[] nonce = generateNonce(12);

        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce));

        byte[] encryptedData = cipher.doFinal(data);

        byte[] combinedData = new byte[nonce.length + encryptedData.length];
        System.arraycopy(nonce, 0, combinedData, 0, nonce.length);
        System.arraycopy(encryptedData, 0, combinedData, nonce.length, encryptedData.length);

        return combinedData;
    }

    public static byte[] encrypt(byte[] data, Cipher cipher, SecretKey key) throws Exception {
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public static byte[] encrypt(byte[] data, Cipher cipher, SecretKey key, IvParameterSpec iv) throws Exception {
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    public static byte[] generateDigest(byte[] data, MessageDigest digest) throws Exception {
        digest.reset();
        return digest.digest(data);
    }

    public static byte[] generateHMac(byte[] data, Mac mac, SecretKey key) throws Exception {
        mac.init(key);
        return mac.doFinal(data);
    }

    public static byte[] decryptGCM(byte[] encryptedDataWithNonce, Cipher cipher, SecretKey key) throws Exception {
        byte[] nonce = new byte[12];
        byte[] encryptedData = new byte[encryptedDataWithNonce.length - nonce.length];

        System.arraycopy(encryptedDataWithNonce, 0, encryptedData, 0, encryptedData.length);
        System.arraycopy(encryptedDataWithNonce, encryptedData.length, nonce, 0, nonce.length);

        GCMParameterSpec gcmSpec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);

        return cipher.doFinal(encryptedData);
    }

    public static byte[] decryptChaCha20Poly1305(byte[] encryptedDataWithNonce, Cipher cipher, SecretKey key) throws Exception {
        byte[] nonce = new byte[12];
        byte[] encryptedData = new byte[encryptedDataWithNonce.length - nonce.length];

        System.arraycopy(encryptedDataWithNonce, 0, nonce, 0, nonce.length);
        System.arraycopy(encryptedDataWithNonce, nonce.length, encryptedData, 0, encryptedData.length);

        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));

        return cipher.doFinal(encryptedData);
    }

    public static byte[] decrypt(byte[] data, Cipher cipher, SecretKey key) throws Exception {
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(data);
    }


    public static byte[] decrypt(byte[] data, Cipher cipher, SecretKey key, IvParameterSpec iv) throws Exception {
        cipher.init(Cipher.DECRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    public static boolean verifyDigest(byte[] data,byte[] d, MessageDigest digest) throws Exception {
        byte[] computedDigest = generateDigest(data,digest);
        return MessageDigest.isEqual(computedDigest, d);
    }

    public static boolean verifyHMac(byte[] data, byte[] mac, Mac integrityMac, SecretKey key) throws Exception {
        byte[] computedMac = generateHMac(data, integrityMac, key);
        return MessageDigest.isEqual(computedMac, mac);
    }

    private static byte[] generateNonce(int nonceSize) {
        byte[] nonce = new byte[nonceSize];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(nonce);
        return nonce;
    }
}
