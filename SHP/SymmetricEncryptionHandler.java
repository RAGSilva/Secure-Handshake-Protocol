package SHP;

import DSTP.DSTPConfig;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.MessageDigest;

public class SymmetricEncryptionHandler {

    private final Cipher cipher;
    private final SecretKey encryptionKey;
    private final Mac integrityMac;
    private final SecretKey macKey;
    private final IvParameterSpec ivSpec;
    private final MessageDigest digest;
    private final String algorithm;
    private final String mode;
    private final String integrity;

    public SymmetricEncryptionHandler(DSTPConfig config) throws Exception {
        this.cipher = config.getCipher();
        this.encryptionKey = config.getEncryptionKey();
        this.integrityMac = config.getIntegrityMac();
        this.macKey = config.getMacKey();
        this.ivSpec = config.getIvSpec();
        this.digest = config.getDigest();
        this.algorithm = config.getAlgorithm();
        this.mode = config.getMode();
        this.integrity = config.getIntegrity();
    }

    public byte[] encrypt(byte[] data) throws Exception {
        byte[] h;
        if (integrity.equals("H")) {
            h = CryptographicUtils.generateDigest(data, digest);
        } else {
            h = CryptographicUtils.generateHMac(data, integrityMac, macKey);
        }

        byte[] combinedData = new byte[data.length + h.length];
        System.arraycopy(data, 0, combinedData, 0, data.length);
        System.arraycopy(h, 0, combinedData, data.length, h.length);

        if (algorithm.equals("ChaCha20Poly1305")) {
            return CryptographicUtils.encryptChaCha20Poly1305(combinedData, cipher, encryptionKey);
        } else if ("GCM".equalsIgnoreCase(mode)) {
            return CryptographicUtils.encryptGCM(combinedData, cipher, encryptionKey);
        } else if ("ECB".equalsIgnoreCase(mode)) {
            return CryptographicUtils.encrypt(combinedData, cipher, encryptionKey);
        } else {
            return CryptographicUtils.encrypt(combinedData, cipher, encryptionKey, ivSpec);
        }
    }

    public byte[] decrypt(byte[] encryptedData) throws Exception {
        byte[] decryptedDataWithH;
        if (algorithm.equals("ChaCha20Poly1305")) {
            decryptedDataWithH = CryptographicUtils.decryptChaCha20Poly1305(encryptedData, cipher, encryptionKey);
        } else if ("GCM".equalsIgnoreCase(mode)) {
            decryptedDataWithH = CryptographicUtils.decryptGCM(encryptedData, cipher, encryptionKey);
        } else if ("ECB".equalsIgnoreCase(mode)) {
            decryptedDataWithH = CryptographicUtils.decrypt(encryptedData, cipher, encryptionKey);
        } else {
            decryptedDataWithH = CryptographicUtils.decrypt(encryptedData, cipher, encryptionKey, ivSpec);
        }

        int hLength = integrity.equals("H") ? digest.getDigestLength() : integrityMac.getMacLength();

        if (decryptedDataWithH.length <= hLength) {
            throw new IllegalArgumentException("Decrypted data is too short to contain both data and integrity check.");
        }

        byte[] decryptedData = new byte[decryptedDataWithH.length - hLength];
        byte[] h = new byte[hLength];
        System.arraycopy(decryptedDataWithH, 0, decryptedData, 0, decryptedData.length);
        System.arraycopy(decryptedDataWithH, decryptedData.length, h, 0, h.length);

        boolean validH = integrity.equals("H")
                ? CryptographicUtils.verifyDigest(decryptedData, h, digest)
                : CryptographicUtils.verifyHMac(decryptedData, h, integrityMac, macKey);

        if (!validH) {
            throw new SecurityException("Invalid integrity check.");
        }

        return decryptedData;
    }

    public byte[] generateMacOrDigest(byte[] data) throws Exception {
        if (integrity.equals("H")) {
            if (digest == null) {
                throw new IllegalStateException("Digest not initialized.");
            }
            return CryptographicUtils.generateDigest(data, digest);
        } else {
            if (integrityMac == null || macKey == null) {
                throw new IllegalStateException("MAC or MAC key not initialized.");
            }
            return CryptographicUtils.generateHMac(data, integrityMac, macKey);
        }
    }

    public boolean verifyMacOrDigest(byte[] data, byte[] providedMac) throws Exception {
        if (integrity.equals("H")) {
            if (digest == null) {
                throw new IllegalStateException("Digest not initialized.");
            }
            return CryptographicUtils.verifyDigest(data, providedMac, digest);
        } else {
            if (integrityMac == null || macKey == null) {
                throw new IllegalStateException("MAC or MAC key not initialized.");
            }
            return CryptographicUtils.verifyHMac(data, providedMac, integrityMac, macKey);
        }
    }
}
