package DSTP;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;

public class DSTPConfig {
    private String algorithm;
    private String transformation;
    private String mode;
    private String padding;
    private String symmetricKeyHex;
    private int symmetricKeySize;
    private int ivSize;
    private byte[] iv;
    private String integrity;
    private String hashFunction;
    private String macDefinition;
    private String macKeyHex;
    private int macKeySize;

    private Cipher cipher;
    private Mac integrityMac;
    private MessageDigest digest;
    private SecretKey encryptionKey;
    private SecretKey macKey;
    private IvParameterSpec ivSpec;

    public DSTPConfig(String configString) throws Exception {
        parseConfigString(configString);
    }

    public DSTPConfig(String configString, byte[] secret) throws Exception {
        parseGenerateConfigString(configString, secret);
    }

    private void parseGenerateConfigString(String configString, byte[] secret) throws Exception {
        String[] lines = configString.split("\n");

        transformation = lines[0].trim();
        String[] parts = transformation.split("/");

        algorithm = parts[0].trim();
        if (parts.length < 2) {
            mode = null;
            padding = null;
        } else {
            mode = parts[1].trim();
            padding = parts[2].trim();
        }

        symmetricKeySize = Integer.parseInt(lines[1].trim());
        symmetricKeyHex = generateKeyHexFromSecret(secret, symmetricKeySize, algorithm);

        ivSize = lines[2].trim().equalsIgnoreCase("NULL") ? 0 : Integer.parseInt(lines[2].trim());
        iv = generateIVFromSecret(secret, ivSize, algorithm);

        integrity = lines[3].trim(); // H or HMAC
        hashFunction = lines[4].trim().equalsIgnoreCase("NULL") ? null : lines[4].trim();
        macDefinition = lines[5].trim();
        macKeySize = lines[6].trim().equalsIgnoreCase("NULL") ? 0 : Integer.parseInt(lines[6].trim());
        macKeyHex = generateKeyHexFromSecret(secret, macKeySize, macDefinition);

        initCiphers();
        if (integrity.equals("H")) {
            initIntegrityDigest();
        } else {
            initIntegrityMac();
        }
    }

    private void parseConfigString(String configString) throws Exception {
        String[] lines = configString.split("\n");

        transformation = lines[0].trim();
        String[] parts = transformation.split("/");

        algorithm = parts[0].trim();
        if (parts.length < 2) {
            mode = null;
            padding = null;
        } else {
            mode = parts[1].trim();
            padding = parts[2].trim();
        }

        symmetricKeyHex = lines[1].trim();
        symmetricKeySize = Integer.parseInt(lines[2].trim());

        ivSize = lines[3].trim().equalsIgnoreCase("NULL") ? 0 : Integer.parseInt(lines[3].trim());
        iv = lines[4].trim().equalsIgnoreCase("NULL") ? null : hexStringToByteArray(lines[4].trim());

        integrity = lines[5].trim(); // H or HMAC
        hashFunction = lines[6].trim().equalsIgnoreCase("NULL") ? null : lines[6].trim();
        macDefinition = lines[7].trim();
        macKeyHex = lines[8].trim().equalsIgnoreCase("NULL") ? null : lines[8].trim();
        macKeySize = lines[9].trim().equalsIgnoreCase("NULL") ? 0 : Integer.parseInt(lines[9].trim());

        initCiphers();
        if (integrity.equals("H")) {
            initIntegrityDigest();
        } else {
            initIntegrityMac();
        }
    }

    private void initCiphers() throws Exception {
        try {
            encryptionKey = new SecretKeySpec(hexStringToByteArray(symmetricKeyHex), algorithm);
            ivSpec = iv == null ? null : new IvParameterSpec(iv);
            cipher = Cipher.getInstance(transformation);

            if (mode != null && mode.equalsIgnoreCase("ECB")) {
                cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
            } else {
                cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, ivSpec);
            }

        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            throw new IllegalArgumentException("Cipher initialization error: " + e.getMessage(), e);
        } catch (InvalidKeyException e) {
            throw new InvalidKeyException("Invalid encryption key: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new Exception("General error during cipher initialization: " + e.getMessage(), e);
        }
    }

    private void initIntegrityMac() throws NoSuchAlgorithmException, InvalidKeyException {
        if (macKeyHex != null) {
            macKey = new SecretKeySpec(hexStringToByteArray(macKeyHex), macDefinition);
            integrityMac = Mac.getInstance(macDefinition);
            integrityMac.init(macKey);
        }
    }

    private void initIntegrityDigest() throws NoSuchAlgorithmException {
        if (hashFunction != null) {
            digest = MessageDigest.getInstance(hashFunction);
        }
    }

    private static String generateKeyHexFromSecret(byte[] secret, int size, String algorithm) throws NoSuchAlgorithmException {
        byte[] salt = algorithm.getBytes(StandardCharsets.UTF_8);
        byte[] info = algorithm.getBytes(StandardCharsets.UTF_8);
        byte[] derivedKey = hkdf(secret, "HmacSHA256", size, salt, info);
        return bytesToHex(derivedKey);
    }

    private static byte[] generateIVFromSecret(byte[] secret, int size, String algorithm) throws NoSuchAlgorithmException {
        byte[] salt = algorithm.getBytes(StandardCharsets.UTF_8);
        byte[] info = "IV".getBytes(StandardCharsets.UTF_8);
        return hkdf(secret, "HmacSHA256", size, salt, info);
    }

    private static byte[] hkdf(byte[] secret, String algorithm, int outputLength, byte[] salt, byte[] info) throws NoSuchAlgorithmException {
        try {
            Mac mac = Mac.getInstance(algorithm);
            SecretKeySpec keySpec = new SecretKeySpec(secret, algorithm);

            mac.init(keySpec);
            mac.update(salt);
            mac.update(info);
            byte[] prk = mac.doFinal();

            mac.init(new SecretKeySpec(prk, algorithm));

            byte[] result = new byte[outputLength];
            int bytesGenerated = 0;
            int remainingBytes = outputLength;

            while (remainingBytes > 0) {
                mac.update(prk);
                mac.update((byte) 0);
                byte[] output = mac.doFinal();

                int bytesToCopy = Math.min(output.length, remainingBytes);
                System.arraycopy(output, 0, result, bytesGenerated, bytesToCopy);

                bytesGenerated += bytesToCopy;
                remainingBytes -= bytesToCopy;
            }

            return result;
        } catch (Exception e) {
            throw new NoSuchAlgorithmException("Error while performing HKDF", e);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            hexString.append(String.format("%02x", b));
        }
        return hexString.toString();
    }

    private static byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                    + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }

    public Cipher getCipher() {
        return cipher;
    }

    public Mac getIntegrityMac() {
        return integrityMac;
    }

    public SecretKey getEncryptionKey() {
        return encryptionKey;
    }

    public SecretKey getMacKey() {
        return macKey;
    }

    public IvParameterSpec getIvSpec() {
        return ivSpec;
    }

    public String getMode() {
        return mode;
    }

    public String getIntegrity() {
        return integrity;
    }

    public MessageDigest getDigest() {
        return digest;
    }

    public String getAlgorithm() {
        return algorithm;
    }
}
