package SHP;

import DSTP.CryptographicUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.KeyAgreement;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Classe auxiliar
 */
public class Utils
{

    private static final BigInteger p = new BigInteger("84d56281e12f2d5d4ec65bfe096c09e31b51b5bc29f3b332c3a7aa5a7289d57668d34dab246479527db93760d8e94dcbac0acdff26af9ea987b14b5b1b7fa6dd4ba93e0f5e7f9ee9244211600f71268804c70104da5068225c0d974d8e48d7f4e79385da67a6ccca674066a3334e5c85f307e72cfa54d22e0a3897bf5b663e17aa571f10e10f8449e894ce31b4287bb48edeaec97995ea90b126973ab0df11b0296f6607aedb92febe0c794b82b94d7b623932164591e587cfa662b7d13bb55d9eb1097b5f7b39841db0fcb41960332bd1b2920b66845f538b50641b3ddf78defd4197d3c67ba8dab0350a82a55a8b7b6235f66ce57efa70f4affecf00b2afa9", 16);

    private static final BigInteger g = BigInteger.valueOf(2);

    private static final Cipher cEnc;
    private static final Cipher cDec;

    static {
        Security.addProvider(new BouncyCastleProvider());

        try {

            cEnc = Cipher.getInstance("DESede/CBC/PKCS7Padding", "BC");
            cDec = Cipher.getInstance("PBEWithSHAAnd3KeyTripleDES", "BC");
        } catch (Exception e){
            throw new RuntimeException(e);
        }
    }

    private static String	digits = "0123456789abcdef";



   public static String toHex(byte[] data, int length)
    {
        StringBuffer	buf = new StringBuffer();

        for (int i = 0; i != length; i++)
        {
            int	v = data[i] & 0xff;

            buf.append(digits.charAt(v >> 4));
            buf.append(digits.charAt(v & 0xf));
        }

        return buf.toString();
    }


    public static String toHex(byte[] data)
    {
        return toHex(data, data.length);
    }



    public static byte[] fromHex(String hex){
        byte[] binary = new byte[hex.length() / 2];
        for (int i = 0; i < binary.length; i++){
            binary[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return binary;
    }



    public static String hashPassword(String password, String salt)
    {
        return generateSHA256Hash(password, salt);
    }


    public static String generateSalt()
    {
        byte[] salt = new byte[16];
        new java.security.SecureRandom().nextBytes(salt);
        return toHex(salt);
    }



    public static String generateSHA256Hash(String input, String salt)
    {
        try
        {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.reset();
            digest.update(salt.getBytes());
            byte[] hash = digest.digest(input.getBytes("UTF-8"));
            return toHex(hash);
        }
        catch (Exception e)
        {
            e.printStackTrace();
            return null;
        }
    }



    public static byte[] signMessage(byte[] messageBytes, String privateKey) throws Exception {
        Signature ecdsa;
        byte[] signature = null;
        try {
            byte[] privateKeyBytes = fromHex(privateKey);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PrivateKey privKey = keyFactory.generatePrivate(keySpec);
            ecdsa = Signature.getInstance("SHA256withECDSA");
            ecdsa.initSign(privKey);
            ecdsa.update(messageBytes);
            signature = ecdsa.sign();
        } catch (Exception e) {
            e.printStackTrace();
            throw e;
        }
        return signature;
    }

    public static boolean verifySignature(byte[] messageBytes, byte[] signatureBytes, String publicKey) throws Exception {
        Signature ecdsa;
        try {
            byte[] publicKeyBytes = fromHex(publicKey);
            //System.out.println("Public Key Bytes: " + new String(toHex(publicKeyBytes)));
            System.out.println("Message Bytes: " + new String(toHex(messageBytes)));
            System.out.println("Signature Bytes: " + new String(toHex(signatureBytes)));
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PublicKey pubKey = keyFactory.generatePublic(keySpec);
            ecdsa = Signature.getInstance("SHA256withECDSA");
            ecdsa.initVerify(pubKey);
            ecdsa.update(messageBytes);
            return ecdsa.verify(signatureBytes);
        } catch (Exception e) {
            e.printStackTrace();
            throw e;
        }
    }


    public static byte[] encryptWithPublicKey(byte[] data, String publicKey) throws Exception {
        try {

            byte[] publicKeyBytes = fromHex(publicKey);
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PublicKey pubKey = keyFactory.generatePublic(keySpec);
            Cipher cipher = Cipher.getInstance("ECIES");
            cipher.init(Cipher.ENCRYPT_MODE, pubKey);
            byte[] cipherText = cipher.doFinal(data);
            return cipherText;
        } catch (Exception e) {
            e.printStackTrace();
            throw e;
        }
    }


    public static byte[] decryptWithPrivateKey(byte[] cipherText, String privateKey) throws Exception {
        try {
            byte[] privateKeyBytes = fromHex(privateKey);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PrivateKey privKey = keyFactory.generatePrivate(keySpec);
            Cipher cipher = Cipher.getInstance("ECIES");
            cipher.init(Cipher.DECRYPT_MODE, privKey);
            byte[] dataBytes = cipher.doFinal(cipherText);
            return dataBytes;
        } catch (Exception e) {
            e.printStackTrace();
            throw e;
        }
    }



    public static byte[] generateHMAC(byte[] messageBytes, byte[] key) throws Exception {
        try {
            SecretKeySpec secretKey = new SecretKeySpec(key, "HmacSHA256");
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(secretKey);
            byte[] hmacBytes = mac.doFinal(messageBytes);
            return hmacBytes;
        } catch (Exception e) {
            e.printStackTrace();
            throw e;
        }
    }


    public static byte[] deriveKmacKey(String passwordHash) {
        try {
            return passwordHash.getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("Error deriving HMAC key: " + e.getMessage(), e);
        }
    }

    public static KeyPair generateDHKeyPair() throws Exception {
        DHParameterSpec dhSpec = new DHParameterSpec(p, g);
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("DH");
        keyPairGenerator.initialize(dhSpec);
        return keyPairGenerator.generateKeyPair();
    }

    public static byte[] generateDHSharedSecret(byte[] clientPrivateKeyBytes, byte[] serverPublicKeyBytes) throws Exception {

        X509EncodedKeySpec serverKeySpec = new X509EncodedKeySpec(serverPublicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("DH");
        PublicKey publicKey = keyFactory.generatePublic(serverKeySpec);

        // Decode Client Private Key
        PKCS8EncodedKeySpec clientKeySpec = new PKCS8EncodedKeySpec(clientPrivateKeyBytes);
        PrivateKey privateKey = keyFactory.generatePrivate(clientKeySpec);

        KeyAgreement keyAgreement = KeyAgreement.getInstance("DH");
        keyAgreement.init(privateKey);
        keyAgreement.doPhase(publicKey, true);
        return keyAgreement.generateSecret();
    }

    public static byte[] deriveKey(byte[] sharedSecret, String info, int length) throws Exception {
        byte[] salt = new byte[32];
        Mac hmacSha256 = Mac.getInstance("HmacSHA256");
        hmacSha256.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = hmacSha256.doFinal(sharedSecret);

        hmacSha256.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] t = new byte[0];
        byte[] okm = new byte[length];
        int bytesGenerated = 0;
        int counter = 1;

        while (bytesGenerated < length) {
            hmacSha256.update(t);
            hmacSha256.update(info.getBytes());
            hmacSha256.update((byte) counter++);
            t = hmacSha256.doFinal();
            System.arraycopy(t, 0, okm, bytesGenerated, Math.min(t.length, length - bytesGenerated));
            bytesGenerated += t.length;
        }
        return okm;
    }

    public static byte[] deriveEncryptionKey(byte[] sharedSecret) throws Exception {
        return deriveKey(sharedSecret, "encryption", 16); // 128-bit key
    }

    public static byte[] deriveIV(byte[] sharedSecret) throws Exception {
        return deriveKey(sharedSecret, "iv", 16); // 128-bit IV
    }

    public static byte[] deriveHmacKey(byte[] sharedSecret) throws Exception {
        return deriveKey(sharedSecret, "hmac", 32); // 256-bit HMAC key
    }



    public static byte[] encryptPBE(byte[] input, String pwdHash, String salt) throws Exception {
        int iterationCount = 2048;

        PBEKeySpec pbeSpec = new PBEKeySpec(pwdHash.toCharArray(), salt.getBytes(), iterationCount);
        SecretKeyFactory keyFact = SecretKeyFactory.getInstance("PBEWithSHAAnd3KeyTripleDES", "BC");
        Key sKey = keyFact.generateSecret(pbeSpec);

        cEnc.init(Cipher.ENCRYPT_MODE, sKey, new PBEParameterSpec(salt.getBytes(), iterationCount));

        byte[] encrypted = cEnc.doFinal(input);
        return Base64.getEncoder().encode(encrypted);
    }


    public static byte[] decryptPBE(byte[] encrypted, String pwdHash, String salt) throws Exception {
        int iterationCount = 2048;
        PBEKeySpec pbeSpec = new PBEKeySpec(pwdHash.toCharArray(), salt.getBytes(), iterationCount);
        SecretKeyFactory keyFact = SecretKeyFactory.getInstance("PBEWithSHAAnd3KeyTripleDES", "BC");
        Key sKey = keyFact.generateSecret(pbeSpec);

        cDec.init(Cipher.DECRYPT_MODE, sKey, new PBEParameterSpec(salt.getBytes(), iterationCount));

        byte[] decoded = Base64.getDecoder().decode(encrypted);
        return  cDec.doFinal(decoded);
    }


    public static byte[] generateNonce() {
        SecureRandom random = new SecureRandom();
        byte[] nonce = new byte[16];
        random.nextBytes(nonce);
        return nonce;
    }


    public static byte[] incrementNonce(byte[] nonce) {
        // Increment the nonce value by 1
        byte[] incrementedNonce = nonce.clone();
        incrementedNonce[0]++;  // Example increment, you might need to handle the full byte array
        return incrementedNonce;
    }


    public static byte[] getNonce(byte[] nonces, int index) {
        if (index < 0 || index >= 3) {
            throw new IllegalArgumentException("Invalid nonce index. Must be 0, 1, or 2.");
        }
        return Arrays.copyOfRange(nonces, index * 16, (index + 1) * 16);
    }


    public static byte[] concatenate(byte[]... arrays)
    {
        int length = 0;
        for (byte[] array : arrays)
        {
            length += array.length;
        }

        byte[] result = new byte[length];
        int offset = 0;
        for (byte[] array : arrays)
        {
            System.arraycopy(array, 0, result, offset, array.length);
            offset += array.length;
        }

        return result;
    }

}
