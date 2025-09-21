package SHP.Labs;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.Key;
import java.security.Security;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class PBEWithParams {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final byte[] keyBytes = new byte[] { /* your key bytes here */ };
    private static final byte[] ivBytes = new byte[] { /* your IV bytes here */ };

    private Cipher cEnc;
    private Cipher cDec;

    public PBEWithParams() throws Exception {
        cEnc = Cipher.getInstance("DESede/CBC/PKCS7Padding", "BC");
        cDec = Cipher.getInstance("PBEWithSHAAnd3KeyTripleDES", "BC");
    }

    public byte[] encrypt(String input, String pwd) throws Exception {
        cEnc.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keyBytes, "DESede"),
                new IvParameterSpec(ivBytes));

        byte[] encrypted = cEnc.doFinal(input.getBytes());
        return Base64.getEncoder().encode(encrypted);
    }

    public String decrypt(String encryptedText, String pwd) throws Exception {
        char[] password = pwd.toCharArray();
        byte[] salt = new byte[] { 0x7d, 0x60, 0x43, 0x5f, 0x02, (byte)0xe9, (byte)0xe0, (byte)0xae };
        int iterationCount = 2048;
        PBEKeySpec pbeSpec = new PBEKeySpec(password);
        SecretKeyFactory keyFact = SecretKeyFactory.getInstance("PBEWithSHAAnd3KeyTripleDES", "BC");
        Key sKey = keyFact.generateSecret(pbeSpec);

        cDec.init(Cipher.DECRYPT_MODE, sKey, new PBEParameterSpec(salt, iterationCount));

        byte[] decoded = Base64.getDecoder().decode(encryptedText);
        byte[] decrypted = cDec.doFinal(decoded);
        return new String(decrypted);
    }
}