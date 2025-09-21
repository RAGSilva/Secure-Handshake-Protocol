package DSTP;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.security.MessageDigest;

public class DSTPPacket {

    public static byte[] buildSecurePacket(byte[] encryptedData, byte[] mac) {
        byte[] securePacket = new byte[encryptedData.length + mac.length];
        System.arraycopy(encryptedData, 0, securePacket, 0, encryptedData.length);
        System.arraycopy(mac, 0, securePacket, encryptedData.length, mac.length);
        return securePacket;
    }

    public static boolean validatePacket(byte[] packet, byte[] mac, SecretKey macKey, Mac integrityMac) throws Exception {
        byte[] computedMac = CryptographicUtils.generateHMac(packet, integrityMac, macKey);
        return MessageDigest.isEqual(computedMac, mac);
    }
}
