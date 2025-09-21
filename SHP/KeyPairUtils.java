package SHP;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class KeyPairUtils {

    /**
     * Gera um par de chaves ECC
     *
     * @return : par de chaves ECC
     */
    public static void generateECCKeyPair(String outputName) {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair keyPair = keyPairGenerator.generateKeyPair();

            String publicKey = Utils.toHex(keyPair.getPublic().getEncoded());
            String privateKey = Utils.toHex(keyPair.getPrivate().getEncoded());

            String outputFile = outputName.trim() + ".sec";

            // Write the keys to a file
            try (FileWriter writer = new FileWriter(outputFile)) {
                writer.write("Curve: secp256r1\n");
                writer.write("PrivateKey: " + privateKey + "\n");
                writer.write("PublicKey: " + publicKey + "\n");
            }

            System.out.println("Keys generated and saved to " + outputFile);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public static KeyPair loadECCKeyPair(String inputName) {
        try {
            String inputFile = inputName.trim() + ".sec";
            BufferedReader reader = new BufferedReader(new FileReader(inputFile));

            String line;
            String publicKeyHex = null;
            String privateKeyHex = null;

            while ((line = reader.readLine()) != null) {
                if (line.startsWith("PublicKey:")) {
                    publicKeyHex = line.split(":")[1].trim();
                }
                if (line.startsWith("PrivateKey:")) {
                    privateKeyHex = line.split(":")[1].trim();
                }
            }

            reader.close();

            if (publicKeyHex == null || privateKeyHex == null) {
                throw new IllegalArgumentException("Key data not found in the file.");
            }

            byte[] publicKeyBytes = Utils.fromHex(publicKeyHex);
            byte[] privateKeyBytes = Utils.fromHex(privateKeyHex);

            KeyFactory keyFactory = KeyFactory.getInstance("EC");

            PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(publicKeyBytes));
            PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));

            return new KeyPair(publicKey, privateKey);

        } catch (Exception e) {
            e.printStackTrace();
            return null;
        }
    }

    public static PublicKey loadECCPublicKey(String inputName) {
        try {
            String inputFile = inputName.trim() + ".sec";
            BufferedReader reader = new BufferedReader(new FileReader(inputFile));

            String line;
            String publicKeyHex = null;

            while ((line = reader.readLine()) != null) {
                if (line.startsWith("PublicKey:")) {
                    publicKeyHex = line.split(":")[1].trim();
                }
            }

            reader.close();

            if (publicKeyHex == null) {
                throw new IllegalArgumentException("Key data not found in the file.");
            }

            byte[] publicKeyBytes = Utils.fromHex(publicKeyHex);

            KeyFactory keyFactory = KeyFactory.getInstance("EC");

            PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(publicKeyBytes));

            return publicKey;

        } catch (Exception e) {
            e.printStackTrace();
            return null;
        }
    }


    public static void main(String[] args) {
           //generateECCKeyPair("ClientECCKeyPair");
           //generateECCKeyPair("ServerECCKeyPair");

           KeyPair keyPair = loadECCKeyPair("ClientECCKeyPair");
           System.out.println("Public Key: " + Utils.toHex(keyPair.getPublic().getEncoded()));
    }
}
