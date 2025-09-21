package SHP;

public class CryptoConfiguration {

    //Purpose: Represents the cryptographic configuration exchanged during the handshake.
    //Attributes:
    //encryptionAlgorithm: Algorithm for encryption (e.g., AES).
    //hashingAlgorithm: Hashing algorithm (e.g., SHA-256).
    //key: Symmetric key to use.
    //hmacKey: Key for HMAC generation.
    //Methods:
    //fromServerConfig(file): Parses the configuration from ciphersuite.conf.

    private String encryptionAlgorithm;
    private String hashingAlgorithm;
    private String key;
    private String hmacKey;

    public CryptoConfiguration(String encryptionAlgorithm, String hashingAlgorithm, String key, String hmacKey){
        this.encryptionAlgorithm = encryptionAlgorithm;
        this.hashingAlgorithm = hashingAlgorithm;
        this.key = key;
        this.hmacKey = hmacKey;
    }

    public static CryptoConfiguration fromServerConfig(String file){
        //Purpose: Parses the configuration from ciphersuite.conf.
        //Parameters:
        //file: The path to the configuration file.
        //Return: The parsed CryptoConfiguration.
        return null;
    }

}
