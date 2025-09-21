package DSTP;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.io.File;
import java.io.IOException;
import java.net.*;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Arrays;

public class DSTPSocket extends DatagramSocket {

    private static final int VERSION = 1;
    private static final int RELEASE = 1;

    private Cipher cipher;
    private SecretKey encryptionKey;
    private Mac integrityMac;
    private SecretKey macKey;
    private IvParameterSpec ivSpec;
    private MessageDigest digest;
    private String algorithm;
    private String mode;
    private String integrity;
    private int sequenceNumber = 0;
    private int lastSequenceNumber = -1;

    private final static String CONFIG_FILE = "SHP/ciphersuite.conf";

//    public DSTPSocket() throws Exception {
//        initializeCryptoFromFile();
//    }
//
//    public DSTPSocket(SocketAddress address) throws Exception {
//        super(address);
//        initializeCryptoFromFile();
//    }
//
//    public DSTPSocket(int port) throws Exception {
//        super(port);
//        initializeCryptoFromFile();
//    }
//
//
    public DSTPSocket(int port, InetAddress address) throws Exception {
        super(port, address);
        initializeCryptoFromFile();
    }

//    public DSTPSocket(String cryptoConfig) throws Exception {
//        initializeCrypto(cryptoConfig);
//    }
//
//    public DSTPSocket(SocketAddress address,String cryptoConfig) throws Exception {
//        super(address);
//        initializeCrypto(cryptoConfig);
//    }
//
//    public DSTPSocket(int port,String cryptoConfig) throws Exception {
//        super(port);
//        initializeCrypto(cryptoConfig);
//    }
//
//    public DSTPSocket(int port, InetAddress address,String cryptoConfig) throws Exception {
//        super(port, address);
//        initializeCrypto(cryptoConfig);
//    }


    public DSTPSocket(DSTPConfig dstpConfig) throws Exception {
        initializeCrypto(dstpConfig);
    }

    public DSTPSocket(SocketAddress address,DSTPConfig dstpConfig) throws Exception {
        super(address);
        initializeCrypto(dstpConfig);
    }


    public DSTPSocket(int port,DSTPConfig dstpConfig) throws Exception {
        super(port);
        initializeCrypto(dstpConfig);
    }

    public DSTPSocket(int port, InetAddress address,DSTPConfig dstpConfig) throws Exception {
        super(port, address);
        initializeCrypto(dstpConfig);
    }


    private void initializeCryptoFromFile(){
        //open file and read config to string
        File file = new File(CONFIG_FILE);

        String configString = "";
        try {
            configString = new String(java.nio.file.Files.readAllBytes(file.toPath()));
            initializeCrypto(configString);
        } catch (IOException e) {
            e.printStackTrace();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }


    private void initializeCrypto(DSTPConfig config) throws Exception {
        try {
            Security.addProvider(new BouncyCastleProvider());
            this.cipher = config.getCipher();
            this.encryptionKey = config.getEncryptionKey();
            this.integrityMac = config.getIntegrityMac();
            this.macKey = config.getMacKey();
            this.digest = config.getDigest();
            this.ivSpec = config.getIvSpec();
            this.algorithm = config.getAlgorithm();
            this.mode = config.getMode();
            this.integrity = config.getIntegrity();

            if (encryptionKey == null) {
                throw new IllegalStateException("Encryption key not initialized.");
            }
            if (ivSpec == null) {
                throw new IllegalStateException("ivSpec not initialized.");
            }
        } catch (Exception e) {
            System.err.println("Error initializing cryptographic components: " + e.getMessage());
            throw e;
        }
    }

    private void initializeCrypto(String configString) throws Exception {
        try {
            Security.addProvider(new BouncyCastleProvider());
            DSTPConfig config = new DSTPConfig(configString);
            this.cipher = config.getCipher();
            this.encryptionKey = config.getEncryptionKey();
            this.integrityMac = config.getIntegrityMac();
            this.macKey = config.getMacKey();
            this.digest = config.getDigest();
            this.ivSpec = config.getIvSpec();
            this.algorithm = config.getAlgorithm();
            this.mode = config.getMode();
            this.integrity = config.getIntegrity();

            if (encryptionKey == null) {
                throw new IllegalStateException("Encryption key not initialized.");
            }
            if (ivSpec == null) {
                throw new IllegalStateException("ivSpec not initialized.");
            }
        } catch (Exception e) {
            System.err.println("Error initializing cryptographic components: " + e.getMessage());
            throw e;
        }
    }

    public void send(DatagramPacket packet) throws IOException {
        try {
            byte[] data = packet.getData();
            int actualDataSize = packet.getLength();
            byte[] actualData = new byte[actualDataSize];
            System.arraycopy(data, 0, actualData, 0, actualDataSize);

            byte[] sequenceNumberBytes = new byte[2];
            sequenceNumberBytes[0] = (byte) (sequenceNumber >> 8);
            sequenceNumberBytes[1] = (byte) (sequenceNumber);
            sequenceNumber = (sequenceNumber + 1) & 0xFFFF;

            byte[] combinedData = new byte[sequenceNumberBytes.length + actualData.length];
            System.arraycopy(sequenceNumberBytes, 0, combinedData, 0, sequenceNumberBytes.length);
            System.arraycopy(actualData, 0, combinedData, sequenceNumberBytes.length, actualData.length);

            byte[] h;
            if(integrity.equals("H")){
                h = CryptographicUtils.generateDigest(combinedData, digest);
            }
            else{
                h = CryptographicUtils.generateHMac(combinedData, integrityMac, macKey);
            }


            byte[] combinedDataWithH = new byte[combinedData.length + h.length];
            System.arraycopy(combinedData, 0, combinedDataWithH, 0, combinedData.length);
            System.arraycopy(h, 0, combinedDataWithH, combinedData.length, h.length);

            byte[] encryptedPayload;

            if(algorithm.equals("ChaCha20Poly1305")){
                encryptedPayload = CryptographicUtils.encryptChaCha20Poly1305(combinedDataWithH, cipher, encryptionKey);
            }
            else if(mode !=null && mode.equals("GCM")) {
                encryptedPayload = CryptographicUtils.encryptGCM(combinedDataWithH, cipher, encryptionKey);
            }
            else if (mode !=null && mode.equals("ECB")){
                encryptedPayload = CryptographicUtils.encrypt(combinedDataWithH, cipher, encryptionKey);
            }
            else{
                encryptedPayload = CryptographicUtils.encrypt(combinedDataWithH, cipher, encryptionKey, ivSpec);
            }


            byte[] versionBytes = {(byte) (VERSION >> 8), (byte) VERSION};
            byte[] releaseBytes = {(byte) RELEASE};
            byte[] payloadLengthBytes = {(byte) (encryptedPayload.length >> 8), (byte) encryptedPayload.length};

            byte[] finalPacketData = new byte[versionBytes.length + releaseBytes.length + payloadLengthBytes.length + encryptedPayload.length];
            System.arraycopy(versionBytes, 0, finalPacketData, 0, versionBytes.length);
            System.arraycopy(releaseBytes, 0, finalPacketData, versionBytes.length, releaseBytes.length);
            System.arraycopy(payloadLengthBytes, 0, finalPacketData, versionBytes.length + releaseBytes.length, payloadLengthBytes.length);
            System.arraycopy(encryptedPayload, 0, finalPacketData, versionBytes.length + releaseBytes.length + payloadLengthBytes.length, encryptedPayload.length);

            super.send(new DatagramPacket(finalPacketData, finalPacketData.length, packet.getAddress(), packet.getPort()));
        } catch (Exception e) {
            throw new RuntimeException("Error during encrypton or sending: " + e.getMessage());
        }
    }

    public void receive(DatagramPacket packet) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        DatagramPacket receivedPacket = new DatagramPacket(buffer, buffer.length);

        super.receive(receivedPacket);

        int receivedLength = receivedPacket.getLength();
        byte[] receivedData = new byte[receivedLength];
        System.arraycopy(receivedPacket.getData(), 0, receivedData, 0, receivedLength);

        try {
            int offset = 0;
            int version = ((receivedData[offset] & 0xFF) << 8) | (receivedData[offset + 1] & 0xFF);
            offset += 2;
            int release = receivedData[offset++] & 0xFF;
            int payloadLen = ((receivedData[offset] & 0xFF) << 8) | (receivedData[offset + 1] & 0xFF);
            offset += 2;

            if (payloadLen != receivedLength - offset) {
                throw new IOException("Payload length mismatch");
            }

            byte[] encryptedPayload = Arrays.copyOfRange(receivedData, offset, receivedData.length);

            byte[] decryptedDataWithH;

            if(algorithm.equals("ChaCha20Poly1305")){
                decryptedDataWithH = CryptographicUtils.decryptChaCha20Poly1305(encryptedPayload, cipher, encryptionKey);
            }
            else if(mode !=null && mode.equals("GCM")) {
                decryptedDataWithH = CryptographicUtils.decryptGCM(encryptedPayload, cipher, encryptionKey);
            }
            else if (mode !=null && mode.equals("ECB")){
                decryptedDataWithH = CryptographicUtils.decrypt(encryptedPayload, cipher, encryptionKey);
            }
            else {
                decryptedDataWithH = CryptographicUtils.decrypt(encryptedPayload, cipher, encryptionKey, ivSpec);
            }

            int hLength;
            if(integrity.equals("H")){
                hLength = digest.getDigestLength();
            }
            else{
                hLength = integrityMac.getMacLength();
            }

            if (decryptedDataWithH.length <= hLength) {
                throw new IOException("Received data is too short to contan both data and MAC.");
            }

            byte[] decryptedData = new byte[decryptedDataWithH.length - hLength];
            byte[] h = new byte[hLength];
            System.arraycopy(decryptedDataWithH, 0, decryptedData, 0, decryptedData.length);
            System.arraycopy(decryptedDataWithH, decryptedData.length, h, 0, h.length);


            boolean validH;
            if(integrity.equals("H")){
                validH = CryptographicUtils.verifyDigest(decryptedData, h, digest);
            }
            else{
                validH = CryptographicUtils.verifyHMac(decryptedData, h, integrityMac, macKey);
            }


            if (validH) {
                int receivedSequenceNumber = ((decryptedData[0] & 0xFF) << 8) | (decryptedData[1] & 0xFF);

                if (!isValidSequenceNumber(receivedSequenceNumber)) {
                    throw new IOException("Invalid sequence number - packet discarded");
                }

                lastSequenceNumber = receivedSequenceNumber;

                byte[] actualData = Arrays.copyOfRange(decryptedData, 2, decryptedData.length);

                packet.setData(actualData);
                packet.setLength(actualData.length);
                packet.setAddress(receivedPacket.getAddress());
                packet.setPort(receivedPacket.getPort());
            } else {
                throw new IOException("Invalid MAC - packet discarded");
            }
        } catch (Exception e) {
            throw new RuntimeException("Error during packet processing: " + e.getMessage(), e);
        }
    }

    private boolean isValidSequenceNumber(int receivedSequenceNumber) {
        if (lastSequenceNumber == -1) {
            return true;
        }
        if (receivedSequenceNumber > lastSequenceNumber) {
            return true;
        }
        return lastSequenceNumber > 0xFFFE && receivedSequenceNumber == 0;
    }

    public void resetSequenceNumber() {
        sequenceNumber = 0;
        lastSequenceNumber = -1;
    }
}
