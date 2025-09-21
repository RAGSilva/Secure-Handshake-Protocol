package SHP;


import DSTP.DSTPConfig;
import org.javatuples.Pair;
import org.javatuples.Triplet;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.util.Arrays;

public class SHPServer {
    public static final String CIPHERSUITE_CONF = "ciphersuite.conf";
    private int port;
    private final ServerDatabase database;
    private String serverPrivateKey;

    public SHPServer(int port) {
        this.port = port;
        this.database = new ServerDatabase();
        this.serverPrivateKey = new String(Utils.toHex(KeyPairUtils.loadECCKeyPair("ServerECCKeyPair").getPrivate().getEncoded()));
    }

    public void start() {
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            System.out.println("Server is running on port " + port);

            while (true) {
                try (Socket clientSocket = serverSocket.accept();
                     DataInputStream in = new DataInputStream(clientSocket.getInputStream());
                     DataOutputStream out = new DataOutputStream(clientSocket.getOutputStream())) {

                    System.out.println("Client connected.");


                    // Step 1: Receive UserID (Message Type 1)

                    SHPMessage message1 = SHPMessage.read(in);

                    if(message1.getMessageType() != 1){
                        System.out.println("Invalid message type");
                        continue;
                    }

                    String userId = new String(message1.getPayload());
                    System.out.println("Received UserID: " + userId);

                    ///verify user exists in database
                    if(database.getUserById(userId) == null){
                        System.out.println("User not found in database");
                        continue;
                    }

                    // Step 2: Send Nonces (Message Type 2)
                    byte[][] nonces = generateNonces(3); // Generate Nonce1, Nonce2, Nonce3
                    byte[] payload = Utils.concatenate(nonces);
                    SHPMessage message2 = new SHPMessage(1, 0, 2, payload);
                    message2.send(out);
                    System.out.println("HEX Sent nonces: " + new String(Utils.toHex(payload)));


                    // Step 3: Receive Encrypted Credentials and Signature (Message Type 3)

                    SHPMessage message3 = SHPMessage.read(in);
                    if(message3.getMessageType() != 3){
                        System.out.println("Invalid message type");
                        continue;
                    }



                    byte[] message3Payload = message3.getPayload();

                    int hmacSize = 32;
                    int xSize = message3Payload.length - hmacSize -1;
                    int ydhSize = 556;


                    byte[] x = Arrays.copyOfRange(message3Payload, 0, xSize);
                    System.out.println("HEX x length: " + x.length);
                    byte[] hmac = Arrays.copyOfRange(message3Payload, xSize, message3Payload.length-1);
                    System.out.println("HEX hmac length: " + hmac.length);
                    byte[] signSize = Arrays.copyOfRange(message3Payload,message3Payload.length-1 , message3Payload.length);
                    int signSizeInt = signSize[0];
                    System.out.println("signSizeInt: " + signSizeInt);

                    int pbeSize = xSize - ydhSize - signSizeInt;

                    byte[] pbeBlock = Arrays.copyOfRange(x, 0, pbeSize);

                    byte[] ydh_client = Arrays.copyOfRange(x, pbeSize, pbeSize+ydhSize);

                    System.out.println("HEX ydh_client: " + new String(Utils.toHex(ydh_client)));

                    byte[] digitalSigBlock = Arrays.copyOfRange(x, pbeSize+ydhSize, x.length);

                    byte[] request_pbe = Utils.decryptPBE(pbeBlock,database.getUserById(userId).getPasswordHash(),database.getUserById(userId).getSalt());

                    byte[] request_sign = Utils.concatenate(request_pbe,ydh_client);

                    int udpPortSize = 4;            // Size of the UDP port
                    int nonceSize = 16;             // Size of each nonce (Nonce3Plus1 and Nonce4)
                    int userIDSize = userId.length(); // Size of the userID (based on the input userId)
                    int totalFixedFieldsSize = udpPortSize + (2 * nonceSize) + userIDSize; // Total size of fixed-length fields

                    byte[] udp_port = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize, request_pbe.length);
                    System.out.println("HEX udp_port: " + new String(Utils.toHex(udp_port)));

                    byte[] Nonce4 = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize - nonceSize, request_pbe.length - udpPortSize);
                    System.out.println("HEX Nonce4: " + new String(Utils.toHex(Nonce4)));

                    byte[] Nonce3Plus1 = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize - (2 * nonceSize), request_pbe.length - udpPortSize - nonceSize);
                    System.out.println("HEX Nonce3Plus1: " + new String(Utils.toHex(Nonce3Plus1)));

                    byte[] userID = Arrays.copyOfRange(request_pbe, request_pbe.length - totalFixedFieldsSize, request_pbe.length - udpPortSize - (2 * nonceSize));
                    System.out.println("HEX userID: " + new String(userID));

                    byte[] request = Arrays.copyOfRange(request_pbe, 0, request_pbe.length - totalFixedFieldsSize);
                    System.out.println("HEX request: " + new String(request));


                    System.out.println("HEX request_pbe: " + new String(Utils.toHex(request_pbe)));

                    if(Utils.verifySignature(request_sign,digitalSigBlock,database.getUserById(userId).getPublicKey())){
                        System.out.println("Signature verified");
                    }
                    else{
                        System.out.println("Signature not verified");
                        continue;
                    }

                    byte[] derivedHmacKey = Utils.deriveKmacKey(database.getUserById(userId).getPasswordHash());

                    byte[] hmac2 = Utils.generateHMAC(x,derivedHmacKey);

                    if(Arrays.equals(hmac,hmac2)){
                        System.out.println("HMAC verified");
                    }
                    else{
                        System.out.println("HMAC not verified");
                        continue;
                    }


                    // Step 4: Send Encrypted(with the public key of client) Credentials and Signature (Message Type 4)

                    byte[] requestConfirmation = request;
                    byte[] Nonce4Plus1 = Utils.incrementNonce(Nonce4);
                    byte[] Nonce5 = Utils.generateNonce();

                    KeyPair keyPair = Utils.generateDHKeyPair();
                    byte[] ydh_server = keyPair.getPublic().getEncoded();

                    byte[] cryptoConfig = loadCryptoConfig(CIPHERSUITE_CONF);

                    byte[] requestConfirmation_pbe = Utils.concatenate(requestConfirmation,userID,Nonce4Plus1,Nonce5,cryptoConfig);

                    byte[] requestConfirmation_sign = Utils.concatenate(requestConfirmation,userID,Nonce4Plus1,Nonce5,cryptoConfig,ydh_server);


                    //Ekpubclient (request-confirmation, Nonce4+1, Nonce5, crypto config),
                    byte[] pubBlock = Utils.encryptWithPublicKey(requestConfirmation_pbe, database.getUserById(userId).getPublicKey());


                    //DigitalSig (request-confirmation, userID, Nonce4+1, Nonce5 , crypto config),
                    byte[] digitalSigBlock2 = Utils.signMessage(requestConfirmation_sign,serverPrivateKey);
                    System.out.println("HEX digitalSigBlock2: " + new String(Utils.toHex(digitalSigBlock2)));

                    byte[] x2 = Utils.concatenate(pubBlock,ydh_server,digitalSigBlock2);

                    byte[] kmac = Utils.deriveKmacKey(database.getUserById(userId).getPasswordHash());
                    System.out.println("HEX Sent kmac: " + new String(Utils.toHex(kmac)));

                    byte[] hmac3 = Utils.generateHMAC(x2,kmac);
                    System.out.println("HEX Sent hmac: " + new String(Utils.toHex(hmac3)));

                    byte[] message4Payload = Utils.concatenate(x2,hmac3);
                    System.out.println("HEX Sent message3Payload: " + new String(Utils.toHex(message4Payload)));

                    byte[] signSize2 = new byte[1];
                    for(int i = 0; i < 1; i++){
                        signSize2[i] = (byte) digitalSigBlock2.length;
                    }
                    byte[] message4PayloadWithDigSize = Utils.concatenate(message4Payload,signSize2);

                    // HMACkmac (X)

                    SHPMessage message4 = new SHPMessage(1, 0, 4, message4PayloadWithDigSize);
                    message4.send(out);

                   //Step 5: Receive Confirmation (Message Type 5)
                    SHPMessage message5 = SHPMessage.read(in);
                    if(message5.getMessageType() != 5){
                        System.out.println("Invalid message type");
                        continue;
                    }
                    byte[] message5Payload = message5.getPayload();
                    System.out.println("HEX Received message5Payload: " + new String(Utils.toHex(message5Payload)));
                } catch (Exception e) {
                    System.err.println("Error handling client: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    public Triplet<String, Integer,DSTPConfig> getParams() {
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            System.out.println("Server is running on port " + port);
            try (Socket clientSocket = serverSocket.accept();
                 DataInputStream in = new DataInputStream(clientSocket.getInputStream());
                 DataOutputStream out = new DataOutputStream(clientSocket.getOutputStream())) {

                System.out.println("Client connected.");


                // Step 1: Receive UserID (Message Type 1)

                SHPMessage message1 = SHPMessage.read(in);

                if (message1.getMessageType() != 1) {
                    System.out.println("Invalid message type");
                }

                String userId = new String(message1.getPayload());
                System.out.println("Received UserID: " + userId);

                ///verify user exists in database
                if (database.getUserById(userId) == null) {
                    System.out.println("User not found in database");
                }

                // Step 2: Send Nonces (Message Type 2)
                byte[][] nonces = generateNonces(3); // Generate Nonce1, Nonce2, Nonce3
                byte[] payload = Utils.concatenate(nonces);
                SHPMessage message2 = new SHPMessage(1, 0, 2, payload);
                message2.send(out);
                System.out.println("HEX Sent nonces: " + new String(Utils.toHex(payload)));


                // Step 3: Receive Encrypted Credentials and Signature (Message Type 3)

                SHPMessage message3 = SHPMessage.read(in);
                if (message3.getMessageType() != 3) {
                    System.out.println("Invalid message type");
                }


                byte[] message3Payload = message3.getPayload();

                int hmacSize = 32;
                int xSize = message3Payload.length - hmacSize - 1;
                int ydhSize = 556;


                byte[] x = Arrays.copyOfRange(message3Payload, 0, xSize);
                System.out.println("HEX x length: " + x.length);
                byte[] hmac = Arrays.copyOfRange(message3Payload, xSize, message3Payload.length - 1);
                System.out.println("HEX hmac length: " + hmac.length);
                byte[] signSize = Arrays.copyOfRange(message3Payload, message3Payload.length - 1, message3Payload.length);
                int signSizeInt = signSize[0];
                System.out.println("signSizeInt: " + signSizeInt);

                int pbeSize = xSize - ydhSize - signSizeInt;

                byte[] pbeBlock = Arrays.copyOfRange(x, 0, pbeSize);

                byte[] ydh_client = Arrays.copyOfRange(x, pbeSize, pbeSize + ydhSize);

                System.out.println("HEX ydh_client: " + new String(Utils.toHex(ydh_client)));

                byte[] digitalSigBlock = Arrays.copyOfRange(x, pbeSize + ydhSize, x.length);

                byte[] request_pbe = Utils.decryptPBE(pbeBlock, database.getUserById(userId).getPasswordHash(), database.getUserById(userId).getSalt());

                byte[] request_sign = Utils.concatenate(request_pbe, ydh_client);

                int udpPortSize = 4;            // Size of the UDP port
                int nonceSize = 16;             // Size of each nonce (Nonce3Plus1 and Nonce4)
                int userIDSize = userId.length(); // Size of the userID (based on the input userId)
                int totalFixedFieldsSize = udpPortSize + (2 * nonceSize) + userIDSize; // Total size of fixed-length fields

                byte[] udp_port = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize, request_pbe.length);
                System.out.println("HEX udp_port: " + new String(Utils.toHex(udp_port)));

                byte[] Nonce4 = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize - nonceSize, request_pbe.length - udpPortSize);
                System.out.println("HEX Nonce4: " + new String(Utils.toHex(Nonce4)));

                byte[] Nonce3Plus1 = Arrays.copyOfRange(request_pbe, request_pbe.length - udpPortSize - (2 * nonceSize), request_pbe.length - udpPortSize - nonceSize);
                System.out.println("HEX Nonce3Plus1: " + new String(Utils.toHex(Nonce3Plus1)));

                byte[] userID = Arrays.copyOfRange(request_pbe, request_pbe.length - totalFixedFieldsSize, request_pbe.length - udpPortSize - (2 * nonceSize));
                System.out.println("HEX userID: " + new String(userID));

                byte[] request = Arrays.copyOfRange(request_pbe, 0, request_pbe.length - totalFixedFieldsSize);
                System.out.println("HEX request: " + new String(request));


                System.out.println("HEX request_pbe: " + new String(Utils.toHex(request_pbe)));

                if (Utils.verifySignature(request_sign, digitalSigBlock, database.getUserById(userId).getPublicKey())) {
                    System.out.println("Signature verified");
                } else {
                    System.out.println("Signature not verified");
                }

                byte[] derivedHmacKey = Utils.deriveKmacKey(database.getUserById(userId).getPasswordHash());

                byte[] hmac2 = Utils.generateHMAC(x, derivedHmacKey);

                if (Arrays.equals(hmac, hmac2)) {
                    System.out.println("HMAC verified");
                } else {
                    System.out.println("HMAC not verified");
                }


                // Step 4: Send Encrypted(with the public key of client) Credentials and Signature (Message Type 4)

                byte[] requestConfirmation = request;
                byte[] Nonce4Plus1 = Utils.incrementNonce(Nonce4);
                byte[] Nonce5 = Utils.generateNonce();

                KeyPair keyPair = Utils.generateDHKeyPair();
                byte[] ydh_server = keyPair.getPublic().getEncoded();

                byte[] cryptoConfig = loadCryptoConfig(CIPHERSUITE_CONF);

                byte[] requestConfirmation_pbe = Utils.concatenate(requestConfirmation, userID, Nonce4Plus1, Nonce5, cryptoConfig);

                byte[] requestConfirmation_sign = Utils.concatenate(requestConfirmation, userID, Nonce4Plus1, Nonce5, cryptoConfig, ydh_server);


                //Ekpubclient (request-confirmation, Nonce4+1, Nonce5, crypto config),
                byte[] pubBlock = Utils.encryptWithPublicKey(requestConfirmation_pbe, database.getUserById(userId).getPublicKey());


                //DigitalSig (request-confirmation, userID, Nonce4+1, Nonce5 , crypto config),
                byte[] digitalSigBlock2 = Utils.signMessage(requestConfirmation_sign, serverPrivateKey);
                System.out.println("HEX digitalSigBlock2: " + new String(Utils.toHex(digitalSigBlock2)));

                byte[] x2 = Utils.concatenate(pubBlock, ydh_server, digitalSigBlock2);

                byte[] kmac = Utils.deriveKmacKey(database.getUserById(userId).getPasswordHash());
                System.out.println("HEX Sent kmac: " + new String(Utils.toHex(kmac)));

                byte[] hmac3 = Utils.generateHMAC(x2, kmac);
                System.out.println("HEX Sent hmac: " + new String(Utils.toHex(hmac3)));

                byte[] message4Payload = Utils.concatenate(x2, hmac3);
                System.out.println("HEX Sent message3Payload: " + new String(Utils.toHex(message4Payload)));

                byte[] signSize2 = new byte[1];
                for (int i = 0; i < 1; i++) {
                    signSize2[i] = (byte) digitalSigBlock2.length;
                }
                byte[] message4PayloadWithDigSize = Utils.concatenate(message4Payload, signSize2);

                // HMACkmac (X)

                SHPMessage message4 = new SHPMessage(1, 0, 4, message4PayloadWithDigSize);
                message4.send(out);


                byte[] secret = Utils.generateDHSharedSecret(keyPair.getPrivate().getEncoded(),ydh_client);
                DSTPConfig dstpConfig = new DSTPConfig(new String(cryptoConfig),secret);



                //Step 5: Receive Confirmation (Message Type 5)
                SHPMessage message5 = SHPMessage.read(in);
                if (message5.getMessageType() != 5) {
                    System.out.println("Invalid message type");
                }
                byte[] message5Payload = message5.getPayload();
                System.out.println("HEX Received message5Payload: " + new String(Utils.toHex(message5Payload)));

                return new Triplet<>(new String(request), Integer.parseInt(new String(udp_port)),dstpConfig);

            } catch (Exception e) {
                System.err.println("Error handling client: " + e.getMessage());
            }
        }
        catch (IOException e) {
            e.printStackTrace();
        }
        return null;
    }


    private byte[][] generateNonces(int numNonces) {
        byte[][] nonces = new byte[numNonces][16];

        for (int i = 0; i < numNonces; i++) {
            nonces[i] = Utils.generateNonce();
        }

        return nonces;
    }


    public static void main(String[] args) {
        SHPServer server = new SHPServer(5001);
        server.start();
    }

    private byte[] loadCryptoConfig(String filename) {
        StringBuilder configContent = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            while ((line = reader.readLine()) != null) {
                configContent.append(line).append("\n");
            }
        } catch (IOException e) {
            throw new RuntimeException("Error reading crypto config file", e);
        }
        return configContent.toString().getBytes();
    }
}
