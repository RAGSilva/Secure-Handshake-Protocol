package SHP;

import DSTP.DSTPConfig;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;


public class SHPClient {
    private String serverHost;
    private int serverPort;
    private String userId;
    private String password;
    private String salt;
    private String clientPrivateKey;
    private String serverPublicKey;


    private static final String CLIENT_KEY_PAIR_FILE = "ClientECCKeyPair";
    private static final String SERVER_PUBLIC_KEY_FILE = "ServerECCPubKey";

    public SHPClient(String serverHost, int serverPort, String userId, String password,String salt) {
        this.serverHost = serverHost;
        this.serverPort = serverPort;
        this.userId = userId;
        this.password = password;
        this.salt = salt;
        this.clientPrivateKey = new String(Utils.toHex(KeyPairUtils.loadECCKeyPair(CLIENT_KEY_PAIR_FILE).getPrivate().getEncoded()));
        this.serverPublicKey =  new String(Utils.toHex(KeyPairUtils.loadECCPublicKey(SERVER_PUBLIC_KEY_FILE).getEncoded()));
    }

    public DSTPConfig startHandshake(byte[] request, int udp_port) {
        try (Socket socket = new Socket(serverHost, serverPort);
             DataInputStream in = new DataInputStream(socket.getInputStream());
             DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {

            // Step 1: Send UserID (Message Type 1)
            SHPMessage message1 = new SHPMessage(1, 0, 1, userId.getBytes());
            message1.send(out);
            System.out.println("Message Type 1 sent: " + userId);

            // Step 2: Receive Nonces from Server (Message Type 2)
            SHPMessage message2 = SHPMessage.read(in);
            if(message2.getMessageType() != 2){
                System.out.println("Invalid message type");
            }
            byte[] nonces = message2.getPayload(); // Contains Nonce1, Nonce2, Nonce3
            byte[] nonce3 = Utils.getNonce(nonces, 2); // Nonce3
            System.out.println("HEX Received nonces: " + new String(Utils.toHex(nonce3)));

            // Step 3: Send Encrypted Credentials and Signature (Message Type 3)
            //PBE H(password), Salt, Counter (request, userID, Nonce3+1, Nonce4 , udp_port),
            // ydh-client,
            // DigitalSig (request, userID, Nonce3+1, Nonce4 , udp_port , ydh-client),
            //HMACkmac(X)

            // Generate shared secret with server public key

            //byte[] request = request.getBytes();
            byte[] userID = userId.getBytes();
            byte[] Nonce3Plus1 = Utils.incrementNonce(nonce3);
            byte[] Nonce4 = Utils.generateNonce();
            byte [] upd_port_bytes = (udp_port + "").getBytes();

            KeyPair keyPair = Utils.generateDHKeyPair();

            byte[] ydh_client = keyPair.getPublic().getEncoded();
            System.out.println("HEX ydh_client: " + ydh_client.length);

            //Public parameters -> g,p (2048 bits) (constants)

            //Private parameters (generateSharedSecret)
            //ydh_client = A (32 bits)
            //ydh_server = B (32 bits)

            //Client: A = g^a mod p
            //Server: B = g^b mod p

            //Derive key from A,B  Ks = B^A mod p


            byte[] request_pbe = Utils.concatenate(request,userID,Nonce3Plus1,Nonce4,upd_port_bytes);

            byte[] request_sign = Utils.concatenate(request,userID,Nonce3Plus1,Nonce4,upd_port_bytes,ydh_client);

            String passwordHash = Utils.hashPassword(password,salt);

            byte[] pbeBlock = Utils.encryptPBE(request_pbe,passwordHash,salt);

            byte[] digitalSigBlock = Utils.signMessage(request_sign,clientPrivateKey);

            byte[] x = Utils.concatenate(pbeBlock,ydh_client,digitalSigBlock);


            System.out.println("HEX Sent x: " + new String(Utils.toHex(x)));

            byte[] kmac = Utils.deriveKmacKey(passwordHash);
            System.out.println("HEX Sent kmac: " + new String(Utils.toHex(kmac)));

            byte[] hmac = Utils.generateHMAC(x,kmac);
            System.out.println("HEX Sent hmac: " + new String(Utils.toHex(hmac)));

            byte[] message3Payload = Utils.concatenate(x,hmac);
            System.out.println("HEX Sent message3Payload: " + new String(Utils.toHex(message3Payload)));


            byte[] signSize = new byte[1];
            for(int i = 0; i < 1; i++){
                signSize[i] = (byte) digitalSigBlock.length;
            }

            byte[] message3PayloadWithDigSize = Utils.concatenate(message3Payload,signSize);

            SHPMessage message3 = new SHPMessage(1, 0, 3, message3PayloadWithDigSize);
            message3.send(out);

//             Step 4: Received Encrypted Credentials and Signature (Message Type 4)
//             Ekpubclient (request-confirmation, Nonce4+1, Nonce5, crypto config),
//             DigitalSig (request-confirmation, userID, Nonce4+1, Nonce5 , crypto config),
//             HMACkmac (X)

            SHPMessage message4 = SHPMessage.read(in);
            if(message4.getMessageType() != 4){
                System.out.println("Invalid message type");
            }
            byte[] message4Payload = message4.getPayload();
            System.out.println("HEX Received message4Payload: " + new String(Utils.toHex(message4Payload)));

            int hmacSize = 32 ;
            int ydhSize = 556;
            int x2Size = message4Payload.length - hmacSize -1;


            byte[] x2 = Arrays.copyOfRange(message4Payload, 0, x2Size);
            System.out.println("HEX x2 length: " + x2.length);
            byte[] hmac2 = Arrays.copyOfRange(message4Payload, x2Size, message4Payload.length-1);
            System.out.println("HEX hmac2 length: " + hmac2.length);
            byte[] signSize2 = Arrays.copyOfRange(message4Payload,message4Payload.length-1 , message4Payload.length);
            int signSize2Int = signSize2[0];
            System.out.println("signSize2Int: " + signSize2Int);

            int pubSize = x2Size - signSize2Int - ydhSize;

            byte[] pubBlock = Arrays.copyOfRange(x2, 0, pubSize);
            System.out.println("HEX pubBlock: " + new String(Utils.toHex(pubBlock)));

            byte[] ydh_server = Arrays.copyOfRange(x2, pubSize, pubSize + ydhSize);

            byte[] digitalSigBlock2 = Arrays.copyOfRange(x2, pubSize + ydhSize, x2.length);
            System.out.println("HEX digitalSigBlock2: " + new String(Utils.toHex(digitalSigBlock2)));

            byte[] requestConfirmation_pbe = Utils.decryptWithPrivateKey(pubBlock,clientPrivateKey);

            byte[] requestConfirmation_sign = Utils.concatenate(requestConfirmation_pbe,ydh_server);




            if(Utils.verifySignature(requestConfirmation_sign,digitalSigBlock2,serverPublicKey)){
                System.out.println("Signature verified");
            }
            else{
                System.out.println("Signature not verified");
            }

            byte[] derivedHmacKey = Utils.deriveKmacKey(passwordHash);

            byte[] hmac3 = Utils.generateHMAC(x2,derivedHmacKey);

            if(Arrays.equals(hmac2,hmac3)){
                System.out.println("HMAC verified");
            }
            else{
                System.out.println("HMAC not verified");
            }

            //Generate Ks
            byte[] secret = Utils.generateDHSharedSecret(keyPair.getPrivate().getEncoded(),ydh_server);


            int requestConfirmationSize = request.length;
            int userIDSize = userId.length();
            int nonceSize = 16;
            int totalFixedFieldsSize = requestConfirmationSize + userIDSize + (2 * nonceSize);

            byte[] cryptoConfig = Arrays.copyOfRange(requestConfirmation_pbe, totalFixedFieldsSize, requestConfirmation_pbe.length);
            System.out.println("HEX cryptoConfig:\n" + new String(cryptoConfig));

            byte[] nonce5 = Arrays.copyOfRange(requestConfirmation_pbe, requestConfirmationSize + userIDSize + nonceSize, totalFixedFieldsSize);
            System.out.println("HEX Nonce5: " + new String(Utils.toHex(nonce5)));

            String cryptoConfigString = new String(cryptoConfig);
            //Step 5: Eks (”GO”, Nonce5 + 1), MACKmac (Eks (”GO”, Nonce5 + 1))


            byte[] nonce5plus1 = Utils.incrementNonce(nonce5);
            byte[] go = "GO".getBytes();
            byte[] goWithNonce = Utils.concatenate(go,nonce5plus1);


            DSTPConfig dstpConfig = new DSTPConfig(cryptoConfigString,secret);
            SymmetricEncryptionHandler seh = new SymmetricEncryptionHandler(dstpConfig);

            // encrypt with symmetric key
            byte[] eks = seh.encrypt(goWithNonce);

            byte[] mac = seh.generateMacOrDigest(eks);

            // Concatenate the encrypted message and the hmac
            byte[] payload5 = Utils.concatenate(eks,mac);
            System.out.println("HEX payload5: " + new String(Utils.toHex(payload5)));


            SHPMessage message5 = new SHPMessage(1, 0, 5, payload5);
            message5.send(out);


            return dstpConfig;

        } catch (IOException e) {
            e.printStackTrace();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        return null;
    }


    public static void main(String[] args) {


        SHPClient client = new SHPClient("localhost", 5001, "alice@gmail.com", "1234","a90aa08b849d0cea71320c492f61c3c6");

        String request = "request1";
        client.startHandshake(request.getBytes(), 5002);
    }
}
