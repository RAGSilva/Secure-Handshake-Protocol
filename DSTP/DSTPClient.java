package DSTP;

import java.io.IOException;
import java.net.*;

public class DSTPClient {

    private DSTPSocket dstpSocket;

    public DSTPClient(String serverAddress, int port) {
        try {
            InetAddress localAddress = InetAddress.getByName(serverAddress);
            dstpSocket = new DSTPSocket(port, localAddress);
        } catch (UnknownHostException e) {
            System.err.println("Error: Unknown host " + serverAddress);
            e.printStackTrace();
        } catch (Exception e) {
            System.err.println("Error initializing DSTPClient: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void sendMessage(byte[] message, String remoteAddress, int remotePort) {
        try {
            // Create a DatagramPacket for the remote address and port
            InetAddress inetAddress = InetAddress.getByName(remoteAddress);
            DatagramPacket packet = new DatagramPacket(message, message.length, inetAddress, remotePort);

            // Use the sendSecure method to send the packet securely
            dstpSocket.send(packet);
            System.out.println("Secure message sent: " + new String(message));

        } catch (Exception e) {
            System.err.println("Error sending message: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public byte[] receiveMessage(String remoteAddress, int remotePort) {
        try {
            // Create a DatagramPacket for the remote address and port
            InetAddress inetAddress = InetAddress.getByName(remoteAddress);
            DatagramPacket packet = new DatagramPacket(new byte[1024], 1024, inetAddress, remotePort);

            // Use the receiveSecure method to receive the packet securely
            dstpSocket.receive(packet);
            System.out.println("Secure message received: " + new String(packet.getData()));

            return packet.getData();
        } catch (Exception e) {
            System.err.println("Error receiving message: " + e.getMessage());
            e.printStackTrace();
            return null;
        }
    }

    private void handleResponse(byte[] response) {
        // Process the received response
        System.out.println("Response received: " + new String(response));
        // Implement response handling logic here
    }

    private static boolean isEncrypted(String message) {
        // Basic check: if the message contains non-printable characters, it might be encrypted
        for (char c : message.toCharArray()) {
            if (c < 32 || c > 126) {
                return true;
            }
        }
        return false;
    }

    public static void main(String[] args) throws IOException {
        // Example usage of DSTPClient
        String serverAddress = "127.0.0.1"; // Change to the server's IP address
        int port = 9000;

        DSTPClient client = new DSTPClient(serverAddress, port);
        byte[] message = "Hello, DSTP Server!".getBytes();
        String remoteAddress = "127.0.0.1"; // Replace with the actual server address
        int remotePort = 9000; // Replace with the actual server port
        client.sendMessage(message, remoteAddress, remotePort);

        byte[] recvMessage = client.receiveMessage(remoteAddress, remotePort);
    }
}
