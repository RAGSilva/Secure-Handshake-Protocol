package TestMulticast;

import DSTP.DSTPSocket;
import DSTP.MulticastDSTPSocket;

import java.net.*;

public class MulticastReceiver {

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: java MulticastReceiver grupo_multicast porto");
            System.exit(0);
        }

        int port = Integer.parseInt(args[1]);
        InetAddress group = InetAddress.getByName(args[0]);

        if (!group.isMulticastAddress()) {
            System.err.println("Multicast address required...");
            System.exit(0);
        }

//    MulticastSocket rs = new MulticastSocket(port) ;
//    rs.joinGroup(group);

        MulticastDSTPSocket ds = new MulticastDSTPSocket(port, group);

        //ds.joinGroup(group);

        String recvmsg;

        do {
            DatagramPacket p = new DatagramPacket(new byte[65536], 65536);
            p.setLength(65536); // resize with max size
            ds.receive(p);
            recvmsg = new String(p.getData());

            if (isEncrypted(recvmsg)) {
                System.out.println("Received encrypted message: " + recvmsg);
            } else {
                System.out.println("Received message: " + recvmsg);
            }

            System.out.println("Msg recebida: " + recvmsg);
        } while (!recvmsg.equals("fim!"));

        ds.leaveGroup(group);
        ds.close();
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

}
