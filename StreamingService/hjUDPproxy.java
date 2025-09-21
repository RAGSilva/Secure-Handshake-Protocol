package StreamingService;
/* hjUDPproxy, for use in 2024
 */

import DSTP.DSTPSocket;
import SHP_DSTP.SHP_DSTPSocket;

import java.io.FileInputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Arrays;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

import static SHP_DSTP.SHP_DSTPSocket.createDSTP;

class hjUDPproxy {
    public static void main(String[] args) throws Exception {

        //java Proxy <username> <password> <server> <tcp_port> <movie> <udp_port> <player_port>
        //username: username as registered in the user database, server side
        //password: user password
        //server: the server host machine (DNS name) or IP addres
        //tcp_port: the tcp port where the server is waiting
        //movie: the requested movie
        //udp_port: the udp_port where the client will receive the movie for real-time playing
        //player_port: the udp_port of the player that will play the streamed movie

        if (args.length != 7) {
            System.out.println("Use: hjUDPproxy <username> <password> <server> <tcp_port> <movie> <udp_port> <player_port>");
            System.exit(-1);
        }

        String username = args[0]; //alice@gmail.com
        String password = args[1]; //1234
        String server = args[2]; //localhost
        int tcp_port = Integer.parseInt(args[3]); //5001
        String movie = args[4];
        int udp_port = Integer.parseInt(args[5]); //9999
        int player_port = Integer.parseInt(args[6]);

        //Properties properties = new Properties();
        //properties.load(inputStream);
        //String remote = properties.getProperty("remote");
        //String destinations = properties.getProperty("localdelivery");

        String remote = udp_port + "";
        String destinations = "localhost:" + player_port ;




        //SocketAddress inSocketAddress = parseSocketAddress(remote);
        Set<SocketAddress> outSocketAddressSet = Arrays.stream(destinations.split(",")).map(s -> parseSocketAddress(s)).collect(Collectors.toSet());

        // Manage this according to your required setup, namely
        // if you want to use unicast or multicast channels

        // If listen a remote unicast server try the remote config
        // uncomment the following line

        DSTPSocket inSocket = createDSTP(username, password, server, tcp_port, movie, udp_port,true);
        //DSTPSocket inSocket = new DSTPSocket(inSocketAddress);

        // If listen a remote multicast server using IP Multicasting
        // addressing (remember IP Multicast Range) and port 
        // uncomment the following two lines

        //	MulticastSocket ms = new MulticastSocket(9999);
        //        ms.joinGroup(InetAddress.getByName("239.9.9.9"));

        DatagramSocket outSocket = new DatagramSocket();
        byte[] buffer = new byte[4 * 1024];
        while (true) {
            DatagramPacket inPacket = new DatagramPacket(buffer, buffer.length);  // 64KB buffer
            // If listen a remote unicast server
            // uncomment the following line

            inSocket.receive(inPacket);  // if remote is unicast

            byte[] receivedData = Arrays.copyOf(inPacket.getData(), inPacket.getLength());

            // If listen a remote multicast server
            // uncomment the following line

            //ms.receive(inPacket);          // if remote is multicast

            System.out.print(":");           // debug
            for (SocketAddress outSocketAddress : outSocketAddressSet) {
                outSocket.send(new DatagramPacket(receivedData, receivedData.length, outSocketAddress));
            }
        }
    }

    private static InetSocketAddress parseSocketAddress(String socketAddress) {
        String[] split = socketAddress.split(":");
        String host = split[0];
        int port = Integer.parseInt(split[1]);
        return new InetSocketAddress(host, port);
    }
}
