package TFTP.TFTPServer.src;

import DSTP.DSTPConfig;
import DSTP.DSTPSocket;
import SHP_DSTP.SHP_DSTPSocket;
import org.javatuples.Quartet;
import org.javatuples.Triplet;

import java.net.*;
import java.io.*;
import java.util.*;

import static SHP_DSTP.SHP_DSTPSocket.listenConfDSTP;
import static SHP_DSTP.SHP_DSTPSocket.listenDSTP;

public class TFTPServer {

	public static void main(String argv[]) {
		try {
			//use port 6973
			//DatagramSocket sock = new DatagramSocket(6973);
			//DSTPSocket sock = new DSTPSocket( 6973);
			//DSTPSocket sock = new DSTPSocket(6973);

			int tcp_port = Integer.parseInt(argv[0]);

			Quartet<DSTPSocket,String,Integer, DSTPConfig> params = Quartet.with(null,null,0,null);
			DSTPSocket sock = params.getValue0();
			String filename = params.getValue1();
			int port = params.getValue2();
			DSTPConfig config = params.getValue3();
			


			// Listen for requests
			while (true) {

				params = listenConfDSTP(tcp_port,6973);
				sock = params.getValue0();
				filename = params.getValue1();
				port = params.getValue2();
				config = params.getValue3();

				System.out.println("Server Ready.  Port:  " + sock.getLocalPort());


				TFTPpacket in = TFTPpacket.receive(sock);

				System.out.println("--------------------");
				System.out.println("Received packet from " + in.getAddress() + ":" + in.getPort());
				System.out.println("Packet type: " + in.get(0));
				System.out.println("Packet length: " + in.getLength());
				System.out.println("Class: " + in.getClass().getName());


				// receive read request
				if (in instanceof TFTPread) {
					System.out.println("Read Request from " + in.getAddress());
					TFTPserverRRQ r = new TFTPserverRRQ((TFTPread) in,config);
				}
				// receive write request
				else if (in instanceof TFTPwrite) {
					System.out.println("Write Request from " + in.getAddress());
					TFTPserverWRQ w = new TFTPserverWRQ((TFTPwrite) in,config);
				}

				//sock.resetSequenceNumber();
				sock.close();
			}
		} catch (SocketException e) {
			System.out.println("Server terminated(SocketException) " + e.getMessage());
		} catch (TftpException e) {
			System.out.println("Server terminated(TftpException)" + e.getMessage());
		} catch (IOException e) {
			System.out.println("Server terminated(IOException)" + e.getMessage());
		} catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}