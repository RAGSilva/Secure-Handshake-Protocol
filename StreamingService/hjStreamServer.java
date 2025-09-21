package StreamingService;

/*
* hjStreamServer.java 
* Streaming server: emitter of video streams (movies)
* Can send in unicast or multicast IP for client listeners
* that can play in real time the transmitted movies
*/


import DSTP.DSTPSocket;
import org.javatuples.Triplet;

import java.io.*;
import java.net.*;

import static SHP_DSTP.SHP_DSTPSocket.listenDSTP;

class hjStreamServer {

	static public void main( String []args ) throws Exception {

		Triplet<DSTPSocket,String,Integer> params = listenDSTP(); // return the param "request","udp_port"
		DSTPSocket s = params.getValue0();
		String request = params.getValue1();
		int udp_port = params.getValue2();


		int size;
		int count = 0;
 		long time;
		DataInputStream g = new DataInputStream( new FileInputStream(request) );
		byte[] buff = new byte[65000];
		//DatagramSocket s = new DatagramSocket();
		//DSTPSocket s = new DSTPSocket();


		InetSocketAddress addr = new InetSocketAddress("localhost",udp_port);


		DatagramPacket p=new DatagramPacket(buff,buff.length,addr);
		long t0 = System.nanoTime(); // tempo de referencia
		long q0 = 0;

		while ( g.available() > 0 ) {
			size = g.readShort();
			time = g.readLong();
			if ( count == 0 ) q0 = time; // tempo de referencia no stream
			count += 1;
			g.readFully(buff, 0, size );
			p.setData(buff, 0, size );
			p.setSocketAddress( addr );
			long t = System.nanoTime();
			Thread.sleep( Math.max(0, ((time-q0)-(t-t0))/1000000) );
			s.send( p );
			System.out.print( "." );
		}

		System.out.println("DONE! packets sent: "+count);
	}

}
