package TFTP.TFTPClient.src;

import java.net.InetAddress;
import java.net.UnknownHostException;
class UseException extends Exception {
	public UseException() {
		super();
	}

	public UseException(String s) {
		super(s);
	}
}

public class TFTPClient {
	public static void main(String argv[]) throws TftpException, UseException {

		String username = "";
		String password = "";
		String host = "";
		int tcp_port = 0;

		String type="";
		String fileName = "";
		String mode="octet"; //default mode


		try {
			// Process command line
			if (argv.length < 6)
				throw new UseException("--Usage-- \nocter mode:  TFTPClient [username] [password] [host] [tcp_port] [Type(R/W?)] [filename] \nother mode:  TFTPClient [username] [password] [host] [tcp_port] [Type(R/W?)] [filename] [mode]" );
			//use default mode(octet)
			if(argv.length == 6) {
				username = argv[0];
				password = argv[1];
				host = argv[2];
				tcp_port = Integer.parseInt(argv[3]);
				type = argv[4];
				fileName = argv[5];
			}
			//use other modes
			else if(argv.length == 7){
				username = argv[0];
				password = argv[1];
				host = argv[2];
				tcp_port = Integer.parseInt(argv[3]);
				type = argv[4];
				fileName = argv[5];
				mode = argv[6];
			}
			else throw new UseException("wrong command. \n--Usage-- \nocter mode:  TFTPClient [username] [password] [host] [tcp_port] [Type(R/W?)] [filename] \nother mode:  TFTPClient [username] [password] [host] [tcp_port] [Type(R/W?)] [filename] [mode]");
			
			
			InetAddress server = InetAddress.getByName(host);
			
			//process read request
			if(type.matches("R")){
				TFTPclientRRQ r = new TFTPclientRRQ(username,password,tcp_port,server, fileName, mode);}
			//process write request
			else if(type.matches("W")){
				TFTPclientWRQ w = new TFTPclientWRQ(username,password,tcp_port,server, fileName, mode);
			}
			else{throw new UseException("wrong command. \n--Usage-- \nocter mode:  TFTPClient [host] [Type(R/W?)] [filename] \nother mode:  TFTPClient [host] [Type(R/W?)] [filename] [mode]");}
			
		} catch (UnknownHostException e) {
			System.out.println("Unknown host " + host);
		} catch (UseException e) {
			System.out.println(e.getMessage());
		}
	}
}