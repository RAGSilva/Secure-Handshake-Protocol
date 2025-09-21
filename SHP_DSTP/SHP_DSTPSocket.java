package SHP_DSTP;

import DSTP.DSTPClient;
import DSTP.DSTPConfig;
import DSTP.DSTPSocket;
import SHP.SHPClient;
import SHP.SHPServer;
import org.javatuples.Pair;
import org.javatuples.Quartet;
import org.javatuples.Triplet;

import java.net.InetSocketAddress;
import java.net.SocketAddress;

public class SHP_DSTPSocket{


    //client get crypto config and intialize dstp socket
    public static DSTPSocket createDSTP(String username,
                                        String password,
                                        String server,
                                        int tcp_port,
                                        String request,
                                        int udp_port,
                                        boolean mode) throws Exception {

        SHPClient client = new SHPClient(server, tcp_port, username, password,"a90aa08b849d0cea71320c492f61c3c6");
        DSTPConfig cryptoConfig = client.startHandshake(request.getBytes(), udp_port);

        SocketAddress address = new InetSocketAddress(server, udp_port);
        DSTPSocket s;
        if(mode){
            s = new DSTPSocket( address,cryptoConfig);
        }
        else{
            s = new DSTPSocket(cryptoConfig);
        }

        return s;
    }



    //server
    public static Triplet<DSTPSocket,String,Integer> listenDSTP() throws Exception {

        SHPServer server = new SHPServer(5001);
        Triplet<String, Integer,DSTPConfig> params = server.getParams();

        return new Triplet<>(new DSTPSocket(params.getValue2()),params.getValue0(),params.getValue1());
    }

    public static Triplet<DSTPSocket,String,Integer> listenDSTP(int tcp_port,int udp_port) throws Exception {

        SHPServer server = new SHPServer(tcp_port);
        Triplet<String, Integer,DSTPConfig> params = server.getParams();
        DSTPConfig dstpConfig = params.getValue2();

        return new Triplet<>(new DSTPSocket(udp_port,dstpConfig),params.getValue0(),params.getValue1());
    }

    public static Quartet<DSTPSocket,String,Integer,DSTPConfig> listenConfDSTP(int tcp_port,int udp_port) throws Exception {

        SHPServer server = new SHPServer(tcp_port);
        Triplet<String, Integer,DSTPConfig> params = server.getParams();
        DSTPConfig dstpConfig = params.getValue2();

        return new Quartet<>(new DSTPSocket(udp_port,dstpConfig),params.getValue0(),params.getValue1(),dstpConfig);
    }





}
