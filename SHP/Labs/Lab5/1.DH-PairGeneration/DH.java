//
// hj, SRSC 24/25
// Generation of Diffie-Hellman Public and Private Numbers
// Background explained in Lectures
//
// Genereration of Diffie-Hellman Keypair (Java)
// DH Keypair: Public Number, Private Number
// Private DH number represented in a standard format: PKCS#8 
// (internally represented in Base64) 
// Public DH number is represented in standard format X509
// as exportable format to be used as needed

import java.util.Base64;
import java.math.BigInteger;
import java.security.*;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class DH
{
    public static void main(
        String[]    args)
        throws Exception
    {
	//Base64.Encoder enc=Base64.getEncoder();
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH", "BC");
        //KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH");

	// Size for the pair generation
	// Can see that Public and Private DH numbers are
	// manipualted as "Public and Prvate" Keys, very similar to
	// what happens for other PublicKey Cryptosystems
	
	keyGen.initialize(2048);
	
        KeyPair      aPair = keyGen.generateKeyPair();
        PrivateKey aPrivKey= aPair.getPrivate();
        PublicKey aPubKey= aPair.getPublic();
        String privkeyformat= aPrivKey.getFormat();
        String pubkeyformat= aPubKey.getFormat();	

        System.out.println("\nPrivate Key Format: " +privkeyformat);
        System.out.println("\nPrivate Key : " +Utils.toHex(aPrivKey.getEncoded())); 	

        System.out.println("\nPublic Key Format: " +pubkeyformat);
        System.out.println("\nPublic Key : " + Utils.toHex(aPubKey.getEncoded()));       
    }
}

