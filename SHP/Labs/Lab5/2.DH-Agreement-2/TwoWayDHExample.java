//
// hj, SRSC 24/25 Labs
// Diffie Hellman Agreement between two peers: A, B
//

import java.math.BigInteger;
import java.security.*;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHParameterSpec;

/**
 * Two party key agreement using Diffie-Hellman
 * Here we use pre-computed values for the primitive root G and
 * Prime Number P, thwt will be used for the dynamic key-agreement
 * shown by the example
 */
public class TwoWayDHExample
{
   // Parametro para o gerador do Grupo de Cobertura de P
    private static BigInteger g512 = new BigInteger(
            "153d5d6172adb43045b68ae8e1de1070b6137005686d29d3d73a7"
          + "749199681ee5b212c9b96bfdcfa5b20cd5e3fd2044895d609cf9b"
          + "410b7a0f12ca1cb9a428cc", 16);
   // Um grande numero primo P   
    private static BigInteger p512 = new BigInteger(
            "9494fec095f3b85ee286542b3836fc81a5dd0a0349b4c239dd387"
          + "44d488cf8e31db8bcb7d33b41abb9e5a33cca9144b1cef332c94b"
          + "f0573bf047a3aca98cdf3b", 16);

    public static void main(
        String[]    args)
        throws Exception
    {
	
        DHParameterSpec dhParams = new DHParameterSpec(p512, g512);
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH", "BC");
        // DH Pair Generator

	// keyGen.initialize(dhParams, UtilsDH.createFixedRandom());
	keyGen.initialize(dhParams);
	// Discussion about the consequences...

        MessageDigest	hash = MessageDigest.getInstance("SHA256", "BC");	
        // A: Alice
        KeyAgreement aKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyPair      aPair = keyGen.generateKeyPair();
        aKeyAgree.init(aPair.getPrivate());
       
        // B: Bob
        KeyAgreement bKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyPair      bPair = keyGen.generateKeyPair();
        bKeyAgree.init(bPair.getPrivate());       
       
        // Two party agreement
	// Bob receives the Alice public value
	// and A receives the B Public value

        // Then Alice generates
        aKeyAgree.doPhase(bPair.getPublic(), true);

       // Then Bob generates       
        bKeyAgree.doPhase(aPair.getPublic(), true);
       
        // Then Alice generates the final agreement key       
        byte[] aShared = hash.digest(aKeyAgree.generateSecret());

        // Then Bob generates the final agreement key              
	byte[] bShared = hash.digest(bKeyAgree.generateSecret());

        System.out.println("Alice: I generated\n" +
			   UtilsDH.toHex(aShared));
	
        System.out.println("Bob: I generated\n" +
			   UtilsDH.toHex(bShared));
    }
}
