//
// hj. SRSRC 24/25
// Agrement involving three peers: Alice, Bob and Carol
//

import java.math.BigInteger;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHParameterSpec;

/**
 * Three way key agreement with Diffie-Hellman.
 * Thsi is an example on how to generalize a DH agreement
 * to more than 2 principals. We can have the same strategy to
 * generalize this to a group of N principals.
 */
public class ThreeWayDHExample
{
    // Here I am initializing the parametrs G and P manually ...
    // just to be different
    // (In ths case, weak  values, only 512 bits of representation
    
    private static BigInteger g512 =
	new BigInteger("153d5d6172adb43045b68ae8e1de1070b6137005686d29d3d73a7749199681ee5b212c9b96bfdcfa5b20cd5e3fd2044895d609cf9b410b7a0f12ca1cb9a428cc", 16);
    private static BigInteger
	p512 = new BigInteger("9494fec095f3b85ee286542b3836fc81a5dd0a0349b4c239dd38744d488cf8e31db8bcb7d33b41abb9e5a33cca9144b1cef332c94bf0573bf047a3aca98cdf3b", 16);

    public static void main(
        String[]    args)
        throws Exception
    {

        MessageDigest	hash = MessageDigest.getInstance("SHA256", "BC");

	// Initial Paremeters for DH
        DHParameterSpec  dhParams = new DHParameterSpec(p512, g512);
	
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH", "BC");
        // keyGen.initialize(dhParams, UtilsDH.createFixedRandom());
        keyGen.initialize(dhParams); 

        // set up
	// Alice, Bob and Carol generate their pairs, independently

	// Alice generates her Diffie-Hellma Pair
        KeyAgreement aKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyPair      aPair = keyGen.generateKeyPair();
	// and will be ready for the agreement wth the Private Key
        aKeyAgree.init(aPair.getPrivate());	

	// Bob generates his Diffie-Hellma Pair	
        KeyAgreement bKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyPair      bPair = keyGen.generateKeyPair();
	// and will be ready for the agreement wth the Private Key
        bKeyAgree.init(bPair.getPrivate());	

	// Carol generates his Diffie-Hellma Pair	
        KeyAgreement cKeyAgree = KeyAgreement.getInstance("DH", "BC");
        KeyPair      cPair = keyGen.generateKeyPair();
	// and will be ready for the agreement wth the Private Key	
        cKeyAgree.init(cPair.getPrivate());

	// Agreements
        Key ac = aKeyAgree.doPhase(cPair.getPublic(), false);
        Key ba = bKeyAgree.doPhase(aPair.getPublic(), false);
        Key cb = cKeyAgree.doPhase(bPair.getPublic(), false);

	// Alice computation of the agrement
        aKeyAgree.doPhase(cb, true);
        byte[] aShared = hash.digest(aKeyAgree.generateSecret());	

	// Bobc computation of the agrement
        bKeyAgree.doPhase(ac, true);
        byte[] bShared = hash.digest(bKeyAgree.generateSecret());	

	// Carol computation of the agrement	
        cKeyAgree.doPhase(ba, true);
        byte[] cShared = hash.digest(cKeyAgree.generateSecret());

        System.out.println();
        System.out.println("Alice: I generated:\n" +UtilsDH.toHex(aShared));
        System.out.println("Bob: I generated:\n"   +UtilsDH.toHex(bShared));
        System.out.println("Carol: I generated:\n" +UtilsDH.toHex(cShared));
        System.out.println();	
    }
}
