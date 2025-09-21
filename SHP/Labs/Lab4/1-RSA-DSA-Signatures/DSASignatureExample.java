// hj, SRSC 24/25
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;

/**
 * Geracao de uma assinatura de uma mensagem com DSA
 * no esquema PSS 
 * Este esquema usa uma assinatura de uma sintese SHA512 da mensagem que
 * se pretende assinar.
 * Ter em conta o controlo dos tamanhos face à sinetse usada e as chaves
 * com o tamanho necessario
 */
public class DSASignatureExample
{
    public static void main(
        String[]    args)
        throws Exception
    {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DSA");
        
        keyGen.initialize(2048, new SecureRandom());
        
        KeyPair   keyPair = keyGen.generateKeyPair();
	//Signature ignature = Signature.getInstance("DSA");
	//	Signature signature = Signature.getInstance("SHA224withDSA");
	Signature signature = Signature.getInstance("SHA256withDSA");

	

	// Can use ... SHA1, SHA224, SHA384, SHA512 or
	//             SHA3-224, SHA3-256, SHA3-384, SHA3-512
	
        // gerar objecto  signature

	signature.initSign(keyPair.getPrivate());

        byte[] message = new byte[] 
	    { (byte)'a', (byte)'b', (byte)'c' , (byte) 'd' };

        signature.update(message);
        byte[]  sigBytes = signature.sign();
        
        // Verify (using th Public Key)
	// if the pair (corresponding to the private key used
	// to sign

        System.out.println("MSG to sign (hex) : " + Utils1.toHex(message));
        System.out.println("Msg Size (bytes)  : " + message.length);
        System.out.println("Signature (hex)   : " + Utils1.toHex(sigBytes));
        System.out.println("Sig. Size (bytes) : " + sigBytes.length);


	// Valdation of signature ...
	
        signature.initVerify(keyPair.getPublic());
        signature.update(message);

        if (signature.verify(sigBytes))
        {
            System.out.println("Assinatura validada - reconhecida");
        }
        else
        {
            System.out.println("Assinatura nao reconhecida");
        }
    }
}
