//helper class
import java.util.*;
import javax.crypto.*;
import java.security.*;
import java.io.*;


public class cryptoutils {
	public void saveKey(Key key, String path){
		// TODO: save rsa key to file
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public PublicKey loadPublicKey(String path){
		// TODO: load public key from file
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public PrivateKey loadPrivateKey(String path){
		// TODO: load private key from file
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public byte[] aesEncrypt(byte[] aesKey, byte[] iv, byte[] plaintext){
		//TODO: AES encryption
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	//AES decrypt
	public byte[] aesDecrypt(byte[] aesKey, byte[] iv, byte[] plaintext){
		//TODO: AES decryption
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public byte[] rsaEncrypt(PublicKey publicKey, byte[] data){
		//TODO: RSA encryption
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public byte[] rsaDecrypt(PrivateKey privateKey, byte[] data){
		//TODO: RSA decryption
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public byte[] hmac(byte[] key, byte[] data){
		//TODO: compute HMAC SHA256
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public boolean verifyHmac(byte[] key, byte[] data){
		//TODO: check expected vs actual
		throw new UnsupportedOperationException("Method not yet implemented");
	}
	
	public byte[] sign(PrivateKey privateKey, byte[] data){
		//TODO: sign with sender's private key
		throw new UnsupportedOperationException("Method not yet implemented");
	}

	public boolean verifySignature(PublicKey publicKey, byte[] data, byte[] signature){
		//TODO: verify signature with sender's public key
		throw new UnsupportedOperationException("Method not yet implemented");
	}
}
