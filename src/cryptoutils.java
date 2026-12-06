import java.io.*;

import java.security.Key;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;


public class CryptoUtils {
	public static void saveKey(Key key, String path) throws Exception{
		try(FileOutputStream out = new FileOutputStream(path)){
			out.write(key.getEncoded());
		}
		//save rsa key to file
	}

	public static PublicKey loadPublicKey(String path) throws Exception{
		byte[] bytes = readBytes(path);
		KeyFactory kf = KeyFactory.getInstance("RSA");
		return kf.generatePublic(new X509EncodedKeySpec(bytes));
		//load public key from file
	}

	public static PrivateKey loadPrivateKey(String path) throws Exception{
		//load private key from file
		byte[] bytes = readBytes(path);
		KeyFactory kf = KeyFactory.getInstance("RSA");
		return kf.generatePrivate(new PKCS8EncodedKeySpec(bytes));
	}

	public static byte[] aesEncrypt(byte[] aesKey, byte[] iv, byte[] plaintext) throws Exception{
		//AES encryption
		Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
		cipher.init(Cipher.ENCRYPT_MODE,
								new SecretKeySpec(aesKey, "AES"),
								new IvParameterSpec(iv));
		return cipher.doFinal(plaintext);
	}

	public static byte[] aesDecrypt(byte[] aesKey, byte[] iv, byte[] ciphertext) throws Exception{
		//AES decryption
		Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
		cipher.init(Cipher.DECRYPT_MODE,
								new SecretKeySpec(aesKey, "AES"),
								new IvParameterSpec(iv));
		return cipher.doFinal(ciphertext);
	}

	public static byte[] rsaEncrypt(PublicKey publicKey, byte[] data) throws Exception{
		//RSA encryption
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.ENCRYPT_MODE, publicKey);
		return cipher.doFinal(data);
	}

	public static byte[] rsaDecrypt(PrivateKey privateKey, byte[] data) throws Exception{
		//RSA decryption
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.DECRYPT_MODE, privateKey);
		return cipher.doFinal(data);
	}

	public static byte[] hmac(byte[] key, byte[] data) throws Exception{
		//compute HMAC SHA256
		Mac mac = Mac.getInstance("HmacSHA256");
		mac.init(new SecretKeySpec(key, "HmacSHA256"));
		return mac.doFinal(data);
	}

	public static boolean verifyHmac(byte[] key, byte[] data, byte[] expectedMac) throws Exception{
		byte[] computed = hmac(key, data);
		return MessageDigest.isEqual(computed, expectedMac);
		//check expected vs actual
	}

	public static byte[] sign(PrivateKey privateKey, byte[] data) throws Exception{
		//sign with sender's private key
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(privateKey);
		sig.update(data);
		return sig.sign();
	}

	public static boolean verifySignature(PublicKey publicKey, byte[] data, byte[] signature) throws Exception{
		//verify signature with sender's public key
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initVerify(publicKey);
		sig.update(data);
		return sig.verify(signature);
	}

	//helper for loaders
	private static byte[] readBytes(String path) throws Exception{
		try(FileInputStream in = new FileInputStream(path)){
			return in.readAllBytes();
		}
	}
}