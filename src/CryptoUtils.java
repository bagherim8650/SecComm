package SecComm;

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

/**
 * Utility class providing cryptographic operations for the secure
 * communication system.
 *
 * <p>This class wraps the Java Cryptography Architecture (JCA) into a
 * small set of static helper methods covering:</p>
 * <ul>
 *   <li>RSA key save/load (X.509 public, PKCS#8 private)</li>
 *   <li>AES-CBC encryption and decryption</li>
 *   <li>RSA-OAEP encryption and decryption of the AES key</li>
 *   <li>HMAC-SHA256 computation and verification</li>
 *   <li>SHA256withRSA digital signatures</li>
 * </ul>
 *
 * <p>All methods are {@code static}; the class is never instantiated.</p>
 */

public class CryptoUtils {

		/**
		 * Saves an RSA key (public or private) to a file.
		 *
		 * <p>The key is stored in its standard encoded form: X.509 for public
		 * keys, PKCS#8 for private keys. The encoding is chosen automatically
		 * by {@link Key#getEncoded()}.</p>
		 *
		 * @param key  the key to save (may be a {@link PublicKey} or {@link PrivateKey})
		 * @param path the destination file path
		 * @throws Exception if the file cannot be written
		 */
	public static void saveKey(Key key, String path) throws Exception{
		try(FileOutputStream out = new FileOutputStream(path)){
			out.write(key.getEncoded());
		}
	}

		/**
		 * Loads an RSA public key from a file encoded in X.509 format.
		 *
		 * @param path the file containing the encoded public key
		 * @return the reconstructed {@link PublicKey}
		 * @throws Exception if the file cannot be read or the bytes are not a valid RSA public key
		 */
	public static PublicKey loadPublicKey(String path) throws Exception{
		byte[] bytes = readBytes(path);
		KeyFactory kf = KeyFactory.getInstance("RSA");
		return kf.generatePublic(new X509EncodedKeySpec(bytes));
	}

    /**
     * Loads an RSA private key from a file encoded in PKCS#8 format.
     *
     * @param path the file containing the encoded private key
     * @return the reconstructed {@link PrivateKey}
     * @throws Exception if the file cannot be read or the bytes are not a valid RSA private key
     */
	public static PrivateKey loadPrivateKey(String path) throws Exception{
		byte[] bytes = readBytes(path);
		KeyFactory kf = KeyFactory.getInstance("RSA");
		return kf.generatePrivate(new PKCS8EncodedKeySpec(bytes));
	}

    /**
     * Encrypts plaintext using AES in CBC mode with PKCS#5 padding.
     *
     * @param aesKey    the AES key (16, 24, or 32 bytes)
     * @param iv        the 16-byte initialization vector
     * @param plaintext the data to encrypt
     * @return the ciphertext
     * @throws Exception if the cipher cannot be initialized or encryption fails
     */
	public static byte[] aesEncrypt(byte[] aesKey, byte[] iv, byte[] plaintext) throws Exception{
		Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
		cipher.init(Cipher.ENCRYPT_MODE,
								new SecretKeySpec(aesKey, "AES"),
								new IvParameterSpec(iv));
		return cipher.doFinal(plaintext);
	}

    /**
     * Decrypts AES-CBC ciphertext back to plaintext.
     *
     * @param aesKey     the AES key used during encryption
     * @param iv         the same 16-byte initialization vector used during encryption
     * @param ciphertext the ciphertext to decrypt
     * @return the recovered plaintext
     * @throws Exception if the cipher cannot be initialized or decryption fails
     *                   (for example, wrong key or corrupted data)
     */
	public static byte[] aesDecrypt(byte[] aesKey, byte[] iv, byte[] ciphertext) throws Exception{
		Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
		cipher.init(Cipher.DECRYPT_MODE,
								new SecretKeySpec(aesKey, "AES"),
								new IvParameterSpec(iv));
		return cipher.doFinal(ciphertext);
	}

    /**
     * Encrypts data using RSA with OAEP padding (SHA-256 and MGF1).
     *
     * <p>This is used by the sender to encrypt the AES key with the
     * receiver's public key.</p>
     *
     * @param publicKey the receiver's RSA public key
     * @param data      the data to encrypt (must be small, e.g., a 32-byte AES key)
     * @return the RSA ciphertext
     * @throws Exception if encryption fails
     */
	public static byte[] rsaEncrypt(PublicKey publicKey, byte[] data) throws Exception{
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.ENCRYPT_MODE, publicKey);
		return cipher.doFinal(data);
	}

    /**
     * Decrypts RSA-OAEP ciphertext using a private key.
     *
     * <p>This is used by the receiver to recover the AES key that was
     * encrypted with its public key.</p>
     *
     * @param privateKey the receiver's RSA private key
     * @param data       the RSA ciphertext
     * @return the decrypted plaintext (the AES key)
     * @throws Exception if decryption fails (for example, wrong private key)
     */
	public static byte[] rsaDecrypt(PrivateKey privateKey, byte[] data) throws Exception{
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.DECRYPT_MODE, privateKey);
		return cipher.doFinal(data);
	}

    /**
     * Computes an HMAC-SHA256 tag over the given data.
     *
     * @param key  the secret key for HMAC (the AES key is used in this project)
     * @param data the data to authenticate
     * @return the 32-byte MAC tag
     * @throws Exception if the MAC cannot be initialized or computed
     */
	public static byte[] hmac(byte[] key, byte[] data) throws Exception{
		Mac mac = Mac.getInstance("HmacSHA256");
		mac.init(new SecretKeySpec(key, "HmacSHA256"));
		return mac.doFinal(data);
	}

    /**
     * Verifies an HMAC-SHA256 tag in constant time.
     *
     * <p>Uses {@link MessageDigest#isEqual(byte[], byte[])} rather than
     * {@code Arrays.equals} to avoid timing side-channels.</p>
     *
     * @param key         the secret key for HMAC
     * @param data        the data that was authenticated
     * @param expectedMac the tag received from the sender
     * @return {@code true} if the tags match, {@code false} otherwise
     * @throws Exception if the MAC cannot be computed
     */
	public static boolean verifyHmac(byte[] key, byte[] data, byte[] expectedMac) throws Exception{
		byte[] computed = hmac(key, data);
		return MessageDigest.isEqual(computed, expectedMac);
	}

    /**
     * Signs data using SHA256withRSA and a private key.
     *
     * <p>In this project, the sender signs the HMAC tag with its own
     * private key to provide non-repudiation.</p>
     *
     * @param privateKey the sender's RSA private key
     * @param data       the data to sign (the HMAC tag)
     * @return the signature bytes
     * @throws Exception if signing fails
     */
	public static byte[] sign(PrivateKey privateKey, byte[] data) throws Exception{
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(privateKey);
		sig.update(data);
		return sig.sign();
	}

    /**
     * Verifies a SHA256withRSA signature using a public key.
     *
     * <p>In this project, the receiver verifies the sender's signature on
     * the HMAC tag to confirm the message originated from the claimed sender.</p>
     *
     * @param publicKey the sender's RSA public key
     * @param data      the data that was signed (the HMAC tag)
     * @param signature the signature bytes to verify
     * @return {@code true} if the signature is valid, {@code false} otherwise
     * @throws Exception if verification fails to initialize
     */
	public static boolean verifySignature(PublicKey publicKey, byte[] data, byte[] signature) throws Exception{
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initVerify(publicKey);
		sig.update(data);
		return sig.verify(signature);
	}

    /**
     * Reads an entire file into a byte array.
     *
     * <p>Private helper used by the key-loading methods. The stream is
     * closed automatically via try-with-resources.</p>
     *
     * @param path the file to read
     * @return the file's contents as a byte array
     * @throws Exception if the file cannot be read
     */
	private static byte[] readBytes(String path) throws Exception{
		try(FileInputStream in = new FileInputStream(path)){
			return in.readAllBytes();
		}
	}
}
