
import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;


public class Sender {

   public static void main(String[] args) throws Exception {

      // load plaintext into memory
      byte[] plaintext;
      try (FileInputStream fis = new FileInputStream("message.txt")) {
         plaintext = fis.readAllBytes();
      }

      // load sender private and receiver public keys
      PublicKey  receiverPub = CryptoUtils.loadPublicKey("keys/receiver_public.key");
      PrivateKey senderPriv  = CryptoUtils.loadPrivateKey("keys/sender_private.key");

      // initialize random AES key and IV value
      SecureRandom rng = new SecureRandom();
      byte[] aesKey = new byte[32];
      byte[] iv     = new byte[16];
      rng.nextBytes(aesKey);
      rng.nextBytes(iv);

      // Encrypt plaintext and AES Key
      byte[] ciphertext = CryptoUtils.aesEncrypt(aesKey, iv, plaintext);

      byte[] encKey = CryptoUtils.rsaEncrypt(receiverPub, aesKey);

      // Compute HMAC of IV + ciphertext
      byte[] ivAndCiphertext = new byte[iv.length + ciphertext.length];
      System.arraycopy(iv,         0, ivAndCiphertext, 0,         iv.length);
      System.arraycopy(ciphertext, 0, ivAndCiphertext, iv.length, ciphertext.length);
      byte[] mac = CryptoUtils.hmac(aesKey, ivAndCiphertext);

      // Sign HMAC
      byte[] signature = CryptoUtils.sign(senderPriv, mac);

      // Write transmitted data
      try (FileOutputStream out = new FileOutputStream("transmitted_data")) {
         out.write(encKey);
         out.write(iv);
         out.write(mac);
         out.write(signature);
         out.write(ciphertext);
      }

      System.out.println("Message encrypted and written to transmitted_data.");
   }
}
