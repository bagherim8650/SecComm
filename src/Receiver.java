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

import SecComm.CryptoUtils;

//Receiver main program

public class Receiver {

   public static void main(String []args) {
      try {
        // load byte arrays into their respective parts
        byte[] encKey = new byte[256];
        byte[] iv = new byte[16];
        byte[] mac = new byte[32];
        byte[] signature = new byte[256];
        byte[] ciphertext;

        FileInputStream in = new FileInputStream("transmitted_data");
        in.read(encKey);
        in.read(iv);
        in.read(mac);
        in.read(signature);
        ciphertext = in.readAllBytes();
        in.close();

        // load keys
        PrivateKey receiverPriv = CryptoUtils.loadPrivateKey("receiver_private.key");
        PublicKey senderPub = CryptoUtils.loadPublicKey("sender_public.key");

        // verify signature on mac, abort if failed
        if (!CryptoUtils.verifySignature(senderPub, mac, signature)) {
          System.out.println("ERROR: Invalid signature");
          System.exit(1);
        }

        // decrypt key
        byte[] aesKey = CryptoUtils.rsaDecrypt(receiverPriv, encKey);

        // hmac iv+ciphertext, verifyHmac
        byte[] ivCiphertext = new byte[ciphertext.length + 16];
        System.arraycopy(iv, 0, ivCiphertext, 0, 16);
        System.arraycopy(ciphertext, 0, ivCiphertext, 16, ciphertext.length);

        byte[] goodMac = CryptoUtils.hmac(aesKey, ivCiphertext);
        if (!CryptoUtils.verifyHmac(aesKey, goodMac, mac)) {
          System.out.println("ERROR: Invalid HMAC");
          System.exit(1);
        }

        // decrypt plaintext, write to received_message.txt
        byte[] plaintext = CryptoUtils.aesDecrypt(aesKey, iv, ciphertext);

        FileOutputStream out = new FileOutputStream("received_message.txt");
        out.write(plaintext);
        out.close();

        System.out.println(plaintext);

        System.exit(0);
      } catch (Exception e) {
        System.out.print("ERROR: ");
        System.out.println(e.getMessage());
      }
   }
}
