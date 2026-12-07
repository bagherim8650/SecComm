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
      byte[] transmitted_data = CryptoUtils.readBytes("transmitted_data");
      int ciphertext_length = transmitted_data.length - 560;

      // load byte arrays into their respective parts
      byte[] encKey = new byte[256];
      byte[] iv = new byte[16];
      byte[] mac = new byte[32];
      byte[] signature = new byte[256];
      byte[] ciphertext = new byte[ciphertext_length];

      System.arraycopy(transmitted_data, 0, encKey, 0, 256);
      System.arraycopy(transmitted_data, 256, iv, 0, 16);
      System.arraycopy(transmitted_data, 272, mac, 0, 32);
      System.arraycopy(transmitted_data, 304, signature, 0, 256);
      System.arraycopy(transmitted_data, 560, ciphertext, 0, ciphertext_length);

      // load keys
      receiverPriv = CryptoUtils.loadPrivateKey("receiver_private.key");
      senderPub = CryptoUtils.loadPublicKey("sender_public.key");

      // verify signature on mac, abort if failed
      if (!CryptoUtils.verifySignature(senderPub, mac, signature)) {
        System.out.println("ERROR: Invalid signature");
        System.exit(1);
      }

      // decrypt key
      byte[] aesKey = CryptoUtils.rsaDecrypt(receiverPriv, encKey);

      // hmac iv+ciphertext, verifyHmac
      byte[] ivCiphertext = new byte[ciphertext_length + 16];
      System.arraycopy(iv, 0, ivCiphertext, 0, 16);
      System.arraycopy(ciphertext, 0, ivCiphertext, 16, ciphertext_length);

      byte[] goodMac = CryptoUtils.hmac(aesKey, ivCiphertext);
      if (!CryptoUtils.verifyHmac(aesKey, goodMac, mac)) {
        System.out.println("ERROR: Invalid HMAC");
        System.exit(1);
      }

      // decrypt plaintext, write to received_message.txt
      byte[] plaintext = CryptoUtils.aesDecrypt(aesKey, iv, ciphertext);

      try(FileOutputStream out = new FileOutputStream("received_message.txt")){
        out.write(plaintext);
      }

      System.out.println(plaintext);

      System.exit(0);
   }
}
