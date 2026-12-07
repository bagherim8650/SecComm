/*
 * KeyGen — one-time setup.
 * Generates two RSA-2048 key pairs (sender + receiver) and saves them
 * to the keys/ folder. Run this once before Sender/Receiver.
 */

package SecComm;

import java.io.File;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

import SecComm.CryptoUtils;

public class KeyGen{
  public static void main(String[] args) throws Exception {
    //Create the keys/ directory if it doesn't exist
    new File("keys").mkdirs();

    //Generate sender's and receiver's RSA key pairs (2048 bits)
    KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
    gen.initialize(2048);
    KeyPair senderKeys = gen.generateKeyPair();
    KeyPair receiverKeys = gen.generateKeyPair();

    //Save all four keys to files
    CryptoUtils.saveKey(senderKeys.getPublic(),    "keys/sender_public.key");
    CryptoUtils.saveKey(senderKeys.getPrivate(),   "keys/sender_private.key");
    CryptoUtils.saveKey(receiverKeys.getPublic(),  "keys/receiver_public.key");
    CryptoUtils.saveKey(receiverKeys.getPrivate(), "keys/receiver_private.key");

    //Confirm success
    System.out.println("Keys generated in keys/ folder:");
    System.out.println("  sender_public.key");
    System.out.println("  sender_private.key");
    System.out.println("  receiver_public.key");
    System.out.println("  receiver_private.key");

    // After saving, reload each key to confirm it parses
    CryptoUtils.loadPublicKey("keys/sender_public.key");
    CryptoUtils.loadPrivateKey("keys/sender_private.key");
    CryptoUtils.loadPublicKey("keys/receiver_public.key");
    CryptoUtils.loadPrivateKey("keys/receiver_private.key");
    System.out.println("All keys reloaded and validated.");
  }
}
