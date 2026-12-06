//Generate two sets of RSA keys, save as files

//run one time at beginning, save to keys/

/*
  keygen is to be run only when generating new keys (at the start of communication or to replace existing keys)
*/

import java.io.File;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class keygen{
  public static void main(String[] args) throws Exception {
    //generate directory for holding keypairs
    new File("keys").mkdirs();

    //generate sender and receiver's RSA key pairs, size 2048 bits
    KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
    gen.initialize(2048);
    KeyPair senderKeys = gen.generateKeyPair();
    KeyPair receiverKeys = gen.generateKeyPair();

    //save keys to files
    cryptoUtils.saveKey(senderKeys.getPublic(),    "keys/sender_public.key");
    cryptoUtils.saveKey(senderKeys.getPrivate(),   "keys/sender_private.key");
    cryptoUtils.saveKey(receiverKeys.getPublic(),  "keys/receiver_public.key");
    cryptoUtils.saveKey(receiverKeys.getPrivate(), "keys/receiver_private.key");

    //print confirmation of successful generation and saving
    System.out.println("Keys generated in keys/ folder:");
    System.out.println("  sender_public.key");
    System.out.println("  sender_private.key");
    System.out.println("  receiver_public.key");
    System.out.println("  receiver_private.key");
  }
}