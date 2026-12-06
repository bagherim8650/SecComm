//Receiver main program

receiverPriv = load(receiver_private.key)

open(transmitted_data)

read encKey, iv, ciphertext, mac, signature

close(transmitted_data)

receiverPriv = loadPrivateKey(receiver_private.key)
senderPub = loadPublicKey(sender_public.key)

verifySignature(senderPub, mac, signature)
  abort if failed

aesKey = rsaDecrypt(receiverPriv, encKey)

goodMAC = hmac(aesKey, iv+ciphertext)

verifyHmac(aesKey, goodMac, mac)
  abort if failed

plaintext = aesDecrypt(aesKey, iv, ciphertext)
write plaintext to received_message.txt

print verification