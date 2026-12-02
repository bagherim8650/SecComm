//Receiver main program

receiverPriv = load(receiver_private.key)

open(transmitted_data)

read encKey, iv, ciphertext, mac

close(transmitted_data)

aesKey = decrypt(receiverPriv, encKey)

goodMAC = hmac(aesKey, iv+ciphertext)

if goodMAC != mac
  failure

plaintext = AES_decrypt(aesKey, iv, ciphertext)
write to received_message.txt