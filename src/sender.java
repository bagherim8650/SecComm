//Sender main program

plaintext = read(message.txt)

receiverPub = load(receiver_public.key)

senderPriv = load(sender_private.key)

aeskey, iv = random new values

ciphertext = aesEncrypt(aeskey, iv, plaintext)

encKey = rsaEncrypt(receiverPub, aeskey)

mac = hmac(aeskey, iv + ciphertext)

signature = sign(senderPriv, mac)

write to transmitted_data

print verification