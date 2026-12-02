//Sender main program

plaintext = read(message.txt)

receiverPub = load(receiver_public.key)

aeskey, iv = random new values

ciphertext = AES_encrypt(aeskey, iv, plaintext)

encKey = RSA_encrypt(receiverPub, aeskey)

mac = hmac(aeskey, iv + ciphertext)

write to transmitted_data
