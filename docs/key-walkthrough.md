# Making a key

To read your mail, you need an OpenPGP key. To publish a website or a Gemini capsule or use your Git repositories, you also need an SSH upload key.

Generate each key on your own device and give us only the public key. We encrypt incoming mail to your mail public key. You keep the private key that opens it.

## The recovery phrase

Your recovery phrase is a passphrase-protected offline export of your mail private key. Make it as soon as the key exists. In Thunderbird you make it with the Key Manager's secret-key export; with gpg you make it with `gpg --armor --export-secret-keys`. Keep the export on a drive that stays away from the laptop, and keep the passphrase apart from it. The export and the passphrase together are the only way back into the mailbox on a new machine.

Do not send the recovery phrase to yourself by email, and do not store it in a password manager that lives on the same machine as the private key.

We cannot restore your stored mail if you lose both your private key and your recovery phrase. Zero-access encryption protects stored content, including the subject. Mail metadata, including the sender, recipient, timestamp and size, stays visible. Ordinary mail can be readable during delivery.

## Thunderbird on a desktop

Thunderbird on a desktop is the primary path. It has OpenPGP built in, so you do not need a separate program.

1. Install Thunderbird and open the OpenPGP Key Manager, under Tools.
2. Choose to generate a new key pair, with the address you applied for as its identity, and no name. WKD serves the identity that matches the requested address, including any name in that identity. The reviewer sees the identities in the key before approval.
3. Choose a passphrase, and keep it somewhere safe, apart from the machine.
4. Choose "Key does not expire". A mail key must not expire: delivery stops on its expiry date, without a word, so there is no date to renew.
5. Export the public key to a file. This is the half you paste into the application.
6. Export the secret key from the Key Manager. The passphrase-protected export it writes is your recovery phrase, so keep it apart from the machine.

Once your mailbox starts accepting mail, messages wait there encrypted. Set up your mail client with the private key to read them.

Thunderbird for Android is not covered here. Use Thunderbird on a desktop for these steps.

## A key at a terminal

`gpg` at a terminal makes the same mail key, with no mail client installed.

1. Run `gpg --default-preference-list 'AES256 AES192 AES128 SHA512 SHA384 SHA256 ZLIB BZip2 ZIP Uncompressed' --full-generate-key`. The list leaves AEAD out: gpg 2.5 adds AEAD by default, and the application refuses a key that advertises it, because some mail clients cannot open AEAD mail.
2. Choose "RSA and RSA" and 4096 bits. Choose an expiry of 0, which means the key never expires.
3. Leave Real name and Comment empty, and put the address you applied for in Email address. gpg accepts an empty name. If you include a name or comment in the matching identity, a correspondent can download it with that address's key.
4. Choose a passphrase, and keep it somewhere safe, apart from the machine.
5. Export the public key as text, replacing the address with the one you applied for: `gpg --armor --export you@kyriakon.net > mail-public.asc`. Paste that file into the application.
6. Export the private key as your recovery phrase, and keep it apart from the machine: `gpg --armor --export-secret-keys you@kyriakon.net > mail-secret.asc`.

## The upload key

An upload key is an Ed25519 key pair, separate from your mail key.

1. Run `ssh-keygen -t ed25519`. Choose where to save the key. Set a passphrase if you want to protect the private key in case someone copies the file.
2. Keep the private file on the machine you will upload from.
3. Print the public half, which starts `ssh-ed25519`, with `cat ~/.ssh/id_ed25519.pub`, and give it to the application.

Use SFTP on port 22 to upload your website and Gemini capsule. Use Git over SSH on port 2222 for your `pass` repositories.

SFTP is confined to your publishing directory, and Git can reach only your own repositories. Your account has no interactive shell.

## Where the key goes

Paste the mail public key when the application asks for it. The contact-address page comes first; once that page is answered, a key mailed to apply@kyriakon.net with your application's token as the subject is filed, with the mailbox named in the message.

If you want to publish or use your repositories, paste the upload public key when the application asks for it. If you only want mail, you can skip it.
