# Encrypted queries: user guide

This guide shows how to start and use an encrypted private chat in Cordiale.
It does not explain how the protocol works.
The technical rules are in [e2e-contract.md](e2e-contract.md).

All nicks and codes in this guide are dummy data.

## 1. Start an encrypted query

A normal query is a clear text chat. Cordiale does not encrypt it.

> **Warning:** Opening or selecting a normal query does not start E2E.
> E2E starts only after you select **Start encrypted chat**.

To start an encrypted chat:

1. Open the normal query with the peer, for example `alice_example`.
2. Look at the side pane on the right of the query.
3. Select **Start encrypted chat**.
4. Read the question. It says that the peer needs a compatible client.
5. Select **Ask**. To stop, select **Cancel**.
6. Wait. The banner says that Cordiale waits for the peer to accept.
7. When the peer accepts, select **Open encrypted chat**.

The peer sees a request. The peer selects **Accept** or **Decline**.
If you receive a request, you see the same two buttons in your query.
You can select **Cancel request** while you wait.
A request that nobody answers expires after 24 hours.
After a refusal or an expiry, select **Try again** or **Dismiss**.

Cordiale sends the request only after this device has its E2E identity.
If the server has no identity, Cordiale makes one for you. No second step is needed.
If the server has an identity that this device does not have, Cordiale shows the listed devices.
Then use the pairing steps in the section about a missing master key.
If a read of the server list fails, Cordiale makes no identity and asks you to try again later.
If the local store cannot be read, Cordiale does not change it.

### Two separate queries

After the peer accepts, you have two queries for the same person:

- `alice_example` is the normal query. It stays clear text.
- `🔒alice_example` is the locked query. It is the encrypted chat.

The two queries have separate history. Cordiale does not copy messages
from one query to the other.

Each query is a separate entry in the window list. Look for the lock symbol.

| You want to send | Select this query | Cordiale sends it |
| --- | --- | --- |
| A clear text message | `alice_example` | In clear text |
| An encrypted message | `🔒alice_example` | Encrypted |

The locked query never sends clear text.
If Cordiale cannot encrypt a message, it does not send the message.
It shows an error.

If the locked query exists, select **Open encrypted chat** in the normal query.
Cordiale opens the locked query and sends no new request.

## 2. Read the status

A banner at the top of the locked query shows the state of the chat.
The banner text is, for example, "End-to-end encryption is active."

### What the lock means

The lock means that the messages in this query are encrypted between
the devices of the two users. The server and the IRC network carry the
encrypted data. They cannot read the text.

### Encrypted connection and verified identity

These are two different things.

- **Encrypted** means that nobody on the way can read the messages.
- **Verified** means that you checked that the key belongs to the real person.

An encrypted chat with an unverified peer protects against
a reader on the way. It does not protect against a person who
pretends to be your peer. Verify the peer to be sure.

### Check a peer identity

Use the SAS code. SAS means short authentication string.

1. Open the locked query.
2. Select **Show SAS code**.
3. Contact the peer on a different channel. Use a phone call or a meeting.
4. Compare the code. Both of you must see the same code.
5. If the codes are the same, select **They match**.
6. If the codes are different, select **They do not match**.

If the codes match, Cordiale saves the contact as verified.
If the codes do not match, the contact stays unverified.
Do not trust the chat. Do not send private data.
To close the code without a result, select **Cancel**.

### A key changes

If the banner says that the master key of the contact changed, the identity
of the peer is different from the one you knew.

> **Warning:** Do not trust the chat until you check it with the peer.

1. Stop sending private data in the locked query.
2. Contact the peer on a different channel.
3. Ask if the peer reset the identity or changed the device.

The current build cannot show the SAS code while this warning is active.
The current build has no action that accepts a changed key.
This feature is unavailable.
Do not send private data in this locked query.
Use a different channel to talk to the peer.

## 3. Use more than one device

You can use the same E2E identity on more than one device.
Cordiale calls this pairing.
Pairing works with one network at a time.
The server must support pairing. If it does not, Cordiale shows a message.

### Add a device

Use the first device, which holds the identity key, and the new device.

1. On the first device, type `/e2e pair`.
2. Cordiale shows the **Pair a new device** window.
3. Join on the new device. Use the steps for your server protocol.

With server protocol 55 or later, the server offers the pairing to your other devices:

1. On the new device, review the **Pairing offer** window.
2. Select **Accept**, or type `/e2e accept`.

With a server protocol older than 55, the server cannot offer the pairing:

1. On the first device, read the pairing code in the **Notice** window.
2. On the new device, type `/e2e join <code>`. Replace `<code>` with the pairing code.

Then compare the two devices. This step comes after you join.

1. Both devices show a short comparison code, for example `42`.
   The comparison code is not the pairing code.
2. Make sure that the two devices show the same comparison code.
3. Type `/e2e code 42` on each device that asks for it.
   Use the real comparison code, not the example.
4. Wait for the message "The new device is paired."

If the comparison codes are not the same, the pairing stops. Start again.
To stop a pairing, type `/e2e cancel`.
A pairing that takes too long expires. Start again.

### Join with a link from another client

Cordiale does not make a pairing link or a QR code.
If another client sends you a pairing link, type `/e2e join <link>`.
Then compare the comparison code, as in "Add a device".

### Accept an offer from another device

When the server sends a pairing offer, Cordiale shows the **Pairing offer** window.
Cordiale shows an offer only if this device does not have the identity of
a network yet.

1. To join, select **Accept**, or type `/e2e accept`.
2. To refuse, select **Dismiss**, or type `/e2e decline`.
3. Compare the comparison code on both devices, as in "Add a device".

Cordiale does not start a pairing until you accept the offer.
An offer that expired, closed, was used or was seen before is ignored.
After a reconnect, Cordiale does not show an old offer again.

### When Cordiale sends a copy to your other devices

When you send an encrypted message from one device, Cordiale also
sends a copy to your other trusted devices. Your other devices show it in
the locked query as a sent message. Cordiale sends a copy only to devices
that are in your own device list.

### List and remove devices

- Type `/e2e devices` to see the device ids.
- Type `/e2e revoke <id>` to remove a device. Use the id from the list.

### The identity on the server differs from this device

Cordiale shows this when the identity on the server is not the identity
that this device holds. The device keeps its old master key and refuses
a pairing with the identity of the server.

1. Type `/e2e forget` on this device. Cordiale asks you to confirm.
2. To confirm, type `/e2e forget yes`.

Cordiale removes only the keys of this device. The identity on the server stays.

3. Type `/e2e pair` on a listed device that holds the identity of the server.
4. Join on this device, as in "Add a device":
   - With server protocol 55 or later, select **Accept**, or type `/e2e accept`.
   - With an older server, type `/e2e join <code>` with the pairing code of the other device.
5. Compare the comparison code on both devices, then type `/e2e code` and this code.

If no other listed device can pair, use `/e2e reset` as in the section
"Lose all devices with the identity key".

### Forget and create a new identity from the notice

The notice about a missing or different master key has the button
**Forget and create identity**. Cordiale shows the button only after it
reads the list of devices from the server.

1. Select **Forget and create identity**.
   Cordiale warns you that your contacts can see a key change.
   The warning also says that old messages can stay unreadable.
2. To continue, select **Forget and create identity** again.
   To stop, select **Cancel**.

After you confirm, Cordiale reads the list of devices again.
If the read fails, Cordiale changes nothing. Try again later.
If the read succeeds, Cordiale removes the old identity from the server and
from this device. Then it makes and publishes a new identity.

3. Select **Start encrypted chat** again.

Cordiale sends no request for an encrypted chat before the new identity is ready.
Use the pairing steps first if a listed device is with you.
A pairing keeps the identity and your old messages.

### Lose a device

Only a device that holds the master key can remove another device.
A device that you added with pairing does not hold the master key.

If a device that holds the master key is still with you:

1. Type `/e2e revoke <id>` on that device. Use the id of the lost device.
2. Verify your peers again if they ask.

If you lost the only device that holds the master key, you cannot remove
the lost device. The lost device stays authorized.
Use the identity reset procedure in the next section.

### Lose all devices with the identity key

No device can send for you now. Nobody can restore the key for you.
Do not ask another person for a key or a recovery secret.

1. Type `/e2e reset`. Cordiale asks you to confirm.
2. To confirm, type `/e2e reset yes`.

Cordiale deletes the identity of this device on the server and on the device.
The locked query cannot send now.

3. Close Cordiale and open it again, or sign out and sign in again.
   Cordiale then makes a new identity.
4. Your peers see a key warning. They cannot accept the new key in the current build.
   Tell them on a different channel that you reset the identity.

## 4. Offline delivery

Cordiale does not send encrypted text as clear text, ever.

### The peer is offline

The server can keep an encrypted message for a peer who is offline.
The peer reads it when a compatible client connects again.

### Accepted and received are different

- **Accepted** means that the server took the message.
- **Received** means that a device of the peer got it.

Cordiale can show a message as sent when the server accepted it.
This does not prove that the peer read it. If the server drops
the message later, Cordiale marks the row as failed.

### Only some devices were reached

A peer with many devices can need more than one server request.
If the server accepts the first request and refuses a later one,
Cordiale shows that only some devices were reached. A request can
also end without a clear answer. In that case the server can hold the
message or not.

Cordiale shows the same notice for a message that waited for keys.

The devices of the accepted requests are not sent again. The devices of
a refused request have no copy of the message. Send the message again
if the peer needs it on those devices.

### Waiting for keys

If Cordiale has no keys for the peer yet, it keeps your message for a short time.
In the current build:

- A message waits at most 90 seconds for the keys.
- At most 16 messages wait for one peer.
- If the keys do not come in time, the message is not sent.
  The banner says that the last message expired. Send the message again.

When the banner shows **Ask for keys again**, select it to ask again.
The banner shows this button when the keys are missing, when the key request
failed, when the peer could not read the last message, or when the peer nick
is not online.
Cordiale asks for keys at most once a minute for each peer.

### Expiry of a stored message

A stored message for an offline device can expire on the server.
The server sets the time. Cordiale does not promise a time.
Do not rely on a stored message for a long time.
If the message matters, ask the peer if they got it.

## 5. Limits

- E2E is only for private queries. Channel messages are not E2E.
- The server and the IRC network can still see who talks to whom.
  They can see when you talk and how large the messages are.
- Cordiale sends a long message in parts, with pauses. A long paste takes time.
  Encryption makes a message larger. A very long message can be too large
  to send. Cordiale then sends nothing. Divide a very long text into shorter messages.
- You can send files in an encrypted query. Cordiale encrypts the file on
  your device and uploads only the encrypted bytes. The name, the type and
  the size go to your peer inside the encrypted message. The server needs
  protocol 58 or newer. Otherwise Cordiale shows an error and sends nothing:
  it never uploads a file in clear text from an encrypted query.
- Cordiale removes the metadata of images (location, camera, comments)
  before it encrypts them. It encodes a video again to remove its metadata.
  A build without the video encoder refuses videos. Cordiale cannot clean
  audio files and documents: it sends them as they are, inside the
  encryption.
- The file expires with the upload: after that time nobody can open it. Click
  the link in the row to open the file. Images and text open in the viewer.
  Other files open a save dialog.
- Cordiale saves the decrypted file in the background. It replaces an earlier
  file only after it writes the whole new file. If the save fails, the earlier
  file stays as it is. If you sign out or close Cordiale before the save ends,
  Cordiale does not save the file.
- A line that starts with a slash is a command, not a message. Cordiale runs
  it as in a normal query and never sends it to the peer. Commands such as
  `/ns identify` keep their normal visibility: E2E does not protect them from
  the server or the service. `/me` stays inside the encrypted chat and shows
  as an action on the other device. To send a text that starts with a slash,
  type two slashes: `//text`. `/query` with no nick closes the encrypted
  query and does not close the normal query.
- A peer without a compatible client cannot read encrypted messages.
  A plain IRC client can show control text that looks like random characters.
  This text is not a message.
- An unverified peer has encryption but no proof of identity. See section 2.

## 6. Fix common problems

### You cannot start an encrypted query

- Check that you are in a normal private query and not in a channel.
- Check that the server supports encrypted chat requests.
  Cordiale shows a message if it does not.
- Check that this device has an E2E identity for the network.
  The message "This device has no E2E identity for this network" says it has not.
- Check that the peer is online and uses a compatible client.
- If you reset the identity, close Cordiale and open it again. Cordiale makes a new identity.

### The peer does not answer

- Read the banner. It says if Cordiale waits for the keys or for the peer.
- Wait. A request expires after 24 hours.
- If the banner shows **Ask for keys again**, select it. Wait one minute between tries.
- If the banner says that the last message expired, send the message again.
- Check that the peer nick is online. The banner says when it is not.
- Ask the peer on another channel if they use a compatible client.
- Select **Cancel request** or **Try again** if needed.

### A key warning appears

- Do not trust the chat.
- Follow the steps in "A key changes" in section 2.

### Safety rules

> **Warning:** Never send a private key, a password, or a recovery code to
> another person. This includes the pairing code.
> Nobody who helps you needs them.

## 7. Encrypted channels

A channel can have an encrypted window next to its plain window.
The server must use protocol 63 or later.

1. Open the plain channel window.
2. Type `/e2e channel`.

Cordiale adds a locked window with the name of the channel. The plain window does not change.

- Cordiale makes a channel key for your device and sends it to each member that has a verified device.
  Every key goes in an encrypted message to one device. The key never goes to the channel.
- Cordiale sends the key to your other devices as an encrypted copy.
- A member without a verified device cannot read the channel. Cordiale asks the member for keys.
- When a member leaves, is kicked or changes nick, Cordiale makes a new key.
  It sends the new key only to the members that remain.
- The banner of the locked window shows if the channel can send or waits for its key.

If the channel has no key, Cordiale sends nothing. It never sends the text as clear text.
Type the text again after the banner shows that the channel is active.
A locked channel window takes text only. It does not take files.
If you use the upload button, drop a file or paste an image there, Cordiale shows the reason.
It does not copy or upload the file. A pasted text stays text: Cordiale does not offer a `.txt` upload.
To send a file, use an encrypted query.
