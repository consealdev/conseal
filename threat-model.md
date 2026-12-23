# conseal threat model

> **Version:** December 2026
> **Scope:** `@consealdev/conseal` with its `/sync`, `/ui`,
> `/cloud/folder`, `/cloud/dropbox` and `/cloud/onedrive` entry points, the wire
> contract in [`spec/`](spec), backends that serve it, such as
> `ConsealDev.Conseal`, and the user's own storage: a folder on their
> computer, their Dropbox or their personal OneDrive
> **Audience:** integrators, security reviewers and auditors

What conseal protects, against whom, and what it relies on. Each section says what conseal enforces, what that
depends on, and what it leaves to the app. What conseal doesn't protect against, and what the app must provide for
any of this to hold, close the document (§13 to §15).

---

## 1. The system

conseal is end-to-end encryption on the user's device, built on the [Web Crypto API](https://www.w3.org/TR/WebCryptoAPI/)
(`SubtleCrypto`). Its central promise is **zero knowledge**: the server stores only ciphertext and wrapped keys, never
plaintext and never bare key material. Every cryptographic operation happens on the device.

It has four layers, one per entry point of `@consealdev/conseal`:

- **The core** (`@consealdev/conseal`): the primitives, the circle that shares a user's key between their devices,
  channels that share a key between users, and pairing, which gives a device outside the circle one sealed session
  with one of its devices.
- **Sync** (`@consealdev/conseal/sync`): `CircleClient`, which runs the circle's join ceremony against a backend, and
  `SyncEngine`, which moves the user's records between their devices as the contract in [`spec/`](spec) defines.
- **The ceremony screens** (`@consealdev/conseal/ui`): Lit components over `CircleClient`, with no crypto or HTTP of
  their own.
- **The user's own storage** (`@consealdev/conseal/cloud/folder`,
  `/cloud/dropbox` and `/cloud/onedrive`): transports that sync the records
  and run the circle in a folder on the user's computer, or on their Dropbox
  or personal OneDrive, with no server (§11).

### Key assets

| Asset | Description | Where it lives |
|---|---|---|
| **AEK** (Account Encryption Key) | The user's root AES-256-GCM key. It seals their data, or the DEKs that seal it | Each device, as a non-extractable `CryptoKey` |
| **Wrapped AEK** | The AEK under PBKDF2 + AES-GCM, one per device | The server, or the user's own storage (§11) |
| **AEK commitment** | SHA-256 of the AEK | The server, or the user's own storage |
| **Secret Key (SK)** | A 128-bit second factor for wrapping the AEK | The device only, such as `localStorage` or a `CircleStore` |
| **Passphrase** | The user's chosen credential, combined with the SK in PBKDF2 | The user's memory |
| **BIP-39 mnemonic** | 24 words the AEK is derived from, kept as an offline backup. A rotation makes new words, and the newest are the ones that recover the circle | The user's written record only |
| **Key history** | The AEKs the circle held before its current one, sealed under it (AES-GCM, bound to `conseal-history:v1`) | The server, or the user's own storage, and each device keeps a copy |
| **DEK** (Data Encryption Key) | A fresh AES-256-GCM key per record write and per blob, sealed under the AEK | Beside its ciphertext |
| **Plaintext** | The app's data before sealing | JavaScript memory, and with sync, the app's `RecordStore` (§7), unless the engine seals it there |
| **Ciphertext** | AES-256-GCM sealed records and blobs | The server and its object storage, or the user's own storage |
| **Identity key pairs** | The user's ECDH and ECDSA key pairs, for messages sealed to them and signatures they make | Public keys wherever the app publishes them. Private keys on the device, and with sync in the keyring record of the `_keyring` collection (§8) |
| **Passphrase check** | A salted PBKDF2 hash of the approving device's passphrase, with a digest of the sealed AEK | Sealed to the joining device, only while a join runs |
| **Channel AEK** | An AES-256-GCM key shared by a channel's members, across users | Members' devices, as a non-extractable `CryptoKey` |
| **Wrapped channel AEK** | The channel AEK under one member's circle AEK (AES-GCM, bound to the channel id) | The server, one per member |
| **Sealed backup** | An export of the user's records, under a passcode | Wherever the user keeps it |
| **Pairing keys** | Two AES-256-GCM keys, one for each direction, for one session between a device outside the circle and one of its devices, derived with the offer's secret, which travels only in a QR code (§6) | The two devices, as non-extractable `CryptoKey`s, for as long as the app keeps the session. The accepting device can also keep its side sealed under its circle AEK |
| **Storage tokens** | The app's access and refresh tokens to the user's Dropbox or OneDrive, which reach the app's folder there | Where the app keeps them (§11.5) |

---

## 2. Who is trusted

| Party | Trusted with |
|---|---|
| The user's devices | Plaintext and the AEK. A device that runs an attacker's script (XSS, a malicious extension) can use both (§13.1) |
| The server, its storage and its operator | Availability and honest ordering. Never with content: everything it stores is sealed before it leaves a device |
| The host app's sign-in | Which user a request belongs to. Whoever can sign in as the user can read and write their ciphertext, but not open it |
| The user's own storage, and whoever has its login or, for a folder, can read and write it | As the server, though it keeps none of the circle's rules: the devices keep them (§11) |
| A device outside the circle, paired for a session | What the user sends it in that session. Never the AEK or any key the circle holds (§6) |
| The network | Nothing. TLS protects requests, and presigned URLs carry their own short-lived authority |
| The browser's `SubtleCrypto` | Every cryptographic operation. A backdoored browser breaks everything (§14) |

---

## 3. Keys and their wrapping

### 3.1 A malicious or compromised server

**Capability:** full access to the database: ciphertext, wrapped keys, salts, commitments and public keys.

**What it gains:**
- Ciphertext, useless without the AEK.
- Each wrapped AEK and its salt, useless without the passphrase and the Secret Key.
- Public keys, which are not sensitive by design.
- Never the plaintext AEK, the Secret Key or the passphrase.

**The defence:** PBKDF2 at 600,000 HMAC-SHA-256 iterations makes offline passphrase guessing expensive. With a 128-bit
Secret Key, which never reaches the server, the server can't brute-force the wrapping key even with unlimited compute.

**Residual risk:** a weak passphrase without a Secret Key is only as strong as the passphrase. Callers should enforce a
minimum strength or mandate the Secret Key. What a server can do in a join, rather than offline, is §4.

### 3.2 Offline brute force against a stolen wrapped key

**Capability:** a dictionary or brute-force attack on a `{ wrappedKey, salt }` pair taken from the server or a backup.

**The defence:**
- PBKDF2 at 600,000 iterations costs about 200–500 ms per guess on modern hardware.
- A 128-bit random Secret Key raises the key space to 2¹²⁸ × the passphrase space, out of reach even for specialised
  hardware.
- Each wrap has its own random salt, so precomputed (rainbow table) attacks don't apply.

### 3.3 Tampering with ciphertext

**Capability:** flip bits in a stored or transmitted ciphertext.

**The defence:** AES-256-GCM is authenticated. Any change to the ciphertext, the IV or the AAD makes `unseal()`,
`unsealMessage()` and `unsealEnvelope()` throw, and the tampered bytes never reach the caller. There is no
decrypt-and-ignore-the-tag path. §7.1 says what the AAD adds for records and blobs.

### 3.4 A network attacker

**Capability:** watch or change HTTP traffic.

**With TLS** the attacker sees ciphertext and wrapped keys only. **Without TLS** they can serve a malicious JavaScript
bundle and defeat everything. conseal doesn't manage transport: callers **must** serve their app over HTTPS.

### 3.5 The library leaking keys

**Concern:** that conseal sends key material somewhere.

**The defence:** conseal is open source and auditable. Its core makes no
network requests. Sync makes only the requests the app's transport sends,
to the app's own backend or the user's own storage, and carries no key
either could open. Key material goes only to `SubtleCrypto`, which
enforces `extractable: false` on stored keys, so no JavaScript, conseal's
included, can read their bytes out of IndexedDB.

### 3.6 Algorithms

| Primitive | Algorithm | Parameters | Why |
|---|---|---|---|
| Symmetric encryption | AES-GCM | 256-bit key, 12-byte IV, 128-bit tag | NIST standard; authenticated; hardware-accelerated in all modern CPUs and browsers |
| Key derivation | PBKDF2-HMAC-SHA256 | 600,000 iterations, 16-byte random salt | RFC 8018; NIST SP 800-132 recommends ≥ 210,000 for SHA-256; broad browser support |
| Key wrapping | AES-GCM | 256-bit wrapping key from PBKDF2, 12-byte random IV before the wrapped key, 128-bit tag | Authenticated on every engine, so a wrong passphrase or Secret Key throws. Not AES-KW: WebKit doesn't enforce its integrity check, so a wrong credential could return garbage instead of throwing |
| Key agreement | ECDH | NIST P-256 | Widely available in `SubtleCrypto`; adequate for this model; no dependencies |
| Signatures | ECDSA | NIST P-256, SHA-256 | As ECDH; P-256 is WebCrypto's baseline curve |
| Hashing | SHA-256 | — | Universal; PBKDF2's PRF and the standalone digest |
| Mnemonic encoding | BIP-39 | 24 words (256-bit entropy + 8-bit checksum) | A human-writeable offline backup; well specified; implemented by `@scure/bip39` |
| Mnemonic to AEK | HKDF-SHA-256 | Empty salt, info `conseal-mnemonic-aek-v1` | The entropy is already uniform; the label keeps this key apart from any other use of the same entropy |
| Rotation proof | HKDF-SHA-256 | Raw AEK as the key, empty salt, info `conseal-rotation-proof:v1`, 32 bytes; the server keeps only its SHA-256 | Shows a rotating device holds the current AEK without revealing it, and is spent by the rotation that carries it (§4.7) |
| Key history | AES-GCM | The AEKs before the current one, sealed under it, AAD `conseal-history:v1` | A device that holds the newest AEK opens what the earlier ones sealed; the server can't (§4.7) |
| Verification code | SHA-256 | First 80 bits, as 16 Crockford base32 characters: `XXXX-XXXX-XXXX-XXXX` | A server relaying a join needs a key whose code matches: 2⁸⁰ tries is out of reach live and as a precomputed table, where 32 bits falls to one GPU in under a minute. The alphabet has no I, L, O or U, so no two characters look alike |
| Passphrase check | PBKDF2-HMAC-SHA256 | 200,000 iterations, random salt | Lets the joining device confirm the passphrase, sealed so the server can't guess against it (§4.2) |
| Records and blobs | AES-GCM | A fresh 256-bit DEK per write and per blob, AAD `conseal-sync:v1:<collectionId>:<recordId>`, and `:<blobId>` for a blob | Binds each ciphertext to its place (§7.1) |
| Sealed backup | AES-GCM | A random key wrapped like the AEK, one AES-GCM chunk per 1 MiB, each with an AAD naming the backup, the chunk's place and whether it's the last | Streams both ways, and a changed, dropped, moved or truncated chunk fails (§10) |
| Pairing keys | HKDF-SHA-256 | The ECDH secret of the two devices' P-256 key pairs as the key, the offer's 32-byte random secret as the salt, info `conseal-pairing:v1:key:offerer` or `conseal-pairing:v1:key:accepter` followed by the request id and both public keys' points; two 256-bit AES-GCM keys | One key for each direction, bound to the session. The secret travels only in the QR code, so a relay that swaps a public key derives nothing that opens (§6.2) |
| Pairing code | HKDF-SHA-256 | As the keys, with info `conseal-pairing:v1:code` and the same context; 64 bits reduced mod 10⁶ to six digits | The accepting device shows it only once the outside device's proof opens, after the outside device has taken its one key, so no one can pick a key to match a code they saw. A device the outside device didn't pair with shows no code at all (§6.2) |
| Pairing items | AES-GCM | The sending side's key, a 12-byte random IV before the ciphertext, AAD `conseal-pairing-item:v1:<requestId>:<itemId>` | Binds each item to its session and its id (§6.2) |
| Pairing proof | AES-GCM | The outside device's key, an empty plaintext, a 12-byte random IV, AAD `conseal-pairing-proof:v1:<requestId>` | Opens on the accepting device only when the outside device took that device's key (§6.2) |
| Sealed acceptance | AES-GCM | The circle AEK, over the accepting device's two keys and the code's 64 bits, a 12-byte random IV, AAD `conseal-pairing-acceptance:v1:<requestId>` | Keeps the accepting device's side across a reload or a lock, bound to its session (§6.2) |
| Randomness | `crypto.getRandomValues` | — | A CSPRNG from the browser or OS; no user-space RNG |

---

## 4. The circle

The circle is the set of a user's devices that hold the AEK. The AEK reaches a new device only when the user approves
it on a device that already holds it. On the way, the server relays ciphertext, wrapped keys, salts, public keys and
the AEK commitment, and nothing it could open or guess a passphrase against.

The ceremony: the new device reads the AEK commitment, then posts a join request with an ephemeral ECDH public key, and
both devices show a verification code derived from the commitment and that key. Once the user confirms the codes match,
the approving device seals the AEK to that key, and the new device unseals it, checks it, and wraps it under its own
passphrase and Secret Key.

### 4.1 What the core enforces

- **The verification code.** Each device shows 80 bits of the SHA-256 of a label, the AEK commitment and the
  ephemeral public key. The new device takes the commitment before its key pair exists, so whoever supplies it can't
  choose it after seeing the key, and the approving device uses its own, never one the server supplies with the
  request. The server relays the request, so it can put a key of its own in its place and receive the AEK sealed to
  it, or give the new device the commitment of a key of its own and seal that key to the request. Either changes one
  device's code. The user approves only when the codes match, and a server needs a match by chance: about 2⁸⁰ tries,
  out of reach both within the request's five minutes and as a table built in advance for the account's commitment.
- **The commitment.** `finalizeJoin` checks the AEK it unseals against the commitment the request was created with,
  which the code covers. A mismatch throws, and nothing is wrapped.
- **The server's receipt time.** `authorizeJoin` refuses a request the server received more than five minutes earlier.
  It takes `serverReceivedAt`, the time the server says it received the request, never the request's own `createdAt`,
  which the joining device sets.

### 4.2 What `CircleClient` adds

`CircleClient`, in `@consealdev/conseal/sync`, runs the ceremony against a backend that serves the circle routes of
the spec.

- **The code comparison is said out loud.** `approveJoin` takes `codeConfirmed: true`, so an app can't approve
  without saying the user compared the codes. The comparison itself is the user's, and the library can't make them
  look. A UI that approves without showing the code, or confirms on the user's behalf, removes the defence in §4.1: a
  server that swaps in its own key then receives the AEK.
- **The approving device's own commitment.** A device keeps the commitment it took the AEK with, at setup, joining
  or recovery, and `pendingJoins` derives the codes from it. A device set up before it kept one reads as locked until
  its next unlock, which works the commitment out from the AEK.
- **A key from a device that knows the passphrase.** The request's ephemeral public key is public: the server relays
  it, so it can seal a key of its own to it and answer the join itself, with no approving device. The new device's
  code then covers that key's commitment, but no trusted device shows a code to compare, and a user who sees the new
  device move on may finish the join. The joining device therefore takes the AEK only with the approving device's
  passphrase check, and the check vouches for that one
  sealed AEK: it carries a SHA-256 of the sealed AEK's IV and ciphertext. A server without the passphrase can't make a
  check that passes, and can't move a real check onto a key of its own, since the check travels sealed. An approval
  with no check, a check that doesn't open, or one that vouches for another key fails the join with
  `UnverifiedKeyError`, and nothing is registered or kept.
- **The passphrase check itself.** The approving device sends a salted PBKDF2-SHA-256 hash of its passphrase (200,000
  iterations), with the digest of the sealed AEK, sealed to the joining device's ephemeral key. The joining device
  asks for the same passphrase and refuses another with `WrongPassphraseError`, so the user can try again. The server
  relays ciphertext. The joining device can guess against the hash, but it is the user's own device, about to hold
  the same passphrase.
- **The commitment, when joining.** `startJoin` reads the account's commitment before it makes the key pair, and
  doesn't take the one `createJoin` answers with. The joining device checks the AEK it receives against it. A mismatch
  fails the join with `CommitmentMismatchError`, and nothing is registered or kept.
- **The commitment, when recovering.** `recover` checks the key derived from the mnemonic against the commitment
  before it registers anything. A mistyped phrase that still passes the BIP-39 checksum, as about one single-word
  typo in 256 does, is refused, so it can't replace the circle's key or, with `revokeOtherDevices`, lock the other
  devices out.
- **Short-lived keys.** The joining device's ephemeral private key lives only in its `JoinSession`, in memory, and is
  dropped when the session ends. `setup` returns the mnemonic once and never stores or sends it.

### 4.3 The core functions without `CircleClient`

An app on the core functions alone gets the code comparison of §4.1, as long as the new device takes the commitment
before `createJoinRequest` and the approving device derives its code from its own commitment, the one `initCircle`
returned or its own join or recovery checked. A server that gives the new device another key's commitment then
changes the new device's code.

What the core doesn't add is the passphrase check (§4.2). A server can still answer a join itself, with a key of its
own and that key's commitment, and no trusted device then shows a code. A new device that finishes without the user
having confirmed matching codes on a trusted device takes the server's key, and the server reads everything it seals.
So the new device finishes only once the user has confirmed the codes match, as a channel invite does (§5.2), or
checks where the AEK came from as `CircleClient` does.

### 4.4 What the server holds and refuses

The circle routes are [`spec/circle.yaml`](spec/circle.yaml).

- **What it holds.** Each device's wrapped AEK and its name and platform
  sealed under the AEK, the AEK commitment and the circle's generation, the
  rotation verifier (a hash of a proof, which shows nothing of the AEK), the
  history of earlier AEKs sealed under the current one, and while a join waits, the new
  device's public key, then the AEK and a passphrase check sealed to that
  key. None of it opens without what stays on the devices: a passphrase and
  a Secret Key, or the new device's private key.
- **What it sees.** When devices join and are revoked, and how many there
  are. It doesn't see what their users call them: a device seals its name
  and platform under the AEK, padded to one size so the size doesn't give
  the name away, and bound to its own id. The join request carries
  neither, so the approving device shows the code and when the request
  came in. Each request's user agent still tells it what kind of device
  sent it (§12). Each sync request, and each request to a circle route
  only a member calls, names its device, so it also sees which device
  makes each one.
- **A substituted commitment.** The commitment changes only by a rotation (§4.7). A server that changes it otherwise,
  or lies about it from the start, can make every join fail. It can't make a device take a key of its own that way:
  the codes cover the commitment, so a lie shows as codes that differ, and the passphrase check decides which key a
  new device takes.
- **A replayed join.** A join request is used once and expires by the server's clock, so an old approval can't
  complete a later join. A dishonest server can keep a request open longer; approving it still needs the code
  comparison.
- **A device added without the ceremony.** A save with no join request is
  how setup and recovery work, and the server can't tell it from someone
  with the user's sign-in adding a device. That device holds a wrapped AEK
  only its own passphrase and Secret Key open, so it gains no access it
  didn't have: only one that already held the AEK, such as a revoked
  device, comes in able to read. The server tells the user either way, so
  a device they don't know is noticed and revoked. Without the AEK it
  can't seal a name either, so the device list shows it with none, and it
  can't rotate the circle's key, which needs a proof only a device that
  holds the AEK makes (§4.7).
- **Revoking.** The server deletes the revoked device's wrapped AEK,
  refuses it from then on, on the sync routes and on every circle route
  that names it, and tells the user when it tries again. What it can
  still reach is what a new device reaches: the commitment, a join request
  that a member approves only by comparing the codes, and a save with no
  join request, which the server tells the user about. Holding the AEK,
  an edited client can come back that way under a new id. A sync
  request, and a request to a circle route only a member calls, names its
  device in the `Conseal-Device-Id` header, which is the device's own
  word: it keeps out a revoked device that follows the contract, such as
  one the user forgot, but someone who holds the device and edits its
  requests can name another device of the circle. They then go on
  syncing, and managing the circle, revoking the user's other devices
  included, for as long as the device's sign-in lasts. A blob URL
  presigned before the revoke works until it expires. The device keeps
  the AEK it held (§4.6); a rotation makes it the older one (§4.7).

### 4.5 What it relies on

- **The code comparison.** A server that swaps the request's public key for its own receives the AEK, and a
  passphrase check it can open and guess against offline. Only the user comparing the whole code stops that. An app
  that approves a join without the user comparing it loses the join's defence.
- **A passphrase the server wouldn't guess.** A dishonest server can make up a check for a passphrase it guesses and
  seal a key of its own with it. The join then passes only if the user types that same passphrase. Each guess costs
  the server a join the user starts, and a wrong one shows as a wrong passphrase. As long as the codes are compared,
  the server holds nothing to test guesses against offline.
- **Keys at rest.** The device keeps its Secret Key and its wrapped AEK in its `CircleStore`, IndexedDB by default.
  While it is unlocked, it holds the AEK as a non-extractable `CryptoKey`: in the store, or, with `aekInMemory`, in
  the client's memory only, beside the non-extractable HKDF material that `deriveKey` derives from. A memory-only
  client loses both on a reload, a closed page or `lock()`, so nothing the client keeps opens the AEK without the
  passphrase, and the app decides how long an unlock lasts. Without the passphrase, `deriveKey` gives only keys whose
  bytes can't be read. `unlockWithAek` takes an AEK the app sealed itself, such as under a passkey's PRF output, and
  checks it against the device's commitment before holding it. That sealed copy sits on the device, outside the
  store, and opens with whatever sealed it, without the passphrase: it is the app's to guard. A script running in the
  page can use the AEK and read the Secret Key (§13.1).
  With `sealAtRest`, the sync engine uses a key derived from the AEK to keep
  the records it holds in the app's `RecordStore` sealed too (§7.7). It
  needs the AEK in memory only, so what sits on the device opens only while
  the client is unlocked.
- **The sign-in.** Setup and recovery register a device on the strength
  of the user's sign-in alone. Such a device gains no access it didn't
  have (§4.4), but the device list is only as trustworthy as the sign-in.

### 4.6 What it doesn't do

- **Take the AEK back from a revoked device.** A revoked device that follows the contract stops syncing
  (§4.4) but keeps the AEK it held, and can open everything sealed under it. A rotation (§4.7) makes it unable to
  read what is written after it. On Dropbox and OneDrive a revoked device doesn't even stop syncing until every
  sign-in it has there is cut (§11.4).
- **Guarantee availability.** The server can refuse, deny or expire any join, and withhold the device list.

### 4.7 Rotating the key

A device of the circle that holds the current AEK can replace it, with or without revoking a device. The new AEK comes
from new words, the other devices take it through the join ceremony, and what is written from then on is sealed under
it. A revoked device holds none of that: it keeps what it held, and reads nothing sealed under the new AEK.

The steps. The rotating device makes a new mnemonic and derives the AEK from it as setup does, and shows the words
once. Nothing is written until the user confirms they are written down. It then seals the AEKs it holds under the new
one (the history), wraps the new AEK under its own passphrase and Secret Key, and posts the rotation: a proof that it
holds the current AEK, the new commitment and the new AEK's verifier, its wrapped AEK, its sealed name and the
history. The server replaces them together, and revokes every other device; on the user's own storage the device
writes them in the order of §11.3. Each of those joins again as a new device with an id of its own, and reads the
history once it holds the new AEK. A device learns a rotation replaced the key by reading the circle's commitment and
comparing it with the one it holds: only a rotation changes it. A server also refuses the revoked device's calls as
revoked; on Dropbox and OneDrive nothing refuses its sync, its listing or its join, but its device file is gone, so
rotating the key and reading the history fail (§11.3).

What it enforces:

- **The words are the circle's way back.** The new AEK is the one the new words derive, so `recover` with them
  works. `recover` checks the key it derives against the commitment, which is now the new AEK's, so the earlier words
  are refused with `CommitmentMismatchError` and a leaked set of them opens nothing written after the rotation. A
  rotation the user doesn't confirm writes nothing.
- **Only a device that holds the AEK rotates it.** Being a member shows nothing about the key: a save with no join
  request adds a device on the user's sign-in alone (§4.4), and a rotation open to every member would let that device
  replace the key, revoke the real devices, and leave the user's words refused as `CommitmentMismatchError`, with no
  way back through the circle. The server keeps a verifier, the SHA-256 of a proof that is derived from the AEK (HKDF,
  label `conseal-rotation-proof:v1`), and a rotation carries the proof, which the server checks and replaces with the
  new AEK's verifier. Someone with the sign-in alone, or a revoked device that holds only an earlier AEK, makes no
  proof that passes. The proof reveals nothing of the AEK, and it is spent by the rotation that shows it, since the
  verifier it opened is replaced in the same step. A device that holds the current AEK can rotate: before the user
  rotates, that includes a device that was revoked and still holds it. It signs in again, adds itself as a new device
  with no join request, and rotates, and the user's words are then refused as `CommitmentMismatchError`. So the user
  rotates as soon as a device is lost.
  On the user's own storage nothing checks it (§11.3).
- **The history is sealed under the new AEK.** A revoked device holds only the AEKs before it, so it can't open the
  history, and the server can't either. A device that holds the new AEK opens a record or a name with it, and with the
  older AEKs in turn when it doesn't open: the first key that opens it is the one that sealed it. A new write always
  uses the newest. A keyring opens under the AEK of its own generation only (§8.1).
- **The other devices come back only through the ceremony.** A rotation notice that the old AEK alone vouches for
  would let whoever holds the old AEK and the storage login, such as a stolen device, hand the kept devices an AEK of
  their own. There is none: each kept device is revoked and joins again, and the AEK it takes comes from a device
  that holds the new one, once the user has confirmed the codes (§4.1). The codes cover the new commitment and the
  passphrase check vouches for the sealed AEK (§4.2), so a forged AEK shows as codes that differ and fails the check.
- **One rotation per generation.** A rotation names the generation it makes, the stored one plus one, and the server
  refuses any other (`stale_rotation`), so two rotations that start together can't both land. On a server, a rotation
  sent again after its answer was lost is refused the same way, and its caller tells it landed by the commitment the
  circle holds: the one it sent. On the user's own storage the same rotation sent again finishes it (§11.3).
- **The identity follows.** The keyring is made again for the new generation (§8.1).

What it relies on:

- **The user writing the words down.** The app shows them once and asks for the confirmation. A user who confirms and
  loses the paper has the circle's devices and nothing else, as after setup (§13.6).
- **The user comparing the codes** on each device that joins again, as for any join (§4.5).

What it doesn't do:

- **Take back what a revoked device holds.** It keeps every AEK it held and every record it pulled, and they open as
  before. A rotation protects what is written after it. A record is sealed under the new AEK when it is next written,
  so a record that isn't written again stays under its old AEK in the storage, open to the device that holds it.
- **Stop a revoked device writing.** On the user's own storage it can still write records sealed under an AEK it
  holds, while it has a sign-in there (§11.4). The kept devices open them as they open any record sealed before the
  rotation. A server refuses the device (§4.4).
- **Rotate the channels' keys.** A channel's AEK is shared with the channel's members, so a fresh one is a new channel
  with new invites (§5.3). The kept devices still open their copies, which the circle's AEK wraps, through the history,
  and a revoked device keeps the channel keys it held.

---

## 5. Channels

A channel is a shared encrypted space across users: its members read and write with one random channel AEK. Each member
holds it wrapped under their own circle AEK, so every device in their circle opens it. An invite runs the circle's
join ceremony between two users.

### 5.1 What the server holds

Per channel, the AEK commitment (SHA-256 of the channel AEK) and one wrapped copy per member. Per pending invite, the
invitee's ephemeral public key and, once a member authorizes it, the channel AEK sealed to that key. None of it opens
without a member's circle AEK or the invitee's ephemeral private key.

### 5.2 What conseal enforces

- **Copies bound to their channel.** A wrapped copy carries the channel id in its AAD. The server can't serve one
  channel's copy as another's, or pass any other key the circle AEK wraps off as a channel AEK.
- **The commitment, at the invite.** The invitee checks the key it receives against the commitment it took before
  making its request. A mismatch throws, and nothing is stored.
- **A code that covers the commitment.** The invite's verification code is derived from the channel id, the commitment
  and the invitee's ephemeral public key, and the member's side computes the commitment from the key it holds. The
  request's public key is public, so a server that relays it can seal a key of its own to it and give the invitee a
  commitment to match; the two codes then differ. A swapped public key changes the member's code.
- **Fresh requests.** `authorizeChannelJoin` refuses a request the server received more than five minutes earlier.

### 5.3 What it relies on

- **The code comparison, on both sides.** The member confirms the codes match before authorizing, the invitee before
  finalizing. Without the member's confirmation, the channel AEK can go to a key the server holds; without the
  invitee's, the invitee can accept a key the server chose.
- **The server's receipt time,** passed as `serverReceivedAt`, never a time the invitee supplied.
- **The backend, for membership.** Removing a member is access control: the server stops serving them the channel.
  They keep the channel AEK and everything they received while a member. A fresh key means a new channel and new
  invites.
- **Each member's circle.** A copy is as safe as the circle AEK it is wrapped under: whoever can use a member's circle
  AEK opens every channel the member is in.

### 5.4 What the server still learns

Who is in which channel, when invites happen, and the size and timing of what members write. Channels hide content,
not membership (§12).

---

## 6. Pairing

Pairing gives a device outside the user's circle, such as a library
computer, one sealed session with one device of the circle. The outside
device shows an offer as a QR code. The circle's device scans it and
answers with a public key of its own through a relay the app runs. The
outside device's first item proves it took that key, and the two then pass
items through the relay, each sealed under a key only the two of them
derive. The outside device never gets the circle's AEK or any key the
circle holds, and receives only what is sent to it in the session.

The module makes no network requests: the relay, its routes and who may
use them are the app's.

### 6.1 What the relay holds

Per session, the request id, the two public keys, the SHA-256 of the
outside device's token, and the sealed items, the outside device's proof
first. None of it opens without
one of the two private keys and the offer's secret, which is in the QR
code only.

### 6.2 What conseal enforces

- **Keys only the paired devices derive.** Both sides run HKDF-SHA-256
  over the ECDH secret of their two key pairs, salted with the offer's
  32-byte secret. The relay has neither private key, and a relay that
  puts a key of its own in place of the accepting device's lacks the
  secret: what it derives opens nothing.
- **The outside device's real key.** The offer reaches the accepting
  device through the camera, so that device holds the outside device's
  public key, and only the outside device can derive its session.
  Whatever opens there came from the outside device.
- **A code shown only after the proof.** Each side derives a six-digit
  code with the same HKDF, its info bound to the request id and both
  public keys. Someone who saw the QR code has the secret, so they can
  pair with the outside device with a key pair of their own: by
  accepting the offer first, or with a relay that holds back the user's
  key and hands over theirs. The outside device takes one key (below)
  and seals its first item, an empty proof, under the session that key
  makes. The accepting device gets its code only from
  `confirmPairing`, once that proof opens under its own session, which
  it does only when the outside device took its key. So the user's
  device shows its code only after the outside device has taken its one
  key: no one can read that code and then search for a key that matches
  it. When the outside device paired with someone else, the user's
  device shows no code at all.
- **One key on the outside device.** `completePairing` takes one public
  key for a pending pairing, and throws on a second call, with the same
  key too, and on two calls at once. A relay can't hand the outside
  device a second key, chosen to match the code the user's device
  already shows.
- **One key for each direction.** An item doesn't open on the side that
  sealed it, so the relay can't hand an item back to its sender as one
  from the other side.
- **Items bound to their place.** The AAD names the session's request id
  and the item's id: an item opens in no other session and under no other
  id.
- **Fresh keys for every session.** Each offer has a new key pair, secret
  and request id. The private keys and the session's keys are
  non-extractable, and conseal stores none of them.
- **A sealed acceptance bound to its session.** The accepting device's
  keys and code are also sealed under its circle AEK, with the request id
  in the AAD, for the app to keep across a reload or a lock. It opens
  under no other key and as no other session, and gives the code again
  only with the proof.
- **The token stays out of the QR code.** The outside device sends it
  only to the relay, and the offer carries only its SHA-256, so someone
  who saw the QR code can't act as the outside device on the relay.

### 6.3 What it relies on

- **The code comparison, on the outside device.** The user confirms that
  both devices show the same code before the outside device shows
  anything, or sends anything but the proof. Without it, someone who saw
  the QR code can pair first, receive what the outside device sends, and
  send it what they like. The accepting device needs no comparison of its
  own: the proof tells it (§6.2).
- **The camera.** The offer travels only in the QR code, never through
  the relay. A relay that carries the offer can replace its public key
  and sit between the two devices, with a session to each, and then make
  the two codes match by trying keys offline.
- **The relay, for who and for how long.** The module has no clock and no
  account. The relay decides who may answer an offer, takes only the
  first answer, checks the outside device's token, ends the session and
  deletes its items. A device whose answer the relay refuses tells the
  user, since the outside device has then paired with someone else.
- **The app, for items the relay withholds or sends twice.** The relay
  can hold an item back, delay it, or send it again under its own id. An
  app that keeps what it saves keyed by the item id gains nothing from a
  replay; a withheld item doesn't arrive, as on any server (§15).
- **The outside device itself.** It is someone else's computer: what the
  user sends it, a script or a person there can see, and what it saves or
  downloads stays there. conseal holds the session's keys only as long as
  the app keeps them.
- **The circle AEK, for the sealed acceptance.** It is as safe as the key
  it is sealed under, as a channel's copy is (§5.3).

### 6.4 What the relay learns

When a session starts and ends, its two public keys, and the number, size
and timing of the items each way. With the app's sign-in, it also learns
whose session it is. It doesn't learn the code or the content (§12).

---

## 7. Sync

`SyncEngine` moves records between the user's devices as the contract in [`spec/openapi.yaml`](spec/openapi.yaml)
defines: each write sealed under a fresh DEK, the DEK sealed under the AEK, both bound to the record by the AAD
`conseal-sync:v1:<collectionId>:<recordId>`.

### 7.1 What the envelope stops

- **Reading.** Without the AEK the server can't open a DEK, and without a DEK it can't open a record or a blob.
- **Forging.** AES-GCM authenticates every record and blob. A ciphertext the server makes up, or alters by a bit,
  fails to unseal, and the client treats it as a bad record rather than data.
- **Moving.** The AAD names the collection and the record, and for a blob the blob too. A ciphertext copied to another
  record, collection or blob path fails to unseal there. The wrapped DEK carries the same AAD, so it can't be paired
  with another record's ciphertext either.
- **Forged cursors.** A cursor is signed by the server and tied to one user and collection, so a client can't build
  one to skip through the order, or reuse one across collections.

### 7.2 What `SyncEngine` enforces

- **Nothing in the clear but the contract's fields.** A push carries the
  record id, the server's version and the three envelope fields. No clock,
  timestamp or field name travels outside the ciphertext, and the
  `schemaVersion` is sealed inside it. The device's id goes in each
  request's `Conseal-Device-Id` header, as the contract asks, and never in
  a record: a pulled record doesn't say which device wrote it.
- **Local-only fields stay local.** Fields a collection lists as `localOnly` are removed before sealing, and kept from
  this device's copy on every merge, so another device's value never replaces them.
- **Ids that tell nothing.** `save` refuses any id but a lowercase random UUID, so an app can't use a provider's file
  id, or a time-ordered UUID, as a record id the server sees.
- **A record opens only where it was sealed.** The engine opens every pulled record and every conflict's current
  record under its own collection and id. A ciphertext the server altered, moved from another record or collection,
  or that another AEK sealed, fails to open: the engine skips it, reports it as `unreadable`, and applies the rest.
- **A conflict is a merge.** A `409`'s current record is checked to be the record pushed, opened, and merged with the
  local copy by the collection's policy on plaintext; the result is sealed afresh, under a new DEK, and pushed against
  the current version. A push that conflicts again goes again, up to three rounds per sync, so a server that answers
  every push with a conflict costs three requests a sync rather than a loop.
- **An unreadable conflict isn't overwritten.** When a conflict's current record doesn't open, the engine has nothing
  to merge with. It stops retrying that record (`unreadable_conflict`) rather than push over it: if the fault is this
  device's, such as a wrong key, overwriting would destroy what another device wrote.
- **Permanent failures stop.** A `400` or a `413`, or a record over `maxRecordBytes` before it's sent, stops that
  record's retries until the app changes it, and is reported as `rejected`. Transient failures leave it pending for
  the next sync.
- **Only the server's cursor.** The engine resumes pulls from the cursor the server last gave it, never from its own
  clock. A cursor the server refuses means starting from the beginning, which merges idempotently: a pulled record
  whose version this device already holds is skipped.
- **No lost edits.** Every write to the local store is a compare-and-set on the record's `rev`, so a pull or a push
  result never overwrites a change the app made while it was in flight.

### 7.3 What a dishonest server can still do

A server that breaks the contract can't read or forge, but it controls which genuine ciphertexts a client gets:

- **Roll back.** It can serve an older ciphertext of a record in place of the newest. The old one is genuine, so it
  unseals. A device that already holds the newer state keeps it if its merge policy compares versions inside the
  plaintext, as a field-level clock does; a last-write-wins policy, or a device syncing for the first time, takes the
  old one.
- **Withhold.** It can leave records out of a pull, or skip a range of `seq`, and the client can't tell a missing record
  from one never written.
- **Fork.** It can show two devices different histories, so they diverge without seeing a conflict.
- **Destroy.** It can delete records, or answer every push with a conflict so nothing is ever written.

Detecting these needs state the server doesn't control, such as per-device counters signed inside the plaintext. That
is not part of this version. Against an honest server they don't arise: the contract's ordering rules exist so that an
honest server gives every device the same complete history.

### 7.4 Replay

- **A replayed request** gains nothing. TLS stops a network attacker capturing one, and a replayed push names a
  `baseVersion` that is no longer current, so it gets a `409` instead of overwriting newer data.
- **A replayed cursor** only reads again from an earlier point, of the caller's own data.
- **A replayed record** is the rollback in §7.3: only the server can do it, and the envelope doesn't stop it.

### 7.5 The conflict path

A `409` returns the server's current record so the client can merge. The merge runs on the client, on plaintext the
client has unsealed itself. So a conflict can't make a client accept content the server made: `current` must unseal
under the record's AAD like any other record, and the client checks that `current.id` is the id it pushed. What a
dishonest server can do through a conflict is the same as §7.3: hand back a stale `current` (rollback), or answer
`409` forever (destroy). A client that loops on conflicts for the same record should back off rather than spin, as
`SyncEngine` does after three rounds.

A client that counted a `409` as a failure would stop syncing a record edited on two devices at once, for good and
without a word. So the contract makes a `409` a merge instruction, and keeps permanent failure for `400` and `413`.

### 7.6 Deletes

A tombstone drops the record's ciphertext, and the server deletes the record's blobs. The client can't check that the
server, its backups or its storage provider really erased them: a deleted record is unreadable without the AEK, not
proven gone.

### 7.7 What it relies on

- **The merge policy.** Every remote change to a record this device holds goes through the collection's policy,
  pending or not, with `pending` saying which. A policy that compares versions inside the plaintext, such as a
  field-level clock, keeps the newer value when a dishonest server serves a stale one, and the engine pushes it back.
  The built-in `lastWriteWins` compares nothing: with no change pending, it takes the server's value, stale or not.
  Pick it for data where that's acceptable.
- **Plaintext at rest, unless `sealAtRest`.** By default records are
  plaintext in the app's `RecordStore`, by design: queries, indexes and
  merges run on them, and encryption happens at the network boundary.
  Anything that can read the app's storage reads the records. With
  `sealAtRest` the engine seals each record's whole value in the store, a
  collection's local-only fields included, under a key derived from the AEK,
  with the record's collection and id as associated data, so a value moved
  to another record doesn't open. It needs a keyring that holds the AEK in
  memory only (§4.5), derives the key for each call and never keeps it, and
  opens a record into memory only while the client is unlocked: a locked
  engine opens and writes no record. What the app's storage then shows is
  the number of records in each collection, their ids and sizes, their
  server versions, schema versions, rejection marks and write counts, and
  which wait for a sync or for a delete to go out, but no value. A store
  that indexes inside a value finds the sealed value, so the app sorts and
  searches in memory. A script running in the page while the device is
  unlocked still reads the records through the engine (§13.1). A record
  sealed under another AEK doesn't open, so the app clears the store when
  the AEK is replaced.
- **The `Keyring`.** The engine asks it for the AEK at the start of every sync and holds the AEK only for that sync. A
  locked `Keyring` stops the sync before anything is sent.
- **One engine per store.** The compare-and-set protects writes from the app and the engine, and from two engines
  sharing one store. Two `sync` calls on one engine share a run; two engines syncing one store at once, such as two
  tabs, can push the same change twice, which the server answers with a conflict that merges to the same value.

### 7.8 What it doesn't do

- **Detect withheld or forked history** (§7.3).
- **Hide activity.** Pushes happen when the app calls `sync`, a batch shows which records changed together, and record
  sizes aren't padded (§12).
- **Take back a key.** A revoked device keeps the AEK it held, and every record sealed under it. A rotation (§4.7)
  replaces the AEK for what is written after it.
- **Stop a write to the device's store.** With `sealAtRest` a stored value is bound to its collection and id, not to a
  version: someone who can write the app's storage can put an older sealed value of the same record back, and the
  engine opens it as the record's value. The server version and the pending mark sit in the clear and can be changed
  too. What the seal takes from them is a value of their own: they don't hold the key.

---

## 8. The identity

`identity` gives every device in the circle the same ECDH and ECDSA key pairs, so a message sealed to the user opens on
any of their devices, and outlives the device that set the circle up. The pairs travel in the keyring, a record
of the contract's reserved `_keyring` collection for each generation of the AEK, sealed under the AEK like any
record, so the server holds it without being able to open it.

### 8.1 What `SyncEngine` enforces

- **One identity, made once.** A sync creates the keyring only when it finds none on the server and none on the device,
  and pushes it under the contract's fixed id with no base version. Two devices that create one at once push the same
  record, so one push conflicts, and that device takes the other's keyring in place of its own.
- **One identity for each generation.** The keyring is a record for each generation of the circle's AEK, and its id
  comes from the generation: the fixed id for generation 0, and the generation in hex in the id's last group after
  that. After a rotation, the first sync of a device that holds the new AEK creates the new generation's keyring, with
  new key pairs sealed under the new AEK, by the rule above: no base version, and the device whose push conflicts takes
  the other's. The earlier keyrings stay on the server, so `identity` returns the newest pairs, and the older ones for
  messages sealed to an older public key.
- **Each keyring opens under its own generation's AEK only.** A revoked device holds the earlier AEKs and, on the
  user's own storage or after it comes back under a new id, can write at the id of the next generation's keyring before
  any other device does. A keyring that opened under an earlier AEK would hand it the identity of the new key. So the
  keyring at generation n's id opens with generation n's AEK and no other, and one that doesn't is a keyring that
  doesn't open (below). The planted record then blocks the new identity, and harms nothing else: no message is
  sealed to it. On the user's own storage the user can delete the file. On a server the engine never deletes a keyring
  and no app reaches it, so the record stays, and only a later rotation makes the identity again, at the next
  generation's id.
- **Written back when the server loses it.** Every sync pulls the keyring
  from the start, so a device that holds it sees when the server no longer
  does, as when its file was deleted from the user's own storage,
  and pushes its copy again with no base version in that same sync. When a
  device that didn't hold it made a new one first, as one that joins or
  recovers before any device that holds it syncs, this device takes that one
  instead, as at creation: its pull brings it, or its push conflicts with
  it.
- **Nothing handed out early.** `identity` returns key pairs only once the server has taken them. A keyring this
  device made and hasn't pushed yet could still lose to another device's, and a message sealed to it would then open
  nowhere.
- **A keyring that doesn't open isn't replaced.** When the server's keyring
  doesn't open under the AEK, this device's own goes up with no base
  version, conflicts, and stops retrying (`unreadable_conflict`), as any
  unreadable conflict does. `identity` throws `KeyringError`, and the
  server's record stays: if the fault is this device's, such as a wrong key,
  the identity every other device holds isn't overwritten. A keyring the
  server sealed itself is refused the same way, so a server can't make a
  client take an identity of its own. Once the server's keyring is gone, as
  when its file was deleted from the user's own storage, this
  device's goes up again with no base version, as at creation.
- **Out of the app's reach.** No registry collection's name or id may start with `_`, which marks the engine's own,
  so `get`, `save`, `remove` and `importAll` never reach the keyring, and a crafted export can't plant an identity.
  Sync events and the report's counts leave it out, so its private keys never reach a listener.
- **Out of every export.** Exports and backups hold the registry's collections only. A file that carried the keyring
  would let whoever got it open every message sealed to the user.

### 8.2 What it relies on

- **Plaintext at rest.** On the device the keyring is a record like any other: the private keys sit as JWKs in the
  app's `RecordStore`, in plaintext, or sealed with the rest of the record under `sealAtRest` (§7.7). `identity` imports
  them as non-extractable `CryptoKey`s, which keeps them out of what the app passes around, not out of the store. In
  plaintext, a script that can read the app's storage reads them, as it could open the keyring with the AEK anyway.
- **An honest server, for one identity.** A server that hides the keyring from a device that doesn't hold it yet makes
  that device create a second one, and can later serve either to either device. Both are the user's own, made on their
  devices, so this costs messages, not secrecy: a message sealed to one doesn't open with the other. Against an honest
  server the fixed record id and the `409` leave the user with one identity.
- **The server, to keep it.** A recovery from the mnemonic gets the identity back from the server's copy. The mnemonic
  derives the AEK, not the identity. Once the server's copy is gone, the identity comes back only if a device that
  holds it syncs before one that doesn't: the first keyring the server holds again is the one every device takes.

### 8.3 What it doesn't do

- **Take the identity back from a revoked device.** It keeps the pairs it held, as it keeps the AEK. A rotation makes a
  new identity (§8.1), so what is sealed to the new public keys is closed to it. It still opens what is sealed to the
  older public keys, and signs as them, until the app's other users take the new ones: who learns them is the app's.
- **Vouch for the public keys.** Where others find the user's public keys, and how they know the keys are the user's,
  is the app's.
- **Hide that it exists.** The server learns that the user has an identity, and when it was made: the record's write is
  dated like any other.

---

## 9. Blobs

A blob holds content too large for a record: a random 12-byte IV, then AES-GCM of its bytes under a DEK of its own,
with the AAD `conseal-sync:v1:<collectionId>:<recordId>:<blobId>`. Its DEK travels only in the reference the app puts in
the record's value, so it is sealed under the AEK with the record. The bytes move straight between the device and
object storage, through presigned URLs.

### 9.1 What `SyncEngine` enforces

- **A fresh DEK per blob,** made on the device, and sent nowhere but inside its record's ciphertext.
- **A blob opens only where it was sealed.** The AAD names the collection, the record and the blob id, and the
  reference gives the size: a blob the server altered, moved from another record or id, or swapped for another of the
  user's blobs fails to open, with `UnreadableRecordError`.
- **No reference before its blob.** A sync uploads every blob waiting in a collection before it pushes the
  collection's records, and an upload that fails stops the push. A device that pulls a record finds its blobs there,
  unless they were deleted since.
- **Deletes after the record.** A detached blob is deleted from the server only once its record is pushed without the
  reference.
- **No sign-in sent to storage.** `FetchSyncTransport` sends presigned requests through `blobFetch`, the global `fetch`
  by default, so the app's sign-in never reaches object storage, and refuses a blob URL for another method than the
  one it asked for.

### 9.2 What the contract adds

- **A presigned URL is a bearer token until it expires.** Anyone holding it can fetch or replace that one blob's
  ciphertext, which they can't open. Keep the expiry short.
- **An upload URL is signed for exactly the size the server agreed to,** so a client can't store more than
  `maxBlobBytes` through it.

### 9.3 What it relies on

- **The app's references.** The engine finds references by their shape anywhere in a value. The app keeps them in what
  it saves, and its merge policy decides which survive a merge: one that keeps a reference to a detached blob gets
  `BlobNotFoundError` on the other devices, and one that drops a reference leaves the blob on the server until it's
  detached or its record deleted.
- **The device's storage.** A blob waiting to upload sits sealed in the `RecordStore`, with its DEK beside it in the
  record's plaintext value. Anything that can read the app's storage reads it, as it reads the records, unless the
  engine seals them (`sealAtRest`, §7.7).
- **The backend's storage rules.** The server presigns each upload for the sealed size it was told; the bucket's CORS
  rules, access policies and the lifetime of its URLs are the backend's.

### 9.4 What it doesn't do

- **Hide sizes or timing.** Uploads happen when the app syncs, and a blob's size reaches the server unpadded.
- **Cache downloads.** `openBlob` keeps nothing it downloads. Where the app keeps the bytes is the app's, and so is how
  it protects them.
- **Collect orphans.** Blobs go up before the record that refers to them, so a blob whose record never arrives, or whose
  reference a merge dropped, stays on the server. It is ciphertext and costs storage, not privacy, and a server may
  delete blobs whose record never appears.

---

## 10. Export and import

`exportAll` writes this device's records to a file the user keeps, and `importAll` reads one back. They exist so the
user controls their data, not only holds the keys to it: if the app goes away, the server's copy can't be read.

### 10.1 What they enforce

- **Content, never keys.** An export holds record values, the blobs they refer to, and each collection's id, name,
  `schemaVersion` and count. Local-only fields, sync state and every key stay out: the AEK, the Secret Key, wrapped
  keys, record DEKs, and the identity in the keyring. Neither kind of file is a way into the account. A blob's DEK goes
  in only as part of its reference in a value: it opens that blob's copy on the server, whose bytes are in the file.
- **A sealed backup opens only with its passcode.** A random key seals it, wrapped under the passcode with PBKDF2 at
  600,000 iterations (`wrapKey`). Each 1 MiB chunk is AES-GCM with an AAD naming the backup, the chunk's place and
  whether it's the last, so a chunk that was changed, dropped, moved, repeated, taken from another backup, or a file
  cut short at a chunk's end, fails to open.
- **Nothing written from a file that doesn't check out.** Import reads the whole file before it writes: for a backup,
  every chunk; then the ZIP's checksums, every record, each collection's count against the manifest, and every blob's
  size against its reference.
- **Import keeps what this device holds.** A record this device holds with another value is kept unless the app asks
  for `replace`.

### 10.2 What they rely on

- **Where the file goes.** A plain export is unencrypted plaintext, wherever the browser saves it: a downloads folder,
  a synced drive, an email. The app says so where the user saves it.
- **The passcode.** A backup in cloud storage is open to offline guessing, slowed only by PBKDF2. The passcode rules
  are the app's.
- **A sync before the import.** What import adds is a pending change, and the next sync merges it with the server's
  copy by the collection's policy. Under `lastWriteWins` the import's value wins, so an old file imported on a device
  that hasn't pulled can replace a newer value from another device. After a sync the device holds the server's
  records, and import keeps them.
- **The file is the user's own.** A plain export carries no signature, so anyone who can change it can change what an
  import adds: import trusts its contents as the user's, as it would trust the user typing them in. `replace` widens
  that to records the device holds.

---

## 11. The user's own storage

`@consealdev/conseal/cloud/folder`, `/cloud/dropbox` and `/cloud/onedrive`
sync the records and run the circle on a folder of the user's computer, or
on the user's own Dropbox or personal OneDrive, with no server of the app's.
Each has two transports, and all three keep the same files in the same
folders: a record file holds the same three envelope fields a server stores,
a blob file the same sealed bytes, and a device file the same wrapped AEK.
So a copy of one storage's files opens in another. Sealing is unchanged (§3,
§7.1, §9). The storage stands where the server stands in this model, and so
does anyone who can sign in to the user's account there, or for a folder,
anyone who can read and write it: another user of the computer with access,
a program on it, or whatever backs it up or syncs it elsewhere. This section
says what changes, and where the three differ.

A folder is for Chrome and Edge on a desktop computer, and is for one
browser profile on one computer. It has no sign-in and no join: no other
device reaches it to approve one, so `createJoin` is refused, and a browser
that opens a folder another one set up, as a copy on a new computer,
recovers with the mnemonic. The browser's permission on the folder is what
the app has there, and it guards nothing against other programs.

### 11.1 What the storage login alone can't do

Whoever has the Dropbox or Microsoft login, the provider included, or can
read the folder, reads every file the app keeps there: the ciphertext,
wrapped keys and commitment a server holds (§3.1), and gains as little from
them. It can't:

- **Open anything.** Records and blobs need the AEK, and each wrapped AEK
  needs its device's passphrase and Secret Key (§3.2).
- **Forge or move a record.** A file it writes, alters or moves fails to
  open, as on a server (§7.1).
- **Join the circle.** A join it starts gets the AEK only once the user
  compares the codes and approves it on one of their devices (§4.1). A
  join it answers itself, with a key of its own, carries no passphrase
  check that passes, and `CircleClient` refuses it (§4.2).
- **Give a device a key of its own.** The codes cover the commitment, so
  a rewritten one shows as codes that differ (§4.4).

### 11.2 What it can do

It can do what a dishonest server can, and more, since nothing stands
between it and the files:

- **Roll back, withhold, fork and destroy** (§7.3). The transports delete a
  record's older file when the next is written, and Dropbox and OneDrive
  keep deleted files for a while, 30 days or more: from there the old file
  can be copied back under a higher version number, which the next pull
  reads as the newest. A folder has no such history of its own, but a backup
  of the computer can. The old record opens, since it is genuine: only a
  merge policy that compares versions inside the plaintext keeps the newer
  value (§7.7).
- **Break the circle's rules** (§11.3). Each break makes joins fail or
  the device list wrong, and hands out no key while the codes are
  compared.
- **Add a device to the list, or take one off it.** A device file it adds
  holds a wrapped AEK that only its own passphrase and Secret Key open,
  as in §4.4, but no server tells the user: the device only shows in the
  list, with no name unless whoever wrote it holds the AEK, as a revoked
  device does. A device file it deletes takes the device off the list,
  and the device goes on working: it keeps its wrapped AEK in its own
  store (§4.5), and its own sign-in to the storage.
- **Change files outside the app.** A record file deleted in the storage,
  rather than through a tombstone, is passed over by the pull, and the
  devices that hold the record keep it. The keyring's is written back at
  the next sync of a device that holds it; when a device that doesn't syncs
  first, it makes a new one, which every device takes (§8.1). A file edited
  by hand doesn't open: a device that reads it reports it as unreadable and
  goes on, and a device that already holds that version doesn't read it
  again, so its next save replaces it. A file added to a record's folder
  under a higher version number than the record's is read as its newest
  version. When it is neither a sealed record nor a tombstone, the engine
  reports it unreadable and stops the record's writes
  (`unreadable_conflict`) until the file is deleted. A tombstone is plain
  text, so a file that reads `{"deletedAt": …}` is taken as a delete, with
  no report: with the built-in merge policy, the devices that hold no
  unsent change drop the record. When it is a sealed record, such as a
  genuine old record put back, the devices merge it with their own. A merge
  that differs from the old record is written above it, which deletes it. A
  merge that equals it is taken as settled and nothing is written, so the
  old file stays until the record's next write.

### 11.3 What the devices keep instead of a server

A server keeps the circle's rules even against someone who has the
user's sign-in (§4.4). On the user's own storage nothing sits between
the devices and the files, so each device keeps them through the
transport:

- **The commitment changes only by a rotation.** Setup writes
  `circle/commitment.json`, with generation 0, only when no such file
  exists, and a second setup gets `circle_exists`. A rotation (§4.7) adds
  `circle/commitment.<generation>.json` the same way, before it changes a
  device's file or a join, so only one of two rotations that start together
  lands, and the other gets `stale_rotation`. The commitment is the file of
  the highest generation; the earlier files stay, so a rotation that is
  late can't make the file of a generation again. These rest on the storage
  refusing a new file at a path that is taken, also when two writes arrive
  at once: OneDrive did in a test, and Dropbox's `add` mode wasn't tried
  that way. A folder has no such refusal of its own: the transports hold a
  Web Lock, so the tabs of one browser profile take turns, and nothing
  holds off another program.
- **A rotation writes the history before it takes the commitment.** The
  history is `circle/history/<commitment>.json`, named for the
  commitment of the AEK it is sealed under, in lowercase hex of its 32
  bytes, so each rotation has a file of its own: one that doesn't take
  writes over nothing the circle uses.
  Once the commitment is taken, the rotation writes the caller's own
  device file, then deletes the other devices' files, the waiting joins
  and the earlier history files, in that order, so a rotation that stops
  part way leaves the circle with a commitment and a history that match,
  and the same rotation sent again finishes it. A revoked device can't be
  refused by the files, but loses its own, so the devices that were
  revoked join again.
- **A join expires five minutes after the storage received it.** A
  request's receipt time is the time Dropbox or OneDrive recorded for
  its file, which the joining device doesn't set, and `authorizeJoin`
  refuses the request once the approving device's clock is five minutes
  past it (§4.1). A device that lists the joins deletes request files
  more than ten minutes old.
- **A join is answered once.** An answer is a file of its own, created only
  when none exists, so a second answer is refused with `join_not_pending`.
  It isn't tied to the version of the request: one rewritten after the
  device read it is answered anyway. Nothing hangs on that, since the AEK in
  an answer is sealed to the key the approving device read and showed the
  codes for (§4.1), so a request rewritten later redirects nothing.
- **The last device stays.** Revoking refuses the circle's last device
  with `last_device`.
- **Nothing checks a rotation's proof.** The files keep no verifier, and
  whoever has the storage login can write the commitment and the history
  directly, a revoked device included, so a rotation there needs no proof
  that passes. Someone with the login can already delete the circle's
  files, so this adds no reach; it is why the proof protects the server's
  circle and not the storage's.

These rules hold among the user's own devices. Anyone with the storage
login, a revoked device included, can write the files directly and break
them: joins then fail, a join stays open longer, or the device list is
wrong. Breaking them hands out no AEK, since neither the codes nor the
passphrase check depends on them (§4.2, §4.5).

**Records are never written over.** A record is written as a new file for
each version, `<recordId>.<n>.json`, which the storage creates only when no
such file exists: a refusal is the conflict the engine merges. The reason
is OneDrive's check on a file's version, `If-Match`, which isn't
all-or-nothing: on a personal OneDrive, two writes that name the same
version and start a moment apart can both succeed, and the device that lost
can't tell. A record that is replaced could then lose an update unseen, and
the engine would skip the lost value, since a device that holds a record's
version doesn't pull it again. Dropbox and a folder keep the same files, so
that what one holds opens in another. A version is deleted when the next is
written, so a device that built on an old version writes to a number that
is free again. After each write the transport lists the record's folder: a
newer version means the write is stale, so it deletes its own file and
answers with the conflict. The circle's files are written the same way,
except a device's own file, which only that device replaces, and a history
file, which only the rotation that names it writes. A folder itself doesn't
refuse to create a file at a path that is taken: the transport looks for
the file and then writes it, under the Web Lock. So a writer outside the
lock, such as another browser, another profile of the same browser or a
sync client on the folder, can write over a version, and that update is
lost with no conflict (§14).

### 11.4 A revoked device

This is about Dropbox and OneDrive, which several devices reach. A folder is
one computer's, so it has no device to revoke from another: whoever holds a
copy of it holds what §11.1 and §11.2 say.

Revoking deletes the device's file in `circle/devices/`. With no server,
nothing refuses the device after that: it keeps every sign-in it has to
the storage, and reads and writes the app's folder as before. Until they
are all cut, a revoked device:

- pulls every new record and blob, and opens them once it is unlocked,
  with the AEK it holds
- pushes records sealed under that AEK, which the other devices open and
  merge as their own
- can rewrite the circle's files, as anyone with the login can (§11.3)

A device is locked at rest only when its app keeps the AEK in memory
alone, or has called `lock()` (§4.5), and the records it pulled are locked
too only when the engine seals them (`sealAtRest`, §7.7): otherwise they
sit in plaintext in the app's store. Then the risk is someone who knows
the passphrase, or a device taken while unlocked. Otherwise the AEK sits
in the device's store, and whoever holds the device opens what it pulls.

**On Dropbox**, what cuts it off is every Dropbox sign-in the device has.
On the device itself, `revokeDropboxToken` ends the app's token. From
elsewhere, a password change alone doesn't end the app's tokens. In
Dropbox's settings, the user:

1. changes the password first, if whoever holds the device may know it,
   so they can't sign in again while the steps below run
2. unlinks the device from the devices Dropbox lists, which signs out
   Dropbox's own app there. Dropbox's desktop app reaches the whole
   Dropbox, the app's folder included, with no token of the app's,
   syncs it to the device's disk, and opens dropbox.com signed in. On
   paid plans, Dropbox can also delete its files from a computer the
   next time it comes online
3. ends the device's sessions on dropbox.com, which its browser keeps
   from the sign-in, and could otherwise use to sign the app in again
   without a password
4. disconnects the app under the connected apps, which ends all of its
   tokens, on every device

**On OneDrive**, Microsoft ends a browser app's refresh token 24 hours
after the sign-in, whatever the user does, so a device that doesn't sign
the app in again loses it within a day. Until then, and for the hour its
access token lasts, it works. A browser that still holds the user's
Microsoft session signs the app in again with one confirmation page and
no password, and the package has no call that ends a token from the
device. In the Microsoft account's settings, the user:

1. changes the password first, if whoever holds the device may know it,
   so they can't sign in again while the steps below run
2. signs out everywhere, which Microsoft says ends the account's
   sessions in "browsers, apps, and anywhere else" the account is used
   to sign in, within 24 hours. Microsoft doesn't name OneDrive's own
   app there. That app reaches the whole OneDrive, the app's folder
   included, with the account's own sign-in and no token of the app's,
   so on a lost computer it may stay signed in until it is unlinked
   there. No way to unlink it from elsewhere was found in Microsoft's
   pages, and none was tested
3. removes the app under the account's app permissions, which takes back
   what the user gave it, on every device. An access token the device
   already holds works until it expires

Then the app is signed in again on the devices kept.

The revoked device still holds the AEK and what it pulled before. A
rotation (§4.7) makes it unable to read what is written after it, with
the sign-ins above cut or not: it holds no new AEK, and the history is
sealed under it. While it has a sign-in, it can still read what it could
already open, and write records under an AEK it holds, which the kept
devices open like any sealed before the rotation.

### 11.5 The sign-in

- **PKCE, with no secret.** `startDropboxSignIn` and
  `startOneDriveSignIn` make a fresh 48-byte verifier and a random
  `state`, which wait in `sessionStorage` for the return and are used
  once. `finishDropboxSignIn` and `finishOneDriveSignIn` refuse a return
  whose `state` doesn't match, with `state_mismatch`. The app holds no
  client secret.
- **A folder has no sign-in and no token.** The app has the handle the
  browser gave when the user picked the folder, and keeps it in IndexedDB.
  While the browser grants access, a script on the app's origin reaches
  everything in the folder the user picked, files that aren't the app's too
  (§13.1).
- **The app sees its own folder.** The Dropbox app has the App folder
  access, and the OneDrive sign-in asks for `Files.ReadWrite.AppFolder`:
  neither reaches the rest of the user's files. The OneDrive sign-in goes
  to Microsoft's address for personal accounts, so a work or school
  account is refused at the start.
- **The tokens are the app's to guard.** `dropboxTokenSource` and
  `onedriveTokenSource` keep them through the app's own `load` and `save`.
  The refresh token gives lasting access to the app's folder: anyone who
  reads it where the app keeps it can do what the login can (§11.2), and
  can't open anything (§11.1). Dropbox's lasts until the user
  disconnects the app. Microsoft's lasts 24 hours from the sign-in, so
  a copy of it stops working within a day, and the app signs in again
  once a day, with the account's name as the hint.
- **The token goes only to the storage.** The Dropbox transports send it
  to Dropbox's API alone. Blobs go through that API too, so there are no
  presigned URLs (§9.2). The OneDrive transports send it to Microsoft's
  Graph and sign-in hosts alone. Graph answers a download with a redirect
  to Microsoft's own content host, which the browser doesn't carry the
  token over, and a link from a change list or a listing is checked to
  be on Graph's host before the token goes to it, so a cursor that the
  app kept and someone changed can't send it elsewhere.

### 11.6 What the storage learns

Dropbox and Microsoft learn what a server learns (§12), with the names in
plain sight: collection ids and record ids are folder names, and a record's
file name holds its version number, so how often each record was saved shows
too. Each file's size is that of its record or blob, the time the storage
records for each change dates the write, and a device file holds the time the
device joined beside its wrapped AEK and its sealed name and platform. The
storage also knows the account the folder belongs to, and on OneDrive the
name of the app, which is the folder's name. A folder on the computer shows
the same to whoever can read it.

---

## 12. What the server learns

Sealing hides content, not the shape of the activity around it. A server that follows the contract still sees:

| It sees | Which tells it |
|---|---|
| The user id | Whose data it is |
| Collection ids | How many kinds of data the app keeps, though not what they are: ids are assigned, never names |
| Record ids | How many records each collection holds. Ids are random UUIDs, so they don't tell when a record was made |
| Ciphertext and blob sizes | Roughly how large each record and blob is. Neither is padded |
| When each write, delete and pull happens | How active the user is, and when. `seq` orders writes; `deletedAt` and request times date them |
| Which records change together | Records pushed in one batch were probably edited together |
| The circle's devices | When devices join and are revoked, how many there are, and which one makes each sync request and each request to a circle route only a member calls (§4.4) |
| The circle's rotations | When the circle's key is replaced, and how many times: the generation and the size of the history. A rotation also revokes every other device at once (§4.7) |
| Channel membership | Who is in which channel, when invites happen, and the size and timing of what members write (§5.4) |
| Pairing sessions | When the user pairs a device outside the circle, for how long, and the number, size and timing of the items each way (§6.4) |
| The client's IP address and user agent | What the transport always shows |

It doesn't see the plaintext, field names, collection names, device names,
the AEK or any DEK, or the merge's clocks. No vector clock travels in the
clear, where it would count the user's devices and their edits: the clocks a
merge needs travel inside the ciphertext.

An app's privacy copy should state this list plainly rather than claim the server learns nothing.

---

## 13. What conseal doesn't protect against

### 13.1 Cross-site scripting (XSS)

**Threat:** injected JavaScript in the same origin can call `seal()`, `unseal()` and `loadCryptoKey()` directly, and use
the app's `CircleClient` and `SyncEngine`. Non-extractable `CryptoKey` objects can't have their bytes read, but the
attacker can still use them to encrypt, decrypt or sign anything, and can read what sits in the app's storage: the
Secret Key, synced records, the keyring. With `sealAtRest` the records and the keyring sit there sealed, and the script
reads them through the engine while the device is unlocked.

**Why conseal can't fix this:** XSS breaks the browser's same-origin boundary. Once arbitrary JavaScript runs on your
page, it can use every API, conseal's included, as legitimately as your own code. This is an application-layer
problem, and the same goes for a device that is compromised while unlocked: it holds the AEK.

**Caller responsibility:** a strict [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP),
sanitised user-supplied HTML, and OWASP's XSS prevention guidelines. Don't run untrusted scripts in the same origin as
the encrypted data.

### 13.2 A compromised server that serves the code

**Threat:** an attacker who controls the server can also control the page the user loads, and serve JavaScript that
logs the passphrase before wrapping, or sends the AEK away.

**Why conseal can't fix this:** conseal wraps keys on the client, but if the attacker controls how the page is
delivered they can serve modified JavaScript. This is the classic way a server compromise breaks client-side crypto.

**Caller responsibility:** Subresource Integrity (SRI) for every script, a platform with tamper-evident deployments,
and monitoring for unexpected changes to the JavaScript you serve. Serving the app from somewhere other than the sync
server narrows who can do this.

### 13.3 Side channels

**Threat:** timing, cache-timing, power analysis or electromagnetic attacks on the cryptographic operations.

**Why conseal can't fix this:** these attacks target the hardware or the browser's `SubtleCrypto` implementation.
conseal has no influence over CPU caches, OS schedulers or physical hardware. Mitigating Spectre-class attacks is the
browser vendors' and the OS's job.

**Caller responsibility:** if your threat model includes nation-state physical access, conseal isn't the layer to
address it.

### 13.4 Keys in JavaScript memory

**Threat:** key material that passes through JavaScript, such as the passphrase string or raw bytes during wrapping,
may stay in memory where a memory-scanning attacker finds it.

**What conseal does:** the AEK and wrapped keys stay native `CryptoKey` objects wherever possible. Raw bytes exist only
briefly: during wrapping and unwrapping, while an unlock makes the non-extractable copy it keeps, in an app that
asks for `extractableAek` to seal them or opens its sealed copy for `unlockWithAek`, and while a pairing derives its
keys or seals and opens its acceptance.

**What it can't do:** JavaScript has no manual memory management. Strings and `Uint8Array`s can't be zeroed; the
garbage collector decides when memory is freed.

### 13.5 Weak passphrases

**Threat:** a passphrase from a small dictionary ("123456", "password") shrinks the key space, whatever the iteration
count. The same holds for a sealed backup's passcode.

**conseal's position:** passphrase quality is the app's policy. conseal doesn't measure entropy.

**Caller responsibility:** enforce a minimum length and strength, or use `generateSecretKey()`, which makes the
iteration count irrelevant to a server's brute force.

### 13.6 Losing the Secret Key and the mnemonic

**Threat:** if the Secret Key is lost (the device destroyed, storage cleared, no backup) and the user hasn't kept their
mnemonic, the AEK can't be recovered, and everything sealed under it is gone for good.

**This is by design.** The server can't recover the AEK on the user's behalf; that is what zero knowledge means.

**Caller responsibility:** clear UX that has users keep their mnemonic and Secret Key before anything destructive, and
a recovery step during setup.

### 13.7 Exposing the mnemonic

**Threat:** the 24 words are a complete export of the AEK. Whoever has them can rebuild the AEK and open everything
sealed under it. A rotation (§4.7) makes new words, and the earlier ones open nothing written after it.

**conseal's position:** the mnemonic is for offline backup: on paper, or in a password manager. It should never travel
unencrypted or show without the user asking.

**Caller responsibility:** show it only on request, have the user acknowledge what it is, and never log it or send it
to a server.

---

## 14. Caller assumptions

The properties in this document hold **only if** these are true:

| # | Assumption | If it isn't |
|---|---|---|
| 1 | The app is served over **HTTPS** with a valid certificate | A network attacker can serve a malicious JavaScript bundle |
| 2 | The app enforces a **strict Content Security Policy**, with no inline scripts or untrusted sources | XSS can call conseal directly and use every key in IndexedDB |
| 3 | **Passphrases** have enough entropy, or a Secret Key is always used | Offline brute force against a stolen wrapped key becomes feasible |
| 4 | The **Secret Key** is never stored on the server or anywhere it can read | The defence against a compromised server (§3.1) collapses |
| 5 | The **mnemonic** is treated as a top secret, kept offline | One leak rebuilds the AEK |
| 6 | The app doesn't **eval** or run untrusted scripts in its origin | As 2: any script can use the loaded `CryptoKey`s |
| 7 | The browser's `SubtleCrypto` is **not compromised** | Every operation is the browser's; a backdoored browser breaks everything |
| 8 | `init()` runs before any `seal()` or `unseal()` that uses the stored AEK | `loadCryptoKey(AEK_KEY_ID)` returns `null`, and sealing throws on it. There is no fallback key |
| 9 | The app shows the **verification code** and approves a join only once the user confirms it matches | A server can swap the joining device's key and receive the AEK (§4.5) |
| 10 | An app that runs the circle without `CircleClient` takes the **commitment before the key pair**, derives the approving device's code from **its own commitment**, and **finishes a join only once the codes are confirmed** | A server can answer a join itself and read everything the device seals (§4.3) |
| 11 | Collections where a stale value matters use a **merge policy that compares versions** | A dishonest server can roll records back unnoticed (§7.3) |
| 12 | An app on Dropbox or OneDrive tells the user how to **cut the sign-ins a revoked device has** there: its sessions on the storage's site, the app's tokens, and, where the storage gives a way, its own apps on the device (OneDrive's steps may not reach that app, §11.4) | The revoked device goes on syncing, and opens new records with the AEK it holds (§11.4) |
| 13 | An app on its own server **ends the sign-in of a revoked device** that may be in someone else's hands, such as by signing the user out everywhere | Whoever holds the device can edit its requests to name another device, and goes on syncing and managing the circle (§4.4) |
| 14 | An app that keeps the data in a folder tells the user it is for **one browser on one computer**: not another browser or browser profile, nor a folder that a sync client copies | Two writers can overwrite each other's version of a record with no conflict, and the update is lost (§11.3) |
| 15 | An app that pairs a device outside the circle passes the offer **only in the QR code**, and the outside device shows or sends nothing but the proof until the user confirms **the two codes match** | Someone who saw the QR code, or a relay that carries the offer, receives what the outside device sends (§6.3) |

---

## 15. Out of scope

These are deliberately outside conseal:

- **Transport security.** Use HTTPS.
- **Authentication.** Use a sign-in of your own: passwords, WebAuthn, OAuth. Sync takes the host app's.
- **Access control.** Decide who may call your API before data reaches conseal.
- **Availability.** A server can refuse service at any point: denial of service, withheld records, refused joins.
- **Revoked devices.** Revoking stops a device that follows the contract
  syncing (§4.4) but doesn't take back the AEK it held, or the identity in
  the keyring. A rotation (§4.7) makes it unable to read what is written
  after it, with a new identity (§8.1); what it held stays open to it. On
  Dropbox and OneDrive, revoking doesn't stop the device syncing either:
  cutting every sign-in it has there does (§11.4).
- **Post-quantum cryptography.** None of the algorithms are yet mandated for browsers; conseal will revisit when
  `SubtleCrypto` adds them.
- **Obfuscation.** conseal doesn't hide that data is encrypted.
- **Anonymity.** conseal doesn't hide who communicates with whom (§12).

---

## 16. Reporting security issues

Follow the [security policy](https://github.com/consealdev/.github/blob/main/SECURITY.md) rather than opening a public issue. Encryption bugs get the
highest priority.
