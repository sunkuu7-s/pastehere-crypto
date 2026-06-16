# pastehere-crypto

End-to-end encryption primitives extracted from [pastehere](https://pastehere.app) — a
zero-knowledge clipboard/file sharing app. These are the building blocks that let two or
more devices share secrets through an **untrusted relay server** that never sees plaintext
or key material.

Three pieces:

- **AES-256-GCM** content encryption, with a room/context id bound as additional
  authenticated data (AAD).
- **X25519 key wrapping** — deliver a symmetric room key to a device given only its public
  key (ephemeral-static ECDH, HPKE-like base mode).
- **CPace** — a balanced PAKE (over ristretto255 / SHA-512) that turns a short human-typed
  code into a strong shared key over a hostile network, so pairing is safe against a server
  that actively relays and tampers.

Runs anywhere there's [WebCrypto](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
(`crypto.subtle`): browsers, Node 20+, Bun, Deno, Cloudflare Workers. Only two runtime
dependencies: [`@noble/curves`](https://github.com/paulmillr/noble-curves) and
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes).

> ### Security note
> This code has **not** been independently audited. It composes well-reviewed primitives
> (`@noble/*`, WebCrypto AES-GCM) and the CPace implementation is checked against the
> official CFRG test vector, but the integration as a whole carries no warranty. Review it
> yourself before depending on it. See [SECURITY.md](./SECURITY.md) to report issues.

## Install

```sh
npm install pastehere-crypto        # or: bun add / pnpm add / yarn add
```

## Threat model

The design assumes the server is a **malicious relay**: it stores and forwards bytes, and
may read, drop, reorder, replay, or forge messages.

**What the server can see:** ciphertext sizes and timing, the room id (used as AAD — it's a
routing label, not a secret), and X25519 *public* keys. During pairing it sees the CPace
public messages `Y` and the session id `sid`.

**What the server cannot do:**

- Read message or file contents (AES-256-GCM under a key it never holds).
- Read filenames or MIME types (encrypted separately under the same room key).
- Learn the room key from a wrapped key (X25519 — it only sees the ephemeral public key and
  ciphertext).
- Brute-force the pairing code offline. CPace is built so that a passive **or active**
  attacker who doesn't know the code learns nothing usable for an offline guess; a wrong
  code or a man-in-the-middle simply makes key confirmation fail.
- Tamper undetectably — every ciphertext is AEAD-authenticated, and pairing ends with a
  mutual key-confirmation step.

**Out of scope:** this library is the crypto core only. Endpoint compromise, key storage at
rest, transport (use TLS), rate-limiting, and replay windows at the application layer are
the integrator's responsibility. (pastehere itself stores keys non-extractably in IndexedDB
and wraps them under a per-device KEK — that storage layer is intentionally **not** part of
this package.)

## Primitives & wire formats

### Content encryption — `aes.ts`

AES-256-GCM. `roomId` is bound as AAD, so a ciphertext only decrypts in the context it was
produced for. A fresh 12-byte IV is generated per call.

```ts
import { encryptText, decryptText, type EncryptedBlob } from "pastehere-crypto";

// key: a CryptoKey for AES-GCM (import your 32 raw bytes via crypto.subtle.importKey)
const blob: EncryptedBlob = await encryptText(key, roomId, "hello");
const text = await decryptText(key, roomId, blob.iv, blob.ciphertext);
```

`EncryptedBlob = { iv: Uint8Array; ciphertext: Uint8Array }`. `encryptBytes` /
`decryptBytes` are the same for raw bytes.

### File encryption — `file.ts`

Encrypts file bytes and the `{ name, mime }` metadata separately (both under the room key,
roomId as AAD). Filename decryption degrades gracefully to a placeholder on failure.

```ts
import { encryptFile, decryptFile, type EncryptedFile } from "pastehere-crypto";

const enc: EncryptedFile = await encryptFile(key, roomId, { bytes, name, mime });
const { bytes, name, mime } = await decryptFile(
  key, roomId, enc.iv, enc.ciphertext, enc.filenameIv, enc.filenameCt,
);
```

### Key wrapping — `wrap.ts`

Deliver a 32-byte room key to a device by its X25519 public key. Ephemeral-static ECDH; the
AES key is derived with HKDF-SHA256 whose **salt is both public keys**, so swapping either
one is detected.

```ts
import { wrapForPubkey, unwrapForPriv, type WrappedKey } from "pastehere-crypto";

const wrapped: WrappedKey = await wrapForPubkey(recipientPub, roomKeyBytes);
const roomKeyBytes = await unwrapForPriv(
  ourPriv, ourPub, wrapped.ephemeralPubkey, wrapped.iv, wrapped.ciphertext,
);
```

`WrappedKey = { ephemeralPubkey: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array }`.

### Pairing — `pake.ts` (CPace)

Two devices that share only a short code derive the same strong key. Flow:

1. Initiator picks `sid` (`randomSid()`) and sends it.
2. Each side runs `cpaceStart(code, sid)` → keeps `scalar`, sends `Y`.
3. Each side runs `cpaceDeriveISK({...})` over the agreed transcript → 64-byte ISK.
4. `cpaceKeys(isk)` → `{ macKey, encKey }`.
5. Exchange `confirmTag(macKey, role)` and verify with `ctEqual` (constant-time). A wrong
   code makes this fail — that's the MITM/typo defense.
6. Transport the room key under `encKey`: `sealRoomKey` / `openRoomKey` (AES-GCM, `sid` as
   AAD).

```ts
import {
  randomSid, cpaceStart, cpaceDeriveISK, cpaceKeys,
  confirmTag, ctEqual, sealRoomKey, openRoomKey,
} from "pastehere-crypto";

const sid = randomSid();
const A = cpaceStart(code, sid);                 // on device A
const B = cpaceStart(code, sid);                 // on device B
// exchange A.Y and B.Y over the relay, then on each side:
const isk = cpaceDeriveISK({ scalar: A.scalar, peerY: B.Y, sid, initiatorY: A.Y, responderY: B.Y });
const { macKey, encKey } = cpaceKeys(isk);
// verify the peer's confirmTag with ctEqual before trusting the channel, then:
const sealed = await sealRoomKey(encKey, sid, roomKeyBytes);
```

#### Domain-separation tags

The protocol pins these context strings: `pastehere-wrap-v1` (HKDF info for wrapping),
`pastehere-pair-v1` (CPace channel id), `pastehere-pake-mac-v1` / `pastehere-pake-enc-v1`
(key schedule), and `pastehere-confirm-{initiator,responder}`. They exist to domain-separate
this protocol from any other use of the same primitives. If you fork this for a different
application, rename them — but do so consistently on both peers, or handshakes won't match.

## Development

```sh
bun install
bun test          # unit tests + the official CFRG CPace vector
bun run typecheck
bun run build     # emits dist/ (.js + .d.ts)
```

The CFRG ristretto255/SHA-512 vector in `src/pake.test.ts` is the key correctness check —
it proves the CPace byte encodings match [draft-irtf-cfrg-cpace](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/)
exactly. Don't change the encodings without re-running it.

## License

[MIT](./LICENSE)
