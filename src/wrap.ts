import { x25519 } from "@noble/curves/ed25519.js";
import { randomIV } from "./random";
import { asAB } from "./buf";

const HKDF_INFO = new TextEncoder().encode("pastehere-wrap-v1");

export interface WrappedKey {
  ephemeralPubkey: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

async function deriveAesKey(
  sharedSecret: Uint8Array,
  recipientPub: Uint8Array,
  ephemeralPub: Uint8Array,
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey(
    "raw",
    asAB(sharedSecret),
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );
  // Salt binds the derived key to both pubkeys so swapping one is detectable.
  const salt = new Uint8Array(new ArrayBuffer(recipientPub.length + ephemeralPub.length));
  salt.set(recipientPub, 0);
  salt.set(ephemeralPub, recipientPub.length);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: HKDF_INFO },
    ikm,
    { name: "AES-GCM", length: 256 },
    /* extractable */ false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Wrap roomKey bytes for delivery to a device whose X25519 public key is `recipientPub`.
 * Uses ephemeral-static ECDH (HPKE-like, mode base) over X25519.
 */
export async function wrapForPubkey(
  recipientPub: Uint8Array,
  roomKeyBytes: Uint8Array,
): Promise<WrappedKey> {
  const ephemeralPriv = x25519.utils.randomSecretKey();
  const ephemeralPub = x25519.getPublicKey(ephemeralPriv);
  const shared = x25519.getSharedSecret(ephemeralPriv, recipientPub);

  const aesKey = await deriveAesKey(shared, recipientPub, ephemeralPub);
  const iv = randomIV();
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    asAB(roomKeyBytes),
  );

  return {
    ephemeralPubkey: asAB(ephemeralPub),
    iv,
    ciphertext: new Uint8Array(ctBuf),
  };
}

/** Unwrap a roomKey delivered to us. Caller supplies our own X25519 private key. */
export async function unwrapForPriv(
  ourPriv: Uint8Array,
  ourPub: Uint8Array,
  ephemeralPub: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const shared = x25519.getSharedSecret(ourPriv, ephemeralPub);
  const aesKey = await deriveAesKey(shared, ourPub, ephemeralPub);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: asAB(iv) },
    aesKey,
    asAB(ciphertext),
  );
  return new Uint8Array(ptBuf);
}
