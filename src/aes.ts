import { randomIV } from "./random";
import { asAB } from "./buf";

export interface EncryptedBlob {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

function aad(roomId: string): Uint8Array<ArrayBuffer> {
  return asAB(new TextEncoder().encode(roomId));
}

export async function encryptBytes(
  key: CryptoKey,
  roomId: string,
  plaintext: Uint8Array,
): Promise<EncryptedBlob> {
  const iv = randomIV();
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad(roomId) },
    key,
    asAB(plaintext),
  );
  return { iv, ciphertext: new Uint8Array(ct) };
}

export async function decryptBytes(
  key: CryptoKey,
  roomId: string,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: asAB(iv), additionalData: aad(roomId) },
    key,
    asAB(ciphertext),
  );
  return new Uint8Array(pt);
}

export async function encryptText(
  key: CryptoKey,
  roomId: string,
  text: string,
): Promise<EncryptedBlob> {
  return encryptBytes(key, roomId, asAB(new TextEncoder().encode(text)));
}

export async function decryptText(
  key: CryptoKey,
  roomId: string,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Promise<string> {
  const pt = await decryptBytes(key, roomId, iv, ciphertext);
  return new TextDecoder().decode(pt);
}
