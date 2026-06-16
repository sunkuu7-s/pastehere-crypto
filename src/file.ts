import { randomIV } from "./random";
import { asAB } from "./buf";

function aad(roomId: string): Uint8Array<ArrayBuffer> {
  return asAB(new TextEncoder().encode(roomId));
}

export interface EncryptedFile {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  filenameIv: Uint8Array<ArrayBuffer>;
  filenameCt: Uint8Array<ArrayBuffer>;
  size: number;
}

export async function encryptFile(
  key: CryptoKey,
  roomId: string,
  file: { bytes: Uint8Array; name: string; mime: string },
): Promise<EncryptedFile> {
  const iv = randomIV();
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad(roomId) },
      key,
      asAB(file.bytes),
    ),
  );

  const filenameIv = randomIV();
  const filenamePayload = new TextEncoder().encode(
    JSON.stringify({ name: file.name, mime: file.mime }),
  );
  const filenameCt = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: filenameIv, additionalData: aad(roomId) },
      key,
      asAB(filenamePayload),
    ),
  );

  return {
    iv,
    ciphertext,
    filenameIv,
    filenameCt,
    size: ciphertext.byteLength,
  };
}

export async function decryptFilename(
  key: CryptoKey,
  roomId: string,
  filenameIv: Uint8Array,
  filenameCt: Uint8Array,
): Promise<{ name: string; mime: string }> {
  let name = "unknown-file";
  let mime = "application/octet-stream";
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asAB(filenameIv), additionalData: aad(roomId) },
      key,
      asAB(filenameCt),
    );
    const parsed = JSON.parse(new TextDecoder().decode(pt));
    name = parsed.name;
    mime = parsed.mime;
  } catch {
    console.warn("decryptFilename: failed to decrypt filename, using fallback");
  }
  return { name, mime };
}

export async function decryptFile(
  key: CryptoKey,
  roomId: string,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  filenameIv: Uint8Array,
  filenameCt: Uint8Array,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; name: string; mime: string }> {
  const bytes = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asAB(iv), additionalData: aad(roomId) },
      key,
      asAB(ciphertext),
    ),
  );

  const { name, mime } = await decryptFilename(key, roomId, filenameIv, filenameCt);

  return { bytes, name, mime };
}