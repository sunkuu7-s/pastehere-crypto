import { describe, it, expect } from "bun:test";
import { encryptFile, decryptFile } from "./file";

async function makeKey(): Promise<CryptoKey> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

describe("file crypto", () => {
  const roomId = "room-abc-123";
  const file = {
    bytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
    name: "photo.png",
    mime: "image/png",
  };

  it("round-trips bytes through encrypt → decrypt", async () => {
    const key = await makeKey();
    const enc = await encryptFile(key, roomId, file);
    const dec = await decryptFile(
      key,
      roomId,
      enc.iv,
      enc.ciphertext,
      enc.filenameIv,
      enc.filenameCt,
    );
    expect(dec.bytes).toEqual(file.bytes);
  });

  it("rejects wrong roomId (AAD binding)", async () => {
    const key = await makeKey();
    const enc = await encryptFile(key, roomId, file);
    await expect(
      decryptFile(key, "wrong-room", enc.iv, enc.ciphertext, enc.filenameIv, enc.filenameCt),
    ).rejects.toThrow();
  });

  it("preserves filename and mime through round-trip", async () => {
    const key = await makeKey();
    const enc = await encryptFile(key, roomId, file);
    const dec = await decryptFile(
      key,
      roomId,
      enc.iv,
      enc.ciphertext,
      enc.filenameIv,
      enc.filenameCt,
    );
    expect(dec.name).toBe("photo.png");
    expect(dec.mime).toBe("image/png");
  });

  it("falls back to unknown-file when filename decryption fails", async () => {
    const key = await makeKey();
    const enc = await encryptFile(key, roomId, file);
    const corruptedFilename = new Uint8Array(enc.filenameCt);
    corruptedFilename[0] ^= 0xff;
    const dec = await decryptFile(
      key,
      roomId,
      enc.iv,
      enc.ciphertext,
      enc.filenameIv,
      corruptedFilename,
    );
    expect(dec.name).toBe("unknown-file");
    expect(dec.mime).toBe("application/octet-stream");
  });
});