import { describe, it, expect } from "bun:test";
import { encryptText, decryptText, encryptBytes, decryptBytes } from "./aes";

async function makeKey(): Promise<CryptoKey> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

describe("aes-gcm", () => {
  const roomId = "room-abc-123";

  it("round-trips text through encrypt → decrypt", async () => {
    const key = await makeKey();
    const enc = await encryptText(key, roomId, "hello, world 🌍");
    const dec = await decryptText(key, roomId, enc.iv, enc.ciphertext);
    expect(dec).toBe("hello, world 🌍");
  });

  it("round-trips arbitrary bytes", async () => {
    const key = await makeKey();
    const plaintext = crypto.getRandomValues(new Uint8Array(1024));
    const enc = await encryptBytes(key, roomId, plaintext);
    const dec = await decryptBytes(key, roomId, enc.iv, enc.ciphertext);
    expect(dec).toEqual(plaintext);
  });

  it("uses a fresh IV per encryption", async () => {
    const key = await makeKey();
    const a = await encryptText(key, roomId, "same plaintext");
    const b = await encryptText(key, roomId, "same plaintext");
    expect([...a.iv]).not.toEqual([...b.iv]);
    expect([...a.ciphertext]).not.toEqual([...b.ciphertext]);
  });

  it("rejects decryption under the wrong roomId (AAD binding)", async () => {
    const key = await makeKey();
    const enc = await encryptText(key, roomId, "secret");
    await expect(
      decryptText(key, "wrong-room", enc.iv, enc.ciphertext),
    ).rejects.toThrow();
  });

  it("rejects tampered ciphertext (GCM auth tag)", async () => {
    const key = await makeKey();
    const enc = await encryptBytes(key, roomId, new Uint8Array([1, 2, 3, 4]));
    const tampered = new Uint8Array(enc.ciphertext);
    tampered[0] ^= 0xff;
    await expect(
      decryptBytes(key, roomId, enc.iv, tampered),
    ).rejects.toThrow();
  });

  it("rejects decryption under a different key", async () => {
    const enc = await encryptText(await makeKey(), roomId, "secret");
    await expect(
      decryptText(await makeKey(), roomId, enc.iv, enc.ciphertext),
    ).rejects.toThrow();
  });
});
