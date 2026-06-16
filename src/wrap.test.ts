import { describe, it, expect } from "bun:test";
import { x25519 } from "@noble/curves/ed25519.js";
import { wrapForPubkey, unwrapForPriv } from "./wrap";

function keypair() {
  const priv = x25519.utils.randomSecretKey();
  const pub = x25519.getPublicKey(priv);
  return { priv, pub };
}

describe("x25519 key wrapping", () => {
  it("round-trips room key bytes wrap → unwrap", async () => {
    const recipient = keypair();
    const roomKey = crypto.getRandomValues(new Uint8Array(32));

    const wrapped = await wrapForPubkey(recipient.pub, roomKey);
    const out = await unwrapForPriv(
      recipient.priv,
      recipient.pub,
      wrapped.ephemeralPubkey,
      wrapped.iv,
      wrapped.ciphertext,
    );
    expect(out).toEqual(roomKey);
  });

  it("uses a fresh ephemeral key per wrap", async () => {
    const recipient = keypair();
    const roomKey = crypto.getRandomValues(new Uint8Array(32));
    const a = await wrapForPubkey(recipient.pub, roomKey);
    const b = await wrapForPubkey(recipient.pub, roomKey);
    expect([...a.ephemeralPubkey]).not.toEqual([...b.ephemeralPubkey]);
    expect([...a.ciphertext]).not.toEqual([...b.ciphertext]);
  });

  it("fails to unwrap with the wrong recipient private key", async () => {
    const recipient = keypair();
    const attacker = keypair();
    const roomKey = crypto.getRandomValues(new Uint8Array(32));

    const wrapped = await wrapForPubkey(recipient.pub, roomKey);
    await expect(
      unwrapForPriv(
        attacker.priv,
        recipient.pub,
        wrapped.ephemeralPubkey,
        wrapped.iv,
        wrapped.ciphertext,
      ),
    ).rejects.toThrow();
  });

  it("fails on tampered ciphertext", async () => {
    const recipient = keypair();
    const roomKey = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapForPubkey(recipient.pub, roomKey);

    const tampered = new Uint8Array(wrapped.ciphertext);
    tampered[0] ^= 0xff;
    await expect(
      unwrapForPriv(
        recipient.priv,
        recipient.pub,
        wrapped.ephemeralPubkey,
        wrapped.iv,
        tampered,
      ),
    ).rejects.toThrow();
  });

  it("fails when the ephemeral pubkey is swapped (HKDF salt binding)", async () => {
    const recipient = keypair();
    const roomKey = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapForPubkey(recipient.pub, roomKey);

    // A valid-but-different ephemeral pubkey. The shared secret still computes,
    // but the salt no longer matches, so key derivation diverges and GCM fails.
    const otherEphemeral = x25519.getPublicKey(x25519.utils.randomSecretKey());
    await expect(
      unwrapForPriv(
        recipient.priv,
        recipient.pub,
        otherEphemeral,
        wrapped.iv,
        wrapped.ciphertext,
      ),
    ).rejects.toThrow();
  });
});
