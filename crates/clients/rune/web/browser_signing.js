// Browser-side Ed25519 signing support for a member's own items.
//
// A member's items are signed by a key that never leaves the browser. This module
// holds the two pieces that do not depend on how an item is canonicalised:
// detection (is Ed25519 signing really available here) and the signing call
// itself. The bytes handed to `signCanonicalBytes` must be the exact bytes the node
// verifies; this module never builds them, so it cannot grow a second canonical form.
//
// There is no fallback. A browser that cannot do Ed25519 is refused with
// `browser_signing_unsupported`; the node never signs on a member's behalf.

export const BROWSER_SIGNING_UNSUPPORTED = "browser_signing_unsupported";

/** The typed refusal shown to the member when the browser cannot sign items. */
export class BrowserSigningUnsupported extends Error {
  constructor(reason) {
    super(`${BROWSER_SIGNING_UNSUPPORTED}: ${reason}`);
    this.name = "BrowserSigningUnsupported";
    this.code = BROWSER_SIGNING_UNSUPPORTED;
    this.reason = reason;
  }
}

const ED25519 = { name: "Ed25519" };

function subtleOf(cryptoLike) {
  const subtle = cryptoLike && cryptoLike.subtle;
  if (!subtle) throw new BrowserSigningUnsupported("crypto.subtle is missing");
  for (const method of ["generateKey", "sign"]) {
    if (typeof subtle[method] !== "function") {
      throw new BrowserSigningUnsupported(`crypto.subtle.${method} is missing`);
    }
  }
  return subtle;
}

/**
 * Generate the signing key pair. The private key is non-extractable and can only
 * sign. The probe in `detectBrowserSigning` and the member key use the same call,
 * so detection proves exactly what key generation later needs.
 */
export async function generateSigningKeyPair(cryptoLike = globalThis.crypto) {
  const subtle = subtleOf(cryptoLike);
  try {
    return await subtle.generateKey(ED25519, false, ["sign"]);
  } catch (error) {
    if (error && error.name === "NotSupportedError") {
      throw new BrowserSigningUnsupported("Ed25519 key generation is not supported");
    }
    throw error;
  }
}

/**
 * Decide whether this browser can sign items. Resolves to `true` or throws
 * `BrowserSigningUnsupported`. The decision rests on a real `generateKey` attempt;
 * `SubtleCrypto.supports()` is consulted only where it exists, as an extra check
 * that can refuse but never grant.
 */
export async function detectBrowserSigning(cryptoLike = globalThis.crypto) {
  const subtle = subtleOf(cryptoLike);
  if (typeof SubtleCrypto !== "undefined" && typeof SubtleCrypto.supports === "function") {
    if (SubtleCrypto.supports("generateKey", ED25519) === false) {
      throw new BrowserSigningUnsupported("SubtleCrypto.supports reports no Ed25519");
    }
  }
  const pair = await generateSigningKeyPair({ subtle });
  if (pair.privateKey.extractable !== false) {
    throw new BrowserSigningUnsupported("the browser made an extractable signing key");
  }
  return true;
}

/** Sign the exact bytes the node verifies. Returns the 64-byte Ed25519 signature. */
export async function signCanonicalBytes(privateKey, bytes, cryptoLike = globalThis.crypto) {
  const subtle = subtleOf(cryptoLike);
  return new Uint8Array(await subtle.sign(ED25519, privateKey, bytes));
}
