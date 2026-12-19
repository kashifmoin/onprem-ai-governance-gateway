import crypto from "node:crypto";

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LENGTH = 64;
const SALT_BYTES = 16;

// Precomputed dummy hash used when a user email is unknown so login response latency remains uniform.
const DUMMY_PASSWORD_HASH = hashPassword("constant-time-dummy-password-never-used-for-auth!");

/**
 * Hashes a password with Node's crypto.scryptSync and a fresh 16-byte CSPRNG salt.
 * Output format: scrypt$<N>$<r>$<p>$<saltHex>$<derivedKeyHex>
 */
export function hashPassword(password: string): string {
  if (password.length < 12) {
    throw new Error("Password must be at least 12 characters long.");
  }
  const salt = crypto.randomBytes(SALT_BYTES).toString("hex");
  const derived = crypto.scryptSync(password, salt, KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt}$${derived.toString("hex")}`;
}

/**
 * Verifies a plaintext password against a stored scrypt hash using crypto.timingSafeEqual.
 */
export function verifyPassword(password: string, encodedHash: string): boolean {
  const parts = encodedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") {
    return false;
  }

  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];

  if (!salt || !expectedHex || !Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p)) {
    return false;
  }

  let expectedBuf: Buffer;
  try {
    expectedBuf = Buffer.from(expectedHex, "hex");
  } catch {
    return false;
  }

  if (expectedBuf.length !== KEY_LENGTH) {
    return false;
  }

  const candidateBuf = crypto.scryptSync(password, salt, KEY_LENGTH, { N: n, r, p });
  if (candidateBuf.length !== expectedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}

/**
 * Executes an equivalent scrypt verification against a dummy hash to mitigate user-enumeration timing attacks.
 */
export function verifyDummyPassword(password: string): void {
  verifyPassword(password, DUMMY_PASSWORD_HASH);
}
