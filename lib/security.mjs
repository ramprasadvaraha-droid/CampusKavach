import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";
import path from "node:path";
import { dataDirectory } from "./database.mjs";

const scrypt = promisify(scryptCallback);
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEY_LENGTH = 64;
const SCRYPT_MAX_MEMORY = 64 * 1024 * 1024;

export function loadRecordKey() {
  if (process.env.RECORD_FINGERPRINT_KEY) {
    const key = Buffer.from(process.env.RECORD_FINGERPRINT_KEY, "base64");
    if (key.length !== 32) throw new Error("RECORD_FINGERPRINT_KEY must be a base64-encoded 32-byte key.");
    return key;
  }
  if (process.env.VERCEL) {
    throw new Error("RECORD_FINGERPRINT_KEY must be configured as a stable Vercel environment secret.");
  }

  mkdirSync(dataDirectory, { recursive: true });
  const keyPath = path.join(dataDirectory, "record-fingerprint.key");

  try {
    writeFileSync(keyPath, randomBytes(32), { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }

  const key = readFileSync(keyPath);
  if (key.length !== 32) {
    throw new Error("The record fingerprint key is invalid. Restore its original 32-byte value.");
  }
  return key;
}

export async function hashPassword(password) {
  assertPassword(password);
  const salt = randomBytes(16);
  const derivedKey = await scrypt(password, salt, SCRYPT_KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAX_MEMORY
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("hex")}$${derivedKey.toString("hex")}`;
}

export async function verifyPassword(password, encodedHash) {
  if (typeof password !== "string" || password.length > 128 || typeof encodedHash !== "string") return false;
  const [algorithm, nValue, rValue, pValue, saltHex, hashHex, extra] = encodedHash.split("$");
  if (
    algorithm !== "scrypt" ||
    Number(nValue) !== SCRYPT_N ||
    Number(rValue) !== SCRYPT_R ||
    Number(pValue) !== SCRYPT_P ||
    !/^[a-f0-9]{32}$/i.test(saltHex || "") ||
    !/^[a-f0-9]{128}$/i.test(hashHex || "") ||
    extra !== undefined
  ) return false;

  const expected = Buffer.from(hashHex, "hex");
  const actual = await scrypt(password, Buffer.from(saltHex, "hex"), SCRYPT_KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAX_MEMORY
  });
  return timingSafeEqual(actual, expected);
}

export function assertPassword(password) {
  if (
    typeof password !== "string" ||
    password.length < 8 ||
    password.length > 128 ||
    !/[A-Z]/.test(password) ||
    !/\d/.test(password) ||
    !/[^A-Za-z0-9\s]/.test(password)
  ) {
    const error = new Error("Password must be 8 to 128 characters and include an uppercase letter, a number, and a special character.");
    error.statusCode = 400;
    throw error;
  }
}

export function normalizeEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

export function isValidEmail(value) {
  return typeof value === "string" && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function normalizePhone(value) {
  return typeof value === "string" ? value.replace(/\D/g, "") : "";
}

export function isValidPhone(value) {
  const digits = normalizePhone(value);
  return digits.length >= 7 && digits.length <= 15;
}

export function fingerprintParentContact(parentMobile, key) {
  if (!isValidPhone(parentMobile)) {
    const error = new Error("Parent mobile number is invalid.");
    error.statusCode = 400;
    throw error;
  }
  return createHmac("sha256", key)
    .update(JSON.stringify([normalizePhone(parentMobile)]))
    .digest("hex");
}

export function fingerprintParentRecord({ studentName, studentId, parentMobile }, key) {
  const normalizedName = typeof studentName === "string"
    ? studentName.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase()
    : "";
  const normalizedId = typeof studentId === "string"
    ? studentId.normalize("NFKC").trim().replace(/\s+/g, "").toLowerCase()
    : "";
  const normalizedPhone = normalizePhone(parentMobile);

  if (normalizedName.length < 2 || normalizedName.length > 120 || !normalizedId || normalizedId.length > 80 || !isValidPhone(parentMobile)) {
    const error = new Error("Student details are invalid.");
    error.statusCode = 400;
    throw error;
  }

  return createHmac("sha256", key)
    .update(JSON.stringify([normalizedName, normalizedId, normalizedPhone]))
    .digest("hex");
}

export function hashSessionToken(token) {
  return createHash("sha256").update(token).digest("hex");
}
