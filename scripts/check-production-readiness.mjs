import { readFile } from "node:fs/promises";
import { LOCATION_EVENT_RETENTION_DAYS } from "../lib/location-retention.mjs";
import { getFirebasePushConfig } from "../lib/push-notifications.mjs";

const checks = [];
const check = (name, passed, detail) => checks.push({ name, passed, detail });

const databaseUrl = process.env.DATABASE_URL || "";
let databaseUrlValid = false;
try {
  const parsed = new URL(databaseUrl);
  databaseUrlValid = ["postgres:", "postgresql:"].includes(parsed.protocol);
} catch {
  databaseUrlValid = false;
}
check("DATABASE_URL format", databaseUrlValid, "DATABASE_URL parses as a PostgreSQL URL; connectivity and provider region are not tested.");

const fingerprintKey = process.env.RECORD_FINGERPRINT_KEY || "";
let fingerprintKeyValid = false;
try {
  const decoded = Buffer.from(fingerprintKey, "base64");
  fingerprintKeyValid = decoded.length === 32 && decoded.toString("base64") === fingerprintKey;
} catch {
  fingerprintKeyValid = false;
}
check("Stable record fingerprint key", fingerprintKeyValid, "RECORD_FINGERPRINT_KEY is a base64-encoded 32-byte key.");

const cronSecret = process.env.CRON_SECRET || "";
check("Cron authentication secret", cronSecret.length >= 32, "CRON_SECRET is configured with at least 32 characters.");

const busGpsWebhookToken = process.env.BUS_GPS_WEBHOOK_TOKEN || "";
check("Optional bus GPS webhook token", !busGpsWebhookToken || busGpsWebhookToken.length >= 32,
  "If bus GPS ingestion is enabled, BUS_GPS_WEBHOOK_TOKEN must contain at least 32 characters.");

const appBaseUrl = process.env.APP_BASE_URL || "";
let appBaseUrlValid = false;
try {
  const parsed = new URL(appBaseUrl);
  appBaseUrlValid = parsed.protocol === "https:" && parsed.pathname === "/" && !parsed.search && !parsed.hash
    && !parsed.username && !parsed.password && !["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname);
} catch {
  appBaseUrlValid = false;
}
check("HTTPS application URL", appBaseUrlValid, "APP_BASE_URL is an HTTPS origin without credentials or a localhost host.");

const timeZone = process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata";
let timeZoneValid = true;
try {
  new Intl.DateTimeFormat("en-IN", { timeZone }).format(new Date());
} catch {
  timeZoneValid = false;
}
check("School time zone", timeZoneValid, "SCHOOL_TIME_ZONE is valid (defaults to Asia/Kolkata).");

const smtpHost = Boolean(process.env.SMTP_HOST);
const smtpUser = Boolean(process.env.SMTP_USER);
const smtpPassword = Boolean(process.env.SMTP_PASSWORD);
const smtpConfigured = smtpHost || smtpUser || smtpPassword;
check("SMTP configuration", !smtpConfigured || (smtpHost && smtpUser && smtpPassword),
  "SMTP_HOST, SMTP_USER, and SMTP_PASSWORD are either all set or all unset.");

const pushRequested = String(process.env.FIREBASE_PUSH_ENABLED || "").toLowerCase() === "true";
const firebasePushConfig = getFirebasePushConfig();
check("Optional Firebase push configuration", !pushRequested || firebasePushConfig.configured,
  "When Firebase push is enabled, the public web config, VAPID key, service account, and project ID must all be configured.");

const vercelConfig = JSON.parse(await readFile(new URL("../vercel.json", import.meta.url), "utf8"));
check("Vercel Mumbai region", Array.isArray(vercelConfig.regions) && vercelConfig.regions.includes("bom1"),
  "Vercel functions target bom1; verify the Neon database region separately.");
check("Daily retention cron", Array.isArray(vercelConfig.crons)
  && vercelConfig.crons.some((cron) => cron.path === "/api/cron" && cron.schedule === "0 0 * * *"),
  "Vercel Cron invokes /api/cron daily.");
check("Live location retention", LOCATION_EVENT_RETENTION_DAYS === 90,
  "Raw BLE zone events are configured for 90-day live-database retention.");

console.log("Automated production configuration checks:");
for (const result of checks) {
  console.log(`${result.passed ? "PASS" : "FAIL"} ${result.name}: ${result.detail}`);
}

console.log("\nManual launch gates (this script cannot verify these):");
console.log("- Confirm Neon is hosted in India; configure backup/PITR retention to match school policy and complete an isolated restore drill.");
console.log("- Pilot the real BLE readers and tags in classrooms; verify enter/exit events, heartbeats, offline detection, and attendance accuracy.");
console.log("- If bus tracking is enabled, test the real GPS feed, event ordering, stale-location hiding, and guardian consent with school-approved hardware.");
console.log("- Obtain school approval for parent consent, location retention, backup retention, and the emergency response plan.");
console.log("- Have teachers, an institution admin, and parents complete role-specific acceptance tests before production use.");
console.log("\nSecret values are never printed. Passing these checks is not production approval.");

if (checks.some((result) => !result.passed)) process.exitCode = 1;
