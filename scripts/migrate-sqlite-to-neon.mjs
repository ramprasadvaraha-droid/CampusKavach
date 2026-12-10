import { DatabaseSync } from "node:sqlite";
import { existsSync, readFileSync, appendFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { createDatabase } from "../lib/database.mjs";

const { Pool } = pg;
const projectRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const sqlitePath = path.join(projectRoot, "data", "campuskavach.sqlite");
const localEnvPath = path.join(projectRoot, ".env.local");
const tables = [
  ["institutions", ["id", "name", "institution_type", "layout_config", "is_active", "created_at"]],
  ["users", ["id", "email", "password_hash", "role", "institution_id", "email_verified", "created_at"]],
  ["classes", ["id", "institution_id", "name", "created_at"]],
  ["sections", ["id", "institution_id", "class_id", "name", "is_class_group", "archived_at", "created_at"]],
  ["students", [
    "id", "institution_id", "student_id", "class_id", "section_id", "name", "room", "bed_number", "joining_date",
    "monthly_fee_paise", "parent_name", "parent_phone", "parent_contact_fingerprint",
    "reminder_consent", "fee", "status", "outside_since", "archived_at", "created_at", "updated_at"
  ]],
  ["campus_zones", ["id", "institution_id", "name", "zone_type", "is_active", "created_at"]],
  ["timetable_periods", [
    "id", "institution_id", "section_id", "zone_id", "subject", "teacher_name",
    "day_of_week", "starts_at", "ends_at", "created_at"
  ]],
  ["zone_events", ["id", "institution_id", "student_id", "zone_id", "source_event_id", "event_type", "occurred_at", "created_at"]],
  ["parent_records", ["id", "institution_id", "match_fingerprint", "student_id", "created_at"]],
  ["leave_requests", [
    "id", "institution_id", "student_id", "parent_record_id", "leave_type", "starts_at", "ends_at",
    "reason", "pickup_person", "pickup_phone", "status", "review_note", "reviewed_by", "reviewed_at", "created_at"
  ]],
  ["parent_location_consents", ["id", "institution_id", "parent_record_id", "student_id", "granted", "updated_at"]],
  ["attendance_events", ["id", "institution_id", "student_id", "source_event_id", "event_type", "occurred_at", "created_at"]],
  ["attendance_alerts", [
    "id", "institution_id", "student_id", "episode_started_at", "alert_type",
    "delivery_status", "created_at", "acknowledged_at"
  ]],
  ["fee_cycles", [
    "id", "institution_id", "student_id", "due_date", "amount_paise", "status", "paid_at",
    "last_reminder_attempt_at", "reminders_sent", "last_reminder_error", "created_at"
  ]],
  ["fee_payment_records", [
    "id", "institution_id", "student_id", "fee_cycle_id", "amount_paise", "payment_method",
    "reference", "note", "received_at", "recorded_by"
  ]],
  ["fee_responses", [
    "id", "institution_id", "student_id", "parent_record_id", "fee_cycle_id",
    "remark", "expected_payment_date", "created_at", "updated_at"
  ]],
  ["permission_requests", [
    "id", "institution_id", "student_id", "parent_record_id", "requested_from", "requested_until",
    "reason", "status", "reviewed_by", "review_note", "created_at", "reviewed_at"
  ]]
];

function preserveFingerprintKey() {
  const keyPath = path.join(projectRoot, "data", "record-fingerprint.key");
  if (!existsSync(keyPath)) throw new Error("Local record-fingerprint key is missing; refusing a migration that could break guardian verification.");
  const key = readFileSync(keyPath);
  if (key.length !== 32) throw new Error("Local record-fingerprint key is invalid; refusing migration.");
  const encodedKey = key.toString("base64");
  const existingEnv = existsSync(localEnvPath) ? readFileSync(localEnvPath, "utf8") : "";
  const existingKey = existingEnv.match(/^RECORD_FINGERPRINT_KEY=(.*)$/m)?.[1];
  if (existingKey !== undefined && existingKey.trim() !== encodedKey) {
    throw new Error(".env.local already has a different RECORD_FINGERPRINT_KEY; refusing to overwrite it.");
  }
  if (existingKey === undefined) appendFileSync(localEnvPath, `${existingEnv && !existingEnv.endsWith("\n") ? "\n" : ""}RECORD_FINGERPRINT_KEY=${encodedKey}\n`);
}

async function main() {
  const connectionString = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL;
  if (!connectionString) throw new Error("Neon DATABASE_URL_UNPOOLED is missing; run with .env.local loaded.");
  if (!existsSync(sqlitePath)) throw new Error("Local SQLite database was not found; no data was migrated.");
  preserveFingerprintKey();

  const schemaDatabase = createDatabase(sqlitePath);
  schemaDatabase.close();
  const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
  const pool = new Pool({ connectionString, max: 1, connectionTimeoutMillis: 10_000 });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock($1)", [846310272]);
    const targetCounts = {};
    for (const [table] of tables) {
      const result = await client.query(`SELECT COUNT(*)::int AS count FROM ${table}`);
      targetCounts[table] = result.rows[0].count;
    }
    const populatedTables = Object.entries(targetCounts).filter(([, count]) => count > 0).map(([table]) => table);
    if (populatedTables.length) {
      throw new Error(`Neon already contains data in: ${populatedTables.join(", ")}. Migration stopped without changes.`);
    }

    const migratedCounts = {};
    for (const [table, columns] of tables) {
      const rows = sqlite.prepare(`SELECT ${columns.join(", ")} FROM ${table}`).all();
      const placeholders = columns.map((_, index) => `$${index + 1}`).join(", ");
      const insert = `INSERT INTO ${table} (${columns.join(", ")}) VALUES (${placeholders})`;
      for (const row of rows) await client.query(insert, columns.map((column) => row[column]));
      migratedCounts[table] = rows.length;
    }
    await client.query("COMMIT");

    const verifiedCounts = {};
    for (const [table] of tables) {
      const result = await client.query(`SELECT COUNT(*)::int AS count FROM ${table}`);
      verifiedCounts[table] = result.rows[0].count;
      if (verifiedCounts[table] !== migratedCounts[table]) throw new Error(`Post-migration count mismatch for ${table}.`);
    }
    console.log(JSON.stringify({ migrated: true, counts: verifiedCounts, sessionsAndSetupTokens: "not migrated" }));
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // The transaction may already have committed before a verification error.
    }
    console.error(error.message || "SQLite-to-Neon migration failed.");
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
    sqlite.close();
  }
}

main().catch((error) => {
  console.error(error.message || "SQLite-to-Neon migration failed.");
  process.exitCode = 1;
});