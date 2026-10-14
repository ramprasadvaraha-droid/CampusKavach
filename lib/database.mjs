import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

export const projectRoot = fileURLToPath(new URL("../", import.meta.url));
export const dataDirectory = path.join(projectRoot, "data");

export function createDatabase(databasePath = process.env.DB_PATH) {
  const resolvedPath = databasePath === ":memory:"
    ? databasePath
    : path.resolve(databasePath || path.join(dataDirectory, "campuskavach.sqlite"));

  if (resolvedPath !== ":memory:") {
    mkdirSync(path.dirname(resolvedPath), { recursive: true });
  }

  const database = new DatabaseSync(resolvedPath);
  database.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS institutions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      institution_type TEXT NOT NULL DEFAULT 'hostel' CHECK (institution_type IN ('college', 'school', 'hostel')),
      layout_config TEXT NOT NULL DEFAULT '{}',
      is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('owner', 'institution')),
      institution_id TEXT REFERENCES institutions(id) ON DELETE CASCADE,
      email_verified INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CHECK (
        (role = 'owner' AND institution_id IS NULL) OR
        (role = 'institution' AND institution_id IS NOT NULL)
      )
    );
    CREATE INDEX IF NOT EXISTS users_institution_idx ON users(institution_id);

    CREATE TABLE IF NOT EXISTS parent_records (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      match_fingerprint TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS parent_records_institution_idx ON parent_records(institution_id);

    CREATE TABLE IF NOT EXISTS students (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL,
      name TEXT NOT NULL,
      room TEXT NOT NULL DEFAULT '',
      parent_name TEXT NOT NULL DEFAULT '',
      parent_phone TEXT NOT NULL DEFAULT '',
      reminder_consent INTEGER NOT NULL DEFAULT 0 CHECK (reminder_consent IN (0, 1)),
      fee TEXT NOT NULL DEFAULT '₹0',
      status TEXT NOT NULL DEFAULT 'Inside' CHECK (status IN ('Inside', 'Outside')),
      outside_since INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, student_id)
    );
    CREATE INDEX IF NOT EXISTS students_institution_idx ON students(institution_id);
    CREATE UNIQUE INDEX IF NOT EXISTS students_institution_student_id_nocase_idx ON students(institution_id, student_id COLLATE NOCASE);

    CREATE TABLE IF NOT EXISTS fee_cycles (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      due_date TEXT NOT NULL,
      amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid')),
      paid_at INTEGER,
      last_reminder_attempt_at INTEGER,
      reminders_sent INTEGER NOT NULL DEFAULT 0,
      last_reminder_error TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE (student_id, due_date)
    );
    CREATE INDEX IF NOT EXISTS fee_cycles_institution_due_idx ON fee_cycles(institution_id, due_date, status);

    CREATE TABLE IF NOT EXISTS attendance_events (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      source_event_id TEXT NOT NULL,
      event_type TEXT NOT NULL CHECK (event_type IN ('IN', 'OUT')),
      occurred_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, source_event_id)
    );
    CREATE INDEX IF NOT EXISTS attendance_events_student_idx ON attendance_events(student_id, occurred_at);

    CREATE TABLE IF NOT EXISTS attendance_alerts (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      episode_started_at INTEGER NOT NULL,
      alert_type TEXT NOT NULL CHECK (alert_type IN ('warden_2h', 'parent_4h')),
      delivery_status TEXT NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending', 'sent', 'not_applicable')),
      created_at INTEGER NOT NULL,
      acknowledged_at INTEGER,
      UNIQUE (student_id, episode_started_at, alert_type)
    );
    CREATE INDEX IF NOT EXISTS attendance_alerts_institution_idx ON attendance_alerts(institution_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS permission_requests (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      requested_from INTEGER NOT NULL,
      requested_until INTEGER NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined')),
      reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      review_note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      reviewed_at INTEGER,
      CHECK (requested_until > requested_from)
    );
    CREATE INDEX IF NOT EXISTS permission_requests_institution_idx ON permission_requests(institution_id, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS permission_requests_parent_idx ON permission_requests(parent_record_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      role TEXT NOT NULL CHECK (role IN ('owner', 'institution', 'parent')),
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      parent_record_id TEXT REFERENCES parent_records(id) ON DELETE CASCADE,
      institution_id TEXT REFERENCES institutions(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CHECK (
        (role = 'owner' AND user_id IS NOT NULL AND parent_record_id IS NULL) OR
        (role = 'institution' AND user_id IS NOT NULL AND parent_record_id IS NULL AND institution_id IS NOT NULL) OR
        (role = 'parent' AND user_id IS NULL AND parent_record_id IS NOT NULL AND institution_id IS NOT NULL)
      )
    );
    CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  `);

  ensureColumn(database, "institutions", "institution_type", "TEXT NOT NULL DEFAULT 'hostel' CHECK (institution_type IN ('college', 'school', 'hostel'))");
  ensureColumn(database, "institutions", "layout_config", "TEXT NOT NULL DEFAULT '{}' ");
  ensureColumn(database, "institutions", "is_active", "INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))");
  ensureColumn(database, "users", "email_verified", "INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1))");
  ensureColumn(database, "students", "joining_date", "TEXT");
  ensureColumn(database, "students", "monthly_fee_paise", "INTEGER NOT NULL DEFAULT 0 CHECK (monthly_fee_paise >= 0)");
  ensureColumn(database, "students", "bed_number", "INTEGER");
  ensureColumn(database, "students", "parent_contact_fingerprint", "TEXT");
  database.exec("CREATE UNIQUE INDEX IF NOT EXISTS students_room_bed_idx ON students(institution_id, room, bed_number) WHERE bed_number IS NOT NULL");
  database.exec(`
    UPDATE students SET joining_date = date(created_at)
    WHERE joining_date IS NULL OR TRIM(joining_date) = '';
    UPDATE students
    SET monthly_fee_paise = CAST(ROUND(CAST(REPLACE(REPLACE(REPLACE(fee, '₹', ''), ',', ''), ' ', '') AS REAL) * 100) AS INTEGER)
    WHERE monthly_fee_paise = 0 AND TRIM(fee) != '';
  `);
  ensureColumn(database, "parent_records", "student_id", "TEXT REFERENCES students(id) ON DELETE SET NULL");
  database.exec("CREATE INDEX IF NOT EXISTS parent_records_student_idx ON parent_records(student_id)");
  database.exec(`
    CREATE TABLE IF NOT EXISTS institution_setup_tokens (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS institution_setup_tokens_expiry_idx ON institution_setup_tokens(expires_at);
  `);

  database.ready = Promise.resolve();
  database.transaction = async (callback) => {
    database.exec("BEGIN IMMEDIATE");
    try {
      const result = await callback(database);
      database.exec("COMMIT");
      return result;
    } catch (error) {
      database.exec("ROLLBACK");
      throw error;
    }
  };

  return database;
}

function ensureColumn(database, tableName, columnName, definition) {
  const columns = database.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!columns.some((column) => column.name === columnName)) {
    database.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
  }
}
