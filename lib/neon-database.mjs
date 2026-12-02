import pg from "pg";
import { attachDatabasePool } from "@vercel/functions";

const { Pool, types } = pg;

types.setTypeParser(20, (value) => Number(value));

const schema = `
  CREATE TABLE IF NOT EXISTS institutions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    institution_type TEXT NOT NULL DEFAULT 'hostel' CHECK (institution_type IN ('college', 'school', 'hostel')),
    layout_config TEXT NOT NULL DEFAULT '{}',
    features_json TEXT NOT NULL DEFAULT '{"hostelManagement":true,"schoolOperations":true,"feeManagement":true,"parentPortal":true,"locationMonitoring":true}',
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  ALTER TABLE institutions ADD COLUMN IF NOT EXISTS features_json TEXT NOT NULL DEFAULT '{"hostelManagement":true,"schoolOperations":true,"feeManagement":true,"parentPortal":true,"locationMonitoring":true}';
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'institution')),
    institution_id TEXT REFERENCES institutions(id) ON DELETE CASCADE,
    email_verified INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((role = 'owner' AND institution_id IS NULL) OR (role = 'institution' AND institution_id IS NOT NULL))
  );
  CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_idx ON users (LOWER(email));
  CREATE INDEX IF NOT EXISTS users_institution_idx ON users(institution_id);
  CREATE TABLE IF NOT EXISTS classes (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (institution_id, name)
  );
  CREATE TABLE IF NOT EXISTS sections (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (class_id, name)
  );
  CREATE INDEX IF NOT EXISTS sections_institution_idx ON sections(institution_id, class_id);
  CREATE TABLE IF NOT EXISTS students (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL,
    class_id TEXT REFERENCES classes(id) ON DELETE SET NULL,
    section_id TEXT REFERENCES sections(id) ON DELETE SET NULL,
    ble_tag_id TEXT,
    name TEXT NOT NULL,
    room TEXT NOT NULL DEFAULT '',
    bed_number INTEGER,
    joining_date TEXT,
    monthly_fee_paise INTEGER NOT NULL DEFAULT 0 CHECK (monthly_fee_paise >= 0),
    parent_name TEXT NOT NULL DEFAULT '',
    parent_phone TEXT NOT NULL DEFAULT '',
    parent_contact_fingerprint TEXT,
    reminder_consent INTEGER NOT NULL DEFAULT 0 CHECK (reminder_consent IN (0, 1)),
    fee TEXT NOT NULL DEFAULT '₹0',
    status TEXT NOT NULL DEFAULT 'Inside' CHECK (status IN ('Inside', 'Outside')),
    outside_since DOUBLE PRECISION,
    archived_at DOUBLE PRECISION,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  ALTER TABLE students ADD COLUMN IF NOT EXISTS ble_tag_id TEXT;
  ALTER TABLE students ADD COLUMN IF NOT EXISTS class_id TEXT REFERENCES classes(id) ON DELETE SET NULL;
  ALTER TABLE students ADD COLUMN IF NOT EXISTS section_id TEXT REFERENCES sections(id) ON DELETE SET NULL;
  ALTER TABLE students ADD COLUMN IF NOT EXISTS archived_at DOUBLE PRECISION;
  CREATE UNIQUE INDEX IF NOT EXISTS students_institution_student_id_lower_idx ON students (institution_id, LOWER(student_id));
  DROP INDEX IF EXISTS students_institution_ble_tag_lower_idx;
  CREATE UNIQUE INDEX IF NOT EXISTS students_institution_ble_tag_lower_idx ON students (institution_id, LOWER(ble_tag_id)) WHERE archived_at IS NULL AND ble_tag_id IS NOT NULL AND TRIM(ble_tag_id) != '';
  DROP INDEX IF EXISTS students_room_bed_idx;
  CREATE UNIQUE INDEX IF NOT EXISTS students_room_bed_idx ON students (institution_id, room, bed_number) WHERE archived_at IS NULL AND bed_number IS NOT NULL;
  CREATE INDEX IF NOT EXISTS students_institution_idx ON students(institution_id);
  CREATE INDEX IF NOT EXISTS students_section_idx ON students(institution_id, section_id);
  CREATE INDEX IF NOT EXISTS students_archive_idx ON students(institution_id, archived_at);
  CREATE TABLE IF NOT EXISTS student_enrollments (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    class_id TEXT NOT NULL REFERENCES classes(id),
    section_id TEXT NOT NULL REFERENCES sections(id),
    started_at DOUBLE PRECISION NOT NULL,
    ended_at DOUBLE PRECISION,
    CHECK (ended_at IS NULL OR ended_at > started_at)
  );
  CREATE INDEX IF NOT EXISTS student_enrollments_section_time_idx ON student_enrollments(institution_id, section_id, started_at, ended_at);
  CREATE UNIQUE INDEX IF NOT EXISTS student_enrollments_active_student_idx ON student_enrollments(student_id) WHERE ended_at IS NULL;
  INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at, ended_at)
  SELECT students.id || ':initial', students.institution_id, students.id, students.class_id, students.section_id,
         COALESCE(EXTRACT(EPOCH FROM students.created_at::timestamptz) * 1000, 0), students.archived_at
  FROM students
  WHERE students.class_id IS NOT NULL AND students.section_id IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM student_enrollments WHERE student_enrollments.student_id = students.id);
  CREATE TABLE IF NOT EXISTS admission_applications (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    reference_number TEXT NOT NULL,
    academic_year TEXT NOT NULL,
    student_name TEXT NOT NULL,
    date_of_birth TEXT,
    requested_class TEXT NOT NULL,
    previous_school TEXT NOT NULL DEFAULT '',
    guardian_name TEXT NOT NULL,
    guardian_mobile TEXT NOT NULL,
    guardian_email TEXT NOT NULL DEFAULT '',
    application_note TEXT NOT NULL DEFAULT '',
    application_source TEXT NOT NULL CHECK (application_source IN ('public', 'staff')),
    status TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted', 'under_review', 'offered', 'waitlisted', 'declined', 'accepted', 'enrolled', 'withdrawn')),
    review_note TEXT NOT NULL DEFAULT '',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at DOUBLE PRECISION,
    enrolled_student_id TEXT REFERENCES students(id) ON DELETE SET NULL,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (institution_id, reference_number)
  );
  CREATE INDEX IF NOT EXISTS admission_applications_institution_status_idx
    ON admission_applications(institution_id, status, updated_at DESC);
  CREATE TABLE IF NOT EXISTS campus_zones (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    zone_type TEXT NOT NULL CHECK (zone_type IN ('gate', 'classroom', 'ground', 'library', 'bus', 'other')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (institution_id, name)
  );
  CREATE TABLE IF NOT EXISTS timetable_periods (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
    zone_id TEXT REFERENCES campus_zones(id) ON DELETE SET NULL,
    subject TEXT NOT NULL,
    teacher_name TEXT NOT NULL DEFAULT '',
    day_of_week INTEGER NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (ends_at > starts_at)
  );
  CREATE INDEX IF NOT EXISTS timetable_periods_schedule_idx ON timetable_periods(institution_id, day_of_week, starts_at);
  CREATE TABLE IF NOT EXISTS zone_events (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    zone_id TEXT NOT NULL REFERENCES campus_zones(id) ON DELETE CASCADE,
    source_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('ENTER', 'EXIT')),
    occurred_at DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (institution_id, source_event_id)
  );
  CREATE INDEX IF NOT EXISTS zone_events_student_time_idx ON zone_events(institution_id, student_id, occurred_at);
  CREATE INDEX IF NOT EXISTS zone_events_zone_time_idx ON zone_events(institution_id, zone_id, occurred_at);
  ALTER TABLE students ADD COLUMN IF NOT EXISTS class_id TEXT REFERENCES classes(id) ON DELETE SET NULL;
  ALTER TABLE students ADD COLUMN IF NOT EXISTS section_id TEXT REFERENCES sections(id) ON DELETE SET NULL;
  CREATE INDEX IF NOT EXISTS students_section_idx ON students(institution_id, section_id);
  CREATE TABLE IF NOT EXISTS parent_records (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    match_fingerprint TEXT NOT NULL UNIQUE,
    student_id TEXT REFERENCES students(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS parent_records_institution_idx ON parent_records(institution_id);
  CREATE INDEX IF NOT EXISTS parent_records_student_idx ON parent_records(student_id);
  CREATE TABLE IF NOT EXISTS leave_requests (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
    leave_type TEXT NOT NULL DEFAULT 'personal',
    starts_at DOUBLE PRECISION NOT NULL,
    ends_at DOUBLE PRECISION NOT NULL,
    reason TEXT NOT NULL,
    pickup_person TEXT NOT NULL DEFAULT '',
    pickup_phone TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined')),
    review_note TEXT NOT NULL DEFAULT '',
    reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at DOUBLE PRECISION,
    created_at DOUBLE PRECISION NOT NULL,
    CHECK (ends_at > starts_at)
  );
  CREATE INDEX IF NOT EXISTS leave_requests_institution_idx ON leave_requests(institution_id, status, starts_at);
  CREATE INDEX IF NOT EXISTS leave_requests_parent_idx ON leave_requests(parent_record_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS parent_location_consents (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    granted INTEGER NOT NULL DEFAULT 0 CHECK (granted IN (0, 1)),
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (parent_record_id, student_id)
  );
  CREATE TABLE IF NOT EXISTS attendance_events (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    source_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('IN', 'OUT')),
    occurred_at DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (institution_id, source_event_id)
  );
  CREATE INDEX IF NOT EXISTS attendance_events_student_idx ON attendance_events(student_id, occurred_at);
  CREATE TABLE IF NOT EXISTS attendance_alerts (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    episode_started_at DOUBLE PRECISION NOT NULL,
    alert_type TEXT NOT NULL CHECK (alert_type IN ('warden_2h', 'parent_4h')),
    delivery_status TEXT NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending', 'sent', 'not_applicable')),
    created_at DOUBLE PRECISION NOT NULL,
    acknowledged_at DOUBLE PRECISION,
    UNIQUE (student_id, episode_started_at, alert_type)
  );
  CREATE INDEX IF NOT EXISTS attendance_alerts_institution_idx ON attendance_alerts(institution_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS fee_cycles (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    due_date TEXT NOT NULL,
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid')),
    paid_at DOUBLE PRECISION,
    last_reminder_attempt_at DOUBLE PRECISION,
    reminders_sent INTEGER NOT NULL DEFAULT 0,
    last_reminder_error TEXT NOT NULL DEFAULT '',
    created_at DOUBLE PRECISION NOT NULL,
    UNIQUE (student_id, due_date)
  );
  CREATE INDEX IF NOT EXISTS fee_cycles_institution_due_idx ON fee_cycles(institution_id, due_date, status);
  CREATE TABLE IF NOT EXISTS fee_responses (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
    fee_cycle_id TEXT NOT NULL REFERENCES fee_cycles(id) ON DELETE CASCADE,
    remark TEXT NOT NULL DEFAULT '',
    expected_payment_date TEXT,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
  );
  CREATE INDEX IF NOT EXISTS fee_responses_cycle_idx ON fee_responses(fee_cycle_id, updated_at DESC);
  CREATE INDEX IF NOT EXISTS fee_responses_institution_idx ON fee_responses(institution_id, expected_payment_date);
  CREATE TABLE IF NOT EXISTS permission_requests (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
    requested_from DOUBLE PRECISION NOT NULL,
    requested_until DOUBLE PRECISION NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined')),
    reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    review_note TEXT NOT NULL DEFAULT '',
    created_at DOUBLE PRECISION NOT NULL,
    reviewed_at DOUBLE PRECISION,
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
    expires_at DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
      (role = 'owner' AND user_id IS NOT NULL AND parent_record_id IS NULL) OR
      (role = 'institution' AND user_id IS NOT NULL AND parent_record_id IS NULL AND institution_id IS NOT NULL) OR
      (role = 'parent' AND user_id IS NULL AND parent_record_id IS NOT NULL AND institution_id IS NOT NULL)
    )
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS institution_setup_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at DOUBLE PRECISION NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS institution_setup_tokens_expiry_idx ON institution_setup_tokens(expires_at);
`;

export function toPostgresSql(statement) {
  let placeholder = 0;
  let sql = statement.replace(/\?/g, () => `$${++placeholder}`);
  const ignoreInsert = /^\s*INSERT OR IGNORE INTO/i.test(sql);
  if (ignoreInsert) {
    sql = sql.replace(/^\s*INSERT OR IGNORE INTO/i, "INSERT INTO").trimEnd() + " ON CONFLICT DO NOTHING";
  }
  sql = sql.replace(/\s+COLLATE\s+NOCASE/gi, "");
  sql = sql.replace(/\bAS\s+([A-Za-z_][A-Za-z0-9_]*)/gi, (match, alias) => {
    if (["TEXT", "INTEGER", "REAL", "NUMERIC", "BOOLEAN"].includes(alias.toUpperCase())) return match;
    return `AS "${alias}"`;
  });
  return sql;
}

function createAdapter(executor, pool, isTransaction = false) {
  return {
    isPostgres: true,
    isTransaction,
    prepare(statement) {
      const sql = toPostgresSql(statement);
      return {
        async get(...parameters) {
          const result = await executor.query(sql, parameters);
          return result.rows[0];
        },
        async all(...parameters) {
          const result = await executor.query(sql, parameters);
          return result.rows;
        },
        async run(...parameters) {
          const result = await executor.query(sql, parameters);
          return { changes: result.rowCount };
        }
      };
    },
    async exec(statement) {
      const sql = /^\s*BEGIN IMMEDIATE\s*$/i.test(statement) ? "BEGIN" : statement;
      return executor.query(sql);
    },
    async transaction(callback) {
      if (!pool || isTransaction) throw new Error("Nested Postgres transactions are not supported.");
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const transaction = createAdapter(client, null, true);
        const result = await callback(transaction);
        await client.query("COMMIT");
        return result;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    },
    async close() {
      if (pool) await pool.end();
    }
  };
}

export function createNeonDatabase(connectionString = process.env.DATABASE_URL) {
  if (!connectionString) throw new Error("Set DATABASE_URL to a Neon Postgres connection string.");
  const pool = new Pool({ connectionString, max: 5, idleTimeoutMillis: 10_000, connectionTimeoutMillis: 10_000 });
  if (process.env.VERCEL) attachDatabasePool(pool);
  const database = createAdapter(pool, pool);
  database.ready = (async () => {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock($1)", [846310271]);
      for (const statement of schema.split(";").map((part) => part.trim()).filter(Boolean)) {
        await client.query(statement);
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  })();
  return database;
}