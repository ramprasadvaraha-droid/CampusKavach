import { Pool, types } from "@neondatabase/serverless";

types.setTypeParser(20, (value) => Number(value));

const schema = `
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
  CREATE TABLE IF NOT EXISTS students (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    student_id TEXT NOT NULL,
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
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE UNIQUE INDEX IF NOT EXISTS students_institution_student_id_lower_idx ON students (institution_id, LOWER(student_id));
  CREATE UNIQUE INDEX IF NOT EXISTS students_room_bed_idx ON students (institution_id, room, bed_number) WHERE bed_number IS NOT NULL;
  CREATE INDEX IF NOT EXISTS students_institution_idx ON students(institution_id);
  CREATE TABLE IF NOT EXISTS parent_records (
    id TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    match_fingerprint TEXT NOT NULL UNIQUE,
    student_id TEXT REFERENCES students(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS parent_records_institution_idx ON parent_records(institution_id);
  CREATE INDEX IF NOT EXISTS parent_records_student_idx ON parent_records(student_id);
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