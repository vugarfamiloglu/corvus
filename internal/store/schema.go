package store

// schemaSQL is the full database schema. Idempotent (IF NOT EXISTS) so it
// doubles as a lightweight migration on every boot.
const schemaSQL = `
CREATE TABLE IF NOT EXISTS domains (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT NOT NULL UNIQUE,
  active         INTEGER NOT NULL DEFAULT 1,
  dkim_selector  TEXT NOT NULL DEFAULT 'cv1',
  created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailboxes (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id      INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  local_part     TEXT NOT NULL,
  address        TEXT NOT NULL UNIQUE,
  password_hash  TEXT NOT NULL,
  quota_bytes    INTEGER NOT NULL DEFAULT 0,
  used_bytes     INTEGER NOT NULL DEFAULT 0,
  is_admin       INTEGER NOT NULL DEFAULT 0,
  active         INTEGER NOT NULL DEFAULT 1,
  created_at     TEXT NOT NULL,
  UNIQUE(domain_id, local_part)
);

CREATE TABLE IF NOT EXISTS aliases (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id      INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  source         TEXT NOT NULL,
  destination    TEXT NOT NULL,
  is_catchall    INTEGER NOT NULL DEFAULT 0,
  created_at     TEXT NOT NULL,
  UNIQUE(source, destination)
);

CREATE TABLE IF NOT EXISTS folders (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  mailbox_id     INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  uidvalidity    INTEGER NOT NULL,
  uidnext        INTEGER NOT NULL DEFAULT 1,
  subscribed     INTEGER NOT NULL DEFAULT 1,
  UNIQUE(mailbox_id, name)
);

CREATE TABLE IF NOT EXISTS messages (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  folder_id      INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
  uid            INTEGER NOT NULL,
  path           TEXT NOT NULL,
  size           INTEGER NOT NULL,
  internaldate   TEXT NOT NULL,
  flags          TEXT NOT NULL DEFAULT '',
  subject        TEXT NOT NULL DEFAULT '',
  from_addr      TEXT NOT NULL DEFAULT '',
  to_addr        TEXT NOT NULL DEFAULT '',
  message_id     TEXT NOT NULL DEFAULT '',
  UNIQUE(folder_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_messages_folder ON messages(folder_id);

CREATE TABLE IF NOT EXISTS queue (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  envelope_from  TEXT NOT NULL,
  envelope_to    TEXT NOT NULL,
  path           TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'queued',
  attempts       INTEGER NOT NULL DEFAULT 0,
  last_error     TEXT NOT NULL DEFAULT '',
  next_retry_at  TEXT NOT NULL,
  dkim_signed    INTEGER NOT NULL DEFAULT 0,
  created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queue_status ON queue(status, next_retry_at);

CREATE TABLE IF NOT EXISTS dkim_keys (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id      INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  selector       TEXT NOT NULL,
  algo           TEXT NOT NULL DEFAULT 'rsa',
  private_key_enc TEXT NOT NULL,
  public_key     TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  UNIQUE(domain_id, selector)
);

CREATE TABLE IF NOT EXISTS greylist (
  triplet        TEXT PRIMARY KEY,
  first_seen     TEXT NOT NULL,
  passed_at      TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  actor          TEXT NOT NULL,
  action         TEXT NOT NULL,
  target         TEXT NOT NULL DEFAULT '',
  ip             TEXT NOT NULL DEFAULT '',
  at             TEXT NOT NULL
);
`
