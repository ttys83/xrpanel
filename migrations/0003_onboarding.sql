-- Additive and repeatable: previous rows, routes, assignments and encrypted values are not rewritten.
CREATE TABLE IF NOT EXISTS node_invitations (
 id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL, actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS node_enrollments (
 id TEXT PRIMARY KEY REFERENCES node_invitations(id) ON DELETE CASCADE,
 status TEXT NOT NULL CHECK(status IN ('issued','pending','approved','connected','cancelled')),
 mode TEXT NOT NULL CHECK(mode IN ('auto','vless')), label TEXT NOT NULL DEFAULT '',
 revision INTEGER NOT NULL DEFAULT 1, proposed_id TEXT NOT NULL UNIQUE,
 attempt_hash TEXT UNIQUE, key_hash TEXT, descriptor TEXT, probe_at INTEGER,
 tag TEXT NOT NULL DEFAULT '', client TEXT NOT NULL DEFAULT '{}', sources TEXT NOT NULL DEFAULT '{}',
 onexray TEXT, happ TEXT, node_id TEXT REFERENCES nodes(id), approved_at INTEGER,
 connected_at INTEGER, recover_until INTEGER
);
CREATE INDEX IF NOT EXISTS enroll_expiry ON node_invitations(expires_at);
CREATE INDEX IF NOT EXISTS enroll_node ON node_enrollments(node_id);
CREATE TABLE IF NOT EXISTS node_health (
 node_id TEXT PRIMARY KEY REFERENCES nodes(id), api_ok INTEGER, checked_at INTEGER, issue TEXT,
 agent_version TEXT, xray_version TEXT, client_checked_at INTEGER
);
CREATE TABLE IF NOT EXISTS enroll_rate (bucket TEXT PRIMARY KEY, until_at INTEGER NOT NULL, hits INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS enroll_rate_expiry ON enroll_rate(until_at);
