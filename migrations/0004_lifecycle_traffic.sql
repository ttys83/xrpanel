-- Additive schema. Existing identities, ciphertext, assignments and access remain unchanged.
ALTER TABLE users ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'active' CHECK(lifecycle IN ('active','deleting','deleted'));
ALTER TABLE users ADD COLUMN deleted_at INTEGER;
ALTER TABLE nodes ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'active' CHECK(lifecycle IN ('active','reconnecting','retiring','retired'));
ALTER TABLE nodes ADD COLUMN lifecycle_revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN retired_at INTEGER;
ALTER TABLE nodes ADD COLUMN model TEXT CHECK(model IS NULL OR json_valid(model));
ALTER TABLE route_sets ADD COLUMN mode TEXT NOT NULL DEFAULT 'exclude' CHECK(mode IN ('exclude','selective'));
ALTER TABLE node_health ADD COLUMN nginx_version TEXT;
ALTER TABLE node_health ADD COLUMN stats_ok INTEGER;
ALTER TABLE node_health ADD COLUMN stats_issue TEXT;
ALTER TABLE node_health ADD COLUMN stats_checked_at INTEGER;
ALTER TABLE node_health ADD COLUMN traffic_queue INTEGER;
ALTER TABLE node_health ADD COLUMN traffic_gap INTEGER;
ALTER TABLE node_health ADD COLUMN stream_id TEXT;
ALTER TABLE node_health ADD COLUMN traffic_last_seq INTEGER;

CREATE TABLE traffic_receipts (
 node_id TEXT NOT NULL REFERENCES nodes(id),
 stream_id TEXT NOT NULL,
 seq INTEGER NOT NULL CHECK(seq>0),
 digest TEXT NOT NULL,
 nonce TEXT NOT NULL,
 PRIMARY KEY(node_id,stream_id,seq)
) WITHOUT ROWID;
CREATE TABLE traffic_hour (
 user_id TEXT NOT NULL REFERENCES users(id),
 node_id TEXT NOT NULL REFERENCES nodes(id),
 bucket INTEGER NOT NULL,
 upload INTEGER NOT NULL CHECK(upload>=0),
 download INTEGER NOT NULL CHECK(download>=0),
 covered INTEGER NOT NULL CHECK(covered>=0),
 partial INTEGER NOT NULL CHECK(partial IN (0,1)),
 PRIMARY KEY(user_id,bucket,node_id)
) WITHOUT ROWID;
CREATE INDEX traffic_hour_expiry ON traffic_hour(bucket);
CREATE TABLE traffic_day (
 user_id TEXT NOT NULL REFERENCES users(id),
 node_id TEXT NOT NULL REFERENCES nodes(id),
 bucket INTEGER NOT NULL,
 upload INTEGER NOT NULL CHECK(upload>=0),
 download INTEGER NOT NULL CHECK(download>=0),
 covered INTEGER NOT NULL CHECK(covered>=0),
 partial INTEGER NOT NULL CHECK(partial IN (0,1)),
 PRIMARY KEY(user_id,bucket,node_id)
) WITHOUT ROWID;
CREATE INDEX traffic_day_period ON traffic_day(bucket);
CREATE TABLE traffic_total (
 user_id TEXT NOT NULL REFERENCES users(id),
 node_id TEXT NOT NULL REFERENCES nodes(id),
 upload INTEGER NOT NULL CHECK(upload>=0),
 download INTEGER NOT NULL CHECK(download>=0),
 covered INTEGER NOT NULL CHECK(covered>=0),
 partial INTEGER NOT NULL CHECK(partial IN (0,1)),
 PRIMARY KEY(user_id,node_id)
) WITHOUT ROWID;
CREATE TABLE traffic_drains (
 node_id TEXT PRIMARY KEY REFERENCES nodes(id),
 old_key_hash TEXT UNIQUE,
 token_hash TEXT UNIQUE,
 stream_id TEXT,
 max_seq INTEGER,
 created_at INTEGER NOT NULL
);
CREATE TABLE traffic_summary (
 user_id TEXT PRIMARY KEY REFERENCES users(id),
 upload INTEGER NOT NULL,
 download INTEGER NOT NULL,
 covered INTEGER NOT NULL,
 partial INTEGER NOT NULL,
 as_of INTEGER NOT NULL
);
CREATE TABLE geodata_releases (
 version TEXT PRIMARY KEY,
 manifest TEXT NOT NULL CHECK(json_valid(manifest)),
 checked_at INTEGER NOT NULL
);
CREATE TABLE geodata_state (
 id INTEGER PRIMARY KEY CHECK(id=1),
 active_version TEXT,
 previous_version TEXT,
 available_version TEXT,
 checked_at INTEGER,
 issue TEXT,
 activated_at INTEGER
);
INSERT INTO geodata_state(id) VALUES(1);
CREATE INDEX users_lifecycle ON users(lifecycle);
CREATE INDEX nodes_lifecycle ON nodes(lifecycle);
CREATE TABLE traffic_budget (
 day INTEGER PRIMARY KEY,
 spent INTEGER NOT NULL
);
CREATE TABLE release_checks (
 name TEXT PRIMARY KEY,
 version TEXT,
 checked_at INTEGER,
 issue TEXT
);
ALTER TABLE node_health ADD COLUMN tls_ok INTEGER;
ALTER TABLE node_health ADD COLUMN dns_ok INTEGER;
ALTER TABLE node_health ADD COLUMN cert_expires_at INTEGER;
ALTER TABLE node_health ADD COLUMN local_transport_ok INTEGER;
ALTER TABLE node_health ADD COLUMN profile_match INTEGER;
ALTER TABLE assignments ADD COLUMN revoke_source TEXT CHECK(revoke_source IS NULL OR revoke_source IN ('agent','manual'));
