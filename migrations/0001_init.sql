CREATE TABLE sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL CHECK (generation >= 0)
);
INSERT INTO sync_state VALUES (1, 0);

CREATE TABLE nodes (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL UNIQUE,
    inbound TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('reality', 'xhttp')),
    flow TEXT NOT NULL,
    onexray TEXT NOT NULL CHECK (json_valid(onexray)),
    happ TEXT NOT NULL CHECK (json_valid(happ)),
    key_hash TEXT NOT NULL UNIQUE,
    last_seen INTEGER
);

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at INTEGER,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    token_hash TEXT NOT NULL UNIQUE,
    token_cipher TEXT NOT NULL
);

CREATE TABLE assignments (
    user_id TEXT NOT NULL REFERENCES users(id),
    node_id TEXT NOT NULL REFERENCES nodes(id),
    selected INTEGER NOT NULL CHECK (selected IN (0, 1)),
    credential TEXT NOT NULL,
    desired_version INTEGER NOT NULL CHECK (desired_version > 0),
    reported_version INTEGER,
    reported TEXT CHECK (reported IN ('ready', 'removed', 'error')),
    PRIMARY KEY (user_id, node_id)
);
CREATE INDEX assignments_by_node ON assignments(node_id, user_id);

CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL
);
