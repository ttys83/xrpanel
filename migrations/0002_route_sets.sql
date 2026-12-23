CREATE TABLE route_sets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    rules TEXT NOT NULL CHECK (json_valid(rules)),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0)
);

ALTER TABLE users ADD COLUMN route_set_id TEXT REFERENCES route_sets(id);
CREATE INDEX users_by_route_set ON users(route_set_id);
