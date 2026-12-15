PRAGMA foreign_keys = ON;

CREATE TABLE users (
  id TEXT PRIMARY KEY,               -- "eitaa:<id>" or "guest:<uuid>"
  display_name TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE user_settings (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  theme TEXT NOT NULL DEFAULT 'auto',
  default_mode TEXT NOT NULL DEFAULT 'quick',
  updated_at INTEGER NOT NULL
);
CREATE TABLE conversations (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  summarized_upto INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_conv_user ON conversations(user_id, updated_at DESC);
CREATE TABLE messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('user','assistant')),
  content TEXT NOT NULL,
  sources_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_msg_conv ON messages(conversation_id, id);

CREATE TABLE sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url TEXT NOT NULL UNIQUE,
  domain TEXT NOT NULL,
  provider TEXT NOT NULL,
  title TEXT,
  credibility REAL NOT NULL DEFAULT 0.5,
  available INTEGER NOT NULL DEFAULT 1,
  last_checked_at INTEGER NOT NULL
);
CREATE TABLE source_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  content_hash TEXT NOT NULL,
  text TEXT NOT NULL,
  published_at INTEGER,
  retrieved_at INTEGER NOT NULL,
  UNIQUE (source_id, content_hash)
);
CREATE INDEX idx_snap_source ON source_snapshots(source_id, retrieved_at DESC);

CREATE TABLE knowledge_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  topic TEXT NOT NULL,
  snapshot_id INTEGER NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('verified','unverified','superseded')),
  confidence REAL NOT NULL,
  time_sensitive INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1,
  supersedes_id INTEGER REFERENCES knowledge_items(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);
CREATE INDEX idx_items_status ON knowledge_items(status, expires_at);
CREATE TABLE knowledge_claims (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  content_hash TEXT NOT NULL UNIQUE,
  embedding_model TEXT,
  vector_id TEXT                       -- Vectorize id ("c<id>"), NULL if not embedded
);
CREATE VIRTUAL TABLE claims_fts USING fts5(text, content='knowledge_claims', content_rowid='id', tokenize='unicode61');
CREATE TRIGGER claims_ai AFTER INSERT ON knowledge_claims BEGIN
  INSERT INTO claims_fts(rowid, text) VALUES (new.id, new.text);
END;
CREATE TRIGGER claims_ad AFTER DELETE ON knowledge_claims BEGIN
  INSERT INTO claims_fts(claims_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;

CREATE TABLE knowledge_relationships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject TEXT NOT NULL,
  relation TEXT NOT NULL CHECK (relation IN ('related_to','part_of','created_by','located_in','published_by','contradicts','supports')),
  object TEXT NOT NULL,
  item_id INTEGER REFERENCES knowledge_items(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  UNIQUE (subject, relation, object)
);
CREATE INDEX idx_rel_subject ON knowledge_relationships(subject);
CREATE INDEX idx_rel_object ON knowledge_relationships(object);

CREATE TABLE cache_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question TEXT NOT NULL,
  lang TEXT NOT NULL,
  mode TEXT NOT NULL,
  answer TEXT NOT NULL,
  sources_json TEXT NOT NULL,
  confidence REAL NOT NULL,
  time_sensitive INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  invalidated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE research_jobs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  question TEXT NOT NULL,
  mode TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running','done','failed')),
  progress_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);
CREATE TABLE verification_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT REFERENCES research_jobs(id) ON DELETE SET NULL,
  confidence REAL NOT NULL,
  independent_domains INTEGER NOT NULL,
  conflicts_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE rate_limits (
  key TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
);

CREATE TABLE app_secrets (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
