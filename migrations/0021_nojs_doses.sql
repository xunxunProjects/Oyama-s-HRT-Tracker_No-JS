-- Server-readable dose logbook for the JavaScript-free /nojs mode.
--
-- Deliberately separate from the end-to-end encrypted `content` table used by
-- the browser app and the tool API. Rows in this table are plaintext by design
-- and the site operator can read them; see docs/NOJS.md and docs/PRIVACY.md.
CREATE TABLE IF NOT EXISTS nojs_doses (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    taken_date TEXT NOT NULL,
    taken_time TEXT NOT NULL DEFAULT '',
    drug TEXT NOT NULL,
    dose REAL NOT NULL,
    unit TEXT NOT NULL,
    route TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_nojs_doses_user_date
    ON nojs_doses(user_id, taken_date DESC, taken_time DESC, created_at DESC);
