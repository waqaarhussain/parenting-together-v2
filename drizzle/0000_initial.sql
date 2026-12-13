CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        username TEXT,
        timezone_name TEXT NOT NULL DEFAULT 'Europe/London',
        calendar_color TEXT NOT NULL DEFAULT '#8a74ff',
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS user_vaults (
        user_id INTEGER PRIMARY KEY,
        envelope_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS families (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        owner_id INTEGER NOT NULL,
        invite_code TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS family_members (
        family_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        role TEXT NOT NULL DEFAULT 'parent',
        joined_at TEXT NOT NULL,
        PRIMARY KEY(family_id, user_id),
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS family_invites (
        lookup_hash TEXT PRIMARY KEY,
        family_id INTEGER NOT NULL,
        created_by INTEGER NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS family_invites_family_idx ON family_invites(family_id);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS children (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        birthday TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        sender_id INTEGER NOT NULL,
        body TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        record_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(sender_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS message_reads (
        message_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        read_at TEXT NOT NULL,
        PRIMARY KEY(message_id, user_id),
        FOREIGN KEY(message_id) REFERENCES messages(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS typing_status (
        family_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY(family_id, user_id),
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS messages_family_id_idx ON messages(family_id, id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS message_reads_user_idx ON message_reads(user_id, message_id);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        creator_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'general',
        start_at TEXT NOT NULL,
        end_at TEXT,
        notes TEXT,
        reminder_minutes INTEGER NOT NULL DEFAULT 0,
        recurrence TEXT NOT NULL DEFAULT 'none',
        recurrence_until TEXT,
        timezone_offset INTEGER NOT NULL DEFAULT 0,
        timezone_name TEXT NOT NULL DEFAULT 'Europe/London',
        cancelled_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(creator_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS handovers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        creator_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        scheduled_at TEXT NOT NULL,
        location TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        response_note TEXT,
        timezone_name TEXT NOT NULL DEFAULT 'Europe/London',
        completed_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(creator_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        creator_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        details TEXT,
        deadline TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        response_note TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(creator_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        creator_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        amount_pence INTEGER NOT NULL,
        split_percent INTEGER NOT NULL DEFAULT 50,
        due_date TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        receipt_path TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(creator_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        creator_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        rule_type TEXT NOT NULL DEFAULT 'custom',
        value_text TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(creator_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        user_id INTEGER,
        event_type TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id INTEGER,
        summary TEXT NOT NULL,
        metadata_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        actor_id INTEGER,
        notification_type TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT,
        target_type TEXT,
        target_id INTEGER,
        target_value TEXT,
        dedupe_key TEXT,
        created_at TEXT NOT NULL,
        read_at TEXT,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY(actor_id) REFERENCES users(id),
        UNIQUE(user_id, dedupe_key)
    );
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS notifications_user_idx ON notifications(user_id, read_at, id);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS feature_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(family_id) REFERENCES families(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS feature_requests_created_idx ON feature_requests(created_at, id);
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS messages_no_update
    BEFORE UPDATE ON messages
    BEGIN
        SELECT RAISE(ABORT, 'Message records are immutable');
    END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS messages_no_delete
    BEFORE DELETE ON messages
    BEGIN
        SELECT RAISE(ABORT, 'Message records are immutable');
    END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS audit_no_update
    BEFORE UPDATE ON audit
    BEGIN
        SELECT RAISE(ABORT, 'Audit records are immutable');
    END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS audit_no_delete
    BEFORE DELETE ON audit
    BEGIN
        SELECT RAISE(ABORT, 'Audit records are immutable');
    END;
--> statement-breakpoint
CREATE UNIQUE INDEX family_members_one_family_per_user ON family_members(user_id);
--> statement-breakpoint
CREATE UNIQUE INDEX users_username_idx ON users(username COLLATE NOCASE) WHERE username IS NOT NULL;
--> statement-breakpoint
ALTER TABLE families ADD COLUMN message_head TEXT NOT NULL DEFAULT 'GENESIS';
--> statement-breakpoint
ALTER TABLE family_invites ADD COLUMN claimed_by INTEGER;
--> statement-breakpoint
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),csrf TEXT NOT NULL,expires_at INTEGER NOT NULL);
--> statement-breakpoint
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
--> statement-breakpoint
CREATE TABLE rate_limits (key TEXT PRIMARY KEY,count INTEGER NOT NULL,expires_at INTEGER NOT NULL);
