"""SQLite 数据库连接、初始化建表/迁移、配置读写与审计日志记录。"""

import json
import os
import secrets
import sqlite3

from . import config as cfg


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(cfg.DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
    cfg.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.ANNO_ATTACHMENTS_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'member')),
                email TEXT DEFAULT '',
                password_hash TEXT NOT NULL,
                api_token TEXT UNIQUE NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                owner_id INTEGER NOT NULL,
                live_version_id INTEGER DEFAULT NULL,
                is_archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS project_members (
                project_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (project_id, user_id),
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS system_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                actor_name TEXT DEFAULT '',
                project_id INTEGER DEFAULT NULL,
                project_name TEXT DEFAULT '',
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                detail TEXT DEFAULT '',
                ip TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                rev_num INTEGER NOT NULL,
                label TEXT DEFAULT '',
                is_milestone INTEGER NOT NULL DEFAULT 0,
                is_live INTEGER NOT NULL DEFAULT 0,
                tags TEXT DEFAULT '',
                changelog TEXT DEFAULT '',
                source TEXT NOT NULL DEFAULT 'web',
                git_commit TEXT DEFAULT '',
                git_branch TEXT DEFAULT '',
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                uploaded_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY(uploaded_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS share_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT UNIQUE NOT NULL,
                project_id INTEGER NOT NULL,
                version_id INTEGER DEFAULT NULL,
                recipient TEXT NOT NULL,
                passcode TEXT DEFAULT '',
                require_passcode INTEGER NOT NULL DEFAULT 1,
                inject_watermark INTEGER NOT NULL DEFAULT 1,
                watermark_text TEXT DEFAULT '',
                notify_email INTEGER NOT NULL DEFAULT 0,
                annotate_notify_enabled INTEGER NOT NULL DEFAULT 1,
                annotate_notify_members INTEGER NOT NULL DEFAULT 1,
                annotate_notify_interval INTEGER NOT NULL DEFAULT 300,
                is_active INTEGER NOT NULL DEFAULT 1,
                max_views INTEGER NOT NULL DEFAULT 0,
                view_count INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT DEFAULT NULL,
                created_by INTEGER NOT NULL,
                last_viewed_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY(version_id) REFERENCES versions(id) ON DELETE SET NULL,
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                share_id INTEGER,
                project_id INTEGER,
                version_id INTEGER,
                recipient TEXT DEFAULT '',
                event TEXT NOT NULL,
                ip TEXT DEFAULT '',
                user_agent TEXT DEFAULT '',
                detail TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_challenges (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                code_hash TEXT NOT NULL,
                sent_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                last_used_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS share_annotations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                origin_version_id INTEGER DEFAULT NULL,
                target_version_id INTEGER DEFAULT NULL,
                share_id INTEGER DEFAULT NULL,
                author_name TEXT DEFAULT '',
                tool_type TEXT NOT NULL DEFAULT 'pin',
                color TEXT NOT NULL DEFAULT '#165DFF',
                shape_json TEXT NOT NULL DEFAULT '{}',
                content TEXT NOT NULL,
                content_html TEXT NOT NULL DEFAULT '',
                snapshot_path TEXT DEFAULT '',
                page_label TEXT DEFAULT '',
                route_hash TEXT DEFAULT '',
                viewport_w INTEGER NOT NULL DEFAULT 0,
                viewport_h INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'open',
                reply_note TEXT DEFAULT '',
                internal_note TEXT DEFAULT '',
                handled_by TEXT DEFAULT '',
                handled_at TEXT DEFAULT NULL,
                assignee_id INTEGER DEFAULT NULL,
                assignee_name TEXT DEFAULT '',
                extra_snapshots_json TEXT NOT NULL DEFAULT '[]',
                categories_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS annotation_replies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                annotation_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                author_name TEXT NOT NULL,
                content TEXT DEFAULT '',
                image_path TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY(annotation_id) REFERENCES share_annotations(id) ON DELETE CASCADE,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS annotation_attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                annotation_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                mime_type TEXT DEFAULT 'application/octet-stream',
                size_bytes INTEGER NOT NULL DEFAULT 0,
                stored_path TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(annotation_id) REFERENCES share_annotations(id) ON DELETE CASCADE,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
            );
            """
        )

        share_cols = {r["name"] for r in conn.execute("PRAGMA table_info(share_links)").fetchall()}
        if "allow_annotations" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN allow_annotations INTEGER NOT NULL DEFAULT 1")
        if "carry_history_mode" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN carry_history_mode TEXT NOT NULL DEFAULT 'all'")
        if "watermark_text" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN watermark_text TEXT DEFAULT ''")
        if "annotate_notify_enabled" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN annotate_notify_enabled INTEGER NOT NULL DEFAULT 1")
        if "annotate_notify_members" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN annotate_notify_members INTEGER NOT NULL DEFAULT 1")
        if "annotate_notify_interval" not in share_cols:
            conn.execute("ALTER TABLE share_links ADD COLUMN annotate_notify_interval INTEGER NOT NULL DEFAULT 300")

        anno_cols = {r["name"] for r in conn.execute("PRAGMA table_info(share_annotations)").fetchall()}
        if "internal_note" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN internal_note TEXT DEFAULT ''")
        if "assignee_id" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN assignee_id INTEGER DEFAULT NULL")
        if "assignee_name" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN assignee_name TEXT DEFAULT ''")
        if "content_html" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN content_html TEXT NOT NULL DEFAULT ''")
        if "extra_snapshots_json" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN extra_snapshots_json TEXT NOT NULL DEFAULT '[]'")
        if "categories_json" not in anno_cols:
            conn.execute("ALTER TABLE share_annotations ADD COLUMN categories_json TEXT NOT NULL DEFAULT '[]'")

        user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "must_change_password" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")

        proj_cols = {r["name"] for r in conn.execute("PRAGMA table_info(projects)").fetchall()}
        if "is_archived" not in proj_cols:
            conn.execute("ALTER TABLE projects ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0")

        ver_cols = {r["name"] for r in conn.execute("PRAGMA table_info(versions)").fetchall()}
        if "is_live" not in ver_cols:
            conn.execute("ALTER TABLE versions ADD COLUMN is_live INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE versions SET is_live=1 WHERE id IN (SELECT live_version_id FROM projects WHERE live_version_id IS NOT NULL)")
        if "tags" not in ver_cols:
            conn.execute("ALTER TABLE versions ADD COLUMN tags TEXT DEFAULT ''")
            conn.execute("UPDATE versions SET tags='里程碑' WHERE is_milestone=1 AND (tags IS NULL OR tags='')")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_anno_replies_aid ON annotation_replies(annotation_id, id)")

        cur = conn.execute("SELECT COUNT(*) FROM users")
        if cur.fetchone()[0] == 0:
            init_pwd = os.environ.get("HUB_ADMIN_PASSWORD", "admin123")
            token = "hub_" + secrets.token_hex(20)
            conn.execute(
                """INSERT INTO users (username, display_name, role, email, password_hash, api_token, is_active, created_at)
                   VALUES (?, ?, 'admin', '', ?, ?, 1, ?)""",
                ("admin", "系统管理员", cfg.hash_password(init_pwd), token, cfg.now_str()),
            )
            print("[init] 已创建默认管理员账号: admin (初始密码来自环境变量或默认 admin123，请登录后修改)", flush=True)

        conn.commit()
    finally:
        conn.close()


def get_system_config(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key='system_config'").fetchone()
    default_cfg = {"default_password": "123456", "public_base_url": ""}
    if not row:
        return default_cfg
    try:
        data = json.loads(row["value"])
        return {
            "default_password": str(data.get("default_password") or "123456"),
            "public_base_url": str(data.get("public_base_url") or "").strip().rstrip("/"),
        }
    except Exception:
        return default_cfg


def get_smtp_config(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key='smtp'").fetchone()
    if not row:
        return {"enabled": False, "host": "", "port": 465, "use_ssl": True, "username": "", "password": "", "from_addr": "", "to_addrs": ""}
    try:
        return json.loads(row["value"])
    except Exception:
        return {"enabled": False}


def record_access_log(conn: sqlite3.Connection, share_id, project_id, version_id, recipient: str, event: str, ip: str, ua: str, detail: str = "") -> None:
    conn.execute(
        """INSERT INTO access_logs (share_id, project_id, version_id, recipient, event, ip, user_agent, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (share_id, project_id, version_id, recipient or "", event, ip, ua[:300], detail, cfg.now_str()),
    )


def record_system_log(conn: sqlite3.Connection, user, action: str, project_id=None, project_name: str = "", target: str = "", detail: str = "", ip: str = "") -> None:
    actor_id = user["id"] if user else None
    actor_name = (user.get("display_name") or user.get("username") or "") if user else "系统"
    conn.execute(
        """INSERT INTO system_logs (actor_id, actor_name, project_id, project_name, action, target, detail, ip, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (actor_id, actor_name, project_id, project_name or "", action, target or "", detail or "", ip or "", cfg.now_str()),
    )
