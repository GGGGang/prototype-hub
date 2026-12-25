"""管理后台 API 路由 Mixin（鉴权、项目/版本、分享管理、标注处理、用户与系统设置、审计日志）。"""

import base64
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import sqlite3
import time
import zipfile
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import quote

from . import config as cfg
from . import db as db_mod
from . import mailer as mail_mod
from .config import (
    LOGIN_CODE_ATTEMPTS,
    LOGIN_CODE_COOLDOWN,
    LOGIN_CODE_SECONDS,
    TRUST_DEVICE_SECONDS,
    format_semver,
    future_str,
    gen_passcode,
    hash_password,
    next_patch_semver,
    normalize_tags,
    now_str,
    parse_device,
    parse_semver,
    sign_value,
    valid_email,
    verify_password,
    verify_signed_value,
)
from .db import (
    get_smtp_config,
    get_system_config,
    record_access_log,
    record_system_log,
)
from .mailer import (
    render_email_html,
)


class AdminRoutesMixin:
    def _client_ip(self) -> str:
        if os.getenv("HUB_TRUST_PROXY") == "1":
            forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if forwarded:
                return forwarded
        return self.client_address[0]

    @staticmethod
    def _cookie(name: str, value: str, path: str, max_age: int) -> str:
        secure = "; Secure" if os.getenv("HUB_COOKIE_SECURE") == "1" else ""
        return f"{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"

    def _cookies(self) -> SimpleCookie:
        c = SimpleCookie()
        raw = self.headers.get("Cookie", "")
        if raw:
            c.load(raw)
        return c

    def _send_bytes(self, status: int, content: bytes, content_type: str, extra_headers: dict = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        if extra_headers:
            for k, v in extra_headers.items():
                for value in v if isinstance(v, list) else [v]:
                    self.send_header(k, value)
        self.end_headers()
        self.wfile.write(content)

    def _send_json(self, status: int, data: dict, extra_headers: dict = None) -> None:
        self._send_bytes(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", extra_headers)

    def _send_html(self, status: int, html: str, extra_headers: dict = None) -> None:
        self._send_bytes(status, html.encode("utf-8"), "text/html; charset=utf-8", extra_headers)

    MAX_REQUEST_BODY_BYTES = 50 * 1024 * 1024  # 50MB 请求体上限，防异常大包 OOM

    def _read_body(self) -> bytes:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("无效的 Content-Length")
        if length < 0 or length > self.MAX_REQUEST_BODY_BYTES:
            raise OverflowError("请求体超过最大限制（50MB）")
        return self.rfile.read(length) if length > 0 else b""

    def _read_json(self) -> dict:
        try:
            raw = self._read_body().decode("utf-8")
        except OverflowError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "message": str(exc)})
            raise
        return json.loads(raw) if raw.strip() else {}

    def _current_user(self, conn: sqlite3.Connection):
        # 1. 优先 Bearer Token
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
            if token:
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                tok_row = conn.execute(
                    """SELECT u.*, t.id AS _token_id
                       FROM api_tokens t JOIN users u ON t.user_id=u.id
                       WHERE t.token_hash=? AND u.is_active=1""",
                    (token_hash,),
                ).fetchone()
                if tok_row:
                    conn.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (now_str(), tok_row["_token_id"]))
                    conn.commit()
                    d = dict(tok_row)
                    d.pop("_token_id", None)
                    return d
        # 2. 检查 Cookie Session（使用进程级随机 session_key，服务重启/重新部署即全员失效）
        c = self._cookies()
        if "hub_session" in c:
            payload = verify_signed_value(c["hub_session"].value, self._session_secret())
            if payload and ":" in payload:
                uid_str, exp_str = payload.split(":", 1)
                if int(exp_str) > int(time.time()):
                    row = conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (int(uid_str),)).fetchone()
                    if row:
                        return dict(row)
        return None

    def _require_user(self, conn: sqlite3.Connection, admin_only: bool = False):
        user = self._current_user(conn)
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "未登录或登录已过期"})
            return None
        if admin_only and user["role"] != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅管理员可执行此操作"})
            return None
        return user

    def _project_role(self, conn: sqlite3.Connection, user, proj) -> str:
        if user["role"] == "admin":
            return "admin"
        if proj["owner_id"] == user["id"]:
            return "owner"
        is_member = conn.execute(
            "SELECT 1 FROM project_members WHERE project_id=? AND user_id=?",
            (proj["id"], user["id"]),
        ).fetchone()
        return "member" if is_member else ""

    def _require_project_access(self, conn: sqlite3.Connection, user, project_id: int, manage: bool = False):
        proj = conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not proj:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "项目不存在"})
            return None, ""
        role = self._project_role(conn, user, proj)
        if manage and role not in ("admin", "owner"):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅项目主负责人或管理员可执行此操作"})
            return None, ""
        if not role:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "您不是该项目组成员，无权操作此项目"})
            return None, ""
        return proj, role

    def _sync_project_members(self, conn: sqlite3.Connection, project_id: int, owner_id: int, member_ids) -> None:
        if not isinstance(member_ids, list):
            return
        clean_ids = []
        for raw_id in member_ids:
            try:
                uid = int(raw_id)
            except (TypeError, ValueError):
                continue
            if uid != owner_id and uid not in clean_ids:
                clean_ids.append(uid)
        conn.execute("DELETE FROM project_members WHERE project_id=?", (project_id,))
        if clean_ids:
            placeholders = ",".join("?" for _ in clean_ids)
            valid_rows = conn.execute(
                f"SELECT id FROM users WHERE id IN ({placeholders}) AND is_active=1",
                clean_ids,
            ).fetchall()
            now = now_str()
            for vr in valid_rows:
                conn.execute(
                    "INSERT OR IGNORE INTO project_members (project_id, user_id, created_at) VALUES (?, ?, ?)",
                    (project_id, vr["id"], now),
                )

    def _account_stamp(self, user) -> str:
        return hashlib.sha256(f"{user['email']}:{user['password_hash']}".encode()).hexdigest()

    def _login_code_hash(self, user, code: str) -> str:
        value = f"login:{user['id']}:{self._account_stamp(user)}:{code}"
        return hmac.new(self.server.secret_key, value.encode(), hashlib.sha256).hexdigest()

    def _safe_user(self, user) -> dict:
        return {
            "id": user["id"],
            "username": user["username"],
            "display_name": user["display_name"],
            "role": user["role"],
            "email": user["email"],
            "created_at": user["created_at"],
            "must_change_password": bool(user["must_change_password"]) if "must_change_password" in user.keys() else False,
        }

    def _request_base_url(self, conn: sqlite3.Connection) -> str:
        sys_cfg = get_system_config(conn)
        if sys_cfg.get("public_base_url"):
            return sys_cfg["public_base_url"]
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if origin:
            return origin
        host = (self.headers.get("Host") or "127.0.0.1:8800").strip()
        proto = (self.headers.get("X-Forwarded-Proto") or "http").strip()
        return f"{proto}://{host}"

    def _session_secret(self) -> bytes:
        return getattr(self.server, "session_key", self.server.secret_key)

    def _send_login_success(self, user, conn=None) -> None:
        own_conn = conn is None
        c = db_mod.get_db() if own_conn else conn
        u_dict = dict(user)
        try:
            record_system_log(
                c,
                u_dict,
                "USER_LOGIN",
                None,
                "",
                u_dict["username"],
                f"用户 {u_dict.get('display_name') or u_dict['username']} 登录系统",
                self._client_ip(),
            )
            c.commit()
        finally:
            if own_conn:
                c.close()
        now = int(time.time())
        lifetime = 7 * 86400
        session = sign_value(f"{user['id']}:{now + lifetime}", self._session_secret())
        cookies = [
            self._cookie("hub_session", session, "/", lifetime),
            self._cookie("hub_trusted_device", "", "/api/auth", 0),
        ]
        self._send_json(HTTPStatus.OK, {"ok": True, "user": self._safe_user(user)}, {"Set-Cookie": cookies})

    def _send_login_code(self, conn, user) -> None:
        smtp_cfg = get_smtp_config(conn)
        if not smtp_cfg.get("enabled") or not smtp_cfg.get("host"):
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok":False, "message":"邮箱登录服务暂不可用"})
            return
        if user and valid_email(user["email"]):
            now = int(time.time())
            conn.execute("BEGIN IMMEDIATE")
            previous = conn.execute("SELECT sent_at FROM login_challenges WHERE user_id=?", (user["id"],)).fetchone()
            if not previous or now - previous["sent_at"] >= LOGIN_CODE_COOLDOWN:
                code = f"{secrets.randbelow(1_000_000):06d}"
                conn.execute(
                    """INSERT INTO login_challenges(user_id, code_hash, sent_at) VALUES (?,?,?)
                       ON CONFLICT(user_id) DO UPDATE SET code_hash=excluded.code_hash, sent_at=excluded.sent_at, attempts=0""",
                    (user["id"], self._login_code_hash(user, code), now),
                )
                conn.commit()
                code_html = render_email_html(
                    "登录安全验证码",
                    "请勿向任何人泄露您的验证码",
                    f"""<p style="margin:0 0 12px">您好，您正在登录 <strong>标点（MarkDot）</strong>，请在页面中输入以下 6 位验证码：</p>
                    <div style="margin:18px 0;padding:20px;background-color:#EEF4FF;border:1px dashed #94BFFF;border-radius:10px;text-align:center">
                      <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:32px;font-weight:700;letter-spacing:8px;color:#165DFF">{html.escape(code)}</span>
                    </div>
                    <p style="margin:0;font-size:13px;color:#86909C">验证码 <strong>10 分钟</strong> 内有效。如非本人操作，请忽略此邮件并及时检查账号安全。</p>""",
                )
                mail_mod.send_email_async(smtp_cfg, [user["email"]], "[标点] 登录验证码", f"验证码：{code}，10 分钟内有效。", html_body=code_html)
            else:
                conn.rollback()
        self._send_json(HTTPStatus.OK, {"ok":True, "retryAfter":LOGIN_CODE_COOLDOWN})

    def _resolve_login_user(self, conn, body: dict):
        email = body.get("email")
        if isinstance(email, str) and email.strip():
            return conn.execute(
                "SELECT * FROM users WHERE LOWER(email)=LOWER(?) AND is_active=1 ORDER BY id ASC LIMIT 1",
                (email.strip(),),
            ).fetchone()
        username = body.get("username")
        if isinstance(username, str) and username.strip():
            return conn.execute("SELECT * FROM users WHERE username=? AND is_active=1", (username.strip(),)).fetchone()
        return None

    def _consume_login_code(self, conn, user, code: str):
        now = int(time.time())
        if user and re.fullmatch(r"[0-9]{6}", code):
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM login_challenges WHERE user_id=?", (user["id"],)).fetchone()
            if row and row["attempts"] < LOGIN_CODE_ATTEMPTS and now - row["sent_at"] < LOGIN_CODE_SECONDS:
                if hmac.compare_digest(row["code_hash"], self._login_code_hash(user, code)):
                    conn.execute("UPDATE login_challenges SET attempts=? WHERE user_id=?", (LOGIN_CODE_ATTEMPTS, user["id"]))
                    conn.commit()
                    return True, ""
                conn.execute("UPDATE login_challenges SET attempts=attempts+1 WHERE user_id=?", (user["id"],))
            conn.commit()
        message = "请发送并输入邮箱验证码" if not code else "验证码错误、已使用或已失效，请重新获取"
        return False, message

    def _verify_login_code(self, conn, user, code: str) -> None:
        ok, message = self._consume_login_code(conn, user, code)
        if ok:
            self._send_login_success(user, conn)
            return
        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": message})


    def handle_admin_get_route(self, conn: sqlite3.Connection, path: str, qs: dict) -> bool:
        if path == "/api/annotations":
            user = self._require_user(conn)
            if not user:
                return True
            pid = qs.get("project_id", [""])[0].strip()
            vid = qs.get("version_id", [""])[0].strip()
            status_f = qs.get("status", [""])[0].strip()
            sql = """SELECT a.*, p.name AS project_name, COALESCE(p.is_archived,0) AS project_archived,
                            ov.label AS origin_version_label, ov.rev_num AS origin_rev_num,
                            tv.label AS target_version_label, tv.rev_num AS target_rev_num,
                            s.code AS share_code, s.recipient AS share_recipient,
                            (SELECT ar.content FROM annotation_replies ar WHERE ar.annotation_id=a.id ORDER BY ar.id DESC LIMIT 1) AS collab_content
                     FROM share_annotations a
                     JOIN projects p ON a.project_id=p.id
                     LEFT JOIN versions ov ON a.origin_version_id=ov.id
                     LEFT JOIN versions tv ON a.target_version_id=tv.id
                     LEFT JOIN share_links s ON a.share_id=s.id
                     WHERE 1=1"""
            params = []
            if user["role"] != "admin":
                sql += " AND (p.owner_id=? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id=p.id AND pm.user_id=?))"
                params.extend([user["id"], user["id"]])
            if pid.isdigit():
                sql += " AND a.project_id=?"
                params.append(int(pid))
            if vid.isdigit():
                sql += " AND (a.origin_version_id=? OR a.target_version_id=?)"
                params.extend([int(vid), int(vid)])
            if status_f in ("open", "in_progress", "deferred", "backlog", "resolved"):
                sql += " AND a.status=?"
                params.append(status_f)
            sql += " ORDER BY a.created_at DESC, a.id DESC LIMIT 500"
            raw_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            att_map = self._load_annotation_attachments_map(conn, [r["id"] for r in raw_rows])
            rows = [self._format_annotation_row(r, attachments=att_map.get(r["id"], [])) for r in raw_rows]
            self._send_json(HTTPStatus.OK, {"ok": True, "items": rows})
            return True

        m_anno_inline = re.fullmatch(r"/api/annotations/(\d+)/inline/(\d+)", path)
        if m_anno_inline:
            user = self._require_user(conn)
            if not user:
                return True
            aid, idx_i = int(m_anno_inline.group(1)), int(m_anno_inline.group(2))
            row = conn.execute("SELECT project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, row["project_id"], manage=False)
            if not proj:
                return True
            for ext_i, ctype in (("png", "image/png"), ("jpg", "image/jpeg"), ("webp", "image/webp")):
                fp = cfg.SNAPSHOTS_DIR / f"anno_inline_{aid}_{idx_i}.{ext_i}"
                if fp.exists():
                    self._send_bytes(HTTPStatus.OK, fp.read_bytes(), ctype)
                    return True
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片不存在"})
            return True

        m_anno_att = re.fullmatch(r"/api/annotation-attachments/(\d+)", path)
        if m_anno_att:
            user = self._require_user(conn)
            if not user:
                return True
            att_id = int(m_anno_att.group(1))
            att = conn.execute("SELECT * FROM annotation_attachments WHERE id=?", (att_id,)).fetchone()
            if not att:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "附件不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, att["project_id"], manage=False)
            if not proj:
                return True
            fp = cfg.DATA_DIR / att["stored_path"]
            if not fp.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "附件文件不存在"})
                return True
            self._send_bytes(
                HTTPStatus.OK,
                fp.read_bytes(),
                att["mime_type"] or "application/octet-stream",
                {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(att['filename'])}"},
            )
            return True

        m_anno_snap = re.fullmatch(r"/api/annotations/(\d+)/snapshot", path)
        if m_anno_snap:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_anno_snap.group(1))
            idx_raw = qs.get("idx", ["0"])[0].strip()
            idx_i = int(idx_raw) if idx_raw.isdigit() else 0
            row = conn.execute("SELECT id, project_id, snapshot_path, extra_snapshots_json FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "快照不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, row["project_id"], manage=False)
            if not proj:
                return True
            sp, ctype = self._resolve_snapshot_file(dict(row), idx=idx_i, is_bg=False)
            if not sp:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "快照文件不存在"})
                return True
            self._send_bytes(HTTPStatus.OK, sp.read_bytes(), ctype)
            return True

        if path == "/api/auth/me":
            user = self._current_user(conn)
            if not user:
                self._send_json(HTTPStatus.OK, {"ok": True, "user": None})
                return True
            self._send_json(HTTPStatus.OK, {"ok": True, "user": self._safe_user(user)})
            return True

        if path == "/api/projects":
            user = self._require_user(conn)
            if not user:
                return True
            sql = """SELECT p.*, u.display_name AS owner_name,
                            v.rev_num AS live_rev, v.label AS live_label, v.created_at AS live_updated_at,
                            (SELECT COUNT(*) FROM versions vv WHERE vv.project_id=p.id) AS version_count
                     FROM projects p
                     LEFT JOIN users u ON p.owner_id=u.id
                     LEFT JOIN versions v ON p.live_version_id=v.id"""
            params = []
            if user["role"] != "admin":
                sql += " WHERE p.owner_id=? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id=p.id AND pm.user_id=?)"
                params.extend([user["id"], user["id"]])
            sql += " ORDER BY p.id DESC"
            rows = conn.execute(sql, params).fetchall()
            proj_ids = [r["id"] for r in rows]
            members_map = {}
            if proj_ids:
                placeholders = ",".join("?" for _ in proj_ids)
                m_rows = conn.execute(
                    f"""SELECT pm.project_id, u.id, u.username, u.display_name
                        FROM project_members pm
                        JOIN users u ON pm.user_id=u.id
                        WHERE pm.project_id IN ({placeholders}) AND u.is_active=1
                        ORDER BY u.id ASC""",
                    proj_ids,
                ).fetchall()
                for mr in m_rows:
                    members_map.setdefault(mr["project_id"], []).append({
                        "id": mr["id"], "username": mr["username"], "display_name": mr["display_name"],
                    })
            items = []
            for r in rows:
                d = dict(r)
                m_list = members_map.get(d["id"], [])
                d["members"] = m_list
                d["member_ids"] = [m["id"] for m in m_list]
                my_role = "admin" if user["role"] == "admin" else ("owner" if d["owner_id"] == user["id"] else "member")
                d["my_role"] = my_role
                d["can_manage"] = my_role in ("admin", "owner")
                d["can_transfer_owner"] = user["role"] == "admin"
                items.append(d)
            self._send_json(HTTPStatus.OK, {"ok": True, "items": items})
            return True

        m_vers = re.fullmatch(r"/api/projects/(\d+)/versions", path)
        if m_vers:
            user = self._require_user(conn)
            if not user:
                return True
            pid = int(m_vers.group(1))
            proj, _ = self._require_project_access(conn, user, pid)
            if not proj:
                return True
            rows = conn.execute(
                """SELECT v.*, u.display_name AS uploader_name,
                          (SELECT COUNT(*) FROM share_links s WHERE s.version_id=v.id AND s.is_active=1) AS pinned_share_count
                   FROM versions v
                   LEFT JOIN users u ON v.uploaded_by=u.id
                   WHERE v.project_id=?
                   ORDER BY v.rev_num DESC""",
                (pid,),
            ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        m_ver_action = re.fullmatch(r"/api/versions/(\d+)/(preview|download)", path)
        if m_ver_action:
            user = self._require_user(conn)
            if not user:
                return True
            vid = int(m_ver_action.group(1))
            action = m_ver_action.group(2)
            ver = conn.execute(
                """SELECT v.*, p.name AS project_name, p.slug AS project_slug, p.owner_id AS project_owner_id
                   FROM versions v JOIN projects p ON v.project_id=p.id WHERE v.id=?""",
                (vid,),
            ).fetchone()
            if not ver:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "版本不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, ver["project_id"])
            if not proj:
                return True
            fpath = cfg.DATA_DIR / ver["file_path"]
            if not fpath.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "原型文件已丢失"})
                return True
            content = fpath.read_bytes()
            headers = {"Content-Security-Policy": "sandbox allow-scripts allow-downloads allow-modals"}
            if action == "download":
                fname = f"{ver['project_slug']}-r{ver['rev_num']}.html"
                headers["Content-Disposition"] = f'attachment; filename="{fname}"'
            self._send_bytes(HTTPStatus.OK, content, "text/html; charset=utf-8", headers)
            return True

        m_proj_export = re.fullmatch(r"/api/projects/(\d+)/export", path)
        if m_proj_export:
            user = self._require_user(conn)
            if not user:
                return True
            pid = int(m_proj_export.group(1))
            proj, _ = self._require_project_access(conn, user, pid)
            if not proj:
                return True
            vers = conn.execute("SELECT * FROM versions WHERE project_id=? ORDER BY rev_num ASC", (pid,)).fetchall()
            shares = conn.execute("SELECT * FROM share_links WHERE project_id=? ORDER BY id ASC", (pid,)).fetchall()
            a_logs = conn.execute("SELECT * FROM access_logs WHERE project_id=? ORDER BY id ASC", (pid,)).fetchall()
            s_logs = conn.execute("SELECT * FROM system_logs WHERE project_id=? ORDER BY id ASC", (pid,)).fetchall()
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                manifest = {
                    "exported_at": now_str(),
                    "project": dict(proj),
                    "versions": [dict(v) for v in vers],
                    "shares": [dict(s) for s in shares],
                    "access_logs": [dict(l) for l in a_logs],
                    "system_logs": [dict(l) for l in s_logs],
                }
                zf.writestr("project.json", json.dumps(manifest, ensure_ascii=False, indent=2))
                for v in vers:
                    fp = cfg.DATA_DIR / v["file_path"]
                    if fp.exists():
                        ver_tag = v["label"] or f"r{v['rev_num']}"
                        zf.write(fp, arcname=f"versions/r{v['rev_num']}-{ver_tag}.html")
            fname = f"{proj['slug']}-backup.zip"
            self._send_bytes(
                HTTPStatus.OK,
                buf.getvalue(),
                "application/zip",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            return True

        if path == "/api/shares":
            user = self._require_user(conn)
            if not user:
                return True
            sql = """SELECT s.*, p.name AS project_name, p.slug AS project_slug, p.is_archived AS project_archived,
                            v.rev_num AS pinned_rev, v.label AS pinned_label,
                            u.display_name AS creator_name
                     FROM share_links s
                     JOIN projects p ON s.project_id=p.id
                     LEFT JOIN versions v ON s.version_id=v.id
                     LEFT JOIN users u ON s.created_by=u.id"""
            params = []
            if user["role"] != "admin":
                sql += """ WHERE (p.owner_id=? OR EXISTS (
                    SELECT 1 FROM project_members pm WHERE pm.project_id=p.id AND pm.user_id=?
                ))"""
                params.extend([user["id"], user["id"]])
            sql += " ORDER BY s.id DESC"
            rows = conn.execute(sql, params).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                ok, reason = self._check_share_status(d)
                d["effective_valid"] = ok
                d["invalid_reason"] = reason
                items.append(d)
            self._send_json(HTTPStatus.OK, {"ok": True, "items": items})
            return True

        if path == "/api/users/options":
            user = self._require_user(conn)
            if not user:
                return True
            rows = conn.execute(
                "SELECT id, username, display_name, role, email FROM users WHERE is_active=1 ORDER BY id ASC"
            ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        if path == "/api/sync-state":
            user = self._require_user(conn)
            if not user:
                return True
            if user["role"] == "admin":
                p = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m, COALESCE(SUM(is_archived),0) AS a, COALESCE(SUM(live_version_id),0) AS l FROM projects"
                ).fetchone()
                pm = conn.execute("SELECT COUNT(*) AS c FROM project_members").fetchone()
                v = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m, COALESCE(SUM(is_live),0) AS l FROM versions"
                ).fetchone()
                s = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m, COALESCE(SUM(is_active),0) AS a, COALESCE(SUM(view_count),0) AS vc FROM share_links"
                ).fetchone()
                an = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m, COALESCE(MAX(updated_at),'') AS u, COALESCE(SUM(CASE WHEN status='open' THEN 1 ELSE 0 END),0) AS o FROM share_annotations"
                ).fetchone()
                ar = conn.execute(
                    "SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m FROM annotation_replies"
                ).fetchone()
                al = conn.execute("SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m FROM access_logs").fetchone()
                sl = conn.execute("SELECT COUNT(*) AS c, COALESCE(MAX(id),0) AS m FROM system_logs").fetchone()
            else:
                uid = user["id"]
                vis = "(p.owner_id=? OR EXISTS (SELECT 1 FROM project_members pm2 WHERE pm2.project_id=p.id AND pm2.user_id=?))"
                p = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(p.id),0) AS m, COALESCE(SUM(p.is_archived),0) AS a, COALESCE(SUM(p.live_version_id),0) AS l FROM projects p WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                pm = conn.execute(
                    f"SELECT COUNT(*) AS c FROM project_members pm JOIN projects p ON p.id=pm.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                v = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(v.id),0) AS m, COALESCE(SUM(v.is_live),0) AS l FROM versions v JOIN projects p ON p.id=v.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                s = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(s.id),0) AS m, COALESCE(SUM(s.is_active),0) AS a, COALESCE(SUM(s.view_count),0) AS vc FROM share_links s JOIN projects p ON p.id=s.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                an = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(an.id),0) AS m, COALESCE(MAX(an.updated_at),'') AS u, COALESCE(SUM(CASE WHEN an.status='open' THEN 1 ELSE 0 END),0) AS o FROM share_annotations an JOIN projects p ON p.id=an.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                ar = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(ar.id),0) AS m FROM annotation_replies ar JOIN projects p ON p.id=ar.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                al = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(al.id),0) AS m FROM access_logs al LEFT JOIN projects p ON p.id=al.project_id WHERE {vis}",
                    (uid, uid),
                ).fetchone()
                sl = conn.execute(
                    f"SELECT COUNT(*) AS c, COALESCE(MAX(sl.id),0) AS m FROM system_logs sl LEFT JOIN projects p ON p.id=sl.project_id WHERE sl.actor_id=? OR {vis}",
                    (uid, uid, uid),
                ).fetchone()
            self._send_json(HTTPStatus.OK, {
                "ok": True,
                "state": {
                    "projects": f"{p['c']}:{p['m']}:{p['a']}:{p['l']}:{pm['c']}:{sl['m']}",
                    "versions": f"{v['c']}:{v['m']}:{v['l']}:{sl['m']}",
                    "shares": f"{s['c']}:{s['m']}:{s['a']}:{s['vc']}:{sl['m']}",
                    "annotations": f"{an['c']}:{an['m']}:{an['u']}:{ar['c']}:{ar['m']}",
                    "logs": f"{al['c']}:{al['m']}",
                    "syslogs": f"{sl['c']}:{sl['m']}",
                },
                "open_annotations": int(an["o"] or 0),
            })
            return True

        if path == "/api/system-logs":
            user = self._require_user(conn)
            if not user:
                return True
            limit = min(int(qs.get("limit", ["200"])[0]), 500)
            if user["role"] == "admin":
                rows = conn.execute(
                    """SELECT sl.*, COALESCE(p.is_archived, 0) AS project_archived FROM system_logs sl
                       LEFT JOIN projects p ON sl.project_id=p.id
                       ORDER BY sl.id DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT sl.*, COALESCE(p.is_archived, 0) AS project_archived FROM system_logs sl
                       LEFT JOIN projects p ON sl.project_id=p.id
                       WHERE sl.actor_id=?
                          OR p.owner_id=?
                          OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id=sl.project_id AND pm.user_id=?)
                       ORDER BY sl.id DESC LIMIT ?""",
                    (user["id"], user["id"], user["id"], limit),
                ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        if path == "/api/logs":
            user = self._require_user(conn)
            if not user:
                return True
            limit = min(int(qs.get("limit", ["100"])[0]), 500)
            if user["role"] == "admin":
                rows = conn.execute(
                    """SELECT l.*, p.name AS project_name, COALESCE(p.is_archived, 0) AS project_archived, s.code AS share_code, v.rev_num AS rev_num, v.label AS version_label
                       FROM access_logs l
                       LEFT JOIN projects p ON l.project_id=p.id
                       LEFT JOIN share_links s ON l.share_id=s.id
                       LEFT JOIN versions v ON l.version_id=v.id
                       ORDER BY l.id DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT l.*, p.name AS project_name, COALESCE(p.is_archived, 0) AS project_archived, s.code AS share_code, v.rev_num AS rev_num, v.label AS version_label
                       FROM access_logs l
                       JOIN share_links s ON l.share_id=s.id
                       LEFT JOIN projects p ON l.project_id=p.id
                       LEFT JOIN versions v ON l.version_id=v.id
                       WHERE (p.owner_id=? OR EXISTS (
                           SELECT 1 FROM project_members pm WHERE pm.project_id=p.id AND pm.user_id=?
                       ))
                       ORDER BY l.id DESC LIMIT ?""",
                    (user["id"], user["id"], limit),
                ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["device"] = parse_device(d.get("user_agent", ""))
                items.append(d)
            self._send_json(HTTPStatus.OK, {"ok": True, "items": items})
            return True

        if path == "/api/users":
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            rows = conn.execute(
                "SELECT id, username, display_name, role, email, is_active, created_at FROM users ORDER BY id ASC"
            ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        m_rep_list = re.fullmatch(r"/api/annotations/(\d+)/replies", path)
        if m_rep_list:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_rep_list.group(1))
            anno = conn.execute("SELECT id, project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not anno:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, anno["project_id"])
            if not proj:
                return True
            rows = conn.execute(
                "SELECT id, annotation_id, project_id, user_id, author_name, content, image_path, created_at FROM annotation_replies WHERE annotation_id=? ORDER BY id ASC",
                (aid,),
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["has_image"] = bool(d.get("image_path"))
                d["image_url"] = f"/api/annotation-replies/{d['id']}/image" if d["has_image"] else ""
                d["can_delete"] = (user["role"] == "admin" or d["user_id"] == user["id"] or proj["owner_id"] == user["id"])
                items.append(d)
            collab = items[-1] if items else None
            self._send_json(HTTPStatus.OK, {"ok": True, "items": items, "collab": collab})
            return True

        m_rep_img = re.fullmatch(r"/api/annotation-replies/(\d+)/image(?:/(\d+))?", path)
        if m_rep_img:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_img.group(1))
            idx_str = m_rep_img.group(2)
            rep = conn.execute("SELECT id, project_id, image_path FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            fpath = None
            if idx_str is not None:
                for ext_cand in ("png", "jpg", "webp"):
                    cand = cfg.SNAPSHOTS_DIR / f"reply_{rid}_{int(idx_str)}.{ext_cand}"
                    if cand.is_file():
                        fpath = cand
                        break
            elif rep["image_path"]:
                fpath = cfg.DATA_DIR / rep["image_path"]
            if not fpath or not fpath.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片文件不存在"})
                return True
            ext = fpath.suffix.lower()
            ctype = "image/png" if ext == ".png" else ("image/webp" if ext == ".webp" else "image/jpeg")
            self._send_bytes(HTTPStatus.OK, fpath.read_bytes(), ctype)
            return True

        if path == "/api/tokens":
            user = self._require_user(conn)
            if not user:
                return True
            rows = conn.execute(
                "SELECT id, name, token_prefix, last_used_at, created_at FROM api_tokens WHERE user_id=? ORDER BY id DESC",
                (user["id"],),
            ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        if path == "/api/settings/system":
            user = self._require_user(conn)
            if not user:
                return True
            sys_cfg = get_system_config(conn)
            res = {"public_base_url": sys_cfg["public_base_url"]}
            if user["role"] == "admin":
                res["default_password"] = sys_cfg["default_password"]
            self._send_json(HTTPStatus.OK, {"ok": True, "config": res})
            return True

        if path == "/api/settings/smtp":
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            smtp_cfg = get_smtp_config(conn)
            if smtp_cfg.get("password"):
                smtp_cfg["password_set"] = True
                smtp_cfg["password"] = ""
            self._send_json(HTTPStatus.OK, {"ok": True, "config": smtp_cfg})
            return True
        m_rep_del = re.fullmatch(r"/api/annotation-replies/(\d+)", path)
        if m_rep_del:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_del.group(1))
            rep = conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "协同备注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            if user["role"] != "admin" and rep["user_id"] != user["id"] and proj["owner_id"] != user["id"]:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "无权删除他人协同备注"})
                return True
            if rep["image_path"]:
                try:
                    (cfg.DATA_DIR / rep["image_path"]).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for extra_img in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                    extra_img.unlink(missing_ok=True)
            except Exception:
                pass
            conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_tok = re.fullmatch(r"/api/tokens/(\d+)", path)
        if m_tok:
            user = self._require_user(conn)
            if not user:
                return True
            tid = int(m_tok.group(1))
            row = conn.execute("SELECT id FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"])).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Token 不存在"})
                return True
            conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        return False

    def handle_admin_post_route(self, conn: sqlite3.Connection, path: str) -> bool:
        if path == "/api/auth/login":
            body = self._read_json()
            username = (body.get("username") or "").strip()
            password = body.get("password") or ""
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row or not row["is_active"] or not verify_password(password, row["password_hash"]):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "账号或密码错误，或账号已禁用"})
                return True
            row_d = dict(row)
            sys_cfg = get_system_config(conn)
            if row_d["id"] != 1 and password == sys_cfg.get("default_password"):
                row_d["must_change_password"] = 1
            smtp_cfg = get_smtp_config(conn)
            if smtp_cfg.get("enabled") and smtp_cfg.get("host") and valid_email(row_d["email"]):
                code = body.get("code")
                ok, message = self._consume_login_code(conn, row_d, code.strip() if isinstance(code, str) else "")
                if not ok:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": message})
                    return True
            self._send_login_success(row_d)
            return True

        if path in ("/api/auth/login-code", "/api/auth/email-login"):
            body = self._read_json()
            if path == "/api/auth/login-code":
                user = self._resolve_login_user(conn, body)
                self._send_login_code(conn, user)
            else:
                email_val = body.get("email")
                user = self._resolve_login_user(conn, {"email": email_val}) if isinstance(email_val, str) and email_val.strip() else None
                code = body.get("code")
                self._verify_login_code(conn, user, code.strip() if isinstance(code, str) else "")
            return True

        if path == "/api/auth/logout":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                {"Set-Cookie": self._cookie("hub_session", "", "/", 0)},
            )
            return True

        if path == "/api/auth/password":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            if not verify_password(body.get("oldPassword") or "", user["password_hash"]):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "原密码不正确"})
                return True
            new_pwd = body.get("newPassword") or ""
            if len(new_pwd) < 6:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "新密码长度不能少于 6 位"})
                return True
            sys_cfg = get_system_config(conn)
            if user["id"] != 1 and new_pwd == sys_cfg.get("default_password"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "新密码不能与系统默认密码相同"})
                return True
            conn.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?", (hash_password(new_pwd), user["id"]))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "message": "密码修改成功"})
            return True

        if path == "/api/auth/token/reset":
            user = self._require_user(conn)
            if not user:
                return True
            new_token = "hub_" + secrets.token_hex(20)
            conn.execute("UPDATE users SET api_token=? WHERE id=?", (new_token, user["id"]))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "api_token": new_token})
            return True

        m_proj_arch = re.fullmatch(r"/api/projects/(\d+)/archive", path)
        if m_proj_arch:
            user = self._require_user(conn)
            if not user:
                return True
            pid = int(m_proj_arch.group(1))
            proj, _ = self._require_project_access(conn, user, pid, manage=True)
            if not proj:
                return True
            body = self._read_json()
            archive = 1 if body.get("is_archived", True) else 0
            if archive and proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已处于归档状态"})
                return True
            if not archive and not proj["is_archived"]:
                self._send_json(HTTPStatus.OK, {"ok": True, "is_archived": False})
                return True
            if archive:
                live_cnt = conn.execute("SELECT COUNT(*) FROM versions WHERE project_id=? AND is_live=1", (pid,)).fetchone()[0]
                if live_cnt > 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目存在线上版本，请先关闭所有版本的线上开关后再归档"})
                    return True
                active_shares = conn.execute("SELECT COUNT(*) FROM share_links WHERE project_id=? AND is_active=1", (pid,)).fetchone()[0]
                if active_shares > 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目存在生效中的分享链接，请先设为失效后再归档"})
                    return True
            conn.execute("UPDATE projects SET is_archived=? WHERE id=?", (archive, pid))
            act = "PROJECT_ARCHIVE" if archive else "PROJECT_RESTORE"
            msg = f"归档项目《{proj['name']}》" if archive else f"恢复已归档项目《{proj['name']}》"
            record_system_log(conn, user, act, pid, proj["name"], proj["slug"], msg, self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "is_archived": bool(archive)})
            return True

        if path == "/api/projects":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            name = (body.get("name") or "").strip()
            slug = (body.get("slug") or "").strip()
            desc = (body.get("description") or "").strip()
            if not name or not re.fullmatch(r"[a-zA-Z0-9_-]{2,40}", slug):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "项目名称必填，标识需为 2~40 位字母/数字/横线"})
                return True
            owner_id = user["id"]
            if user["role"] == "admin" and body.get("owner_id"):
                cand = conn.execute("SELECT id FROM users WHERE id=? AND is_active=1", (int(body["owner_id"]),)).fetchone()
                if cand:
                    owner_id = cand["id"]
            try:
                cur = conn.execute(
                    "INSERT INTO projects (slug, name, description, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                    (slug, name, desc, owner_id, now_str()),
                )
                pid = cur.lastrowid
                self._sync_project_members(conn, pid, owner_id, body.get("member_ids"))
                record_system_log(conn, user, "PROJECT_CREATE", pid, name, slug, f"创建项目《{name}》", self._client_ip())
                conn.commit()
                self._send_json(HTTPStatus.OK, {"ok": True, "id": pid})
            except sqlite3.IntegrityError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"项目标识 {slug} 已存在"})
            return True

        if path == "/api/publish":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            slug = (body.get("projectSlug") or "").strip()
            html_content = body.get("html") or ""
            if not slug or "<html" not in html_content.lower():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "缺少有效的项目标识或 HTML 内容"})
                return True
            proj = conn.execute("SELECT * FROM projects WHERE slug=?", (slug,)).fetchone()
            if not proj:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": f"项目 {slug} 不存在"})
                return True
            if not self._project_role(conn, user, proj):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "您不是该项目组成员，无权向此项目发布版本"})
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，请先恢复后再发布版本"})
                return True

            raw_bytes = html_content.encode("utf-8")
            sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
            conn.execute("BEGIN IMMEDIATE")
            latest = conn.execute(
                "SELECT * FROM versions WHERE project_id=? ORDER BY rev_num DESC LIMIT 1",
                (proj["id"],),
            ).fetchone()
            if latest and latest["sha256"] == sha256_hex and not body.get("force"):
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "deduplicated": True,
                    "is_live": proj["live_version_id"] == latest["id"],
                    "version": dict(latest),
                    "message": f"内容与当前最新构建 #{latest['rev_num']} 完全一致，已跳过重复入库",
                })
                return True

            next_rev = (latest["rev_num"] + 1) if latest else 1
            rel_dir = Path("uploads") / slug
            (cfg.DATA_DIR / rel_dir).mkdir(parents=True, exist_ok=True)
            rel_path = str(rel_dir / f"r{next_rev}-{sha256_hex[:8]}.html")
            (cfg.DATA_DIR / rel_path).write_bytes(raw_bytes)

            tags_str, is_milestone = normalize_tags(body.get("tags"), bool(body.get("isMilestone")))
            raw_label = (body.get("label") or "").strip()
            latest_ver = parse_semver(latest["label"]) if latest else None
            if raw_label:
                new_ver = parse_semver(raw_label)
                if not new_ver:
                    conn.rollback()
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "版本号格式需为 X.Y.Z（如 1.0.0）"})
                    return True
                if latest_ver and new_ver <= latest_ver:
                    conn.rollback()
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"新版本号必须大于当前最新版本 {format_semver(latest_ver)}"})
                    return True
                label = format_semver(new_ver)
            else:
                if latest_ver:
                    label = format_semver(next_patch_semver(latest_ver))
                elif latest:
                    label = f"1.0.{latest['rev_num'] + 1}"
                else:
                    label = "1.0.0"

            changelog = (body.get("changelog") or "").strip()
            if not changelog:
                conn.rollback()
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写版本说明"})
                return True
            source = (body.get("source") or "web").strip()
            git_commit = (body.get("gitCommit") or "").strip()[:12]
            git_branch = (body.get("gitBranch") or "").strip()[:60]
            set_live = 1 if body.get("setLive", True) else 0

            cur = conn.execute(
                """INSERT INTO versions
                   (project_id, rev_num, label, is_milestone, is_live, tags, changelog, source, git_commit, git_branch, sha256, file_size, file_path, uploaded_by, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (proj["id"], next_rev, label, is_milestone, set_live, tags_str, changelog, source, git_commit, git_branch, sha256_hex, len(raw_bytes), rel_path, user["id"], now_str()),
            )
            vid = cur.lastrowid
            if set_live:
                conn.execute("UPDATE projects SET live_version_id=? WHERE id=?", (vid, proj["id"]))
            record_system_log(conn, user, "VERSION_PUBLISH", proj["id"], proj["name"], label, f"发布版本 {label}（{source}）：{changelog[:80]}", self._client_ip())
            conn.commit()
            ver_row = conn.execute("SELECT * FROM versions WHERE id=?", (vid,)).fetchone()
            self._send_json(HTTPStatus.OK, {"ok": True, "deduplicated": False, "is_live": bool(set_live), "version": dict(ver_row)})
            return True

        m_live = re.fullmatch(r"/api/versions/(\d+)/set-live", path)
        if m_live:
            user = self._require_user(conn)
            if not user:
                return True
            vid = int(m_live.group(1))
            ver = conn.execute("SELECT * FROM versions WHERE id=?", (vid,)).fetchone()
            if not ver:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "版本不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, ver["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            body = self._read_json()
            target_live = 1 if body.get("is_live", True) else 0
            if target_live and not (ver["changelog"] or "").strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "上线前请先编辑填写版本说明"})
                return True
            conn.execute("UPDATE versions SET is_live=? WHERE id=?", (target_live, vid))
            if target_live:
                conn.execute("UPDATE projects SET live_version_id=? WHERE id=?", (vid, ver["project_id"]))
            else:
                # 关闭线上状态时，自动将该版本关联的生效分享链接设为失效
                conn.execute("UPDATE share_links SET is_active=0 WHERE version_id=? AND is_active=1", (vid,))
                if proj["live_version_id"] == vid:
                    fallback = conn.execute(
                        "SELECT id FROM versions WHERE project_id=? AND is_live=1 ORDER BY rev_num DESC LIMIT 1",
                        (ver["project_id"],),
                    ).fetchone()
                    conn.execute("UPDATE projects SET live_version_id=? WHERE id=?", (fallback["id"] if fallback else None, ver["project_id"]))
            ver_tag = ver["label"] or f"r{ver['rev_num']}"
            state_txt = "设为线上版本" if target_live else "取消线上状态"
            record_system_log(conn, user, "VERSION_LIVE", proj["id"], proj["name"], ver_tag, f"将版本 {ver_tag} {state_txt}", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "is_live": bool(target_live)})
            return True

        if path == "/api/shares":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            project_id = int(body.get("project_id") or 0)
            recipient = (body.get("recipient") or "").strip()
            if not project_id or not recipient:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请选择项目并填写接收人"})
                return True
            if len(recipient) > 100:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "接收人名称不能超过 100 个字符"})
                return True
            try:
                version_id = int(body["version_id"]) if body.get("version_id") else None
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "版本 ID 格式不正确"})
                return True
            project, _ = self._require_project_access(conn, user, project_id)
            if not project:
                return True
            if project["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，请先恢复后再创建分享"})
                return True
            if not version_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请选择具体的线上版本"})
                return True
            target_ver = conn.execute(
                "SELECT id, is_live FROM versions WHERE id=? AND project_id=?", (version_id, project_id)
            ).fetchone()
            if not target_ver:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请选择当前项目的版本"})
                return True
            if not target_ver["is_live"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "仅可选择已开启线上状态的版本进行分享"})
                return True
            require_passcode = 1 if body.get("require_passcode", True) else 0
            passcode = (body.get("passcode") or "").strip()
            if require_passcode:
                if not passcode:
                    passcode = "".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(4))
                elif len(passcode) < 4 or len(passcode) > 32:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "分享码长度需在 4 到 32 个字符之间"})
                    return True
            else:
                passcode = ""
            inject_watermark = 1 if body.get("inject_watermark", True) else 0
            watermark_text = (body.get("watermark_text") or "").strip()
            if len(watermark_text) > 100:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "自定义水印文字不能超过 100 个字符"})
                return True
            notify_email = 1 if body.get("notify_email", False) else 0
            allow_annotations = 1 if body.get("allow_annotations", True) else 0
            annotate_notify_enabled = 1 if body.get("annotate_notify_enabled", True) else 0
            annotate_notify_members = 1 if body.get("annotate_notify_members", True) else 0
            try:
                annotate_notify_interval = int(body.get("annotate_notify_interval") if body.get("annotate_notify_interval") is not None else 1800)
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "通知时间间隔必须为整数（秒）"})
                return True
            if annotate_notify_interval < 1800 or annotate_notify_interval > 604800:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "通知周期最小为 0.5 小时（1800 秒），最大 7 天"})
                return True
            raw_carry = body.get("carry_history_mode", "all")
            if raw_carry not in ("all", "none"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "沿用历史版本标注参数仅支持 all 或 none"})
                return True
            carry_mode = raw_carry
            try:
                max_views = int(body.get("max_views") if body.get("max_views") is not None else 0)
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "最大访问次数必须为整数"})
                return True
            if max_views < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "最大访问次数不能为负数"})
                return True
            expires_hours = body.get("expires_hours")
            expires_at = None
            if expires_hours is not None and str(expires_hours).strip() != "":
                try:
                    eh = float(expires_hours)
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "有效期小时数格式不正确"})
                    return True
                if eh < 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "有效期不能为负数"})
                    return True
                if eh > 0:
                    expires_at = future_str(eh)
            elif body.get("expires_at"):
                expires_at = str(body["expires_at"]).strip()

            code = secrets.token_urlsafe(6).replace("-", "").replace("_", "")[:8]
            cur = conn.execute(
                """INSERT INTO share_links
                   (code, project_id, version_id, recipient, passcode, require_passcode, inject_watermark, watermark_text, notify_email, allow_annotations, annotate_notify_enabled, annotate_notify_members, annotate_notify_interval, carry_history_mode, is_active, max_views, expires_at, created_by, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                (code, project_id, version_id, recipient, passcode, require_passcode, inject_watermark, watermark_text, notify_email, allow_annotations, annotate_notify_enabled, annotate_notify_members, annotate_notify_interval, carry_mode, max_views, expires_at, user["id"], now_str()),
            )
            record_system_log(conn, user, "SHARE_CREATE", project_id, project["name"], recipient, f"为接收人「{recipient}」创建分享链接", self._client_ip())
            conn.commit()
            row = conn.execute("SELECT * FROM share_links WHERE id=?", (cur.lastrowid,)).fetchone()
            self._send_json(HTTPStatus.OK, {"ok": True, "item": dict(row)})
            return True

        if path == "/api/users":
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            body = self._read_json()
            username = (body.get("username") or "").strip()
            display_name = (body.get("display_name") or username).strip()
            role = body.get("role", "member")
            email = (body.get("email") or "").strip()
            sys_cfg = get_system_config(conn)
            raw_pwd = body.get("password") or ""
            password = raw_pwd if raw_pwd else sys_cfg["default_password"]
            if not username or len(password) < 6 or role not in ("admin", "member") or not valid_email(email):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写用户名、有效邮箱、角色和至少 6 位密码"})
                return True
            is_active = 1 if body.get("is_active") is True else 0
            must_change = 1 if (not raw_pwd or password == sys_cfg["default_password"]) else 0
            try:
                token = "hub_" + secrets.token_hex(20)
                cur = conn.execute(
                    """INSERT INTO users (username, display_name, role, email, password_hash, api_token, is_active, must_change_password, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (username, display_name, role, email, hash_password(password), token, is_active, must_change, now_str()),
                )
                record_system_log(conn, user, "USER_CREATE", None, "", username, f"新建账号 {display_name} ({username})", self._client_ip())
                conn.commit()
                self._send_json(HTTPStatus.OK, {"ok": True, "id": cur.lastrowid})
            except sqlite3.IntegrityError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"用户名 {username} 已存在"})
            return True

        if path == "/api/annotations":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            try:
                project_id = int(body.get("project_id") or 0)
            except (TypeError, ValueError):
                project_id = 0
            if not project_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请选择所属项目"})
                return True
            proj, _ = self._require_project_access(conn, user, project_id, manage=False)
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，无法新建反馈"})
                return True
            share_id = body.get("share_id")
            ver_id = proj["live_version_id"]
            if share_id not in (None, "", 0, "0"):
                try:
                    share_id = int(share_id)
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "分享链接参数不正确"})
                    return True
                srow = conn.execute("SELECT id, project_id, version_id FROM share_links WHERE id=?", (share_id,)).fetchone()
                if not srow or srow["project_id"] != project_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "分享链接不属于当前项目"})
                    return True
                if srow["version_id"]:
                    ver_id = srow["version_id"]
            else:
                share_id = None
            if not ver_id:
                vrow = conn.execute("SELECT id FROM versions WHERE project_id=? ORDER BY id DESC LIMIT 1", (project_id,)).fetchone()
                ver_id = vrow["id"] if vrow else None
            author_name = (body.get("author_name") or "").strip()[:40]
            if not author_name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写提出客户姓名"})
                return True
            content = (body.get("content") or "").strip()
            raw_html = (body.get("content_html") or "").strip()
            attachments = body.get("attachments") if isinstance(body.get("attachments"), list) else []
            snapshots = body.get("snapshots") if isinstance(body.get("snapshots"), list) else []
            if len(snapshots) > 10:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "最多上传 10 张聊天截图"})
                return True
            if not content and not raw_html and not attachments and not snapshots:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请至少填写反馈内容、上传截图或附件"})
                return True
            assignee_raw = body.get("assignee_id") or user["id"]
            try:
                assignee_id = int(assignee_raw)
            except (TypeError, ValueError):
                assignee_id = user["id"]
            arow = conn.execute("SELECT id, display_name, username FROM users WHERE id=? AND is_active=1", (assignee_id,)).fetchone()
            if not arow:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "所选处理人不存在或已禁用"})
                return True
            assignee_name = arow["display_name"] or arow["username"]
            status_val = body.get("status") if body.get("status") in ("open", "in_progress", "deferred", "backlog", "resolved") else "open"
            reply_note = (body.get("reply_note") or "").strip()[:1000]
            raw_cats = body.get("categories")
            clean_cats = []
            if isinstance(raw_cats, list):
                seen_c = set()
                for c in raw_cats:
                    cs = str(c).strip()[:20]
                    if cs and cs not in seen_c and len(clean_cats) < 10:
                        seen_c.add(cs)
                        clean_cats.append(cs)
            categories_json = json.dumps(clean_cats, ensure_ascii=False)
            ts = now_str()
            handled_by = assignee_name if status_val in ("in_progress", "deferred", "backlog", "resolved") or reply_note else ""
            handled_at = ts if handled_by else None
            cur = conn.execute(
                """INSERT INTO share_annotations
                   (project_id, origin_version_id, target_version_id, share_id, author_name, tool_type, color, shape_json, content, content_html, page_label, route_hash, viewport_w, viewport_h, status, reply_note, handled_by, handled_at, assignee_id, assignee_name, extra_snapshots_json, categories_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'pin', '#165DFF', '{}', ?, '', '微信/IM同步', '', 0, 0, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)""",
                (project_id, ver_id, ver_id, share_id, author_name, content, status_val, reply_note, handled_by, handled_at, assignee_id, assignee_name, categories_json, ts, ts),
            )
            aid = cur.lastrowid
            try:
                content, content_html = self._save_anno_rich_and_attachments(conn, aid, project_id, raw_html, content, attachments, keep_attachment_ids=None)
                saved_snaps = []
                cfg.SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
                for idx_s, data_url in enumerate(snapshots):
                    if not isinstance(data_url, str) or ";base64," not in data_url:
                        continue
                    header, b64 = data_url.split(";base64,", 1)
                    m_fmt = re.match(r"^data:image/(png|jpeg|jpg|webp)$", header.strip(), re.I)
                    if not m_fmt:
                        raise ValueError("截图仅支持 PNG、JPG、WebP 格式")
                    raw_b = base64.b64decode(b64, validate=True)
                    if len(raw_b) > 5 * 1024 * 1024:
                        raise ValueError("单张截图大小不能超过 5MB")
                    fmt = m_fmt.group(1).lower()
                    ext_s = "png" if fmt == "png" else ("webp" if fmt == "webp" else "jpg")
                    fname = f"{aid}.{ext_s}" if idx_s == 0 else f"{aid}_{idx_s}.{ext_s}"
                    (cfg.SNAPSHOTS_DIR / fname).write_bytes(raw_b)
                    saved_snaps.append(f"snapshots/{fname}")
            except ValueError as exc:
                conn.rollback()
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                return True
            first_snap = saved_snaps[0] if saved_snaps else ""
            extra_json = json.dumps(saved_snaps[1:], ensure_ascii=False)
            conn.execute(
                "UPDATE share_annotations SET content=?, content_html=?, snapshot_path=?, extra_snapshots_json=? WHERE id=?",
                (content, content_html, first_snap, extra_json, aid),
            )
            record_system_log(conn, user, "ANNOTATE_UPDATE", project_id, proj["name"], author_name, f"代用户录入反馈 #{aid}（{author_name}）", self._client_ip())
            conn.commit()
            row = conn.execute(
                """SELECT a.*, p.name AS project_name, COALESCE(p.is_archived,0) AS project_archived,
                          ov.label AS origin_version_label, ov.rev_num AS origin_rev_num,
                          tv.label AS target_version_label, tv.rev_num AS target_rev_num,
                          s.code AS share_code, s.recipient AS share_recipient
                   FROM share_annotations a
                   JOIN projects p ON a.project_id=p.id
                   LEFT JOIN versions ov ON a.origin_version_id=ov.id
                   LEFT JOIN versions tv ON a.target_version_id=tv.id
                   LEFT JOIN share_links s ON a.share_id=s.id
                   WHERE a.id=?""",
                (aid,),
            ).fetchone()
            att_map = self._load_annotation_attachments_map(conn, [aid])
            self._send_json(HTTPStatus.OK, {"ok": True, "item": self._format_annotation_row(dict(row), attachments=att_map.get(aid, []))})
            return True

        m_rep_post = re.fullmatch(r"/api/annotations/(\d+)/replies", path)
        if m_rep_post:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_rep_post.group(1))
            anno = conn.execute("SELECT id, project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not anno:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, anno["project_id"])
            if not proj:
                return True
            body = self._read_json()
            content = cfg.sanitize_rich_html((body.get("content") or "").strip())
            image_data = (body.get("image_data") or "").strip()
            plain_check = re.sub(r"<[^>]+>", "", content).replace("&nbsp;", " ").strip()
            has_inline_img = bool(re.search(r"<img\b[^>]*>", content, re.I))
            if not plain_check and not has_inline_img and not image_data:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写协同备注内容或插入图片"})
                return True

            # 提取富文本内嵌的多张 base64 图片，校验格式与体积后统一持久化为文件
            try:
                content_tpl, inline_imgs = cfg.extract_rich_inline_images(content, placeholder_prefix="__REPLY_IMG_", start_idx=0)
            except ValueError as err:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(err)})
                return True
            raw_img = None
            ext = "jpg"
            if image_data:
                m_img = re.match(r"^data:image/(png|jpeg|jpg|webp);base64,(.+)$", image_data, re.I | re.S)
                if not m_img:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "仅支持 PNG、JPG、WebP 格式图片"})
                    return True
                fmt = m_img.group(1).lower()
                ext = "png" if fmt == "png" else ("webp" if fmt == "webp" else "jpg")
                try:
                    raw_img = base64.b64decode(m_img.group(2), validate=True)
                except Exception:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "图片编码格式不正确"})
                    return True
                if len(raw_img) > 5 * 1024 * 1024:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "图片大小不能超过 5MB"})
                    return True
            author_name = user.get("display_name") or user.get("username") or "团队成员"
            cur = conn.execute(
                """INSERT INTO annotation_replies (annotation_id, project_id, user_id, author_name, content, image_path, created_at)
                   VALUES (?, ?, ?, ?, ?, '', ?)""",
                (aid, anno["project_id"], user["id"], author_name, "", now_str()),
            )
            rid = cur.lastrowid
            final_content = content_tpl
            if inline_imgs:
                cfg.SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
                for idx, ext_i, raw_b in inline_imgs:
                    (cfg.SNAPSHOTS_DIR / f"reply_{rid}_{idx}.{ext_i}").write_bytes(raw_b)
                    final_content = final_content.replace(f"__REPLY_IMG_{idx}__", f"/api/annotation-replies/{rid}/image/{idx}")
            rel_img = ""
            if raw_img is not None:
                cfg.SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
                rel_img = f"snapshots/reply_{rid}.{ext}"
                (cfg.DATA_DIR / rel_img).write_bytes(raw_img)
            conn.execute("UPDATE annotation_replies SET content=?, image_path=? WHERE id=?", (final_content, rel_img, rid))
            log_summary = plain_check[:50] if plain_check else "[图文协同]"
            record_system_log(conn, user, "ANNO_REPLY", anno["project_id"], proj["name"], f"#{aid}", f"添加内部协同备注：{log_summary}", self._client_ip())
            conn.commit()
            d = dict(conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone())
            d["has_image"] = bool(rel_img)
            d["image_url"] = f"/api/annotation-replies/{rid}/image" if rel_img else ""
            d["can_delete"] = True
            self._send_json(HTTPStatus.OK, {"ok": True, "item": d})
            return True

        if path == "/api/tokens":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            name = (body.get("name") or "").strip() or "CLI/MCP Token"
            if len(name) > 64:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Token 名称不能超过 64 个字符"})
                return True
            raw_token = "hub_" + secrets.token_urlsafe(24)
            token_prefix = raw_token[:10] + "..."
            token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            cur = conn.execute(
                "INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (user["id"], name, token_prefix, token_hash, now_str()),
            )
            conn.commit()
            self._send_json(HTTPStatus.OK, {
                "ok": True,
                "token": raw_token,
                "item": {
                    "id": cur.lastrowid,
                    "name": name,
                    "token_prefix": token_prefix,
                    "last_used_at": None,
                    "created_at": now_str(),
                },
            })
            return True

        if path == "/api/settings/smtp/test":
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            body = self._read_json()
            to_addr = (body.get("to") or user.get("email") or "").strip()
            if not valid_email(to_addr):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写有效的测试收件邮箱"})
                return True
            smtp_cfg = get_smtp_config(conn)
            if not smtp_cfg.get("enabled") or not smtp_cfg.get("host"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请先保存 SMTP 服务器配置"})
                return True
            sent_at = now_str()
            test_html = render_email_html(
                "SMTP 邮件配置测试成功",
                "标点（MarkDot）通知通道已就绪",
                f"""<p style="margin:0 0 14px">恭喜！当您收到这封邮件时，说明您的 SMTP 发信配置已正常工作，后续登录验证码、原型访问与客户标注提醒均可通过该通道发出。</p>
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#F7F8FA;border:1px solid #E5E6EB;border-radius:8px;font-size:13px">
                  <tr><td style="padding:10px 14px;color:#86909C;width:82px;border-bottom:1px solid #E5E6EB">收件邮箱</td><td style="padding:10px 14px;color:#1D2129;border-bottom:1px solid #E5E6EB">{html.escape(to_addr)}</td></tr>
                  <tr><td style="padding:10px 14px;color:#86909C">发送时间</td><td style="padding:10px 14px;color:#1D2129">{html.escape(sent_at)}</td></tr>
                </table>""",
            )
            mail_mod.send_email_async(smtp_cfg, [to_addr], "[标点] 邮件提醒测试", f"标点（MarkDot）测试邮件发送成功！发送时间：{sent_at}", html_body=test_html)
            self._send_json(HTTPStatus.OK, {"ok": True, "message": f"已触发测试邮件至 {to_addr}"})
            return True

        m_user = re.fullmatch(r"/api/users/(\d+)", path)
        if m_user:
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            uid = int(m_user.group(1))
            if uid == 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "初始系统管理员不可删除"})
                return True
            if uid == user["id"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "不能删除当前登录账号"})
                return True
            target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not target:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                return True
            owned = conn.execute("SELECT COUNT(*) FROM projects WHERE owner_id=?", (uid,)).fetchone()[0]
            if owned > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该用户仍是部分项目的主负责人，请先移交项目主负责人后再删除"})
                return True
            conn.execute("UPDATE versions SET uploaded_by=? WHERE uploaded_by=?", (user["id"], uid))
            conn.execute("UPDATE share_links SET created_by=? WHERE created_by=?", (user["id"], uid))
            conn.execute("DELETE FROM project_members WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            record_system_log(conn, user, "USER_DELETE", None, "", target["username"], f"删除账号 {target['display_name']} ({target['username']})", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_rep_del = re.fullmatch(r"/api/annotation-replies/(\d+)", path)
        if m_rep_del:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_del.group(1))
            rep = conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "协同备注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            if user["role"] != "admin" and rep["user_id"] != user["id"] and proj["owner_id"] != user["id"]:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "无权删除他人协同备注"})
                return True
            if rep["image_path"]:
                try:
                    (cfg.DATA_DIR / rep["image_path"]).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for extra_img in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                    extra_img.unlink(missing_ok=True)
            except Exception:
                pass
            conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_tok = re.fullmatch(r"/api/tokens/(\d+)", path)
        if m_tok:
            user = self._require_user(conn)
            if not user:
                return True
            tid = int(m_tok.group(1))
            row = conn.execute("SELECT id FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"])).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Token 不存在"})
                return True
            conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        return False

    def handle_admin_put_route(self, conn: sqlite3.Connection, path: str) -> bool:
        m_collab = re.fullmatch(r"/api/annotations/(\d+)/collab", path)
        if m_collab:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_collab.group(1))
            anno = conn.execute("SELECT id, project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not anno:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, anno["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            body = self._read_json()
            content = cfg.sanitize_rich_html((body.get("content") or "").strip())
            plain_check = re.sub(r"<[^>]+>", "", content).replace("&nbsp;", " ").strip()
            has_inline_img = bool(re.search(r"<img\b[^>]*>", content, re.I))
            existing = conn.execute(
                "SELECT * FROM annotation_replies WHERE annotation_id=? ORDER BY id DESC LIMIT 1",
                (aid,),
            ).fetchone()
            if not plain_check and not has_inline_img:
                if existing:
                    rid = existing["id"]
                    for old_f in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                        old_f.unlink(missing_ok=True)
                    if existing["image_path"]:
                        (cfg.DATA_DIR / existing["image_path"]).unlink(missing_ok=True)
                    conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
                    conn.commit()
                self._send_json(HTTPStatus.OK, {"ok": True, "collab": None})
                return True
            author_name = user.get("display_name") or user.get("username") or "团队成员"
            ts = now_str()
            if existing:
                rid = existing["id"]
                used_idxs = [int(x) for x in re.findall(rf"/api/annotation-replies/{rid}/image/(\d+)", content)]
                next_idx = (max(used_idxs) + 1) if used_idxs else 0
            else:
                cur = conn.execute(
                    """INSERT INTO annotation_replies (annotation_id, project_id, user_id, author_name, content, image_path, created_at)
                       VALUES (?, ?, ?, ?, '', '', ?)""",
                    (aid, anno["project_id"], user["id"], author_name, ts),
                )
                rid = cur.lastrowid
                used_idxs = []
                next_idx = 0
            try:
                content_tpl, inline_imgs = cfg.extract_rich_inline_images(content, placeholder_prefix="__REPLY_IMG_", start_idx=next_idx)
            except ValueError as err:
                if not existing:
                    conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(err)})
                return True
            final_content = content_tpl
            keep_idxs = set(used_idxs)
            if inline_imgs:
                cfg.SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
                for idx, ext_i, raw_b in inline_imgs:
                    (cfg.SNAPSHOTS_DIR / f"reply_{rid}_{idx}.{ext_i}").write_bytes(raw_b)
                    final_content = final_content.replace(f"__REPLY_IMG_{idx}__", f"/api/annotation-replies/{rid}/image/{idx}")
                    keep_idxs.add(idx)
            for old_f in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                m_idx = re.search(rf"reply_{rid}_(\d+)\.", old_f.name)
                if m_idx and int(m_idx.group(1)) not in keep_idxs:
                    old_f.unlink(missing_ok=True)
            conn.execute(
                "UPDATE annotation_replies SET user_id=?, author_name=?, content=?, created_at=? WHERE id=?",
                (user["id"], author_name, final_content, ts, rid),
            )
            log_summary = plain_check[:50] if plain_check else "[图文协同]"
            record_system_log(conn, user, "ANNO_REPLY", anno["project_id"], proj["name"], f"#{aid}", f"保存内部协同：{log_summary}", self._client_ip())
            conn.commit()
            d = dict(conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone())
            self._send_json(HTTPStatus.OK, {"ok": True, "collab": d})
            return True

        m_anno = re.fullmatch(r"/api/annotations/(\d+)", path)
        if m_anno:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_anno.group(1))
            row = conn.execute("SELECT * FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, row["project_id"], manage=False)
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            body = self._read_json()
            new_status = body.get("status") if body.get("status") in ("open", "in_progress", "deferred", "backlog", "resolved") else row["status"]
            reply_note = (body["reply_note"] if "reply_note" in body else row["reply_note"] or "").strip()
            internal_note = (body["internal_note"] if "internal_note" in body else (row["internal_note"] if "internal_note" in row.keys() else "") or "").strip()
            target_vid = body.get("target_version_id") if "target_version_id" in body else row["target_version_id"]
            assignee_id = row["assignee_id"] if "assignee_id" in row.keys() else None
            assignee_name = (row["assignee_name"] if "assignee_name" in row.keys() else "") or ""
            if "assignee_id" in body:
                raw_aid = body.get("assignee_id")
                if raw_aid in (None, "", 0, "0"):
                    assignee_id = None
                    assignee_name = ""
                else:
                    try:
                        uid_val = int(raw_aid)
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "任务负责人参数格式不正确"})
                        return True
                    u_row = conn.execute("SELECT id, username, display_name FROM users WHERE id=? AND is_active=1", (uid_val,)).fetchone()
                    if not u_row:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "指定的任务负责人不存在或已禁用"})
                        return True
                    assignee_id = u_row["id"]
                    assignee_name = u_row["display_name"] or u_row["username"]
            categories_json = (row["categories_json"] if "categories_json" in row.keys() else "[]") or "[]"
            if "categories" in body:
                raw_cats = body.get("categories")
                clean_cats = []
                if isinstance(raw_cats, list):
                    seen_c = set()
                    for c in raw_cats:
                        cs = str(c).strip()[:20]
                        if cs and cs not in seen_c and len(clean_cats) < 10:
                            seen_c.add(cs)
                            clean_cats.append(cs)
                categories_json = json.dumps(clean_cats, ensure_ascii=False)
            handled_by = user["display_name"] if new_status in ("in_progress", "resolved", "deferred", "backlog") else ""
            handled_at = now_str() if new_status in ("in_progress", "resolved", "deferred", "backlog") else None
            conn.execute(
                """UPDATE share_annotations
                   SET status=?, reply_note=?, internal_note=?, target_version_id=?, assignee_id=?, assignee_name=?, categories_json=?, handled_by=?, handled_at=?, updated_at=?
                   WHERE id=?""",
                (new_status, reply_note, internal_note, target_vid, assignee_id, assignee_name, categories_json, handled_by, handled_at, now_str(), aid),
            )
            act = "ANNOTATE_RESOLVE" if new_status == "resolved" and row["status"] != "resolved" else "ANNOTATE_UPDATE"
            status_word = "标记完成" if new_status == "resolved" else ("转为待用户补充" if new_status == "deferred" else ("转为后续迭代" if new_status == "backlog" else ("标记处理中" if new_status == "in_progress" else "更新")))
            detail = f"{status_word}标注 #{aid}：{(row['content'] or '')[:40]}"
            record_system_log(conn, user, act, row["project_id"], proj["name"], row["author_name"], detail, self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_proj = re.fullmatch(r"/api/projects/(\d+)", path)
        if m_proj:
            user = self._require_user(conn)
            if not user:
                return True
            pid = int(m_proj.group(1))
            proj, _ = self._require_project_access(conn, user, pid, manage=True)
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            body = self._read_json()
            name = (body.get("name") or "").strip()
            new_slug = (body.get("slug") if "slug" in body else proj["slug"]).strip()
            desc = (body.get("description") or "").strip()
            if not name or not re.fullmatch(r"[a-zA-Z0-9_-]{2,40}", new_slug):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "项目名称必填，标识需为 2~40 位字母/数字/横线"})
                return True
            new_owner_id = proj["owner_id"]
            if "owner_id" in body and body["owner_id"] is not None:
                req_owner_id = int(body["owner_id"])
                if req_owner_id != proj["owner_id"]:
                    if user["role"] != "admin":
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅平台管理员可修改项目主负责人"})
                        return True
                    cand = conn.execute("SELECT id FROM users WHERE id=? AND is_active=1", (req_owner_id,)).fetchone()
                    if not cand:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "指定的主负责人账号不存在或已禁用"})
                        return True
                    new_owner_id = req_owner_id
            old_slug = proj["slug"]
            if new_slug != old_slug:
                exists = conn.execute("SELECT id FROM projects WHERE slug=? AND id!=?", (new_slug, pid)).fetchone()
                if exists:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"项目标识 {new_slug} 已存在"})
                    return True
                old_dir = cfg.UPLOADS_DIR / old_slug
                new_dir = cfg.UPLOADS_DIR / new_slug
                if old_dir.exists():
                    if new_dir.exists():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"目标目录 {new_slug} 已存在"})
                        return True
                    old_dir.rename(new_dir)
                ver_rows = conn.execute("SELECT id, file_path FROM versions WHERE project_id=?", (pid,)).fetchall()
                old_prefix = f"uploads/{old_slug}/"
                new_prefix = f"uploads/{new_slug}/"
                for vr in ver_rows:
                    if vr["file_path"].startswith(old_prefix):
                        conn.execute(
                            "UPDATE versions SET file_path=? WHERE id=?",
                            (new_prefix + vr["file_path"][len(old_prefix):], vr["id"]),
                        )
            conn.execute(
                "UPDATE projects SET name=?, slug=?, description=?, owner_id=? WHERE id=?",
                (name, new_slug, desc, new_owner_id, pid),
            )
            if "member_ids" in body:
                member_ids = list(body.get("member_ids") or [])
                if new_owner_id != proj["owner_id"] and proj["owner_id"] not in member_ids:
                    member_ids.append(proj["owner_id"])
                self._sync_project_members(conn, pid, new_owner_id, member_ids)
            elif new_owner_id != proj["owner_id"]:
                conn.execute("DELETE FROM project_members WHERE project_id=? AND user_id=?", (pid, new_owner_id))
                conn.execute(
                    "INSERT OR IGNORE INTO project_members (project_id, user_id, created_at) VALUES (?, ?, ?)",
                    (pid, proj["owner_id"], now_str()),
                )
            record_system_log(conn, user, "PROJECT_UPDATE", pid, name, new_slug, f"更新项目《{name}》配置与成员", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        if path == "/api/auth/profile":
            user = self._require_user(conn)
            if not user:
                return True
            body = self._read_json()
            username = (body.get("username") or "").strip()
            display_name = (body.get("display_name") or "").strip()
            email = (body.get("email") or "").strip()
            if not username or not display_name or not valid_email(email):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写用户名、登录账号和有效邮箱"})
                return True
            try:
                conn.execute(
                    "UPDATE users SET username=?, display_name=?, email=? WHERE id=?",
                    (username, display_name, email, user["id"]),
                )
                record_system_log(conn, user, "PROFILE_UPDATE", None, "", username, f"更新个人资料：{display_name} ({username})", self._client_ip())
                conn.commit()
                updated = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
                safe = {k: updated[k] for k in ("id", "username", "display_name", "role", "email", "created_at")}
                self._send_json(HTTPStatus.OK, {"ok": True, "user": safe})
            except sqlite3.IntegrityError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"登录账号 {username} 已被占用"})
            return True

        if path == "/api/auth/email":
            cookie = self._cookies().get("hub_session")
            user = self._current_user(conn) if cookie and not self.headers.get("Authorization") else None
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "请先登录后台"})
                return True
            email = self._read_json().get("email")
            if not isinstance(email, str) or not valid_email(email.strip()):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写有效邮箱"})
                return True
            email = email.strip()
            conn.execute("UPDATE users SET email=? WHERE id=?", (email, user["id"]))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "email": email})
            return True

        m_ver = re.fullmatch(r"/api/versions/(\d+)", path)
        if m_ver:
            user = self._require_user(conn)
            if not user:
                return True
            vid = int(m_ver.group(1))
            cur_ver = conn.execute("SELECT * FROM versions WHERE id=?", (vid,)).fetchone()
            if not cur_ver:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "版本不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, cur_ver["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            body = self._read_json()
            raw_label = (body.get("label") or "").strip()
            if raw_label:
                parsed = parse_semver(raw_label)
                if not parsed:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "版本号格式需为 X.Y.Z（如 1.0.0）"})
                    return True
                prev_row = conn.execute(
                    "SELECT label FROM versions WHERE project_id=? AND rev_num<? ORDER BY rev_num DESC LIMIT 1",
                    (cur_ver["project_id"], cur_ver["rev_num"]),
                ).fetchone()
                next_row = conn.execute(
                    "SELECT label FROM versions WHERE project_id=? AND rev_num>? ORDER BY rev_num ASC LIMIT 1",
                    (cur_ver["project_id"], cur_ver["rev_num"]),
                ).fetchone()
                prev_ver = parse_semver(prev_row["label"]) if prev_row else None
                next_ver = parse_semver(next_row["label"]) if next_row else None
                if prev_ver and parsed <= prev_ver:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"版本号必须大于上一版本 {format_semver(prev_ver)}"})
                    return True
                if next_ver and parsed >= next_ver:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"版本号必须小于下一版本 {format_semver(next_ver)}"})
                    return True
                label = format_semver(parsed)
            else:
                label = cur_ver["label"]
            tags_str, is_milestone = normalize_tags(body.get("tags") if "tags" in body else cur_ver["tags"], bool(body.get("is_milestone")))
            changelog = (body.get("changelog") or "").strip()
            if not changelog:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写版本说明"})
                return True
            conn.execute("UPDATE versions SET label=?, is_milestone=?, tags=?, changelog=? WHERE id=?", (label, is_milestone, tags_str, changelog, vid))
            record_system_log(conn, user, "VERSION_UPDATE", proj["id"], proj["name"], label, f"编辑版本 {label}：{changelog[:80]}", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_share = re.fullmatch(r"/api/shares/(\d+)", path)
        if m_share:
            user = self._require_user(conn)
            if not user:
                return True
            sid = int(m_share.group(1))
            share = conn.execute("SELECT * FROM share_links WHERE id=?", (sid,)).fetchone()
            if not share:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "链接不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, share["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "所属项目已归档，分享链接不可再操作"})
                return True
            body = self._read_json()
            edit_keys = {
                "recipient", "require_passcode", "passcode", "expires_hours",
                "max_views", "inject_watermark", "watermark_text", "notify_email",
                "allow_annotations", "annotate_notify_enabled", "annotate_notify_members",
                "annotate_notify_interval", "carry_history_mode", "version_id",
            }
            if not any(k in body for k in edit_keys):
                is_active = 1 if body.get("is_active", share["is_active"]) else 0
                conn.execute("UPDATE share_links SET is_active=? WHERE id=?", (is_active, sid))
                state_txt = "恢复分享链接" if is_active else "失效分享链接"
                record_system_log(conn, user, "SHARE_UPDATE", share["project_id"], proj["name"] if proj else "", share["recipient"], f"{state_txt}（接收人：{share['recipient']}）", self._client_ip())
                conn.commit()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return True

            recipient = (body.get("recipient") if "recipient" in body else share["recipient"] or "").strip()
            if not recipient:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "接收人不能为空"})
                return True
            if len(recipient) > 100:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "接收人名称不能超过 100 个字符"})
                return True
            target_version_id = share["version_id"]
            if "version_id" in body and body.get("version_id") is not None:
                try:
                    target_version_id = int(body["version_id"])
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "版本 ID 格式不正确"})
                    return True
                ver_row = conn.execute(
                    "SELECT id FROM versions WHERE id=? AND project_id=?",
                    (target_version_id, share["project_id"]),
                ).fetchone()
                if not ver_row:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "目标版本不存在或不属于当前项目"})
                    return True
            req_code = 1 if body.get("require_passcode", share["require_passcode"]) else 0
            raw_passcode = (body.get("passcode") if "passcode" in body else share["passcode"] or "").strip()
            if req_code:
                passcode = raw_passcode or gen_passcode()
                if len(passcode) < 4 or len(passcode) > 32:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "分享码长度需在 4 到 32 个字符之间"})
                    return True
            else:
                passcode = ""
            try:
                max_views = int(body.get("max_views") if "max_views" in body and body.get("max_views") is not None else (share["max_views"] or 0))
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "最大访问次数必须为整数"})
                return True
            if max_views < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "最大访问次数不能为负数"})
                return True
            inject_wm = 1 if body.get("inject_watermark", share["inject_watermark"]) else 0
            watermark_text = (body.get("watermark_text") if "watermark_text" in body else (share["watermark_text"] or "")).strip()
            if len(watermark_text) > 100:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "自定义水印文字不能超过 100 个字符"})
                return True
            notify_email = 1 if body.get("notify_email", share["notify_email"]) else 0
            allow_ann = 1 if body.get("allow_annotations", share["allow_annotations"]) else 0
            ann_notify_enabled = 1 if body.get("annotate_notify_enabled", share["annotate_notify_enabled"] if "annotate_notify_enabled" in share.keys() else 1) else 0
            ann_notify_members = 1 if body.get("annotate_notify_members", share["annotate_notify_members"] if "annotate_notify_members" in share.keys() else 1) else 0
            default_interval = share["annotate_notify_interval"] if "annotate_notify_interval" in share.keys() and share["annotate_notify_interval"] is not None else 1800
            try:
                ann_notify_interval = int(body.get("annotate_notify_interval") if "annotate_notify_interval" in body and body.get("annotate_notify_interval") is not None else default_interval)
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "通知时间间隔必须为整数（秒）"})
                return True
            if ann_notify_interval < 1800 or ann_notify_interval > 604800:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "通知周期最小为 0.5 小时（1800 秒），最大 7 天"})
                return True
            raw_carry = body.get("carry_history_mode", share["carry_history_mode"])
            if raw_carry not in ("all", "none"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "沿用历史版本标注参数仅支持 all 或 none"})
                return True
            carry_mode = raw_carry
            expires_at = share["expires_at"] or ""
            if "expires_hours" in body and body.get("expires_hours") != "keep":
                eh = body.get("expires_hours")
                if eh in (None, "", 0, "0"):
                    expires_at = ""
                else:
                    try:
                        eh_val = int(eh)
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "有效期小时数必须为整数"})
                        return True
                    if eh_val < 0:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "有效期不能为负数"})
                        return True
                    expires_at = future_str(eh_val)
            is_active = 1 if body.get("is_active", share["is_active"]) else 0

            conn.execute(
                """UPDATE share_links
                   SET version_id=?, recipient=?, passcode=?, require_passcode=?, inject_watermark=?, watermark_text=?,
                       notify_email=?, allow_annotations=?, annotate_notify_enabled=?, annotate_notify_members=?, annotate_notify_interval=?,
                       carry_history_mode=?, is_active=?, max_views=?, expires_at=?
                   WHERE id=?""",
                (target_version_id, recipient, passcode, req_code, inject_wm, watermark_text, notify_email, allow_ann, ann_notify_enabled, ann_notify_members, ann_notify_interval, carry_mode, is_active, max_views, expires_at, sid),
            )
            record_system_log(conn, user, "SHARE_UPDATE", share["project_id"], proj["name"] if proj else "", recipient, f"编辑分享链接（接收人：{recipient}）", self._client_ip())
            conn.commit()
            updated = dict(conn.execute("SELECT * FROM share_links WHERE id=?", (sid,)).fetchone())
            self._send_json(HTTPStatus.OK, {"ok": True, "item": updated})
            return True

        m_user = re.fullmatch(r"/api/users/(\d+)", path)
        if m_user:
            admin = self._require_user(conn, admin_only=True)
            if not admin:
                return True
            uid = int(m_user.group(1))
            target_user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not target_user:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                return True
            body = self._read_json()
            sys_cfg = get_system_config(conn)
            if "email" in body and (not isinstance(body["email"], str) or not valid_email(body["email"].strip())):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请填写有效邮箱"})
                return True
            if "is_active" in body:
                if uid == 1 and not body["is_active"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "初始系统管理员不可禁用"})
                    return True
                if uid == admin["id"] and not body["is_active"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "不能禁用当前登录的管理员自己"})
                    return True
                conn.execute("UPDATE users SET is_active=? WHERE id=?", (1 if body["is_active"] else 0, uid))
            if body.get("password") or body.get("use_default_password"):
                if body.get("use_default_password") and uid == 1:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "初始系统管理员不支持重置为默认密码"})
                    return True
                new_pwd = sys_cfg["default_password"] if body.get("use_default_password") else body["password"]
                if len(new_pwd) < 6:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "密码至少 6 位"})
                    return True
                must_chg = 1 if (uid != 1 and new_pwd == sys_cfg["default_password"]) else 0
                conn.execute("UPDATE users SET password_hash=?, must_change_password=? WHERE id=?", (hash_password(new_pwd), must_chg, uid))
                if body.get("use_default_password"):
                    record_system_log(
                        conn,
                        admin,
                        "USER_RESET_PWD",
                        target=target_user["display_name"],
                        detail=f"已将账号 {target_user['username']} 密码重置为系统默认密码",
                        ip=self._client_ip(),
                    )
            if "username" in body or "email" in body or "display_name" in body or "role" in body:
                new_username = (body.get("username") if "username" in body else target_user["username"]).strip()
                if not new_username:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "登录账号不能为空"})
                    return True
                new_role = target_user["role"] if uid == 1 else (body.get("role") if body.get("role") in ("admin", "member") else target_user["role"])
                try:
                    conn.execute(
                        "UPDATE users SET username=?, display_name=?, email=?, role=? WHERE id=?",
                        (
                            new_username,
                            (body.get("display_name") or target_user["display_name"]).strip(),
                            (body.get("email") if "email" in body else target_user["email"]).strip(),
                            new_role,
                            uid,
                        ),
                    )
                except sqlite3.IntegrityError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"登录账号 {new_username} 已存在"})
                    return True
            conn.commit()
            if body.get("is_active") and body.get("send_activation_email") and not target_user["is_active"]:
                fresh = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                smtp_cfg = get_smtp_config(conn)
                if fresh and valid_email(fresh["email"]) and smtp_cfg.get("enabled") and smtp_cfg.get("host"):
                    login_url = f"{self._request_base_url(conn)}/admin"
                    default_pwd = sys_cfg["default_password"]
                    mail_body = (
                        f"您好 {fresh['display_name']}：\n\n"
                        f"您的标点（MarkDot）账号已激活，请使用以下信息登录：\n"
                        f"系统地址：{login_url}\n"
                        f"登录账号：{fresh['username']}\n"
                        f"默认密码：{default_pwd}\n\n"
                        f"首次使用默认密码登录后，系统将引导您修改个人密码。\n"
                    )
                    mail_html = render_email_html(
                        "账号已激活",
                        "欢迎使用标点（MarkDot）",
                        f"""<p style="margin:0 0 14px">您好，<strong>{html.escape(fresh['display_name'])}</strong>！您的平台账号已激活，请使用以下信息登录：</p>
                        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#F7F8FA;border:1px solid #E5E6EB;border-radius:6px;margin:0 0 18px;font-size:13px">
                          <tr><td style="padding:10px 14px;color:#86909C;width:88px;border-bottom:1px solid #E5E6EB">系统地址</td><td style="padding:10px 14px;border-bottom:1px solid #E5E6EB"><a href="{html.escape(login_url)}" style="color:#165DFF;text-decoration:none;word-break:break-all">{html.escape(login_url)}</a></td></tr>
                          <tr><td style="padding:10px 14px;color:#86909C;border-bottom:1px solid #E5E6EB">登录账号</td><td style="padding:10px 14px;border-bottom:1px solid #E5E6EB;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:600;color:#1D2129">{html.escape(fresh['username'])}</td></tr>
                          <tr><td style="padding:10px 14px;color:#86909C">默认密码</td><td style="padding:10px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:600;color:#165DFF">{html.escape(default_pwd)}</td></tr>
                        </table>
                        <div style="margin:0 0 16px;text-align:center">
                          <a href="{html.escape(login_url)}" style="display:inline-block;padding:11px 28px;background-color:#165DFF;color:#FFFFFF;text-decoration:none;border-radius:8px;font-weight:600;font-size:14px">立即登录标点</a>
                        </div>
                        <p style="margin:0;font-size:12px;color:#86909C">安全提示：首次使用默认密码登录后，系统将引导您修改为个人新密码。</p>""",
                    )
                    mail_mod.send_email_async(smtp_cfg, [fresh["email"]], "[标点] 账号激活通知", mail_body, html_body=mail_html)
            if body.get("use_default_password") and body.get("send_reset_email", True):
                fresh = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                smtp_cfg = get_smtp_config(conn)
                if fresh and valid_email(fresh["email"]) and smtp_cfg.get("enabled") and smtp_cfg.get("host"):
                    login_url = f"{self._request_base_url(conn)}/admin"
                    default_pwd = sys_cfg["default_password"]
                    mail_body = (
                        f"您好 {fresh['display_name']}：\n\n"
                        f"系统管理员已将您的标点（MarkDot）登录密码重置为系统默认密码，请使用以下信息登录：\n"
                        f"系统地址：{login_url}\n"
                        f"登录账号：{fresh['username']}\n"
                        f"默认密码：{default_pwd}\n\n"
                        f"使用默认密码登录后，系统将引导您修改为个人新密码。\n"
                    )
                    mail_html = render_email_html(
                        "密码已重置",
                        "系统管理员已重置您的登录密码",
                        f"""<p style="margin:0 0 14px">您好，<strong>{html.escape(fresh['display_name'])}</strong>！系统管理员已将您的登录密码重置为系统默认密码，请使用以下信息登录：</p>
                        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#F7F8FA;border:1px solid #E5E6EB;border-radius:6px;margin:0 0 18px;font-size:13px">
                          <tr><td style="padding:10px 14px;color:#86909C;width:88px;border-bottom:1px solid #E5E6EB">系统地址</td><td style="padding:10px 14px;border-bottom:1px solid #E5E6EB"><a href="{html.escape(login_url)}" style="color:#165DFF;text-decoration:none;word-break:break-all">{html.escape(login_url)}</a></td></tr>
                          <tr><td style="padding:10px 14px;color:#86909C;border-bottom:1px solid #E5E6EB">登录账号</td><td style="padding:10px 14px;border-bottom:1px solid #E5E6EB;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:600;color:#1D2129">{html.escape(fresh['username'])}</td></tr>
                          <tr><td style="padding:10px 14px;color:#86909C">默认密码</td><td style="padding:10px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:600;color:#165DFF">{html.escape(default_pwd)}</td></tr>
                        </table>
                        <div style="margin:0 0 16px;text-align:center">
                          <a href="{html.escape(login_url)}" style="display:inline-block;padding:11px 28px;background-color:#165DFF;color:#FFFFFF;text-decoration:none;border-radius:8px;font-weight:600;font-size:14px">立即登录标点</a>
                        </div>
                        <p style="margin:0;font-size:12px;color:#86909C">安全提示：使用默认密码登录后，系统将引导您修改为个人新密码。</p>""",
                    )
                    mail_mod.send_email_async(smtp_cfg, [fresh["email"]], "[标点] 密码重置通知", mail_body, html_body=mail_html)
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_rep_list = re.fullmatch(r"/api/annotations/(\d+)/replies", path)
        if m_rep_list:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_rep_list.group(1))
            anno = conn.execute("SELECT id, project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not anno:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, anno["project_id"])
            if not proj:
                return True
            rows = conn.execute(
                "SELECT id, annotation_id, project_id, user_id, author_name, content, image_path, created_at FROM annotation_replies WHERE annotation_id=? ORDER BY id ASC",
                (aid,),
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["has_image"] = bool(d.get("image_path"))
                d["image_url"] = f"/api/annotation-replies/{d['id']}/image" if d["has_image"] else ""
                d["can_delete"] = (user["role"] == "admin" or d["user_id"] == user["id"] or proj["owner_id"] == user["id"])
                items.append(d)
            collab = items[-1] if items else None
            self._send_json(HTTPStatus.OK, {"ok": True, "items": items, "collab": collab})
            return True

        m_rep_img = re.fullmatch(r"/api/annotation-replies/(\d+)/image(?:/(\d+))?", path)
        if m_rep_img:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_img.group(1))
            idx_str = m_rep_img.group(2)
            rep = conn.execute("SELECT id, project_id, image_path FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            fpath = None
            if idx_str is not None:
                for ext_cand in ("png", "jpg", "webp"):
                    cand = cfg.SNAPSHOTS_DIR / f"reply_{rid}_{int(idx_str)}.{ext_cand}"
                    if cand.is_file():
                        fpath = cand
                        break
            elif rep["image_path"]:
                fpath = cfg.DATA_DIR / rep["image_path"]
            if not fpath or not fpath.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片文件不存在"})
                return True
            ext = fpath.suffix.lower()
            ctype = "image/png" if ext == ".png" else ("image/webp" if ext == ".webp" else "image/jpeg")
            self._send_bytes(HTTPStatus.OK, fpath.read_bytes(), ctype)
            return True

        if path == "/api/tokens":
            user = self._require_user(conn)
            if not user:
                return True
            rows = conn.execute(
                "SELECT id, name, token_prefix, last_used_at, created_at FROM api_tokens WHERE user_id=? ORDER BY id DESC",
                (user["id"],),
            ).fetchall()
            self._send_json(HTTPStatus.OK, {"ok": True, "items": [dict(r) for r in rows]})
            return True

        if path == "/api/settings/system":
            admin = self._require_user(conn, admin_only=True)
            if not admin:
                return True
            body = self._read_json()
            old = get_system_config(conn)
            default_pwd = (body.get("default_password") or old["default_password"]).strip()
            if len(default_pwd) < 6:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "系统默认密码长度不能少于 6 位"})
                return True
            public_url = (body.get("public_base_url") or "").strip().rstrip("/")
            if public_url and not re.match(r"^https?://", public_url, re.IGNORECASE):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "对外访问地址需以 http:// 或 https:// 开头"})
                return True
            new_cfg = {"default_password": default_pwd, "public_base_url": public_url}
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('system_config', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(new_cfg, ensure_ascii=False),),
            )
            record_system_log(conn, admin, "SYSTEM_CONFIG", None, "", "system_config", f"更新系统配置（对外地址：{public_url or '自动识别'}）", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True, "config": new_cfg})
            return True

        if path == "/api/settings/smtp":
            admin = self._require_user(conn, admin_only=True)
            if not admin:
                return True
            body = self._read_json()
            old = get_smtp_config(conn)
            if not body.get("password") and old.get("password"):
                body["password"] = old["password"]
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('smtp', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(body, ensure_ascii=False),),
            )
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_user = re.fullmatch(r"/api/users/(\d+)", path)
        if m_user:
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            uid = int(m_user.group(1))
            if uid == 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "初始系统管理员不可删除"})
                return True
            if uid == user["id"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "不能删除当前登录账号"})
                return True
            target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not target:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                return True
            owned = conn.execute("SELECT COUNT(*) FROM projects WHERE owner_id=?", (uid,)).fetchone()[0]
            if owned > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该用户仍是部分项目的主负责人，请先移交项目主负责人后再删除"})
                return True
            conn.execute("UPDATE versions SET uploaded_by=? WHERE uploaded_by=?", (user["id"], uid))
            conn.execute("UPDATE share_links SET created_by=? WHERE created_by=?", (user["id"], uid))
            conn.execute("DELETE FROM project_members WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            record_system_log(conn, user, "USER_DELETE", None, "", target["username"], f"删除账号 {target['display_name']} ({target['username']})", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_rep_del = re.fullmatch(r"/api/annotation-replies/(\d+)", path)
        if m_rep_del:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_del.group(1))
            rep = conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "协同备注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            if user["role"] != "admin" and rep["user_id"] != user["id"] and proj["owner_id"] != user["id"]:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "无权删除他人协同备注"})
                return True
            if rep["image_path"]:
                try:
                    (cfg.DATA_DIR / rep["image_path"]).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for extra_img in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                    extra_img.unlink(missing_ok=True)
            except Exception:
                pass
            conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_tok = re.fullmatch(r"/api/tokens/(\d+)", path)
        if m_tok:
            user = self._require_user(conn)
            if not user:
                return True
            tid = int(m_tok.group(1))
            row = conn.execute("SELECT id FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"])).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Token 不存在"})
                return True
            conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        return False

    def handle_admin_delete_route(self, conn: sqlite3.Connection, path: str) -> bool:
        m_anno = re.fullmatch(r"/api/annotations/(\d+)", path)
        if m_anno:
            user = self._require_user(conn)
            if not user:
                return True
            aid = int(m_anno.group(1))
            row = conn.execute("SELECT * FROM share_annotations WHERE id=?", (aid,)).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "标注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, row["project_id"], manage=True)
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            self._cleanup_annotation_files(conn, aid, row["snapshot_path"], row["extra_snapshots_json"] if "extra_snapshots_json" in row.keys() else "[]")
            conn.execute("DELETE FROM share_annotations WHERE id=?", (aid,))
            record_system_log(conn, user, "ANNOTATE_DELETE", row["project_id"], proj["name"], row["author_name"], f"删除标注 #{aid}", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_proj = re.fullmatch(r"/api/projects/(\d+)", path)
        if m_proj:
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            pid = int(m_proj.group(1))
            proj = conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
            if not proj:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "项目不存在"})
                return True
            active_shares = conn.execute("SELECT COUNT(*) FROM share_links WHERE project_id=? AND is_active=1", (pid,)).fetchone()[0]
            if active_shares > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目存在生效中的分享链接，请先设为失效后再操作"})
                return True
            if not proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请先将项目归档后，再由管理员从已归档列表中删除"})
                return True
            live_cnt = conn.execute("SELECT COUNT(*) FROM versions WHERE project_id=? AND is_live=1", (pid,)).fetchone()[0]
            if live_cnt > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目存在线上版本，请先关闭线上开关再删除"})
                return True
            ver_files = conn.execute("SELECT file_path FROM versions WHERE project_id=?", (pid,)).fetchall()
            for vf in ver_files:
                fp = cfg.DATA_DIR / vf["file_path"]
                if fp.exists():
                    fp.unlink()
            snap_files = conn.execute("SELECT id, snapshot_path FROM share_annotations WHERE project_id=? AND snapshot_path!=''", (pid,)).fetchall()
            for sf in snap_files:
                sp = cfg.DATA_DIR / sf["snapshot_path"]
                if sp.exists():
                    sp.unlink()
                bg = cfg.DATA_DIR / f"snapshots/{sf['id']}_bg.jpg"
                if bg.exists():
                    bg.unlink()
            slug_dir = cfg.UPLOADS_DIR / proj["slug"]
            if slug_dir.exists() and not any(slug_dir.iterdir()):
                slug_dir.rmdir()
            conn.execute("DELETE FROM share_annotations WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM access_logs WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM system_logs WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM share_links WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM versions WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM project_members WHERE project_id=?", (pid,))
            conn.execute("DELETE FROM projects WHERE id=?", (pid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_ver = re.fullmatch(r"/api/versions/(\d+)", path)
        if m_ver:
            user = self._require_user(conn)
            if not user:
                return True
            vid = int(m_ver.group(1))
            ver = conn.execute("SELECT * FROM versions WHERE id=?", (vid,)).fetchone()
            if not ver:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "版本不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, ver["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该项目已归档，仅支持查看与下载"})
                return True
            if ver["is_live"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "线上版本不可删除，请先关闭线上开关"})
                return True
            fpath = cfg.DATA_DIR / ver["file_path"]
            if fpath.exists():
                fpath.unlink()
            conn.execute("DELETE FROM versions WHERE id=?", (vid,))
            if proj["live_version_id"] == vid:
                fallback = conn.execute(
                    "SELECT id FROM versions WHERE project_id=? AND is_live=1 ORDER BY rev_num DESC LIMIT 1",
                    (ver["project_id"],),
                ).fetchone()
                conn.execute(
                    "UPDATE projects SET live_version_id=? WHERE id=?",
                    (fallback["id"] if fallback else None, ver["project_id"]),
                )
            ver_tag = ver["label"] or f"r{ver['rev_num']}"
            record_system_log(conn, user, "VERSION_DELETE", proj["id"], proj["name"], ver_tag, f"删除版本 {ver_tag}", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_share = re.fullmatch(r"/api/shares/(\d+)", path)
        if m_share:
            user = self._require_user(conn)
            if not user:
                return True
            sid = int(m_share.group(1))
            share = conn.execute("SELECT * FROM share_links WHERE id=?", (sid,)).fetchone()
            if not share:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "链接不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, share["project_id"])
            if not proj:
                return True
            if proj["is_archived"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "所属项目已归档，分享链接不可再操作"})
                return True
            conn.execute("DELETE FROM share_links WHERE id=?", (sid,))
            record_system_log(conn, user, "SHARE_DELETE", share["project_id"], proj["name"] if proj else "", share["recipient"], f"删除分享链接（接收人：{share['recipient']}）", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True

        m_user = re.fullmatch(r"/api/users/(\d+)", path)
        if m_user:
            user = self._require_user(conn, admin_only=True)
            if not user:
                return True
            uid = int(m_user.group(1))
            if uid == 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "初始系统管理员不可删除"})
                return True
            if uid == user["id"]:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "不能删除当前登录账号"})
                return True
            target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not target:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                return True
            owned = conn.execute("SELECT COUNT(*) FROM projects WHERE owner_id=?", (uid,)).fetchone()[0]
            if owned > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该用户仍是部分项目的主负责人，请先移交项目主负责人后再删除"})
                return True
            conn.execute("UPDATE versions SET uploaded_by=? WHERE uploaded_by=?", (user["id"], uid))
            conn.execute("UPDATE share_links SET created_by=? WHERE created_by=?", (user["id"], uid))
            conn.execute("DELETE FROM project_members WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            record_system_log(conn, user, "USER_DELETE", None, "", target["username"], f"删除账号 {target['display_name']} ({target['username']})", self._client_ip())
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_rep_del = re.fullmatch(r"/api/annotation-replies/(\d+)", path)
        if m_rep_del:
            user = self._require_user(conn)
            if not user:
                return True
            rid = int(m_rep_del.group(1))
            rep = conn.execute("SELECT * FROM annotation_replies WHERE id=?", (rid,)).fetchone()
            if not rep:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "协同备注不存在"})
                return True
            proj, _ = self._require_project_access(conn, user, rep["project_id"])
            if not proj:
                return True
            if user["role"] != "admin" and rep["user_id"] != user["id"] and proj["owner_id"] != user["id"]:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "无权删除他人协同备注"})
                return True
            if rep["image_path"]:
                try:
                    (cfg.DATA_DIR / rep["image_path"]).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for extra_img in cfg.SNAPSHOTS_DIR.glob(f"reply_{rid}_*"):
                    extra_img.unlink(missing_ok=True)
            except Exception:
                pass
            conn.execute("DELETE FROM annotation_replies WHERE id=?", (rid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        m_tok = re.fullmatch(r"/api/tokens/(\d+)", path)
        if m_tok:
            user = self._require_user(conn)
            if not user:
                return True
            tid = int(m_tok.group(1))
            row = conn.execute("SELECT id FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"])).fetchone()
            if not row:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Token 不存在"})
                return True
            conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
            conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return True
        return False
