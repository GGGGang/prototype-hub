"""外部分享访客端路由 Mixin（/s/<code> 预览、验证、快照、标注 CRUD 与行为追踪）。"""

import base64
import hmac
import json
import re
import secrets
import sqlite3
import time
from datetime import datetime
from http import HTTPStatus
from pathlib import Path
from urllib.parse import quote

from . import config as cfg
from . import db as db_mod
from . import html_inject as inj
from . import mailer as mail_mod


class ShareRoutesMixin:
    def _render_verify_page(self, code: str, title: str, recipient: str, status_msg: str, blocked: bool = False) -> str:
        tpl = (cfg.BASE_DIR / "verify.html").read_text(encoding="utf-8")
        state = {
            "code": code,
            "title": title,
            "recipient": recipient,
            "statusMsg": status_msg,
            "blocked": blocked,
        }
        return tpl.replace("__VERIFY_STATE__", json.dumps(state, ensure_ascii=False).replace("<", "\\u003c"), 1)

    def _check_share_status(self, share: dict, ignore_max_views: bool = False):
        if not share:
            return False, "分享链接不存在或已被删除"
        if not share["is_active"]:
            return False, "该分享链接已被管理员设为失效"
        if share["expires_at"]:
            try:
                exp = datetime.strptime(share["expires_at"], "%Y-%m-%d %H:%M:%S")
                if cfg.local_now() > exp:
                    return False, "该分享链接已超过有效期"
            except Exception:
                pass
        if not ignore_max_views and share["max_views"] and share["view_count"] >= share["max_views"]:
            return False, "该分享链接已达到最大访问次数上限"
        return True, ""

    def _load_annotation_attachments_map(self, conn: sqlite3.Connection, anno_ids: list) -> dict:
        if not anno_ids:
            return {}
        placeholders = ",".join("?" for _ in anno_ids)
        rows = conn.execute(
            f"SELECT id, annotation_id, filename, mime_type, size_bytes, created_at FROM annotation_attachments WHERE annotation_id IN ({placeholders}) ORDER BY id ASC",
            anno_ids,
        ).fetchall()
        att_map = {}
        for r in rows:
            d = dict(r)
            att_map.setdefault(d["annotation_id"], []).append(d)
        return att_map

    def _format_annotation_row(self, row: dict, share_id: int = None, share_code: str = None, attachments: list = None) -> dict:
        aid = row.get("id")
        row["has_snapshot"] = bool(row.get("snapshot_path"))
        extra_snaps = []
        try:
            raw_extra = json.loads(row.get("extra_snapshots_json") or "[]")
            if isinstance(raw_extra, list):
                extra_snaps = [x for x in raw_extra if isinstance(x, str) and x]
        except Exception:
            extra_snaps = []
        row["snapshot_count"] = (1 + len(extra_snaps)) if row["has_snapshot"] else len(extra_snaps)
        row["origin_version_label"] = row.get("origin_version_label") or (f"#{row['origin_rev_num']}" if row.get("origin_rev_num") else "")
        row["target_version_label"] = row.get("target_version_label") or (f"#{row['target_rev_num']}" if row.get("target_rev_num") else "")
        raw_html = row.get("content_html") or ""
        if raw_html and aid:
            prefix = f"/s/{quote(share_code)}/inline/{aid}/" if share_code else f"/api/annotations/{aid}/inline/"
            raw_html = re.sub(r"__ANNO_IMG_(\d+)__", lambda m: f"{prefix}{m.group(1)}", raw_html)
        row["content_html"] = raw_html
        formatted_atts = []
        for a in (attachments or []):
            url = f"/s/{quote(share_code)}/attachments/{a['id']}" if share_code else f"/api/annotation-attachments/{a['id']}"
            formatted_atts.append({
                "id": a["id"],
                "filename": a["filename"],
                "mime_type": a.get("mime_type") or "application/octet-stream",
                "size_bytes": int(a.get("size_bytes") or 0),
                "url": url,
            })
        row["attachments"] = formatted_atts
        if share_id is not None:
            is_own = row.get("share_id") == share_id
            row["is_inherited"] = not is_own
            row["can_edit"] = bool(is_own and row.get("status") in ("open", "deferred"))
            row["can_delete"] = bool(is_own and row.get("status") == "open")
            row.pop("internal_note", None)
            row.pop("assignee_id", None)
            row.pop("assignee_name", None)
            row.pop("categories_json", None)
            row.pop("categories", None)
        else:
            raw_cats = row.pop("categories_json", "[]") or "[]"
            try:
                parsed_cats = json.loads(raw_cats)
                row["categories"] = [str(c).strip() for c in parsed_cats if str(c).strip()] if isinstance(parsed_cats, list) else []
            except Exception:
                row["categories"] = []
        return row

    def _authorize_share_visitor(self, conn: sqlite3.Connection, code: str):
        share = conn.execute(
            """SELECT s.*, p.name AS project_name, p.live_version_id, p.is_archived AS project_archived
               FROM share_links s
               JOIN projects p ON s.project_id=p.id
               WHERE s.code=?""",
            (code,),
        ).fetchone()
        if not share:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "分享链接不存在"})
            return None, False
        share_d = dict(share)
        is_platform_user = self._current_user(conn) is not None
        valid, reason = self._check_share_status(share_d)
        if not valid:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": reason})
            return None, is_platform_user
        if share_d["require_passcode"]:
            c = self._cookies()
            cookie_name = f"hub_share_{code}"
            authorized = False
            if cookie_name in c:
                payload = cfg.verify_signed_value(c[cookie_name].value, self.server.secret_key)
                if payload == f"{share_d['id']}:{code}":
                    authorized = True
            if not authorized and not is_platform_user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "请先验证分享提取码"})
                return None, is_platform_user
        return share_d, is_platform_user

    def _query_share_annotations(self, conn: sqlite3.Connection, share_d: dict, mode: str) -> list:
        sid = share_d["id"]
        pid = share_d["project_id"]
        sql = """SELECT a.*, ov.label AS origin_version_label, ov.rev_num AS origin_rev_num,
                        tv.label AS target_version_label, tv.rev_num AS target_rev_num
                 FROM share_annotations a
                 LEFT JOIN versions ov ON a.origin_version_id=ov.id
                 LEFT JOIN versions tv ON a.target_version_id=tv.id
                 WHERE a.project_id=?"""
        params = [pid]
        if mode == "none":
            sql += " AND a.share_id=?"
            params.append(sid)
        sql += " ORDER BY CASE WHEN a.share_id=? THEN 0 ELSE 1 END, a.id ASC"
        params.append(sid)
        raw_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        att_map = self._load_annotation_attachments_map(conn, [r["id"] for r in raw_rows])
        return [
            self._format_annotation_row(r, share_id=sid, share_code=share_d.get("code"), attachments=att_map.get(r["id"], []))
            for r in raw_rows
        ]

    def _resolve_snapshot_file(self, row: dict, idx: int = 0, is_bg: bool = False):
        if is_bg:
            sp = cfg.DATA_DIR / f"snapshots/{row['id']}_bg.jpg"
            if not sp.exists() and row.get("snapshot_path"):
                sp = cfg.DATA_DIR / row["snapshot_path"]
        elif idx <= 0:
            if not row.get("snapshot_path"):
                return None, "image/jpeg"
            sp = cfg.DATA_DIR / row["snapshot_path"]
        else:
            try:
                extras = json.loads(row.get("extra_snapshots_json") or "[]")
            except Exception:
                extras = []
            if not isinstance(extras, list) or idx - 1 >= len(extras):
                return None, "image/jpeg"
            sp = cfg.DATA_DIR / extras[idx - 1]
        if not sp or not sp.exists():
            return None, "image/jpeg"
        ext = sp.suffix.lower()
        ctype = "image/png" if ext == ".png" else ("image/webp" if ext == ".webp" else "image/jpeg")
        return sp, ctype

    def _cleanup_annotation_files(self, conn: sqlite3.Connection, aid: int, snapshot_path: str = "", extra_snapshots_json: str = "[]") -> None:
        if snapshot_path:
            sp = cfg.DATA_DIR / snapshot_path
            if sp.exists():
                sp.unlink()
            bg = cfg.DATA_DIR / f"snapshots/{aid}_bg.jpg"
            if bg.exists():
                bg.unlink()
        try:
            extras = json.loads(extra_snapshots_json or "[]")
        except Exception:
            extras = []
        if isinstance(extras, list):
            for ep in extras:
                if isinstance(ep, str) and ep:
                    try:
                        (cfg.DATA_DIR / ep).unlink(missing_ok=True)
                    except Exception:
                        pass
        for f in cfg.SNAPSHOTS_DIR.glob(f"anno_inline_{aid}_*"):
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass
        for ar in conn.execute("SELECT stored_path FROM annotation_attachments WHERE annotation_id=?", (aid,)).fetchall():
            if ar["stored_path"]:
                try:
                    (cfg.DATA_DIR / ar["stored_path"]).unlink(missing_ok=True)
                except Exception:
                    pass

    def _save_anno_rich_and_attachments(
        self,
        conn: sqlite3.Connection,
        aid: int,
        project_id: int,
        raw_html: str,
        plain_content: str,
        new_attachments: list,
        keep_attachment_ids=None,
    ):
        """清洗保存客户富文本内嵌图及附件，并保持 content 纯文本兼容。"""
        content_html = ""
        if raw_html:
            cleaned = cfg.sanitize_rich_html(raw_html)
            restored = re.sub(
                rf'(?:https?://[^/"\']+)?(?:/s/[^/]+/inline/{aid}/|/api/annotations/{aid}/inline/)(\d+)',
                r"__ANNO_IMG_\1__",
                cleaned,
            )
            used_existing = {int(m) for m in re.findall(r"__ANNO_IMG_(\d+)__", restored)}
            next_idx = (max(used_existing) + 1) if used_existing else 0
            tpl, inline_imgs = cfg.extract_rich_inline_images(restored, placeholder_prefix="__ANNO_IMG_", start_idx=next_idx, max_count=10)
            final_used = {int(m) for m in re.findall(r"__ANNO_IMG_(\d+)__", tpl)}
            if len(final_used) > 10:
                raise ValueError("单条标注最多插入 10 张图片")
            for idx_i, ext_i, raw_b in inline_imgs:
                (cfg.SNAPSHOTS_DIR / f"anno_inline_{aid}_{idx_i}.{ext_i}").write_bytes(raw_b)
            for old_f in cfg.SNAPSHOTS_DIR.glob(f"anno_inline_{aid}_*"):
                m_idx = re.search(rf"anno_inline_{aid}_(\d+)\.", old_f.name)
                if m_idx and int(m_idx.group(1)) not in final_used:
                    old_f.unlink(missing_ok=True)
            content_html = tpl
            if not plain_content:
                plain_content = cfg.rich_html_to_text(content_html)
        else:
            for old_f in cfg.SNAPSHOTS_DIR.glob(f"anno_inline_{aid}_*"):
                old_f.unlink(missing_ok=True)

        if keep_attachment_ids is not None:
            keep_set = {int(x) for x in keep_attachment_ids if str(x).isdigit()}
            existing = conn.execute("SELECT id, stored_path FROM annotation_attachments WHERE annotation_id=?", (aid,)).fetchall()
            for er in existing:
                if er["id"] not in keep_set:
                    if er["stored_path"]:
                        (cfg.DATA_DIR / er["stored_path"]).unlink(missing_ok=True)
                    conn.execute("DELETE FROM annotation_attachments WHERE id=?", (er["id"],))
        kept_cnt = conn.execute("SELECT COUNT(*) FROM annotation_attachments WHERE annotation_id=?", (aid,)).fetchone()[0]
        if kept_cnt + len(new_attachments) > 5:
            raise ValueError("单条标注最多上传 5 个附件")

        att_dir = cfg.DATA_DIR / "anno_attachments"
        att_dir.mkdir(parents=True, exist_ok=True)
        ts = cfg.now_str()
        for item in new_attachments:
            if not isinstance(item, dict):
                continue
            fname = Path((item.get("filename") or "附件").strip()).name[:120] or "附件"
            mime = (item.get("mime_type") or "application/octet-stream").strip()[:120]
            data_url = item.get("data_url") or ""
            if ";base64," not in data_url:
                raise ValueError(f"附件 {fname} 编码格式不正确")
            _, b64 = data_url.split(";base64,", 1)
            try:
                raw_bytes = base64.b64decode(b64, validate=True)
            except Exception:
                raise ValueError(f"附件 {fname} 解析失败")
            if not raw_bytes:
                raise ValueError(f"附件 {fname} 内容为空")
            if len(raw_bytes) > 10 * 1024 * 1024:
                raise ValueError(f"附件 {fname} 超过 10MB 限制")
            suffix = Path(fname).suffix.lower()
            safe_suffix = suffix if re.fullmatch(r"\.[a-z0-9]{1,10}", suffix) else ""
            disk_name = f"{aid}_{secrets.token_hex(6)}{safe_suffix}"
            (att_dir / disk_name).write_bytes(raw_bytes)
            conn.execute(
                """INSERT INTO annotation_attachments (annotation_id, project_id, filename, mime_type, size_bytes, stored_path, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (aid, project_id, fname, mime, len(raw_bytes), f"anno_attachments/{disk_name}", ts),
            )
        return plain_content, content_html

    def _save_snapshot_b64(self, anno_id: int, data_url: str, suffix: str = "") -> str:
        if not data_url or not isinstance(data_url, str) or ";base64," not in data_url:
            return ""
        try:
            header, b64 = data_url.split(";base64,", 1)
            if not header.startswith("data:image/"):
                return ""
            raw = base64.b64decode(b64, validate=True)
            if not raw or len(raw) > 5 * 1024 * 1024:
                return ""
            rel = f"snapshots/{anno_id}{suffix}.jpg"
            (cfg.DATA_DIR / rel).write_bytes(raw)
            return rel
        except Exception:
            return ""

    def _render_review_page(self, share_id: int, code: str, project_name: str, ver_tag: str, recipient: str) -> str:
        tpl = cfg.REVIEW_HTML_PATH.read_text(encoding="utf-8")
        raw_token = cfg.sign_value(f"raw:{share_id}:{int(time.time())+30}", self.server.secret_key)
        page_cfg = json.dumps(
            {
                "code": code,
                "projectName": project_name,
                "versionLabel": ver_tag,
                "recipient": recipient,
                "rawToken": raw_token,
            },
            ensure_ascii=False,
        )
        return tpl.replace("</head>", f"<script>window.__REVIEW_CONFIG__={page_cfg};</script></head>", 1)

    def _handle_share_get(self, code: str, raw: bool = False, raw_token: str = "") -> None:
        conn = db_mod.get_db()
        try:
            share = conn.execute(
                """SELECT s.*, p.name AS project_name, p.live_version_id
                   FROM share_links s
                   JOIN projects p ON s.project_id=p.id
                   WHERE s.code=?""",
                (code,),
            ).fetchone()
            ip = self._client_ip()
            ua = self.headers.get("User-Agent", "")

            if not share:
                self._send_html(HTTPStatus.NOT_FOUND, self._render_verify_page(code, "原型分享", "", "该分享链接不存在或已被删除", blocked=True))
                return

            share_d = dict(share)
            is_platform_user = self._current_user(conn) is not None
            raw_authorized = False
            if raw and raw_token:
                rp = cfg.verify_signed_value(raw_token, self.server.secret_key)
                if rp and rp.startswith(f"raw:{share_d['id']}:"):
                    try:
                        if int(rp.split(":", 2)[2]) >= int(time.time()):
                            raw_authorized = True
                    except Exception:
                        pass
            valid, reason = self._check_share_status(share_d, ignore_max_views=raw_authorized)
            if not valid:
                if not is_platform_user:
                    db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], share_d["version_id"], share_d["recipient"], "BLOCKED", ip, ua, reason)
                    conn.commit()
                self._send_html(HTTPStatus.FORBIDDEN, self._render_verify_page(code, share_d["project_name"], share_d["recipient"], reason, blocked=True))
                return

            if share_d["require_passcode"]:
                c = self._cookies()
                cookie_name = f"hub_share_{code}"
                authorized = False
                if cookie_name in c:
                    payload = cfg.verify_signed_value(c[cookie_name].value, self.server.secret_key)
                    if payload == f"{share_d['id']}:{code}":
                        authorized = True
                if not authorized:
                    self._send_html(HTTPStatus.OK, self._render_verify_page(code, share_d["project_name"], share_d["recipient"], "", blocked=False))
                    return

            target_vid = share_d["version_id"] or share_d["live_version_id"]
            if not target_vid:
                self._send_html(HTTPStatus.NOT_FOUND, self._render_verify_page(code, share_d["project_name"], share_d["recipient"], "该项目尚未发布任何原型版本", blocked=True))
                return

            ver = conn.execute("SELECT * FROM versions WHERE id=?", (target_vid,)).fetchone()
            if not ver or not (cfg.DATA_DIR / ver["file_path"]).exists():
                self._send_html(HTTPStatus.NOT_FOUND, self._render_verify_page(code, share_d["project_name"], share_d["recipient"], "目标原型版本文件不存在", blocked=True))
                return

            ver_tag = ver["label"] or f"#{ver['rev_num']}"
            use_shell = bool(share_d.get("allow_annotations", 1)) and cfg.REVIEW_HTML_PATH.exists()
            should_count = (not is_platform_user) and (not raw or not use_shell)
            if should_count:
                counted = conn.execute(
                    """UPDATE share_links SET view_count=view_count+1, last_viewed_at=?
                       WHERE id=? AND is_active=1 AND (max_views=0 OR view_count<max_views)""",
                    (cfg.now_str(), share_d["id"]),
                )
                if not counted.rowcount:
                    reason = "分享链接已失效或达到访问次数上限"
                    db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], ver["id"], share_d["recipient"], "BLOCKED", ip, ua, reason)
                    conn.commit()
                    self._send_html(HTTPStatus.FORBIDDEN, self._render_verify_page(code, share_d["project_name"], share_d["recipient"], reason, blocked=True))
                    return
                db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], ver["id"], share_d["recipient"], "VIEW_HTML", ip, ua, f"打开版本 {ver_tag}")
                conn.commit()
                if not share_d["require_passcode"] and not raw:
                    mail_mod.send_share_visit_notify(conn, share_d, ip, ua)

            if not raw and use_shell:
                shell_html = self._render_review_page(share_d["id"], code, share_d["project_name"], ver_tag, share_d["recipient"])
                self._send_html(HTTPStatus.OK, shell_html)
                return

            proto_html = (cfg.DATA_DIR / ver["file_path"]).read_text(encoding="utf-8")
            if share_d["inject_watermark"]:
                wm_text = (share_d.get("watermark_text") or "").strip() or share_d["recipient"]
                proto_html = inj.inject_recipient_watermark(proto_html, wm_text, ver_tag)
            track_token = cfg.sign_value(f"{share_d['id']}:{ver['id']}:{int(time.time())+86400}", self.server.secret_key)
            proto_html = inj.inject_activity_tracker(proto_html, code, track_token)
            self._send_html(HTTPStatus.OK, proto_html, {"Content-Security-Policy": "sandbox allow-scripts allow-downloads allow-modals"})
        finally:
            conn.close()

    def _handle_share_verify(self, code: str) -> None:
        ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")
        key = (ip, code)
        now_ts = time.time()

        with cfg.BRUTE_FORCE_LOCK:
            rec = cfg.BRUTE_FORCE_STATE.get(key)
            if rec and rec["locked_until"] > now_ts:
                remain = max(1, int(rec["locked_until"] - now_ts) + 1)
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "message": f"尝试次数过多，请 {remain} 秒后重试"}, {"Retry-After": str(remain)})
                return
            if rec and rec["locked_until"]:
                cfg.BRUTE_FORCE_STATE.pop(key, None)

        conn = db_mod.get_db()
        try:
            share = conn.execute(
                """SELECT s.*, p.name AS project_name, u.email AS creator_email
                   FROM share_links s
                   JOIN projects p ON s.project_id=p.id
                   LEFT JOIN users u ON s.created_by=u.id
                   WHERE s.code=?""",
                (code,),
            ).fetchone()
            if not share:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "分享链接不存在"})
                return

            share_d = dict(share)
            is_platform_user = self._current_user(conn) is not None
            valid, reason = self._check_share_status(share_d)
            if not valid:
                if not is_platform_user:
                    db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], share_d["version_id"], share_d["recipient"], "BLOCKED", ip, ua, reason)
                    conn.commit()
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": reason})
                return

            body = self._read_json()
            input_code = (body.get("passcode") or "").strip()
            if share_d["require_passcode"] and not hmac.compare_digest(input_code.upper().encode("utf-8"), (share_d["passcode"] or "").upper().encode("utf-8")):
                with cfg.BRUTE_FORCE_LOCK:
                    rec = cfg.BRUTE_FORCE_STATE.setdefault(key, {"fails": 0, "locked_until": 0})
                    rec["fails"] += 1
                    fails = rec["fails"]
                    if fails >= cfg.LOCK_THRESHOLD:
                        rec["locked_until"] = now_ts + cfg.LOCK_SECONDS
                if not is_platform_user:
                    db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], share_d["version_id"], share_d["recipient"], "VERIFY_FAIL", ip, ua, f"分享码错误 (第{fails}次)")
                    conn.commit()
                msg = f"分享码错误，连续错误 {cfg.LOCK_THRESHOLD} 次将锁定 10 分钟" if fails < cfg.LOCK_THRESHOLD else "错误次数过多，已锁定 10 分钟"
                if fails >= cfg.LOCK_THRESHOLD:
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "message": msg}, {"Retry-After": str(cfg.LOCK_SECONDS)})
                else:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": msg})
                return

            with cfg.BRUTE_FORCE_LOCK:
                cfg.BRUTE_FORCE_STATE.pop(key, None)

            if not is_platform_user:
                db_mod.record_access_log(conn, share_d["id"], share_d["project_id"], share_d["version_id"], share_d["recipient"], "VERIFY_OK", ip, ua, "分享码验证通过")
                conn.commit()
                mail_mod.send_share_visit_notify(conn, share_d, ip, ua)

            cookie_val = cfg.sign_value(f"{share_d['id']}:{code}", self.server.secret_key)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                {"Set-Cookie": self._cookie(f"hub_share_{code}", cookie_val, f"/s/{code}", 86400)},
            )
        finally:
            conn.close()

    def _handle_share_track(self, code: str) -> None:
        try:
            body = self._read_json()
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False})
            return
        token = body.get("token") or ""
        detail = (body.get("detail") or "").strip()[:120]
        payload = cfg.verify_signed_value(token, self.server.secret_key)
        if not payload or not detail:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False})
            return
        parts = payload.split(":")
        if len(parts) != 3 or int(parts[2]) < int(time.time()):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False})
            return
        sid, vid = int(parts[0]), int(parts[1])
        ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")
        conn = db_mod.get_db()
        try:
            share = conn.execute("SELECT id, project_id, recipient, is_active FROM share_links WHERE id=? AND code=?", (sid, code)).fetchone()
            if not share or not share["is_active"]:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False})
                return
            if self._current_user(conn) is None:
                db_mod.record_access_log(conn, share["id"], share["project_id"], vid, share["recipient"], "ACTION", ip, ua, detail)
                conn.commit()
            self._send_json(HTTPStatus.OK, {"ok": True})
        finally:
            conn.close()

    def handle_share_get_route(self, path: str, qs: dict) -> bool:
        if path.startswith("/s/") and path.count("/") == 2:
            self._handle_share_get(path[3:].strip(), raw=False)
            return True
        m_share_raw = re.fullmatch(r"/s/([^/]+)/raw", path)
        if m_share_raw:
            self._handle_share_get(m_share_raw.group(1), raw=True, raw_token=qs.get("rt", [""])[0].strip())
            return True
        m_share_annos = re.fullmatch(r"/s/([^/]+)/annotations", path)
        if m_share_annos:
            conn = db_mod.get_db()
            try:
                share_d, _ = self._authorize_share_visitor(conn, m_share_annos.group(1))
                if not share_d:
                    return True
                mode = share_d.get("carry_history_mode") or "all"
                self._send_json(HTTPStatus.OK, {"ok": True, "items": self._query_share_annotations(conn, share_d, mode)})
            finally:
                conn.close()
            return True
        m_share_snap = re.fullmatch(r"/s/([^/]+)/snapshots/(\d+)(_bg)?\.jpg", path)
        if m_share_snap:
            conn = db_mod.get_db()
            try:
                share_d, _ = self._authorize_share_visitor(conn, m_share_snap.group(1))
                if not share_d:
                    return True
                aid = int(m_share_snap.group(2))
                is_bg = bool(m_share_snap.group(3))
                idx_raw = qs.get("idx", ["0"])[0].strip()
                idx_i = int(idx_raw) if idx_raw.isdigit() else 0
                row = conn.execute("SELECT id, project_id, snapshot_path, extra_snapshots_json FROM share_annotations WHERE id=?", (aid,)).fetchone()
                if not row or row["project_id"] != share_d["project_id"]:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "快照不存在"})
                    return True
                sp, ctype = self._resolve_snapshot_file(dict(row), idx=idx_i, is_bg=is_bg)
                if not sp:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "快照文件不存在"})
                    return True
                self._send_bytes(HTTPStatus.OK, sp.read_bytes(), ctype)
            finally:
                conn.close()
            return True
        m_share_inline = re.fullmatch(r"/s/([^/]+)/inline/(\d+)/(\d+)", path)
        if m_share_inline:
            conn = db_mod.get_db()
            try:
                share_d, _ = self._authorize_share_visitor(conn, m_share_inline.group(1))
                if not share_d:
                    return True
                aid, idx_i = int(m_share_inline.group(2)), int(m_share_inline.group(3))
                row = conn.execute("SELECT project_id FROM share_annotations WHERE id=?", (aid,)).fetchone()
                if not row or row["project_id"] != share_d["project_id"]:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片不存在"})
                    return True
                for ext_i, ctype in (("png", "image/png"), ("jpg", "image/jpeg"), ("webp", "image/webp")):
                    fp = cfg.SNAPSHOTS_DIR / f"anno_inline_{aid}_{idx_i}.{ext_i}"
                    if fp.exists():
                        self._send_bytes(HTTPStatus.OK, fp.read_bytes(), ctype)
                        return True
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "图片文件不存在"})
            finally:
                conn.close()
            return True
        m_share_att = re.fullmatch(r"/s/([^/]+)/attachments/(\d+)", path)
        if m_share_att:
            conn = db_mod.get_db()
            try:
                share_d, _ = self._authorize_share_visitor(conn, m_share_att.group(1))
                if not share_d:
                    return True
                att_id = int(m_share_att.group(2))
                att = conn.execute("SELECT * FROM annotation_attachments WHERE id=?", (att_id,)).fetchone()
                if not att or att["project_id"] != share_d["project_id"]:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "附件不存在"})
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
            finally:
                conn.close()
            return True
        return False

    def handle_share_post_route(self, path: str) -> bool:
        m_verify = re.fullmatch(r"/s/([^/]+)/verify", path)
        if m_verify:
            self._handle_share_verify(m_verify.group(1))
            return True
        m_track = re.fullmatch(r"/s/([^/]+)/track", path)
        if m_track:
            self._handle_share_track(m_track.group(1))
            return True
        m_anno_post = re.fullmatch(r"/s/([^/]+)/annotations", path)
        if m_anno_post:
            conn = db_mod.get_db()
            try:
                share_d, is_platform_user = self._authorize_share_visitor(conn, m_anno_post.group(1))
                if not share_d:
                    return True
                if not share_d.get("allow_annotations", 1):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "该分享链接未开启客户备注功能"})
                    return True
                body = self._read_json()
                content = (body.get("content") or "").strip()
                raw_html = (body.get("content_html") or "").strip()
                new_attachments = body.get("attachments") if isinstance(body.get("attachments"), list) else []
                snap_data = body.get("snapshot_data") or ""
                shape_obj = body.get("shape") if isinstance(body.get("shape"), dict) else {}
                if not content and not raw_html and not new_attachments and not snap_data and not shape_obj:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请添加标记、说明或附件"})
                    return True
                tool_type = body.get("tool_type") if body.get("tool_type") in ("pin", "rect", "arrow", "brush") else "pin"
                color = (body.get("color") or "#165DFF").strip()[:16]
                shape_json = json.dumps(shape_obj, ensure_ascii=False)
                author_name = (body.get("author_name") or share_d["recipient"] or "访客").strip()[:40]
                page_label = (body.get("page_label") or "").strip()[:100]
                route_hash = (body.get("route_hash") or "").strip()[:300]
                vw, vh = int(body.get("viewport_w") or 0), int(body.get("viewport_h") or 0)
                ver_id = share_d["version_id"] or share_d["live_version_id"]
                ts = cfg.now_str()
                cur = conn.execute(
                    """INSERT INTO share_annotations
                       (project_id, origin_version_id, target_version_id, share_id, author_name, tool_type, color, shape_json, content, content_html, page_label, route_hash, viewport_w, viewport_h, status, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, 'open', ?, ?)""",
                    (share_d["project_id"], ver_id, ver_id, share_d["id"], author_name, tool_type, color, shape_json, content, page_label, route_hash, vw, vh, ts, ts),
                )
                aid = cur.lastrowid
                try:
                    content, content_html = self._save_anno_rich_and_attachments(conn, aid, share_d["project_id"], raw_html, content, new_attachments, keep_attachment_ids=None)
                except ValueError as exc:
                    conn.rollback()
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return True
                snap_rel = self._save_snapshot_b64(aid, snap_data)
                conn.execute(
                    "UPDATE share_annotations SET content=?, content_html=?, snapshot_path=? WHERE id=?",
                    (content, content_html, snap_rel, aid),
                )
                if body.get("raw_snapshot_data"):
                    self._save_snapshot_b64(aid, body.get("raw_snapshot_data"), "_bg")
                if not is_platform_user:
                    db_mod.record_access_log(
                        conn, share_d["id"], share_d["project_id"], ver_id, share_d["recipient"],
                        "ANNOTATE", self._client_ip(), self.headers.get("User-Agent", ""),
                        f"[{mail_mod._TOOL_LABELS.get(tool_type,'标记')}] {content[:80]}",
                    )
                conn.commit()
                if share_d.get("annotate_notify_enabled", 1):
                    mail_mod.ANNOTATION_DIGEST.enqueue(
                        share_d["id"],
                        {"id": aid, "author_name": author_name, "tool_type": tool_type, "color": color, "page_label": page_label, "content": content, "created_at": ts},
                        self._request_base_url(conn),
                        interval_seconds=share_d.get("annotate_notify_interval", 300),
                    )
                row = conn.execute(
                    """SELECT a.*, ov.label AS origin_version_label, ov.rev_num AS origin_rev_num
                       FROM share_annotations a
                       LEFT JOIN versions ov ON a.origin_version_id=ov.id
                       WHERE a.id=?""",
                    (aid,),
                ).fetchone()
                att_map = self._load_annotation_attachments_map(conn, [aid])
                self._send_json(HTTPStatus.OK, {"ok": True, "item": self._format_annotation_row(dict(row), share_id=share_d["id"], share_code=share_d.get("code"), attachments=att_map.get(aid, []))})
            finally:
                conn.close()
            return True
        m_reopen = re.fullmatch(r"/s/([^/]+)/annotations/(\d+)/reopen", path)
        if m_reopen:
            conn = db_mod.get_db()
            try:
                share_d, is_platform_user = self._authorize_share_visitor(conn, m_reopen.group(1))
                if not share_d:
                    return True
                aid = int(m_reopen.group(2))
                row = conn.execute("SELECT * FROM share_annotations WHERE id=?", (aid,)).fetchone()
                if not row or row["share_id"] != share_d["id"]:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅可操作当前分享链接下的备注"})
                    return True
                if row["status"] != "deferred":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "仅待用户补充状态的标注可移交待处理"})
                    return True
                body = self._read_json()
                note = (body.get("note") or "").strip()[:300]
                ts = cfg.now_str()
                new_content = row["content"] or ""
                if note:
                    new_content = (new_content + ("\n" if new_content else "") + f"[已补充说明] {note}").strip()
                conn.execute(
                    "UPDATE share_annotations SET status='open', content=?, handled_by='', handled_at=NULL, updated_at=? WHERE id=?",
                    (new_content, ts, aid),
                )
                actor = row["author_name"] or share_d["recipient"] or "访客"
                log_msg = f"待用户补充 #{aid} 已确认办理完成并移交待处理" + (f"（{note}）" if note else "")
                db_mod.record_access_log(
                    conn, share_d["id"], share_d["project_id"], row["origin_version_id"] or share_d["version_id"],
                    share_d["recipient"], "ANNOTATE", self._client_ip(), self.headers.get("User-Agent", ""), log_msg,
                )
                db_mod.record_system_log(
                    conn, {"id": None, "username": actor, "display_name": actor},
                    "ANNOTATE_UPDATE", share_d["project_id"], share_d["project_name"], actor, log_msg, self._client_ip(),
                )
                conn.commit()
                self._send_json(HTTPStatus.OK, {"ok": True})
            finally:
                conn.close()
            return True
        return False

    def handle_share_put_route(self, conn: sqlite3.Connection, path: str) -> bool:
        m_share_anno = re.fullmatch(r"/s/([^/]+)/annotations/(\d+)", path)
        if not m_share_anno:
            return False
        share_d, _ = self._authorize_share_visitor(conn, m_share_anno.group(1))
        if not share_d:
            return True
        aid = int(m_share_anno.group(2))
        row = conn.execute("SELECT * FROM share_annotations WHERE id=?", (aid,)).fetchone()
        if not row or row["share_id"] != share_d["id"]:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅可编辑当前分享链接下提交的备注"})
            return True
        if row["status"] not in ("open", "deferred"):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "内部团队已标记完成，不可修改"})
            return True
        body = self._read_json()
        author_name = (body.get("author_name") or row["author_name"] or share_d["recipient"] or "访客").strip()[:40]
        content = (body["content"] if "content" in body else row["content"] or "").strip()
        has_html_field = "content_html" in body
        raw_html = (body.get("content_html") or "").strip() if has_html_field else (row["content_html"] or "")
        new_attachments = body.get("new_attachments") if isinstance(body.get("new_attachments"), list) else []
        keep_ids = body.get("keep_attachment_ids") if isinstance(body.get("keep_attachment_ids"), list) else None
        if has_html_field or new_attachments or keep_ids is not None:
            try:
                content, content_html = self._save_anno_rich_and_attachments(
                    conn, aid, share_d["project_id"], raw_html, content, new_attachments, keep_attachment_ids=keep_ids
                )
            except ValueError as exc:
                conn.rollback()
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                return True
        else:
            content_html = row["content_html"] or ""
        tool_type = body.get("tool_type") if body.get("tool_type") in ("pin", "rect", "arrow", "brush") else row["tool_type"]
        color = (body.get("color") or row["color"] or "#165DFF").strip()[:16]
        shape_json = json.dumps(body["shape"], ensure_ascii=False) if isinstance(body.get("shape"), dict) else row["shape_json"]
        snap_rel = row["snapshot_path"]
        if body.get("snapshot_data"):
            saved = self._save_snapshot_b64(aid, body.get("snapshot_data"))
            if saved:
                snap_rel = saved
        conn.execute(
            "UPDATE share_annotations SET author_name=?, content=?, content_html=?, tool_type=?, color=?, shape_json=?, snapshot_path=?, updated_at=? WHERE id=?",
            (author_name, content, content_html, tool_type, color, shape_json, snap_rel, cfg.now_str(), aid),
        )
        conn.commit()
        self._send_json(HTTPStatus.OK, {"ok": True})
        return True

    def handle_share_delete_route(self, conn: sqlite3.Connection, path: str) -> bool:
        m_share_anno = re.fullmatch(r"/s/([^/]+)/annotations/(\d+)", path)
        if not m_share_anno:
            return False
        share_d, _ = self._authorize_share_visitor(conn, m_share_anno.group(1))
        if not share_d:
            return True
        aid = int(m_share_anno.group(2))
        row = conn.execute("SELECT * FROM share_annotations WHERE id=?", (aid,)).fetchone()
        if not row or row["share_id"] != share_d["id"]:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "仅可删除当前分享链接下提交的备注"})
            return True
        if row["status"] != "open":
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "内部团队已标记完成，不可删除"})
            return True
        self._cleanup_annotation_files(conn, aid, row["snapshot_path"], row["extra_snapshots_json"] if "extra_snapshots_json" in row.keys() else "[]")
        conn.execute("DELETE FROM share_annotations WHERE id=?", (aid,))
        conn.commit()
        self._send_json(HTTPStatus.OK, {"ok": True})
        return True
