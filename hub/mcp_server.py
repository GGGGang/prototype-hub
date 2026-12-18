"""Prototype Hub 远程 MCP Server（Streamable HTTP / JSON-RPC 2.0）。"""

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timedelta
from http import HTTPStatus

from .config import UPLOADS_DIR, now_str

MAX_PUBLISH_BYTES = 20 * 1024 * 1024
from .db import record_system_log

REMOTE_MCP_TOOLS = [
    {
        "name": "list_projects",
        "description": "查询当前 Token 有权限的项目列表及线上版本信息",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_archived": {"type": "boolean", "description": "是否包含已归档项目", "default": False},
            },
        },
    },
    {
        "name": "list_versions",
        "description": "查询指定项目的版本历史（版本号 rev、语义化标签 label、变更说明、是否线上）。发布新版本前应先调用此工具获取当前最新 label，遵循 SemVer 规则递增（日常小改 +0.0.1、功能迭代 +0.1.0、重大版本 +1.0.0）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string", "description": "项目 slug"},
            },
            "required": ["project_slug"],
        },
    },
    {
        "name": "list_shares",
        "description": "查询指定项目的分享链接列表（分享码、接收人、当前绑定版本、状态）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string", "description": "项目 slug"},
            },
            "required": ["project_slug"],
        },
    },
    {
        "name": "list_annotations",
        "description": "拉取客户标注内容说明（标注类型、页面位置、文字说明、状态、回复等）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string", "description": "项目 slug"},
                "version_id": {"type": "integer", "description": "按版本 ID 过滤（可选）"},
                "status": {"type": "string", "description": "按状态过滤，如 open / resolved（可选）"},
            },
            "required": ["project_slug"],
        },
    },
    {
        "name": "publish_prototype",
        "description": "推送单文件 HTML 到指定项目生成新版本，可选设为线上或顺带更新指定分享链接。调用前请先通过 list_versions 获取当前最新版本号，按 SemVer（major.minor.patch）递增生成大于当前版本的 label，并根据本阶段改动自动生成清晰的 changelog。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string", "description": "项目 slug"},
                "html": {"type": "string", "description": "单文件 HTML 源码内容"},
                "label": {"type": "string", "description": "版本标签，如 1.2.0"},
                "changelog": {"type": "string", "description": "变更说明"},
                "git_branch": {"type": "string", "description": "Git 分支名称（可选）"},
                "git_commit": {"type": "string", "description": "Git 短 Commit（可选）"},
                "set_live": {"type": "boolean", "description": "是否设为线上版本", "default": False},
                "share_codes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "顺带更新版本的分享码列表（可选）",
                },
            },
            "required": ["project_slug", "html", "changelog"],
        },
    },
    {
        "name": "update_share_version",
        "description": "修改指定分享链接绑定的版本（支持按分享码或分享 ID）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "share_code": {"type": "string", "description": "分享码"},
                "share_id": {"type": "integer", "description": "分享链接 ID"},
                "version_id": {"type": "integer", "description": "目标版本 ID"},
            },
            "required": ["version_id"],
        },
    },
    {
        "name": "create_share",
        "description": "为指定项目的线上版本创建新的外部分享链接，返回分享链接地址与提取码",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_slug": {"type": "string", "description": "项目 slug"},
                "version_id": {"type": "integer", "description": "目标线上版本 ID"},
                "recipient": {"type": "string", "description": "接收人名称"},
                "require_passcode": {"type": "boolean", "description": "是否需要提取码（默认 true）", "default": True},
                "passcode": {"type": "string", "description": "自定义提取码（4-32位，留空自动生成）"},
                "expires_hours": {"type": "integer", "description": "有效期小时数（默认 168 即 7 天，0 表示永久）", "default": 168},
                "max_views": {"type": "integer", "description": "最大访问次数（0 为不限）", "default": 0},
                "inject_watermark": {"type": "boolean", "description": "是否显示水印（默认 true）", "default": True},
                "watermark_text": {"type": "string", "description": "自定义水印文字（留空默认显示接收人）"},
                "notify_email": {"type": "boolean", "description": "访问时是否邮件提醒组成员", "default": False},
                "allow_annotations": {"type": "boolean", "description": "是否允许客户在线标注（默认 true）", "default": True},
                "carry_history_mode": {"type": "string", "description": "沿用历史版本标注：all 或 none", "default": "all"},
            },
            "required": ["project_slug", "version_id", "recipient"],
        },
    },
]


def _resolve_accessible_project(conn: sqlite3.Connection, user: dict, slug: str) -> dict:
    s = (slug or "").strip()
    if not s:
        raise ValueError("project_slug 不能为空")
    proj = conn.execute("SELECT * FROM projects WHERE slug=?", (s,)).fetchone()
    if not proj:
        raise PermissionError(f"未找到项目或无访问权限: {s}")
    if user["role"] != "admin" and proj["owner_id"] != user["id"]:
        mem = conn.execute(
            "SELECT 1 FROM project_members WHERE project_id=? AND user_id=?",
            (proj["id"], user["id"]),
        ).fetchone()
        if not mem:
            raise PermissionError(f"无权访问项目: {s}")
    return dict(proj)


def execute_remote_tool(handler, conn: sqlite3.Connection, user: dict, name: str, args: dict):
    if name == "list_projects":
        include_archived = bool(args.get("include_archived", False))
        where = "" if include_archived else "WHERE p.is_archived=0"
        if user["role"] != "admin":
            cond = "(p.owner_id=? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id=p.id AND pm.user_id=?))"
            where = f"{where} AND {cond}" if where else f"WHERE {cond}"
            params = (user["id"], user["id"])
        else:
            params = ()
        rows = conn.execute(
            f"""SELECT p.id, p.slug, p.name, p.description, p.owner_id, p.live_version_id, p.is_archived, p.created_at,
                       v.rev_num AS live_rev, v.label AS live_label
                FROM projects p LEFT JOIN versions v ON p.live_version_id=v.id
                {where} ORDER BY p.id DESC""",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    if name == "list_versions":
        proj = _resolve_accessible_project(conn, user, args.get("project_slug", ""))
        rows = conn.execute(
            """SELECT id, project_id, rev_num, label, is_milestone, is_live, tags, changelog, source, git_branch, git_commit, created_at
               FROM versions WHERE project_id=? ORDER BY rev_num DESC""",
            (proj["id"],),
        ).fetchall()
        return [dict(r) for r in rows]

    if name == "list_shares":
        proj = _resolve_accessible_project(conn, user, args.get("project_slug", ""))
        rows = conn.execute(
            """SELECT s.id, s.code, s.project_id, s.version_id, s.recipient, s.require_passcode,
                      s.inject_watermark, s.watermark_text, s.is_active, s.max_views, s.view_count,
                      s.expires_at, s.created_at, v.label AS version_label, v.rev_num AS version_rev
               FROM share_links s LEFT JOIN versions v ON s.version_id=v.id
               WHERE s.project_id=? ORDER BY s.id DESC""",
            (proj["id"],),
        ).fetchall()
        return [dict(r) for r in rows]

    if name == "list_annotations":
        proj = _resolve_accessible_project(conn, user, args.get("project_slug", ""))
        sql = """SELECT a.id, a.project_id, a.origin_version_id, a.target_version_id, a.author_name,
                        a.tool_type, a.content, a.page_label, a.status, a.reply_note, a.created_at
                 FROM share_annotations a WHERE a.project_id=?"""
        params = [proj["id"]]
        if args.get("version_id"):
            sql += " AND (a.origin_version_id=? OR a.target_version_id=?)"
            params.extend([int(args["version_id"]), int(args["version_id"])])
        if args.get("status"):
            sql += " AND a.status=?"
            params.append(str(args["status"]).strip())
        sql += " ORDER BY a.id DESC"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]

    if name == "update_share_version":
        vid = args.get("version_id")
        if not vid or int(vid) <= 0:
            raise ValueError("version_id 必须为正整数")
        vid = int(vid)
        sid = args.get("share_id")
        if sid:
            share = conn.execute("SELECT * FROM share_links WHERE id=?", (int(sid),)).fetchone()
        else:
            code = (args.get("share_code") or "").strip()
            if not code:
                raise ValueError("必须提供 share_code 或 share_id")
            share = conn.execute("SELECT * FROM share_links WHERE code=?", (code,)).fetchone()
        if not share:
            raise PermissionError("未找到分享链接或无访问权限")
        proj = conn.execute("SELECT * FROM projects WHERE id=?", (share["project_id"],)).fetchone()
        if not proj:
            raise PermissionError("所属项目不存在")
        _resolve_accessible_project(conn, user, proj["slug"])
        ver = conn.execute("SELECT id FROM versions WHERE id=? AND project_id=?", (vid, proj["id"])).fetchone()
        if not ver:
            raise ValueError("目标版本不存在或不属于当前项目")
        conn.execute("UPDATE share_links SET version_id=? WHERE id=?", (vid, share["id"]))
        record_system_log(conn, user, "SHARE_UPDATE", proj["id"], proj["name"], share["recipient"], f"MCP 切换分享链接版本为 #{vid}", handler._client_ip())
        conn.commit()
        return {"ok": True, "item": dict(conn.execute("SELECT * FROM share_links WHERE id=?", (share["id"],)).fetchone())}

    if name == "publish_prototype":
        proj = _resolve_accessible_project(conn, user, args.get("project_slug", ""))
        if proj["is_archived"]:
            raise ValueError("该项目已归档，请先恢复后再发布")
        html = args.get("html") or ""
        if not html.strip():
            raise ValueError("html 内容不能为空")
        raw_bytes = html.encode("utf-8")
        if len(raw_bytes) > MAX_PUBLISH_BYTES:
            raise ValueError("HTML 文件体积超出限制")
        changelog = (args.get("changelog") or "").strip()
        if not changelog:
            raise ValueError("changelog 不能为空")
        label = (args.get("label") or "").strip()[:40]
        set_live = 1 if args.get("set_live", False) else 0
        git_branch = (args.get("git_branch") or "").strip()[:60]
        git_commit = (args.get("git_commit") or "").strip()[:12]

        next_rev = (conn.execute("SELECT COALESCE(MAX(rev_num), 0) FROM versions WHERE project_id=?", (proj["id"],)).fetchone()[0]) + 1
        if not label:
            label = f"{next_rev}.0.0"
        sha_hex = hashlib.sha256(raw_bytes).hexdigest()
        rel_path = f"uploads/{proj['slug']}_r{next_rev}_{sha_hex[:8]}.html"
        (UPLOADS_DIR.parent / rel_path).write_bytes(raw_bytes)

        cur = conn.execute(
            """INSERT INTO versions
               (project_id, rev_num, label, is_milestone, is_live, tags, changelog, source, git_commit, git_branch, sha256, file_size, file_path, uploaded_by, created_at)
               VALUES (?, ?, ?, 0, ?, '', ?, 'MCP', ?, ?, ?, ?, ?, ?, ?)""",
            (proj["id"], next_rev, label, set_live, changelog, git_commit, git_branch, sha_hex, len(raw_bytes), rel_path, user["id"], now_str()),
        )
        new_vid = cur.lastrowid
        if set_live:
            conn.execute("UPDATE projects SET live_version_id=? WHERE id=?", (new_vid, proj["id"]))
        record_system_log(conn, user, "VERSION_PUBLISH", proj["id"], proj["name"], label, f"MCP 发布版本 {label}：{changelog}", handler._client_ip())

        updated_shares = []
        for code in (args.get("share_codes") or []):
            c = str(code).strip()
            if c:
                sh = conn.execute("SELECT id FROM share_links WHERE code=? AND project_id=?", (c, proj["id"])).fetchone()
                if sh:
                    conn.execute("UPDATE share_links SET version_id=? WHERE id=?", (new_vid, sh["id"]))
                    updated_shares.append(dict(conn.execute("SELECT * FROM share_links WHERE id=?", (sh["id"],)).fetchone()))
        conn.commit()
        ver_row = dict(conn.execute("SELECT * FROM versions WHERE id=?", (new_vid,)).fetchone())
        return {"ok": True, "version": ver_row, "updated_shares": updated_shares}

    if name == "create_share":
        proj = _resolve_accessible_project(conn, user, args.get("project_slug", ""))
        if proj["is_archived"]:
            raise ValueError("该项目已归档，请先恢复后再创建分享")
        vid = int(args.get("version_id") or 0)
        ver = conn.execute("SELECT id, is_live FROM versions WHERE id=? AND project_id=?", (vid, proj["id"])).fetchone()
        if not ver or not ver["is_live"]:
            raise ValueError("目标版本不存在、不属于当前项目或未开启线上状态")
        recipient = (args.get("recipient") or "").strip()
        if not recipient or len(recipient) > 100:
            raise ValueError("接收人名称不能为空且不能超过 100 个字符")
        req_code = 1 if args.get("require_passcode", True) else 0
        passcode = (args.get("passcode") or "").strip()
        if req_code:
            if not passcode:
                passcode = "".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(4))
            elif len(passcode) < 4 or len(passcode) > 32:
                raise ValueError("分享码长度需在 4 到 32 个字符之间")
        else:
            passcode = ""
        max_views = int(args.get("max_views") or 0)
        if max_views < 0:
            raise ValueError("最大访问次数不能为负数")
        eh = args.get("expires_hours", 168)
        expires_at = None
        if eh is not None and float(eh) > 0:
            expires_at = (datetime.now() + timedelta(hours=float(eh))).strftime("%Y-%m-%d %H:%M:%S")
        inject_wm = 1 if args.get("inject_watermark", True) else 0
        wm_text = (args.get("watermark_text") or "").strip()[:100]
        notify_email = 1 if args.get("notify_email", False) else 0
        allow_ann = 1 if args.get("allow_annotations", True) else 0
        carry_mode = args.get("carry_history_mode", "all")
        if carry_mode not in ("all", "none"):
            raise ValueError("carry_history_mode 仅支持 all 或 none")

        code = secrets.token_urlsafe(6).replace("-", "").replace("_", "")[:8]
        cur = conn.execute(
            """INSERT INTO share_links
               (code, project_id, version_id, recipient, passcode, require_passcode, inject_watermark, watermark_text, notify_email, allow_annotations, carry_history_mode, is_active, max_views, expires_at, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
            (code, proj["id"], vid, recipient, passcode, req_code, inject_wm, wm_text, notify_email, allow_ann, carry_mode, max_views, expires_at, user["id"], now_str()),
        )
        record_system_log(conn, user, "SHARE_CREATE", proj["id"], proj["name"], recipient, f"MCP 为接收人「{recipient}」创建分享链接", handler._client_ip())
        conn.commit()
        item = dict(conn.execute("SELECT * FROM share_links WHERE id=?", (cur.lastrowid,)).fetchone())
        return {"ok": True, "item": item, "share_path": f"/s/{code}"}

    raise ValueError(f"未知工具: {name}")


def handle_remote_mcp_post(handler, conn: sqlite3.Connection) -> bool:
    user = handler._current_user(conn)
    if not user:
        handler._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "未授权，请提供有效的 Bearer Token"})
        return True
    try:
        req = handler._read_json()
    except Exception:
        handler._send_json(HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        return True

    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        handler._send_json(HTTPStatus.OK, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "prototype-hub-remote-mcp", "version": "1.0.0"},
            },
        })
        return True

    if method == "notifications/initialized":
        handler._send_json(HTTPStatus.NO_CONTENT, {})
        return True

    if method == "tools/list":
        handler._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": REMOTE_MCP_TOOLS}})
        return True

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            res = execute_remote_tool(handler, conn, user, tool_name, tool_args)
            handler._send_json(HTTPStatus.OK, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]},
            })
        except Exception as exc:
            handler._send_json(HTTPStatus.OK, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            })
        return True

    handler._send_json(HTTPStatus.OK, {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    })
    return True
