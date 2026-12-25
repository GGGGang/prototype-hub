#!/usr/bin/env python3
"""Prototype Hub — 私有原型托管、双轨版本管理与安全分享平台（零第三方依赖，Python 3 + SQLite）。"""

import argparse
import os
import secrets
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from urllib.parse import parse_qs, urlparse

from hub import config as cfg
from hub import db as db_mod
from hub import html_inject as inj
from hub import mailer as mail_mod
from hub import mcp_server as mcp_mod
from hub.config import (
    DATA_DIR,
    DB_PATH,
    LOCK_SECONDS,
    SECRET_FILE,
    SNAPSHOTS_DIR,
    UPLOADS_DIR,
    get_secret_key,
)
from hub.db import get_db, init_db
from hub.mailer import ANNOTATE_DIGEST_DELAY, send_email_async
from hub.routes_admin import AdminRoutesMixin
from hub.routes_share import ShareRoutesMixin

_CFG_SYNC_KEYS = {"DATA_DIR", "UPLOADS_DIR", "SNAPSHOTS_DIR", "DB_PATH", "SECRET_FILE", "LOCK_SECONDS"}
_MAIL_SYNC_KEYS = {"ANNOTATE_DIGEST_DELAY", "send_email_async"}


class _ServerModule(ModuleType):
    """将测试中对 server.* 的属性覆盖同步到 hub.config / hub.mailer，保持向后兼容。"""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        if name in _CFG_SYNC_KEYS:
            setattr(cfg, name, value)
        elif name in _MAIL_SYNC_KEYS:
            setattr(mail_mod, name, value)


if type(sys.modules[__name__]) is ModuleType:
    sys.modules[__name__].__class__ = _ServerModule


class HubHandler(ShareRoutesMixin, AdminRoutesMixin, BaseHTTPRequestHandler):
    server_version = "PrototypeHub/1.0"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/admin", "/admin/"):
            html = (cfg.BASE_DIR / "admin.html").read_text(encoding="utf-8")
            self._send_html(HTTPStatus.OK, html)
            return

        if path in ("/favicon.ico", "/assets/favicon.ico", "/assets/favicon.svg", "/assets/favicon.png"):
            fname = "favicon.ico" if path.endswith(".ico") else ("favicon.svg" if path.endswith(".svg") else "favicon.png")
            ctype = "image/x-icon" if fname.endswith(".ico") else ("image/svg+xml" if fname.endswith(".svg") else "image/png")
            fp = cfg.VENDOR_DIR / fname
            if fp.is_file():
                self._send_bytes(HTTPStatus.OK, fp.read_bytes(), ctype, {"Cache-Control": "public, max-age=86400"})
                return
            self._send_bytes(HTTPStatus.NOT_FOUND, b"", ctype)
            return

        if path.startswith("/assets/"):
            content, ctype = inj.parse_vendor_asset(path[len("/assets/"):])
            if content is not None:
                self._send_bytes(HTTPStatus.OK, content.encode("utf-8"), ctype)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Asset not found"})
            return

        if self.handle_share_get_route(path, qs):
            return

        conn = db_mod.get_db()
        try:
            if not self.handle_admin_get_route(conn, path, qs):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not Found"})
        finally:
            conn.close()

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if self.handle_share_post_route(path):
            return

        conn = db_mod.get_db()
        try:
            if path == "/mcp":
                mcp_mod.handle_remote_mcp_post(self, conn)
                return
            if not self.handle_admin_post_route(conn, path):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not Found"})
        finally:
            conn.close()

    def do_PUT(self) -> None:
        path = urlparse(self.path).path
        conn = db_mod.get_db()
        try:
            if self.handle_share_put_route(conn, path):
                return
            if not self.handle_admin_put_route(conn, path):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not Found"})
        finally:
            conn.close()

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        conn = db_mod.get_db()
        try:
            if self.handle_share_delete_route(conn, path):
                return
            if not self.handle_admin_delete_route(conn, path):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not Found"})
        finally:
            conn.close()

    def log_message(self, format: str, *args) -> None:
        if os.environ.get("HUB_QUIET_LOG") == "1":
            return
        super().log_message(format, *args)


def main() -> None:
    parser = argparse.ArgumentParser(description="Prototype Hub 原型托管与安全分享平台")
    parser.add_argument("--host", default=os.environ.get("HUB_HOST", "127.0.0.1"), help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=int(os.environ.get("HUB_PORT", "8800")), help="监听端口（默认 8800）")
    args = parser.parse_args()

    init_db()
    server = ThreadingHTTPServer((args.host, args.port), HubHandler)
    server.secret_key = get_secret_key()
    server.session_key = secrets.token_bytes(32)
    print(f"[hub] Prototype Hub 已启动: http://{args.host}:{args.port}/admin (SQLite: {cfg.DB_PATH})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
