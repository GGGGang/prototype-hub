#!/usr/bin/env python3
"""Prototype Hub CLI 与共享 API 客户端（零第三方依赖）。"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG_PATH = Path.home() / ".prototype-hub.json"


def load_config() -> dict:
    cfg = {}
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    return {
        "url": os.environ.get("HUB_URL") or cfg.get("url") or "http://127.0.0.1:8800",
        "token": os.environ.get("HUB_TOKEN") or cfg.get("token") or "",
    }


def save_config(url: str, token: str) -> None:
    CONFIG_PATH.write_text(
        json.dumps({"url": url.rstrip("/"), "token": token.strip()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


class HubClient:
    def __init__(self, base_url: str = "", token: str = ""):
        cfg = load_config()
        self.base_url = (base_url or cfg["url"]).rstrip("/")
        self.token = (token or cfg["token"]).strip()

    def _request(self, method: str, path: str, body: dict = None) -> dict:
        if not self.token:
            raise RuntimeError("未配置 API Token，请先运行 `hub_cli.py config --url ... --token ...` 或设置 HUB_TOKEN 环境变量")
        url = f"{self.base_url}{path}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                err = json.loads(raw)
                msg = err.get("message") or raw
            except Exception:
                msg = raw
            raise RuntimeError(f"HTTP {e.code}: {msg}") from e

    def list_projects(self, include_archived: bool = False) -> list:
        qs = "?include_archived=1" if include_archived else ""
        return self._request("GET", f"/api/projects{qs}").get("items", [])

    def _resolve_project(self, project_slug: str) -> dict:
        slug = (project_slug or "").strip()
        if not slug:
            raise ValueError("project_slug 不能为空")
        for p in self.list_projects(include_archived=True):
            if p.get("slug") == slug:
                return p
        raise RuntimeError(f"未找到项目或无访问权限: {slug}")

    def list_versions(self, project_slug: str) -> list:
        proj = self._resolve_project(project_slug)
        return self._request("GET", f"/api/projects/{proj['id']}/versions").get("items", [])

    def list_shares(self, project_slug: str) -> list:
        proj = self._resolve_project(project_slug)
        return self._request("GET", f"/api/shares?project_id={proj['id']}").get("items", [])

    def list_annotations(self, project_slug: str, version_id: int = None, status: str = "") -> list:
        proj = self._resolve_project(project_slug)
        params = {"project_id": str(proj["id"])}
        if version_id:
            params["version_id"] = str(version_id)
        if status:
            params["status"] = status.strip()
        qs = urllib.parse.urlencode(params)
        return self._request("GET", f"/api/annotations?{qs}").get("items", [])

    def update_share_version(self, version_id: int, share_code: str = "", share_id: int = None) -> dict:
        if not version_id or int(version_id) <= 0:
            raise ValueError("version_id 必须为正整数")
        sid = share_id
        if not sid:
            code = (share_code or "").strip()
            if not code:
                raise ValueError("必须提供 share_code 或 share_id")
            all_shares = self._request("GET", "/api/shares").get("items", [])
            matched = next((s for s in all_shares if s.get("code") == code), None)
            if not matched:
                raise RuntimeError(f"未找到分享链接或无访问权限: {code}")
            sid = matched["id"]
        return self._request("PUT", f"/api/shares/{sid}", {"version_id": int(version_id)})

    def create_share(
        self,
        project_slug: str,
        version_id: int,
        recipient: str,
        require_passcode: bool = True,
        passcode: str = "",
        expires_hours: int = 168,
        max_views: int = 0,
        inject_watermark: bool = True,
        watermark_text: str = "",
        notify_email: bool = False,
        allow_annotations: bool = True,
        carry_history_mode: str = "all",
    ) -> dict:
        proj = self._resolve_project(project_slug)
        if not version_id or int(version_id) <= 0:
            raise ValueError("version_id 必须为正整数")
        if not (recipient or "").strip():
            raise ValueError("recipient 不能为空")
        payload = {
            "project_id": proj["id"],
            "version_id": int(version_id),
            "recipient": recipient.strip(),
            "require_passcode": bool(require_passcode),
            "passcode": (passcode or "").strip(),
            "expires_hours": expires_hours,
            "max_views": int(max_views or 0),
            "inject_watermark": bool(inject_watermark),
            "watermark_text": (watermark_text or "").strip(),
            "notify_email": bool(notify_email),
            "allow_annotations": bool(allow_annotations),
            "carry_history_mode": carry_history_mode,
        }
        res = self._request("POST", "/api/shares", payload)
        item = res.get("item") or {}
        if item.get("code"):
            res["share_url"] = f"{self.base_url}/s/{item['code']}"
        return res

    def publish_prototype(
        self,
        project_slug: str,
        html: str,
        label: str = "",
        changelog: str = "",
        set_live: bool = False,
        share_codes: list = None,
        source: str = "CLI",
        git_branch: str = "",
        git_commit: str = "",
    ) -> dict:
        if not (project_slug or "").strip():
            raise ValueError("project_slug 不能为空")
        if not html or not html.strip():
            raise ValueError("HTML 内容不能为空")
        payload = {
            "projectSlug": project_slug.strip(),
            "html": html,
            "label": label,
            "changelog": changelog,
            "setLive": bool(set_live),
            "source": source,
            "gitBranch": git_branch,
            "gitCommit": git_commit,
        }
        res = self._request("POST", "/api/publish", payload)
        ver = res.get("version") or {}
        updated_shares = []
        if share_codes and ver.get("id"):
            for code in share_codes:
                c = code.strip()
                if c:
                    updated_shares.append(self.update_share_version(ver["id"], share_code=c).get("item"))
        res["updated_shares"] = updated_shares
        return res


def main() -> None:
    parser = argparse.ArgumentParser(description="Prototype Hub CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cfg = sub.add_parser("config", help="配置平台地址与 API Token")
    p_cfg.add_argument("--url", required=True, help="平台地址，例如 http://127.0.0.1:8800")
    p_cfg.add_argument("--token", required=True, help="API Token")

    p_proj = sub.add_parser("projects", help="列出有权限的项目")
    p_proj.add_argument("--archived", action="store_true", help="包含已归档项目")

    p_ver = sub.add_parser("versions", help="列出项目版本")
    p_ver.add_argument("--project", required=True, help="项目 slug")

    p_sh = sub.add_parser("shares", help="列出项目分享链接")
    p_sh.add_argument("--project", required=True, help="项目 slug")

    p_ann = sub.add_parser("annotations", help="拉取客户标注内容")
    p_ann.add_argument("--project", required=True, help="项目 slug")
    p_ann.add_argument("--version", type=int, default=None, help="按版本 ID 过滤")
    p_ann.add_argument("--status", default="", help="按状态过滤（如 open / resolved）")

    p_pub = sub.add_parser("publish", help="推送原型 HTML 新版本")
    p_pub.add_argument("--project", required=True, help="项目 slug")
    p_pub.add_argument("--file", required=True, help="单文件 HTML 路径")
    p_pub.add_argument("--label", default="", help="版本标签，如 1.2.0")
    p_pub.add_argument("--changelog", default="", help="变更说明")
    p_pub.add_argument("--set-live", action="store_true", help="设为线上版本")
    p_pub.add_argument("--share", default="", help="顺带更新的分享码（多个用逗号分隔）")

    p_su = sub.add_parser("share-update", help="更新分享链接绑定的版本")
    p_su.add_argument("--share", required=True, help="分享码")
    p_su.add_argument("--version", type=int, required=True, help="目标版本 ID")

    args = parser.parse_args()
    if args.cmd == "config":
        save_config(args.url, args.token)
        print(json.dumps({"ok": True, "config_path": str(CONFIG_PATH)}, ensure_ascii=False))
        return

    client = HubClient()
    if args.cmd == "projects":
        out = client.list_projects(include_archived=args.archived)
    elif args.cmd == "versions":
        out = client.list_versions(args.project)
    elif args.cmd == "shares":
        out = client.list_shares(args.project)
    elif args.cmd == "annotations":
        out = client.list_annotations(args.project, version_id=args.version, status=args.status)
    elif args.cmd == "publish":
        html = Path(args.file).read_text(encoding="utf-8")
        codes = [c.strip() for c in args.share.split(",") if c.strip()] if args.share else []
        out = client.publish_prototype(args.project, html, label=args.label, changelog=args.changelog, set_live=args.set_live, share_codes=codes)
    elif args.cmd == "share-update":
        out = client.update_share_version(args.version, share_code=args.share)
    else:
        raise RuntimeError(f"未知命令: {args.cmd}")

    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"ok": False, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
