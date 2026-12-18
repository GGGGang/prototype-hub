#!/usr/bin/env python3
"""Prototype Hub MCP Server（stdio 模式，零第三方依赖）。"""

import json
import subprocess
import sys
from pathlib import Path

from hub_cli import HubClient

TOOLS = [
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
                "file_path": {"type": "string", "description": "本地单文件 HTML 路径（与 html 二选一）"},
                "html": {"type": "string", "description": "HTML 源码内容（与 file_path 二选一）"},
                "label": {"type": "string", "description": "版本标签，如 1.2.0"},
                "changelog": {"type": "string", "description": "变更说明"},
                "set_live": {"type": "boolean", "description": "是否设为线上版本", "default": False},
                "share_codes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "顺带更新版本的分享码列表（可选）",
                },
            },
            "required": ["project_slug"],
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


def handle_tool_call(name: str, args: dict) -> dict:
    client = HubClient()
    if name == "list_projects":
        return client.list_projects(include_archived=bool(args.get("include_archived", False)))
    if name == "list_versions":
        return client.list_versions(args.get("project_slug", ""))
    if name == "list_shares":
        return client.list_shares(args.get("project_slug", ""))
    if name == "list_annotations":
        return client.list_annotations(
            args.get("project_slug", ""),
            version_id=args.get("version_id"),
            status=args.get("status", ""),
        )
    if name == "publish_prototype":
        html = args.get("html") or ""
        fp = args.get("file_path") or ""
        if not html and fp:
            html = Path(fp).read_text(encoding="utf-8")
        git_cwd = str(Path(fp).resolve().parent) if fp else None
        branch = args.get("git_branch") or ""
        commit = args.get("git_commit") or ""
        if not branch:
            try:
                branch = subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=git_cwd, stderr=subprocess.DEVNULL, text=True).strip()
            except Exception:
                branch = ""
        if not commit:
            try:
                commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=git_cwd, stderr=subprocess.DEVNULL, text=True).strip()
            except Exception:
                commit = ""
        return client.publish_prototype(
            args.get("project_slug", ""),
            html,
            label=args.get("label", ""),
            changelog=args.get("changelog", ""),
            set_live=bool(args.get("set_live", False)),
            share_codes=args.get("share_codes") or [],
            source="MCP",
            git_branch=branch,
            git_commit=commit,
        )
    if name == "update_share_version":
        return client.update_share_version(
            args.get("version_id"),
            share_code=args.get("share_code", ""),
            share_id=args.get("share_id"),
        )
    if name == "create_share":
        return client.create_share(
            args.get("project_slug", ""),
            args.get("version_id"),
            args.get("recipient", ""),
            require_passcode=bool(args.get("require_passcode", True)),
            passcode=args.get("passcode", ""),
            expires_hours=args.get("expires_hours", 168),
            max_views=args.get("max_views", 0),
            inject_watermark=bool(args.get("inject_watermark", True)),
            watermark_text=args.get("watermark_text", ""),
            notify_email=bool(args.get("notify_email", False)),
            allow_annotations=bool(args.get("allow_annotations", True)),
            carry_history_mode=args.get("carry_history_mode", "all"),
        )
    raise ValueError(f"未知工具: {name}")


def send_response(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "prototype-hub-mcp", "version": "1.0.0"},
                },
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            send_response({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                res = handle_tool_call(tool_name, tool_args)
                send_response({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    },
                })
            except Exception as exc:
                send_response({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": str(exc)}],
                    },
                })
        elif req_id is not None:
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })


if __name__ == "__main__":
    main()
