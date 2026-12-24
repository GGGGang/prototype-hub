# Prototype Hub

**Say goodbye to "sending ZIP archives + messy WeChat/Slack screenshot threads + untracked feedback" — an all-in-one self-hosted prototype hosting, visual client review, and team collaboration platform.**

**English** | [简体中文](README.zh-CN.md)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA44F)
![MCP](https://img.shields.io/badge/MCP-Remote%20HTTP-6E56CF)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-lightgrey)

**Prototype Hub** is a **zero-dependency**, lightweight, self-hosted platform for interactive HTML prototype hosting and client review collaboration. Powered by a built-in **Remote MCP Server (`/mcp`)** and **SQLite**, it bridges the full loop:

> **Publish Prototype (Web / MCP) → Secure Share (Passcode / Watermark) → Login-free Visual Annotation (Rich Text + Attachments) → Team Collaboration & 3-State Closure → AI-driven Iteration via MCP**

---

## Core Problems Solved

When delivering and reviewing software prototypes (HTML / Axure / AI-generated prototypes), teams routinely face four pain points:

1. **Fragmented delivery & version chaos**: Sending HTML files in chats breaks relative assets or leaves clients unsure which version is current; historical feedback gets disconnected after iterations.
2. **Unclear feedback & high communication cost**: Clients paste half-cropped screenshots into group chats saying "fix this," forcing PMs and engineers to hunt for the exact page and context.
3. **Lost "deferred todos" & leaked internal discussions**: Requests like *"hold on until we provide the final data"* are easily forgotten in chat logs, while internal engineering discussions shouldn't be exposed to external clients.
4. **Disconnected AI workflows**: After generating prototypes with AI, teams still have to manually gather scattered feedback and feed it back to the coding agent.

**Prototype Hub** solves this end-to-end—from secure hosting and login-free visual annotation to IM/chat proxy logging, isolated internal collaboration, deferred todo closure, and automated AI iteration.

---

## Key Modules

### 1. Project & Version Management (Dual-Track Publishing)
- **SemVer Versioning**: Upload single-file HTML/ZIP prototypes via Web UI or push automatically via Remote MCP / CLI, tracking version labels, changelogs, Git branches, and commits.
- **Live Switch & Tagging**: Tag versions (e.g., `Milestone`, `Approved`, `Internal`, `Demo`), toggle the active live version in one click, and archive read-only historical projects.

### 2. Secure Sharing & Digested Email Alerts
- **Granular Access Control**: Generate short share links with passcode protection (anti-brute-force lockout), view limits, hourly expiration, and dynamic anti-leakage watermarks; short codes are clearly displayed in the management table.
- **Project-Level Member Access**: All members of a project can view and manage its share links instead of locking access solely to the creator.
- **Configurable Digest Notifications**: Aggregate client annotations into periodic email digests (configurable interval, minimum `0.5h`) with flexible recipient scopes (all project members or specific recipients).

### 3. Login-Free Client Visual Review (`review.html`)
- **4-Color KPI Filter Dashboard**: Filter feedback at a glance across `All`, `Open`, `Deferred`, and `Resolved`.
- **WYSIWYG Snapshot Annotation**: Freeze the current prototype screen to draw boxes, arrows, freehand strokes, text notes (resizable font & `Ctrl/Cmd+Enter` line breaks), and pins. Compact drawer cards display index, author, thumbnail, feedback, team reply, and action buttons.
- **Rich Text & File Attachments**: Clients enter their name once (auto-remembered in browser `localStorage`), write formatted descriptions (bold, lists, highlights, inline pasted images), and upload up to 5 reference attachments (`≤ 10MB` each).
- **Deferred Todos & Reopen Confirmation**: Items marked `Deferred` highlight in orange on the client side; once materials are ready, clients can edit their notes/screenshots and reopen the item into `Open` via a secondary confirmation modal (fully audited).
- **Cross-Version Inheritance**: Carry forward unresolved annotations onto newer prototype versions with clear origin version badges.

### 4. Team Triage Workspace, Proxy Entry & Internal Collaboration (`admin.html`)
- **Widescreen Dual-Pane Dialog**: Left pane supports `⌘+Wheel` zoom, drag-to-pan, multi-image switching, and **double-click fullscreen lightbox** (preserving vector overlays); right pane features a segmented **`Reply to Client` / `Internal Collab`** tab switcher.
- **IM / Chat Proxy Entry (`+ Proxy Entry`)**: For clients who prefer sending screenshots and messages directly in WeChat/IM, any project member can log feedback on their behalf—supporting `Ctrl/Cmd+V` pasting of up to **10 long chat screenshots**, rich text, attachments, and optional share-link association.
- **Client Reply & 3-State Workflow**: Assign a required handler, write client-visible replies, and transition between `Open`, `Deferred`, and `Resolved`.
- **Isolated Internal Collaboration**: A shared team-only rich-text document supporting mixed text and multiple screenshots (click to resize `30% / 60% / 100%`, double-click to enlarge)—completely invisible to clients.

### 5. Remote MCP Integration & Audit Logs
- **Zero-Script Remote MCP (`/mcp`)**: Generate an API token under `Account & Settings` and copy the ready-to-use JSON config for Cursor, Antigravity, or Claude Desktop to list projects, fetch annotations, publish versions, and manage shares.
- **RBAC & Dual Audit Logs**: System Admin / Sub-Admin / Member roles, password & email-code login, plus separate client share access logs and internal system audit logs.

---

## 30-Second Quick Start

### Option 1: Docker Compose (Recommended)

```bash
cp .env.example .env   # Configure HUB_ADMIN_PASSWORD and HUB_SECRET_KEY
docker compose up -d --build
```

### Option 2: Run Directly with Python

```bash
HUB_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
printf 'Admin initial password: %s\n' "$HUB_ADMIN_PASSWORD"
HUB_ADMIN_PASSWORD="$HUB_ADMIN_PASSWORD" python3 -B server.py
```

Open [http://127.0.0.1:8800/admin](http://127.0.0.1:8800/admin) and sign in with `admin` and your configured password (data is stored in `data/` with lossless schema auto-migration on upgrades).

---

## Remote MCP Integration (No Local Scripts Required)

1. Sign in to Admin and go to **Settings → Profile → AI Integration (MCP Server)**.
2. Click **Generate New Token**, then click **Copy MCP Config**.
3. Paste into your AI editor's MCP configuration:

```json
{
  "mcpServers": {
    "prototype-hub": {
      "url": "https://your-domain.com/mcp",
      "headers": {
        "Authorization": "Bearer hub_xxxxxxxxxxxx"
      }
    }
  }
}
```

---

## Screenshots

### 1. Client Visual Review (4-Color KPI Dashboard & Compact Cards)
![Client visual annotation and feedback drawer](docs/screenshots/customer-annotations.png)

### 2. Team Triage Workspace (Widescreen Dual-Pane & Internal Collab)
![Admin widescreen annotation inspect dialog](docs/screenshots/admin-inspect.png)

### 3. Project & Version Management (Web / MCP)
![Projects and version history](docs/screenshots/projects.png)

### 4. Secure Share Management
![Share link management](docs/screenshots/shares.png)

---

## Deployment, Roadmap & Testing

- [Deployment Guide](docs/deployment.md): Docker Compose, offline image packaging, backups, HTTPS, `frp` tunneling, and SMTP alerts.
- [Product Roadmap](docs/roadmap.md): Planned features including Markdown/Excel review export, one-click AI fix prompts, DOM element anchors, and fullscreen presentation mode.
- Run the integration test suite (uses an isolated temporary directory and SQLite DB):

```bash
python3 -B test_hub.py
```

## Project Structure

| Path | Description |
| --- | --- |
| `server.py`, `hub/` | HTTP server, admin/share routes, Remote MCP endpoint, SQLite migrations, email digest |
| `admin.html`, `verify.html`, `review.html` | Admin console, passcode gate, and client visual review UI |
| `vendor/` | Bundled frontend assets and licenses |
| `test_hub.py` | End-to-end integration tests |
| `docs/` | Deployment guide, roadmap, and screenshots |

## License

The source code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). Noncommercial uses permitted by the license are free; any commercial use beyond that scope requires written permission from the copyright holder.

Bundled third-party frontend components retain their respective licenses; see [vendor/NOTICE.md](vendor/NOTICE.md).
