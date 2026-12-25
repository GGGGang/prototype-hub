# MarkDot (标点 · Prototype Hub)

**A unified workspace for interactive HTML prototype hosting, visual client review, and team collaboration—keeping every review grounded, clear, and traceable.**

**English** | [简体中文](README.zh-CN.md)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA44F)
![MCP](https://img.shields.io/badge/MCP-Remote%20HTTP-6E56CF)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-lightgrey)

**MarkDot (formerly Prototype Hub)** is a **zero-dependency**, lightweight, self-hosted platform for interactive HTML prototype hosting and client review collaboration. Powered by a built-in **Remote MCP Server (`/mcp`)** and **SQLite**, it bridges the full loop:

> **Publish Prototype (Web / MCP) → Secure Share (Passcode / Watermark) → Login-free Visual Annotation (Rich Text + Attachments) → Real-time Team Triage & Status Workflow → AI-driven Iteration via MCP**

---

## What's New

- **Refreshed Brand & Admin Workspace**: Rebranded as **MarkDot (标点)** with new icons; redesigned 2-column SaaS login page (password visibility toggle, remember password, email-code dual mode); collapsible sidebar (`216px ⇄ 64px` mini icon rail with tooltips & pending annotation badge); refined responsive layout for smaller screens.
- **Multi-User Real-Time Sync**: Lightweight fingerprint endpoint `GET /api/sync-state` silently polls every **5 seconds** while the tab is visible and no modal/form is open—updating tables and pending badges automatically without blocking user input or holding long-lived connections.
- **Enhanced Review Canvas (`review.html`)**: Default `16:10` / `4:3` / `Full` aspect ratios; `⌘/Ctrl+Wheel` zoom, `Space+Drag` pan, `⌘Z/Ctrl+Z` undo, click-to-reedit text marks, contextual font-size selector, unsaved draft guard, and dynamic browser tab title showing the actual project name and version.
- **Security Hardening**: Standard-library `HTMLParser` strict whitelist XSS sanitizer, `50MB` request body limit (`413`), anti-brute-force passcode lockout, dynamic watermarks, project-level RBAC, and dual audit logs.

---

## Key Modules

### 1. Project & Version Management (Dual-Track Publishing)
- **SemVer Versioning**: Upload single-file HTML/ZIP prototypes via Web UI or push automatically via Remote MCP / CLI, tracking version labels, changelogs, Git branches, and commits.
- **Live Switch & Search**: Tag versions (`Milestone`, `Approved`, `Internal`, `Demo`), toggle the live version in one click, search projects by name/slug, and archive read-only historical projects.

### 2. Secure Sharing & Digested Email Alerts
- **Granular Access Control**: Generate short share links with passcode protection, view limits, hourly expiration, and dynamic anti-leakage watermarks; short codes are clearly displayed in the table.
- **Project-Level Member Access**: All members of a project can view and manage its share links.
- **Configurable Digest Notifications**: Aggregate client annotations into periodic email digests (minimum `0.5h`) with flexible recipient scopes.

### 3. Login-Free Client Visual Review (`review.html`)
- **5-State KPI Filter & Search**: Filter across `All`, `Open`, `In Progress`, `Deferred`, and `Resolved`, plus keyword search and 5-second silent auto-refresh for team replies.
- **WYSIWYG Snapshot Annotation**: Freeze the prototype screen to draw boxes, arrows, freehand strokes, text notes (contextual font size & inline re-editing), and pins with zoom/pan and undo.
- **Rich Text & Attachments**: Clients enter their name once (remembered in `localStorage`), write formatted feedback, and attach up to 5 files (`≤ 10MB` each).
- **Deferred Todos & Cross-Version Inheritance**: Reopen deferred items with secondary confirmation and carry forward unresolved annotations onto newer prototype versions.

### 4. Team Triage Workspace, Proxy Entry & Internal Collaboration (`admin.html`)
- **Widescreen Dual-Pane Dialog**: Table previews problem descriptions, client replies, and internal notes with click-row-to-open; left pane supports zoom/pan and double-click fullscreen lightbox; right pane separates **`Reply to Client`** and **`Internal Collab`**.
- **IM / Chat Proxy Entry (`+ Proxy Entry`)**: Log client feedback directly from chats, supporting `Ctrl/Cmd+V` pasting of up to **10 screenshots**, rich text, attachments, and optional share-link binding.
- **Isolated Internal Collaboration**: Team-only rich-text workspace with resizable screenshots—strictly invisible to clients.

### 5. Remote MCP Integration & Audit Logs
- **Zero-Script Remote MCP (`/mcp`)**: Generate an API token under `Account & Settings` and paste the ready-to-use JSON config into Cursor, Antigravity, or Claude Desktop.
- **RBAC & Dual Audit Logs**: System Admin / Sub-Admin / Member roles, password & email-code login, plus separate share access logs and system audit logs.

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

### 1. Redesigned 2-Column Login Page (MarkDot)
![Redesigned 2-column login page](docs/screenshots/login.png)

### 2. Client Visual Review (5-State Dashboard & Search)
![Client visual annotation and feedback drawer](docs/screenshots/customer-annotations.png)

### 3. Team Triage Workspace (5-State Workflow & Internal Categories)
![Team triage workspace with statuses and internal categories](docs/screenshots/admin-inspect.png)

### 4. Project & Version Management (Collapsible Sidebar & Dual-Track Publishing)
![Projects and version history](docs/screenshots/projects.png)

### 5. Secure Share Management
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
| `server.py`, `hub/` | HTTP server, admin/share routes, `/api/sync-state`, Remote MCP endpoint, SQLite migrations, XSS sanitizer, email digest |
| `admin.html`, `verify.html`, `review.html` | Admin console, passcode gate, and client visual review UI |
| `vendor/` | Brand favicons (`favicon.{svg,ico,png}`), bundled frontend assets, and licenses |
| `test_hub.py` | End-to-end integration tests |
| `docs/` | Deployment guide, roadmap, and screenshots |

## License

The source code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). Noncommercial uses permitted by the license are free; any commercial use beyond that scope requires written permission from the copyright holder.

Bundled third-party frontend components retain their respective licenses; see [vendor/NOTICE.md](vendor/NOTICE.md).
