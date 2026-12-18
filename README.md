# Prototype Hub

**AI 画完原型后，怎么发给客户评审并收集修改意见？**

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-2EA44F)
![MCP](https://img.shields.io/badge/MCP-Remote%20HTTP-6E56CF)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-lightgrey)

**Prototype Hub** 是一个**零第三方依赖**的轻量级私有原型托管与客户截图标注平台。内置 **远程 MCP Server（`/mcp`）** 与 **SQLite** 存储，打通 **「AI 生成原型 → 远程 MCP 一键推送 → 客户免登录截图标注 → AI 拉取标注自动修改」** 的完整闭环。

---

## 核心亮点

- **零依赖轻量部署**：仅基于 Python 3 标准库 + SQLite，无数据库/Redis/Node 运行时负担，单容器约 125MB，支持离线镜像部署。
- **内置远程 MCP 服务端**：无需在本地安装任何脚本，在后台「个人账号」生成 API Token 并复制配置（URL + Token），Cursor / Antigravity / Claude Desktop 即可直接查询版本、拉取客户标注、推送新版并创建/更新分享链接。
- **客户免登录截图标注**：客户打开分享链接即可体验交互原型，点击「截图标注」定格当前画面，框选、画箭头、打点或添加文字反馈。
- **安全分享与权限隔离**：支持提取码防爆破、访问次数上限、有效期、自定义水印、项目成员 RBAC 权限隔离及全量操作审计日志。

---

## 30 秒快速启动

### 方式一：Docker Compose（推荐）

```bash
cp .env.example .env   # 设置 HUB_ADMIN_PASSWORD 与 HUB_SECRET_KEY
docker compose up -d --build
```

### 方式二：本地 Python 直接运行

```bash
HUB_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
printf '管理员初始密码: %s\n' "$HUB_ADMIN_PASSWORD"
HUB_ADMIN_PASSWORD="$HUB_ADMIN_PASSWORD" python3 -B server.py
```

启动后访问 [http://127.0.0.1:8800/admin](http://127.0.0.1:8800/admin)，使用 `admin` 和设置的初始密码登录（数据默认保存在 `data/`）。

---

## 界面预览

### 1. 客户截图标注（免登录直接反馈）
定格原型当前页面，标出具体位置并填写修改意见。

![客户在原型截图上框选和打点并填写反馈](docs/screenshots/customer-annotations.png)

### 2. 项目与版本管理（MCP / Web 双轨来源）
查看项目、语义化版本历史（SemVer）、Git 分支与 Commit 记录及线上版本切换。

![项目管理与版本历史](docs/screenshots/projects.png)

### 3. 安全分享管理
为不同评审组创建独立分享链接，支持提取码、有效期、最大访问次数与自定义水印。

![分享管理](docs/screenshots/shares.png)

---

## 远程 MCP 集成（零本地脚本）

1. 登录后台进入 **系统设置 → 个人账号 → AI 集成（MCP Server）**。
2. 点击 **生成新 Token**，然后点击 **一键复制 MCP 配置**。
3. 粘贴到你的 AI 编辑器 MCP 配置中即可使用：

```json
{
  "mcpServers": {
    "prototype-hub": {
      "url": "https://你的域名/mcp",
      "headers": {
        "Authorization": "Bearer hub_xxxxxxxxxxxx"
      }
    }
  }
}
```

---

## 部署与文档

- [部署指南](docs/deployment.md)：Docker Compose、离线打包、数据备份、HTTPS、frp 内网穿透与邮件通知配置。
- 运行集成测试：

```bash
python3 -B test_hub.py
```

## 项目结构

| 路径 | 内容 |
| --- | --- |
| `server.py`、`hub/` | HTTP 服务、后台与分享路由、远程 MCP 端点、SQLite、邮件 |
| `admin.html`、`verify.html`、`review.html` | 管理后台、口令验证和评审页面 |
| `vendor/` | 随项目分发的前端依赖及其许可证 |
| `test_hub.py` | 使用临时数据库的集成测试 |
| `docs/` | 部署指南与界面截图 |

## 授权

项目源码采用 [PolyForm Noncommercial License 1.0.0](LICENSE)。许可允许的非商用用途可免费使用，超出该许可范围的商业使用须联系项目权利人另行取得书面授权。

第三方前端组件沿用各自的许可证，见 [第三方声明](vendor/NOTICE.md)。
