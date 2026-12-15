# Prototype Hub

**本地用 AI 画原型，CLI 一键推到线上，客户直接在画面上标注。**

Prototype Hub 把本地制作和线上评审接成一条流程。原型源码留在自己的开发环境，平台集中管理发布版本、分享链接和客户反馈。

## 从本地原型到下一轮评审

1. **本地绘制与预览**。用熟悉的 AI 工具生成或修改交互原型，在本地调试并输出单文件 HTML。
2. **终端推送到平台**。用 CLI 将 HTML 和变更说明发布到指定项目。团队可在线查看各版原型和发布记录。
3. **线上分享给客户**。为指定版本创建评审链接，按需设置口令、有效期和水印。客户打开链接就能体验原型。
4. **客户直接在画面上标注**。点「截图标注」定格当前界面，框选按钮、画箭头、打点或添加文字，将截图和说明一起提交。
5. **本地修改，再推新版**。团队在后台按项目和版本回看截图、处理反馈；回到本地修改源码，再用 CLI 发布新版，为下一轮评审生成对应的分享链接。

## 界面截图

**客户截图标注**

定格原型当前页面，标出具体位置并填写修改意见。

![客户在原型截图上框选和打点并填写反馈](docs/screenshots/customer-annotations.png)

**项目管理**

查看项目、发布记录和线上版本。

![项目管理与版本历史](docs/screenshots/projects.png)

**分享管理**

查看发给不同评审组的链接及访问设置。

![分享管理](docs/screenshots/shares.png)

截图来自本地演示环境，项目和评审人均为虚构数据。

## 快速开始

在 Prototype Hub 项目根目录执行以下命令。建议使用 Python 3.11，服务端使用 Python 标准库和 SQLite。

```bash
HUB_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
printf '管理员初始密码 %s\n' "$HUB_ADMIN_PASSWORD"
HUB_ADMIN_PASSWORD="$HUB_ADMIN_PASSWORD" python3 -B server.py
```

打开 [本地管理后台](http://127.0.0.1:8800/admin)，使用 `admin` 和终端显示的初始密码登录。初始密码只在首次创建管理员时生效。数据库、上传文件和标注快照默认保存在 `data/`。

在「项目管理」新建项目，按[命令行发布指南](docs/publish-api.md)从本地推送 HTML，也可以在后台用「上传 HTML」提交第一版。将版本设为线上后，进入「安全分享 → 分享管理」，选择对应版本创建链接。客户提交后的反馈可在「安全分享 → 客户标注」查看。

## 部署与集成

- [部署指南](docs/deployment.md)包含 Docker Compose、数据备份、HTTPS、frp 和邮件配置。
- [命令行发布指南](docs/publish-api.md)提供单文件 HTML 的推送命令，以及接入本地构建脚本或 CI 的方式。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| `server.py`、`hub/` | HTTP 服务、后台与分享路由、SQLite、邮件 |
| `admin.html`、`verify.html`、`review.html` | 管理后台、口令验证和评审页面 |
| `vendor/` | 随项目分发的前端依赖及其许可证 |
| `test_hub.py` | 使用临时数据库的集成测试 |
| `docs/` | 部署、发布 API 和界面截图 |

运行测试：

```bash
python3 -B test_hub.py
```

## 授权

项目源码采用 [PolyForm Noncommercial License 1.0.0](LICENSE)。许可允许的非商用用途可免费使用，超出该许可范围的商业使用须联系项目权利人另行取得书面授权。

第三方前端组件沿用各自的许可证，见 [第三方声明](vendor/NOTICE.md)。
