# 命令行发布

先在后台建好项目，确认项目标识（slug），再从「账号与设置」取得发布令牌。发布账号需要有该项目的访问权限。将令牌作为 CI 密钥或在当前终端中设置为 `HUB_TOKEN`。

## 从本地推送 HTML

在原型文件所在目录执行下面的命令，将 `prototype.html` 推送到 `demo` 项目并设为线上版本。替换项目标识和服务地址即可在本地终端或 CI 中运行。需要 Python 3 和 curl。

```bash
python3 -c 'import json; from pathlib import Path; print(json.dumps({
    "projectSlug": "demo",
    "changelog": "首次发布",
    "html": Path("prototype.html").read_text(encoding="utf-8"),
    "source": "cli",
    "setLive": True,
}))' | curl --fail-with-body --silent --show-error \
    -H "Authorization: Bearer ${HUB_TOKEN:?请先设置 HUB_TOKEN}" \
    -H 'Content-Type: application/json' \
    --data-binary @- http://127.0.0.1:8800/api/publish
```

`changelog` 必填。省略 `label` 时，首个版本从 `1.0.0` 开始，之后自动增加补丁版本号；显式指定时需大于项目已有最新版本号。重复发布与最新版本完全相同的 HTML 时会返回已有版本。将 `setLive` 设为 `false` 可仅保存版本。

`tags` 可传入字符串数组，`isMilestone` 可传入布尔值。

## 根据客户标注发布下一版

1. 首次推送成功后，在「安全分享 → 分享管理」选择该线上版本，创建客户评审链接。
2. 在「安全分享 → 客户标注」打开反馈，查看客户定格的画面、标记和说明。
3. 回到本地修改原型源码，重新输出 HTML。更新命令中的变更说明并再次执行。需要指定版本号时，在 JSON 中填写更大的 `label`。
4. 在「分享管理」为新版创建评审链接，发给客户进行下一轮确认。已有链接仍指向创建时选定的版本。

如果本地原型项目已有支持 `--publish` 的 `build.py`，可在「项目管理 → CLI 发布」复制构建发布命令。在原型项目目录执行命令即可在构建后推送。直接推送单文件 HTML 可以使用上面的 Python 和 curl 命令。
