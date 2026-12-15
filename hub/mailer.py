"""邮件模板渲染、异步 SMTP 发送、团队通知与标注聚合队列。"""

import html
import smtplib
import sqlite3
import ssl
import threading
from email.message import EmailMessage

from . import config as cfg
from . import db as db_mod


def render_email_html(title: str, subtitle: str, body_html: str, footer_note: str = "此邮件由原型分享平台自动发送，请勿直接回复。") -> str:
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px 12px;background:#F7F8FA;font-family:Inter,-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;color:#1D2129">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#FFFFFF;border:1px solid #E5E6EB;border-radius:8px;overflow:hidden">
    <tr>
      <td style="padding:18px 24px;background:#165DFF;color:#FFFFFF">
        <div style="font-size:13px;opacity:.9;letter-spacing:.02em">原型分享平台</div>
        <div style="font-size:18px;font-weight:600;margin-top:4px">{html.escape(title)}</div>
        {f'<div style="font-size:12px;opacity:.88;margin-top:2px">{html.escape(subtitle)}</div>' if subtitle else ''}
      </td>
    </tr>
    <tr>
      <td style="padding:24px;font-size:14px;line-height:1.7;color:#4E5969">
        {body_html}
      </td>
    </tr>
    <tr>
      <td style="padding:14px 24px;background:#F2F3F5;border-top:1px solid #E5E6EB;font-size:12px;color:#86909C">
        {html.escape(footer_note)}
      </td>
    </tr>
  </table>
</body>
</html>"""


def send_email_async(smtp_cfg: dict, to_addrs: list, subject: str, body: str, html_body: str = "") -> None:
    if not smtp_cfg.get("enabled") or not smtp_cfg.get("host") or not to_addrs:
        return

    def _worker():
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_cfg.get("from_addr") or smtp_cfg.get("username")
            msg["To"] = ", ".join(to_addrs)
            msg.set_content(body)
            if html_body:
                msg.add_alternative(html_body, subtype="html")
            port = int(smtp_cfg.get("port") or 465)
            if smtp_cfg.get("use_ssl", True):
                with smtplib.SMTP_SSL(smtp_cfg["host"], port, timeout=10, context=ssl.create_default_context()) as srv:
                    if smtp_cfg.get("username") and smtp_cfg.get("password"):
                        srv.login(smtp_cfg["username"], smtp_cfg["password"])
                    srv.send_message(msg)
            else:
                with smtplib.SMTP(smtp_cfg["host"], port, timeout=10) as srv:
                    srv.starttls(context=ssl.create_default_context())
                    if smtp_cfg.get("username") and smtp_cfg.get("password"):
                        srv.login(smtp_cfg["username"], smtp_cfg["password"])
                    srv.send_message(msg)
        except Exception as exc:
            print(f"[smtp] 发送通知失败: {exc}", flush=True)

    threading.Thread(target=_worker, daemon=True).start()


ANNOTATE_DIGEST_DELAY = 60.0
_TOOL_LABELS = {"pin": "打点标记", "rect": "颜色框选", "arrow": "箭头标记", "brush": "画笔标记"}


class AnnotationDigestQueue:
    """按分享链接（share_id）聚合客户标注，在静默窗口期后一次性发送汇总邮件。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets = {}
        self._timers = {}

    def enqueue(self, share_id: int, item: dict, login_base_url: str) -> None:
        with self._lock:
            bucket = self._buckets.setdefault(share_id, {"items": [], "base_url": login_base_url})
            bucket["items"].append(item)
            bucket["base_url"] = login_base_url or bucket["base_url"]
            old_timer = self._timers.pop(share_id, None)
            if old_timer:
                old_timer.cancel()
            delay = float(ANNOTATE_DIGEST_DELAY)
            timer = threading.Timer(delay, self.flush, args=(share_id,))
            timer.daemon = True
            self._timers[share_id] = timer
            timer.start()

    def flush(self, share_id: int) -> None:
        with self._lock:
            timer = self._timers.pop(share_id, None)
            if timer:
                timer.cancel()
            bucket = self._buckets.pop(share_id, None)
        if not bucket or not bucket["items"]:
            return
        items = bucket["items"]
        base_url = (bucket["base_url"] or "").rstrip("/")
        conn = db_mod.get_db()
        try:
            share = conn.execute(
                """SELECT s.*, p.name AS project_name, p.owner_id,
                          v.label AS version_label, v.rev_num AS rev_num
                   FROM share_links s
                   JOIN projects p ON s.project_id=p.id
                   LEFT JOIN versions v ON s.version_id=v.id
                   WHERE s.id=?""",
                (share_id,),
            ).fetchone()
            if not share:
                return
            smtp_cfg = db_mod.get_smtp_config(conn)
            if not smtp_cfg.get("enabled") or not smtp_cfg.get("host"):
                return
            recipients = []
            for uid in {share["created_by"], share["owner_id"]}:
                if not uid:
                    continue
                u = conn.execute("SELECT email FROM users WHERE id=? AND is_active=1", (uid,)).fetchone()
                if u and cfg.valid_email(u["email"]) and u["email"] not in recipients:
                    recipients.append(u["email"])
            if not recipients:
                return
            ver_tag = share["version_label"] or (f"#{share['rev_num']}" if share["rev_num"] else "线上版")
            count = len(items)
            subject = f"[原型分享平台] 收到 {count} 条客户原型标注 - 《{share['project_name']}》 {ver_tag}"
            admin_url = f"{base_url}/admin" if base_url else ""
            plain_lines = [
                f"项目《{share['project_name']}》({ver_tag}) 收到来自「{share['recipient']}」的 {count} 条新原型标注：",
                "",
            ]
            cards_html = []
            for idx, it in enumerate(items, 1):
                tool_cn = _TOOL_LABELS.get(it.get("tool_type", "pin"), "标记")
                color = it.get("color") or "#165DFF"
                page_txt = it.get("page_label") or "当前页面"
                author = it.get("author_name") or share["recipient"]
                plain_lines.append(f"{idx}. [{tool_cn}] ({page_txt}) {author}：{it.get('content','')}")
                cards_html.append(
                    f"""<div style="padding:10px 12px;margin-bottom:8px;background:#F7F8FA;border:1px solid #E5E6EB;border-left:3px solid {html.escape(color)};border-radius:6px">
                      <div style="font-size:12px;color:#86909C;margin-bottom:4px">
                        <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:{html.escape(color)};margin-right:6px"></span>
                        <strong style="color:#1D2129">#{idx} {html.escape(tool_cn)}</strong> · {html.escape(author)} · {html.escape(page_txt)} · {html.escape(it.get('created_at',''))}
                      </div>
                      <div style="font-size:13px;color:#1D2129;line-height:1.55;white-space:pre-wrap">{html.escape(it.get('content',''))}</div>
                    </div>"""
                )
            if admin_url:
                plain_lines.extend(["", f"前往后台定位查看：{admin_url}"])
            btn_html = (
                f'<div style="margin:16px 0 4px;text-align:center"><a href="{html.escape(admin_url)}" '
                f'style="display:inline-block;padding:10px 24px;background:#165DFF;color:#FFFFFF;text-decoration:none;border-radius:6px;font-weight:500;font-size:14px">前往后台查看标注</a></div>'
                if admin_url else ""
            )
            body_html = (
                f'<p style="margin:0 0 14px">项目 <strong>《{html.escape(share["project_name"])}》</strong>（{html.escape(ver_tag)}）收到来自客户 <strong>{html.escape(share["recipient"])}</strong> 的 <strong>{count}</strong> 条新标注：</p>'
                + "".join(cards_html)
                + btn_html
            )
            mail_html = render_email_html("收到新的客户原型标注", f"{share['project_name']} · {ver_tag}", body_html)
            send_email_async(smtp_cfg, recipients, subject, "\n".join(plain_lines), html_body=mail_html)
        finally:
            conn.close()


ANNOTATION_DIGEST = AnnotationDigestQueue()


def notify_project_owner(conn: sqlite3.Connection, project_id: int, actor, action_label: str, detail: str) -> None:
    """成员（非主负责人）执行项目操作时，异步邮件通知项目主负责人。"""
    if not project_id or not actor:
        return
    row = conn.execute(
        """SELECT p.name AS project_name, p.owner_id, u.email AS owner_email, u.display_name AS owner_name
           FROM projects p JOIN users u ON p.owner_id=u.id WHERE p.id=?""",
        (project_id,),
    ).fetchone()
    if not row or row["owner_id"] == actor["id"] or not cfg.valid_email(row["owner_email"] or ""):
        return
    smtp_cfg = db_mod.get_smtp_config(conn)
    if not smtp_cfg.get("enabled") or not smtp_cfg.get("host"):
        return
    actor_name = actor.get("display_name") or actor.get("username") or "成员"
    subject = f"[原型分享平台] 项目《{row['project_name']}》{action_label}通知"
    body = (
        f"主负责人：{row['owner_name']}\n"
        f"项目名称：{row['project_name']}\n"
        f"操作人员：{actor_name}\n"
        f"操作类型：{action_label}\n"
        f"操作详情：{detail}\n"
        f"操作时间：{cfg.now_str()}\n"
    )
    send_email_async(smtp_cfg, [row["owner_email"]], subject, body)


def collect_project_group_emails(conn: sqlite3.Connection, project_id: int, extra_user_ids=None, extra_addrs: str = "") -> list:
    """收集项目主负责人、项目组成员及额外用户的有效通知邮箱（去重）。"""
    uids = []
    if project_id:
        proj = conn.execute("SELECT owner_id FROM projects WHERE id=?", (project_id,)).fetchone()
        if proj and proj["owner_id"]:
            uids.append(proj["owner_id"])
        for r in conn.execute("SELECT user_id FROM project_members WHERE project_id=?", (project_id,)).fetchall():
            if r["user_id"] and r["user_id"] not in uids:
                uids.append(r["user_id"])
    for uid in (extra_user_ids or []):
        if uid and uid not in uids:
            uids.append(uid)
    targets = []
    if uids:
        placeholders = ",".join("?" * len(uids))
        for r in conn.execute(f"SELECT email FROM users WHERE id IN ({placeholders}) AND is_active=1", uids).fetchall():
            addr = (r["email"] or "").strip()
            if cfg.valid_email(addr) and addr not in targets:
                targets.append(addr)
    for addr in str(extra_addrs or "").split(","):
        a = addr.strip()
        if cfg.valid_email(a) and a not in targets:
            targets.append(a)
    return targets


def send_share_visit_notify(conn: sqlite3.Connection, share_d: dict, ip: str, ua: str) -> None:
    """当分享链接开启“访问时提醒组成员”时，异步通知项目主负责人及组成员。"""
    if not share_d or not share_d.get("notify_email"):
        return
    smtp_cfg = db_mod.get_smtp_config(conn)
    if not smtp_cfg.get("enabled") or not smtp_cfg.get("host"):
        return
    targets = collect_project_group_emails(
        conn,
        share_d.get("project_id"),
        [share_d.get("created_by")],
        smtp_cfg.get("to_addrs") or "",
    )
    if not targets:
        return
    send_email_async(
        smtp_cfg,
        targets,
        f"[原型访问提醒] {share_d['recipient']} 访问了《{share_d['project_name']}》",
        f"接收人：{share_d['recipient']}\n项目：{share_d['project_name']}\n时间：{cfg.now_str()}\nIP：{ip}\n设备：{ua}\n",
    )
