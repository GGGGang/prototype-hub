"""Loopback integration tests. No database or uploads are written to the checkout."""

import base64
import http.cookiejar
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

import server


class HubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.storage.cleanup)
        server.DATA_DIR = server.Path(cls.storage.name)
        server.UPLOADS_DIR = server.DATA_DIR / "uploads"
        server.SNAPSHOTS_DIR = server.DATA_DIR / "snapshots"
        server.DB_PATH = server.DATA_DIR / "hub.db"
        server.SECRET_FILE = server.DATA_DIR / ".secret_key"
        server.LOCK_SECONDS = 1
        previous = os.environ.get("HUB_ADMIN_PASSWORD")
        os.environ["HUB_ADMIN_PASSWORD"] = "test-admin-password"
        try:
            server.init_db()
        finally:
            if previous is None:
                os.environ.pop("HUB_ADMIN_PASSWORD")
            else:
                os.environ["HUB_ADMIN_PASSWORD"] = previous

        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.HubHandler)
        cls.httpd.secret_key = server.get_secret_key()
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.httpd.server_close)
        cls.addClassCleanup(cls.httpd.shutdown)
        cls.url = "http://127.0.0.1:" + str(cls.httpd.server_port)

    @staticmethod
    def client():
        return build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, client, path, method="GET", data=None, status=200, bearer=None):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        body = None if data is None else json.dumps(data).encode()
        req = Request(self.url + path, data=body, headers=headers, method=method)
        try:
            reply = client.open(req, timeout=5)
        except HTTPError as error:
            reply = error
        with reply:
            content = reply.read().decode()
            self.assertEqual(reply.code, status, content[:500])
            if reply.headers.get_content_type() == "application/json":
                content = json.loads(content)
            return content, reply.headers

    def test_publish_share_and_audit(self):
        admin, member, visitor = (self.client() for _ in range(3))
        self.assertIn("原型分享平台", self.request(visitor, "/admin")[0])
        self.assertIn("Vue.js v2", self.request(visitor, "/assets/libs.js")[0])
        user = self.request(admin, "/api/auth/login", "POST",
                            {"username":"admin", "password":"test-admin-password"})[0]["user"]
        self.request(admin, "/api/settings/smtp", "PUT", {"enabled":False, "host":""})
        self.request(admin, "/api/users", "POST", {"username":"tester","password":"member-password"}, status=400)
        self.request(admin, "/api/users", "POST", {
            "username":"tester", "password":"member-password", "email":"initial@example.test", "is_active":True,
        })
        self.request(member, "/api/auth/login", "POST", {"username":"tester","password":"member-password"})
        self.request(visitor, "/api/auth/email", "PUT", {"email":"visitor@example.test"}, status=401)
        self.request(member, "/api/auth/email", "PUT", {"email":"invalid"}, status=400)
        self.request(member, "/api/auth/email", "PUT", {"email":"changed@example.test","id":user["id"]})
        self.assertEqual(self.request(member, "/api/auth/me")[0]["user"]["email"], "changed@example.test")
        self.assertFalse(self.request(admin, "/api/auth/me")[0]["user"]["email"])
        self.request(member, "/api/users", status=403)
        self.request(member, "/api/settings/smtp", status=403)
        self.request(admin, "/api/settings/smtp", "PUT", {
            "enabled":True, "host":"smtp.example.test", "port":465, "use_ssl":True,
            "username":"sender@example.test", "password":"test-only-credential",
        })
        smtp = self.request(admin, "/api/settings/smtp")[0]["config"]
        self.assertTrue(smtp["password_set"])
        self.assertEqual(smtp["password"], "")
        pid = self.request(admin, "/api/projects", "POST", {"name":"测试项目","slug":"test-hub"})[0]["id"]
        sample = {
            "projectSlug":"test-hub",
            "html":'<html><body>PROTECTED_SAMPLE<script>const closing = "</body>";</script></body></html>',
            "setLive":True,
        }
        # 未填写版本说明不允许发布
        tok = self.request(admin, "/api/tokens", "POST", {"name":"test"})[0]["token"]
        self.request(visitor, "/api/publish","POST",sample,bearer=tok,status=400)
        sample["changelog"] = "首次发布说明"
        first = self.request(visitor, "/api/publish","POST",sample,bearer=tok)[0]["version"]
        self.assertEqual(first["label"], "1.0.0")
        duplicate = self.request(admin, "/api/publish","POST",sample)[0]
        self.assertTrue(duplicate["deduplicated"])
        self.assertTrue(duplicate["is_live"])
        self.assertEqual(first["id"], duplicate["version"]["id"])
        first_url = f"/api/versions/{first['id']}"
        self.request(admin, first_url, "PUT", {"label":"1.0.0","is_milestone":True,"changelog":"验收"})
        sample["html"] = "<html><body>NEW_VERSION</body></html>"
        sample["changelog"] = "第二版更新说明"
        # 新版本号不大于 1.0.0 时应被拒绝
        self.request(admin, "/api/publish","POST",{**sample,"label":"1.0.0"},status=400)
        self.request(admin, "/api/publish","POST",{**sample,"label":"0.9.9"},status=400)
        # 不传 label 时自动递增为 1.0.1
        second = self.request(admin, "/api/publish","POST",sample)[0]["version"]
        self.assertEqual(second["label"], "1.0.1")
        self.request(admin, first_url, "DELETE", status=400)
        # 线上版本 second 不可直接删除，关闭线上开关后删除应成功，且 live_version_id 保持为 first
        self.request(admin, f"/api/versions/{second['id']}", "DELETE", status=400)
        self.request(admin, f"/api/versions/{second['id']}/set-live", "POST", {"is_live": False})
        self.request(admin, f"/api/versions/{second['id']}", "DELETE")
        projects_after = self.request(admin, "/api/projects")[0]["items"]
        self.assertEqual(projects_after[0]["live_version_id"], first["id"])
        # 重新发布 second 并验证多版本同时在线
        second = self.request(admin, "/api/publish","POST",sample)[0]["version"]
        self.request(admin, first_url + "/set-live", "POST", {"is_live": True})
        vers_now = self.request(admin, f"/api/projects/{pid}/versions")[0]["items"]
        self.assertEqual(sum(1 for v in vers_now if v["is_live"]), 2)
        preview, headers = self.request(admin, first_url + "/preview")
        self.assertIn("PROTECTED_SAMPLE", preview)
        self.assertIn("sandbox", headers["Content-Security-Policy"])

        # 分享必须选择具体的线上版本
        self.request(admin,"/api/shares","POST",{"project_id":pid,"recipient":"验收人"},status=400)
        share = self.request(admin,"/api/shares","POST",{
            "project_id":pid,"version_id":first["id"],"recipient":"验收人","passcode":"DEMO","max_views":1})[0]["item"]
        path = "/s/" + share["code"]
        # 平台已登录用户预览分享链接不计入访问次数与操作记录
        self.request(admin, path+"/verify", "POST", {"passcode":"DEMO"})
        self.assertIn("/raw", self.request(admin, path)[0])
        self.assertIn("PROTECTED_SAMPLE", self.request(admin, path+"/raw")[0])
        self.assertEqual(self.request(admin, "/api/shares")[0]["items"][0]["view_count"], 0)
        self.assertEqual(self.request(admin, "/api/logs")[0]["items"], [])
        landing = self.request(visitor, path)[0]
        self.assertIn("验证并进入原型", landing)
        self.assertNotIn("PROTECTED_SAMPLE", landing)
        for _ in range(4):
            self.request(visitor, path+"/verify","POST",{"passcode":"wrong"},status=401)
        _, headers = self.request(visitor, path+"/verify","POST",{"passcode":"wrong"},status=429)
        self.assertTrue(headers["Retry-After"])
        self.request(visitor, path+"/verify","POST",{"passcode":"DEMO"},status=429)
        time.sleep(1.1)
        self.request(visitor, path+"/verify","POST",{"passcode":"DEMO"})
        viewed = self.request(visitor, path)[0]
        self.assertIn("/raw", viewed)
        rt = re.search(r'"rawToken":\s*"([^"]+)"', viewed).group(1)
        raw_html = self.request(visitor, path + "/raw?rt=" + rt)[0]
        self.assertIn("PROTECTED_SAMPLE", raw_html)
        self.assertIn('data-hub-watermark="验收人', raw_html)
        self.assertIn('const closing = "</body>";</script><div data-hub-watermark=', raw_html)
        self.request(visitor, path, status=403)
        share_url = "/api/shares/" + str(share["id"])
        self.request(member, share_url, "PUT", {"is_active":False}, status=403)
        self.request(admin, share_url, "PUT", {"is_active":False})
        self.assertIn("设为失效", self.request(visitor, path,status=403)[0])
        self.assertNotIn(share["id"], [row["id"] for row in self.request(member,"/api/shares")[0]["items"]])
        events = {row["event"] for row in self.request(admin,"/api/logs")[0]["items"]}
        self.assertTrue({"VERIFY_OK","VIEW_HTML","BLOCKED","VERIFY_FAIL"} <= events)
        self.request(admin, f"/api/versions/{second['id']}/set-live", "POST", {"is_live": False})
        self.request(admin, f"/api/versions/{second['id']}", "DELETE")
        self.request(admin, f"/api/projects/{pid}", "PUT", {"name":"二期重命名","slug":"demo-renamed","description":"更新说明"})
        self.assertIn("PROTECTED_SAMPLE", self.request(admin, first_url + "/preview")[0])
        # 线上版本存在或未归档时禁止删除项目；先归档且关闭线上开关后允许删除
        self.request(admin, f"/api/projects/{pid}", "DELETE", status=400)
        self.request(admin, first_url + "/set-live", "POST", {"is_live": False})
        self.request(admin, f"/api/projects/{pid}", "DELETE", status=400)
        self.request(admin, f"/api/projects/{pid}/archive", "POST", {"is_archived": True})
        self.request(admin, f"/api/projects/{pid}", "DELETE")
        self.assertEqual(self.request(admin, "/api/projects")[0]["items"], [])

    def test_email_and_password_login_require_code(self):
        admin, device, other = (self.client() for _ in range(3))
        self.request(admin, "/api/auth/login", "POST", {"username":"admin","password":"test-admin-password"})
        self.request(admin, "/api/settings/smtp", "PUT", {"enabled":True,"host":"smtp.example.test"})
        self.request(admin, "/api/users", "POST", {
            "username":"email-tester","password":"member-password","email":"member@example.test","is_active":True,
        })
        login = "/api/auth/email-login"
        # 1. 邮箱验证码登录：仅支持 email，且未带验证码（即使传 trustDevice）也必须返回 401
        self.request(device, login, "POST", {"email":"member@example.test","trustDevice":True}, status=401)
        self.request(device, login, "POST", {"username":"email-tester"}, status=401)
        # 2. 密码登录（已启用 SMTP 且绑定邮箱），未带验证码必须返回 401
        self.request(device, "/api/auth/login", "POST", {"username":"email-tester","password":"member-password","trustDevice":True}, status=401)
        with patch.object(server, "send_email_async") as send:
            for _ in range(2):
                self.request(device, "/api/auth/login-code", "POST", {"email":"member@example.test"})
            send.assert_called_once()
            _, recipients, _, message = send.call_args.args
            self.assertEqual(recipients, ["member@example.test"])
        code1 = re.search(r"[0-9]{6}", message).group()
        _, headers = self.request(device, login, "POST", {"email":"member@example.test","code":code1})
        self.assertFalse(any("hub_trusted_device=" in c and "Max-Age=1296000" in c for c in headers.get_all("Set-Cookie")))
        # 验证码一次性使用，不可重复或跨设备使用
        self.request(other, login, "POST", {"email":"member@example.test","code":code1}, status=401)
        self.request(device, "/api/auth/logout", "POST")
        # 3. 退出后再次登录仍必须输入新验证码（不存在 15 天免验证绕过）
        self.request(device, login, "POST", {"email":"member@example.test"}, status=401)
        self.request(device, "/api/auth/login", "POST", {"username":"email-tester","password":"member-password"}, status=401)
        conn = server.get_db()
        conn.execute("DELETE FROM login_challenges")
        conn.commit()
        conn.close()
        with patch.object(server, "send_email_async") as send2:
            self.request(device, "/api/auth/login-code", "POST", {"username":"email-tester"})
            _, _, _, msg2 = send2.call_args.args
        code2 = re.search(r"[0-9]{6}", msg2).group()
        self.request(device, "/api/auth/login", "POST", {"username":"email-tester","password":"member-password","code":code2})

    def test_project_members_notify_and_system_logs(self):
        admin, owner_c, member_c, outsider_c = (self.client() for _ in range(4))
        self.request(admin, "/api/auth/login", "POST", {"username":"admin","password":"test-admin-password"})
        self.request(admin, "/api/settings/smtp", "PUT", {"enabled":False, "host":""})
        owner_id = self.request(admin, "/api/users", "POST", {
            "username":"proj-owner","display_name":"主负责人甲","password":"member-password","email":"owner@example.test","is_active":True,
        })[0]["id"]
        member_id = self.request(admin, "/api/users", "POST", {
            "username":"proj-member","display_name":"组员乙","password":"member-password","email":"member2@example.test","is_active":True,
        })[0]["id"]
        self.request(admin, "/api/users", "POST", {
            "username":"proj-outsider","display_name":"无关人员丙","password":"member-password","email":"outsider@example.test","is_active":True,
        })
        self.request(owner_c, "/api/auth/login", "POST", {"username":"proj-owner","password":"member-password"})
        self.request(member_c, "/api/auth/login", "POST", {"username":"proj-member","password":"member-password"})
        self.request(outsider_c, "/api/auth/login", "POST", {"username":"proj-outsider","password":"member-password"})
        # 开启 SMTP 用于验证成员操作通知主负责人
        self.request(admin, "/api/settings/smtp", "PUT", {"enabled":True, "host":"smtp.example.test"})

        pid = self.request(owner_c, "/api/projects", "POST", {
            "name":"权限测试项目", "slug":"perm-demo", "member_ids":[member_id],
        })[0]["id"]
        # 非项目组成员不可见、不可发布、不可管理
        self.assertEqual(self.request(outsider_c, "/api/projects")[0]["items"], [])
        self.request(outsider_c, f"/api/projects/{pid}/versions", status=403)
        self.request(outsider_c, "/api/publish", "POST", {
            "projectSlug":"perm-demo", "html":"<html><body>OUTSIDER</body></html>", "changelog":"越权",
        }, status=403)

        # 组员不可编辑/删除项目，不可修改主负责人
        self.request(member_c, f"/api/projects/{pid}", "PUT", {"name":"组员改名","slug":"perm-demo"}, status=403)
        self.request(member_c, f"/api/projects/{pid}", "DELETE", status=403)
        self.request(owner_c, f"/api/projects/{pid}", "PUT", {"name":"主改名","slug":"perm-demo","owner_id":member_id}, status=403)

        # 组员发布版本应成功，且不再发送邮件通知主负责人
        with patch.object(server, "send_email_async") as send:
            ver = self.request(member_c, "/api/publish", "POST", {
                "projectSlug":"perm-demo", "html":"<html><body>MEMBER_VER</body></html>", "changelog":"组员发布",
            })[0]["version"]
            send.assert_not_called()

        # 主负责人自己操作不发邮件给自己
        with patch.object(server, "send_email_async") as send:
            self.request(owner_c, f"/api/versions/{ver['id']}", "PUT", {"label":"1.0.0","changelog":"主负责人完善说明"})
            send.assert_not_called()

        # 管理员可修改项目主负责人，移交后原主负责人自动保留为组员
        self.request(admin, f"/api/projects/{pid}", "PUT", {
            "name":"移交后项目", "slug":"perm-demo", "owner_id":member_id,
        })
        member_projects = self.request(member_c, "/api/projects")[0]["items"]
        self.assertEqual(member_projects[0]["owner_id"], member_id)
        self.assertIn(owner_id, member_projects[0]["member_ids"])
        self.assertTrue(member_projects[0]["can_manage"])

        # 系统日志：管理员和组内成员可见，无关人员不可见本项目日志
        admin_actions = {row["action"] for row in self.request(admin, "/api/system-logs")[0]["items"]}
        self.assertTrue({"PROJECT_CREATE", "VERSION_PUBLISH", "VERSION_UPDATE", "PROJECT_UPDATE"} <= admin_actions)
        outsider_logs = [row for row in self.request(outsider_c, "/api/system-logs")[0]["items"] if row["project_id"] == pid]
        self.assertEqual(outsider_logs, [])

        # 清理：先关闭线上（自动失效关联分享）并归档，普通主负责人不可删，管理员导出 ZIP 后彻底删除
        self.request(member_c, f"/api/projects/{pid}/archive", "POST", {"is_archived":True}, status=400)
        self.request(member_c, f"/api/versions/{ver['id']}/set-live", "POST", {"is_live":False})
        self.request(member_c, f"/api/projects/{pid}/archive", "POST", {"is_archived":True})
        # 归档后不可再发布版本
        self.request(member_c, "/api/publish", "POST", {
            "projectSlug":"perm-demo", "html":"<html><body>ARCHIVED</body></html>", "changelog":"归档后",
        }, status=400)
        self.assertTrue(any(row["project_archived"] == 1 and row["project_id"] == pid for row in self.request(admin, "/api/system-logs")[0]["items"]))
        # 归档后可撤销归档，且系统日志记录 PROJECT_RESTORE，再重新归档用于删除测试
        self.request(member_c, f"/api/projects/{pid}/archive", "POST", {"is_archived":False})
        self.assertTrue(any(row["action"] == "PROJECT_RESTORE" and row["project_id"] == pid for row in self.request(admin, "/api/system-logs")[0]["items"]))
        self.request(member_c, f"/api/projects/{pid}/archive", "POST", {"is_archived":True})
        # 普通主负责人无权删除归档项目，管理员可导出 ZIP 备份并彻底删除
        self.request(member_c, f"/api/projects/{pid}", "DELETE", status=403)
        zip_req = Request(self.url + f"/api/projects/{pid}/export", method="GET")
        with admin.open(zip_req, timeout=5) as zresp:
            self.assertEqual(zresp.code, 200)
            self.assertEqual(zresp.headers.get_content_type(), "application/zip")
            zbytes = zresp.read()
            self.assertTrue(zbytes.startswith(b"PK"))
        self.request(admin, f"/api/projects/{pid}", "DELETE")
        self.assertEqual([row for row in self.request(admin, "/api/system-logs")[0]["items"] if row["project_id"] == pid], [])

        # 个人资料修改（用户名、登录账号、邮箱）
        prof = self.request(member_c, "/api/auth/profile", "PUT", {
            "username":"proj-member-new", "display_name":"新组员乙", "email":"member-new@example.test",
        })[0]["user"]
        self.assertEqual(prof["username"], "proj-member-new")
        self.assertEqual(prof["display_name"], "新组员乙")

        # 初始系统管理员不可删除，子管理员与普通成员可被删除
        sub_admin_id = self.request(admin, "/api/users", "POST", {
            "username":"sub-admin", "display_name":"子管理员", "role":"admin", "password":"member-password", "email":"sub@example.test",
        })[0]["id"]
        self.request(admin, "/api/users/1", "DELETE", status=400)
        self.request(admin, f"/api/users/{sub_admin_id}", "DELETE")
        self.request(admin, f"/api/users/{member_id}", "DELETE")

        # 测试系统默认密码、FRP对外地址、新建默认无效、激活邮件与首次强制改密
        self.request(admin, "/api/settings/system", "PUT", {
            "default_password": "Init@2026", "public_base_url": "https://frp.example.test:8443/",
        })
        sys_cfg = self.request(admin, "/api/settings/system")[0]["config"]
        self.assertEqual(sys_cfg["public_base_url"], "https://frp.example.test:8443")
        new_uid = self.request(admin, "/api/users", "POST", {
            "username":"new-invitee", "display_name":"新受邀人", "email":"invitee@example.test",
        })[0]["id"]
        new_c = self.client()
        # 未激活前不能登录
        self.request(new_c, "/api/auth/login", "POST", {"username":"new-invitee","password":"Init@2026"}, status=401)
        with patch.object(server, "send_email_async") as send:
            self.request(admin, f"/api/users/{new_uid}", "PUT", {"is_active":True, "send_activation_email":True})
            send.assert_called_once()
            _, recipients, subject, body = send.call_args.args
            self.assertEqual(recipients, ["invitee@example.test"])
            self.assertIn("激活", subject)
            self.assertIn("https://frp.example.test:8443/admin", body)
            self.assertIn("Init@2026", body)
        with patch.object(server, "send_email_async") as send_code:
            self.request(new_c, "/api/auth/login-code", "POST", {"username":"new-invitee"})
            code = re.search(r"[0-9]{6}", send_code.call_args.args[3]).group()
        logged = self.request(new_c, "/api/auth/login", "POST", {"username":"new-invitee","password":"Init@2026","code":code,"trustDevice":True})[0]["user"]
        self.assertTrue(logged["must_change_password"])
        self.request(new_c, "/api/auth/password", "POST", {"oldPassword":"Init@2026","newPassword":"Init@2026"}, status=400)
        self.request(new_c, "/api/auth/password", "POST", {"oldPassword":"Init@2026","newPassword":"Custom@2026"})
        self.assertFalse(self.request(new_c, "/api/auth/me")[0]["user"]["must_change_password"])
        with patch.object(server, "send_email_async") as send_reset:
            self.request(admin, f"/api/users/{new_uid}", "PUT", {"use_default_password":True, "send_reset_email":True})
            send_reset.assert_called_once()
            _, recipients, subject, body = send_reset.call_args.args
            html_body = send_reset.call_args.kwargs.get("html_body", "")
            self.assertEqual(recipients, ["invitee@example.test"])
            self.assertIn("密码重置", subject)
            self.assertIn("https://frp.example.test:8443/admin", body)
            self.assertIn("Init@2026", body)
            self.assertIn("#165DFF", html_body)
            self.assertIn("Init@2026", html_body)
        self.assertTrue(self.request(new_c, "/api/auth/me")[0]["user"]["must_change_password"])
        self.request(admin, f"/api/users/{new_uid}", "DELETE")

    def test_review_annotations_snapshot_digest_and_cross_version(self):
        admin = self.client()
        self.request(admin, "/api/auth/login", "POST", {"username":"admin","password":"test-admin-password"})
        self.request(admin, "/api/settings/smtp", "PUT", {
            "enabled":False,"host":"smtp.example.test","port":465,"use_ssl":True,
            "username":"bot@example.test","password":"secret","from_addr":"bot@example.test","to_addrs":"",
        })
        self.request(admin, "/api/users", "POST", {
            "username":"outsider-user","display_name":"外部成员","email":"outsider@example.test","password":"Password123!","role":"member","is_active":True,
        })
        outsider = self.client()
        self.request(outsider, "/api/auth/login", "POST", {"username":"outsider-user","password":"Password123!"})
        self.request(admin, "/api/settings/smtp", "PUT", {
            "enabled":True,"host":"smtp.example.test","port":465,"use_ssl":True,
            "username":"bot@example.test","password":"secret","from_addr":"bot@example.test","to_addrs":"",
        })
        self.request(admin, "/api/auth/email", "PUT", {"email":"owner-anno@example.test"})
        pid = self.request(admin, "/api/projects", "POST", {"name":"标注项目","slug":"anno-demo"})[0]["id"]
        v1 = self.request(admin, "/api/publish", "POST", {
            "projectSlug":"anno-demo","versionLabel":"1.0.0","html":"<html><body><h1>V1</h1></body></html>","changelog":"初始版","setLive":True,
        })[0]["version"]
        s1 = self.request(admin, "/api/shares", "POST", {
            "project_id":pid,"version_id":v1["id"],"recipient":"客户A","passcode":"1234",
        })[0]["item"]
        self.assertEqual(s1["carry_history_mode"], "all")
        visitor = self.client()
        self.request(visitor, f"/s/{s1['code']}/verify", "POST", {"passcode":"1234"})
        # 1x1 合法 JPEG Base64 快照
        fake_jpg = "data:image/jpeg;base64," + base64.b64encode(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9").decode()
        with patch.object(server, "ANNOTATE_DIGEST_DELAY", 0.05), patch.object(server, "send_email_async") as send_mail:
            a1 = self.request(visitor, f"/s/{s1['code']}/annotations", "POST", {
                "tool_type":"rect","color":"#F53F3F","shape":{"x":10,"y":20,"w":30,"h":15},
                "content":"按钮颜色太淡","snapshot_data":fake_jpg,"page_label":"首页看板",
            })[0]["item"]
            a2 = self.request(visitor, f"/s/{s1['code']}/annotations", "POST", {
                "tool_type":"brush","color":"#165DFF","shape":{"points":[[5,5],[15,20]]},
                "content":"这里对齐偏移","page_label":"详情弹窗",
            })[0]["item"]
            time.sleep(0.18)
            send_mail.assert_called_once()
            _, recipients, subject, body = send_mail.call_args.args
            self.assertEqual(recipients, ["owner-anno@example.test"])
            self.assertIn("2 条", subject)
            self.assertIn("按钮颜色太淡", body)
            self.assertIn("这里对齐偏移", body)
        # 访客可读取快照、修改与删除未完成备注
        with visitor.open(self.url + f"/s/{s1['code']}/snapshots/{a1['id']}.jpg", timeout=5) as snap_resp:
            self.assertEqual(snap_resp.code, 200)
            self.assertTrue(snap_resp.read().startswith(b"\xff\xd8\xff"))
        self.request(visitor, f"/s/{s1['code']}/annotations/{a2['id']}", "PUT", {"content":"对齐已补充说明"})
        # 团队标记 a1 为已完成（附带客户回复与内部说明），随后访客不可删除或修改 a1，且不可见 internal_note；a2 允许访客删除
        self.request(admin, f"/api/annotations/{a1['id']}", "PUT", {"status":"resolved","reply_note":"已在 1.0.1 加深","internal_note":"仅内部可见说明"})
        visitor_list = self.request(visitor, f"/s/{s1['code']}/annotations")[0]["items"]
        self.assertEqual([x["reply_note"] for x in visitor_list if x["id"] == a1["id"]][0], "已在 1.0.1 加深")
        self.assertNotIn("internal_note", [x for x in visitor_list if x["id"] == a1["id"]][0])
        self.request(visitor, f"/s/{s1['code']}/annotations/{a1['id']}", "DELETE", status=403)
        self.request(visitor, f"/s/{s1['code']}/annotations/{a1['id']}", "PUT", {"content":"篡改"}, status=403)
        # 内部团队图文协同备注（仅团队成员/管理员可见，访客与外部无权限成员均不可见）
        self.request(outsider, f"/api/annotations/{a1['id']}/replies", status=403)
        self.request(outsider, f"/api/annotations/{a1['id']}/replies", "POST", {"content":"越权测试"}, status=403)

        tiny_png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="
        rep_res = self.request(admin, f"/api/annotations/{a1['id']}/replies", "POST", {
            "content":f"<b>内部评审</b>：第一张图<img src=\"{tiny_png}\"><ul><li>16px 间距</li></ul>第二张图<img src=\"{tiny_png}\"><script>alert(1)</script>",
        })[0]["item"]
        rid = rep_res["id"]
        self.assertTrue(rep_res["can_delete"])
        self.assertNotIn("<script", rep_res["content"])
        self.assertIn("<b>内部评审</b>", rep_res["content"])
        self.assertIn(f"/api/annotation-replies/{rid}/image/0", rep_res["content"])
        self.assertIn(f"/api/annotation-replies/{rid}/image/1", rep_res["content"])

        rep_list = self.request(admin, f"/api/annotations/{a1['id']}/replies")[0]["items"]
        self.assertEqual(len(rep_list), 1)
        self.assertIn("16px 间距", rep_list[0]["content"])

        for idx in (0, 1):
            with admin.open(Request(self.url + f"/api/annotation-replies/{rid}/image/{idx}"), timeout=5) as img_resp:
                self.assertEqual(img_resp.code, 200)
                self.assertEqual(img_resp.headers.get_content_type(), "image/png")
                self.assertTrue(img_resp.read().startswith(b"\x89PNG"))
            self.request(outsider, f"/api/annotation-replies/{rid}/image/{idx}", status=403)

        guest_annos = self.request(visitor, f"/s/{s1['code']}/annotations")[0]["items"]
        self.assertNotIn("内部评审", str(guest_annos))
        self.assertTrue(all("replies" not in x for x in guest_annos))

        self.request(admin, f"/api/annotation-replies/{rid}", "DELETE")
        self.assertEqual(self.request(admin, f"/api/annotations/{a1['id']}/replies")[0]["items"], [])

        # 共享协同编辑保存（直接覆盖更新，无需聊天式发送）与滞后处理状态流转
        collab1 = self.request(admin, f"/api/annotations/{a1['id']}/collab", "PUT", {
            "content":f"<b>共享协同</b>：<img src=\"{tiny_png}\">"
        })[0]["collab"]
        cid = collab1["id"]
        self.assertIn(f"/api/annotation-replies/{cid}/image/0", collab1["content"])
        collab2 = self.request(admin, f"/api/annotations/{a1['id']}/collab", "PUT", {
            "content":f"<b>共享协同已更新</b>：<img src=\"/api/annotation-replies/{cid}/image/0\"><img src=\"{tiny_png}\">"
        })[0]["collab"]
        self.assertEqual(collab2["id"], cid)
        self.assertIn(f"/api/annotation-replies/{cid}/image/1", collab2["content"])
        self.assertIsNone(self.request(admin, f"/api/annotations/{a1['id']}/collab", "PUT", {"content":""})[0]["collab"])

        self.request(admin, f"/api/annotations/{a2['id']}", "PUT", {"status":"deferred","reply_note":"待客户补充材料"})
        visitor_list2 = self.request(visitor, f"/s/{s1['code']}/annotations")[0]["items"]
        a2_item = [x for x in visitor_list2 if x["id"] == a2["id"]][0]
        self.assertEqual(a2_item["status"], "deferred")
        self.assertEqual(a2_item["reply_note"], "待客户补充材料")
        self.assertTrue(a2_item["can_edit"])
        self.assertFalse(a2_item["can_delete"])
        # 滞后状态支持访客编辑内容与截图，但不允许直接删除；通过二次确认移交待处理并记录审计日志
        self.request(visitor, f"/s/{s1['code']}/annotations/{a2['id']}", "DELETE", status=403)
        self.request(visitor, f"/s/{s1['code']}/annotations/{a2['id']}", "PUT", {"content":"滞后补充修改"})
        self.request(visitor, f"/s/{s1['code']}/annotations/{a2['id']}/reopen", "POST", {"note":"材料已补齐"})
        visitor_list3 = self.request(visitor, f"/s/{s1['code']}/annotations")[0]["items"]
        a2_reopened = [x for x in visitor_list3 if x["id"] == a2["id"]][0]
        self.assertEqual(a2_reopened["status"], "open")
        self.assertIn("[已补充说明] 材料已补齐", a2_reopened["content"])
        self.assertTrue(any("移交待处理" in x["detail"] for x in self.request(admin, "/api/system-logs")[0]["items"]))
        # 再新增一条带富文本与附件的 open 标注 a3（先删除 a2），验证安全清洗、内嵌图与附件下载，并同时兼容无 content_html 的历史纯文本标注 a1
        self.request(visitor, f"/s/{s1['code']}/annotations/{a2['id']}", "DELETE")
        att_b64 = base64.b64encode(b"attachment-hello").decode()
        with patch.object(server, "ANNOTATE_DIGEST_DELAY", 0.05), patch.object(server, "send_email_async"):
            a3 = self.request(visitor, f"/s/{s1['code']}/annotations", "POST", {
                "tool_type":"pin","color":"#FF7D00","shape":{"x":50,"y":50},
                "content":"待下一版确认字段",
                "content_html":f'<p><b>加粗说明</b><img src="{tiny_png}"><script>alert(1)</script></p>',
                "attachments":[{"filename":"需求说明.txt","mime_type":"text/plain","data_url":f"data:text/plain;base64,{att_b64}"}],
            })[0]["item"]
            time.sleep(0.12)
        self.assertIn("<b>加粗说明</b>", a3["content_html"])
        self.assertNotIn("<script>", a3["content_html"])
        self.assertIn(f"/s/{s1['code']}/inline/{a3['id']}/0", a3["content_html"])
        self.assertEqual(len(a3["attachments"]), 1)
        self.assertEqual(a3["attachments"][0]["filename"], "需求说明.txt")
        with visitor.open(Request(self.url + a3["attachments"][0]["url"]), timeout=5) as att_resp:
            self.assertEqual(att_resp.read(), b"attachment-hello")
        with visitor.open(Request(self.url + f"/s/{s1['code']}/inline/{a3['id']}/0"), timeout=5) as img_resp:
            self.assertTrue(img_resp.read().startswith(b"\x89PNG"))
        admin_annos = self.request(admin, f"/api/annotations?project_id={pid}")[0]["items"]
        a3_admin = [x for x in admin_annos if x["id"] == a3["id"]][0]
        a1_admin = [x for x in admin_annos if x["id"] == a1["id"]][0]
        self.assertEqual(a1_admin["content_html"], "")
        self.assertEqual(a1_admin["attachments"], [])
        self.assertIn(f"/api/annotations/{a3['id']}/inline/0", a3_admin["content_html"])
        with admin.open(Request(self.url + a3_admin["attachments"][0]["url"]), timeout=5) as att_resp2:
            self.assertEqual(att_resp2.read(), b"attachment-hello")
        # 非项目成员代录返回 403；加入项目普通成员后无需负责人/管理员权限即可正常代用户录入
        self.request(outsider, "/api/annotations", "POST", {
            "project_id":pid,"author_name":"越权录入","content":"不应成功",
        }, status=403)
        outsider_uid = self.request(outsider, "/api/auth/me")[0]["user"]["id"]
        self.request(admin, f"/api/projects/{pid}", "PUT", {"name":"标注项目","member_ids":[outsider_uid]})
        a_proxy = self.request(outsider, "/api/annotations", "POST", {
            "project_id":pid,"share_id":s1["id"],"author_name":"李总（微信）",
            "content":"微信反馈两张长截图","snapshots":[tiny_png, tiny_png],
            "status":"deferred","reply_note":"待补充字段后处理",
        })[0]["item"]
        self.assertEqual(a_proxy["snapshot_count"], 2)
        self.assertEqual(a_proxy["status"], "deferred")
        for sidx in (0, 1):
            with admin.open(Request(self.url + f"/api/annotations/{a_proxy['id']}/snapshot?idx={sidx}"), timeout=5) as sp_resp:
                self.assertTrue(sp_resp.read().startswith(b"\x89PNG"))
            with visitor.open(Request(self.url + f"/s/{s1['code']}/snapshots/{a_proxy['id']}.jpg?idx={sidx}"), timeout=5) as vsp_resp:
                self.assertTrue(vsp_resp.read().startswith(b"\x89PNG"))
        self.request(admin, f"/api/annotations/{a_proxy['id']}", "DELETE")
        # 失效 s1 并发布新版本 v2，新建 s2 默认沿用全部历史批注（a1、a3 均继承），切为 none 后仅看当前版本
        self.request(admin, f"/api/shares/{s1['id']}", "PUT", {"is_active":False})
        self.request(admin, f"/api/versions/{v1['id']}/set-live", "POST", {"is_live":False})
        v2 = self.request(admin, "/api/publish", "POST", {
            "projectSlug":"anno-demo","versionLabel":"1.0.1","html":"<html><body><h1>V2</h1></body></html>","changelog":"修复样式","setLive":True,
        })[0]["version"]
        s2 = self.request(admin, "/api/shares", "POST", {
            "project_id":pid,"version_id":v2["id"],"recipient":"客户A","passcode":"5678",
        })[0]["item"]
        v2_visitor = self.client()
        self.request(v2_visitor, f"/s/{s2['code']}/verify", "POST", {"passcode":"5678"})
        inherited = self.request(v2_visitor, f"/s/{s2['code']}/annotations")[0]["items"]
        self.assertEqual([x["id"] for x in inherited], [a1["id"], a3["id"]])
        self.assertTrue(all(x["is_inherited"] and not x["can_edit"] for x in inherited))
        self.request(admin, f"/api/shares/{s2['id']}", "PUT", {"carry_history_mode":"none"})
        self.assertEqual(self.request(v2_visitor, f"/s/{s2['code']}/annotations")[0]["items"], [])
        # 清理测试数据：关闭线上并归档后删除项目，校验快照文件一并清理
        snap_path = Path(self.storage.name) / "snapshots" / f"{a1['id']}.jpg"
        self.assertTrue(snap_path.exists())
        self.request(admin, f"/api/shares/{s2['id']}", "PUT", {"is_active":False})
        self.request(admin, f"/api/versions/{v2['id']}/set-live", "POST", {"is_live":False})
        self.request(admin, f"/api/projects/{pid}/archive", "POST", {"is_archived":True})
        self.request(admin, f"/api/projects/{pid}", "DELETE")
        self.assertFalse(snap_path.exists())

    def test_api_tokens_share_validation_and_cli_client(self):
        from hub_cli import HubClient

        admin = self.client()
        self.request(admin, "/api/auth/login", "POST", {"username":"admin","password":"test-admin-password"})

        # 创建普通成员并分配到一个项目，另一个项目不分配
        u_res = self.request(admin, "/api/users", "POST", {
            "username":"cli-member", "display_name":"CLI成员", "email":"cli-member@example.test", "password":"Password123!", "role":"member", "is_active":True,
        })[0]
        uid = u_res["id"]
        p1_id = self.request(admin, "/api/projects", "POST", {"name":"CLI可见项目","slug":"cli-visible","owner_id":uid})[0]["id"]
        p2_id = self.request(admin, "/api/projects", "POST", {"name":"CLI不可见项目","slug":"cli-hidden"})[0]["id"]
        v1 = self.request(admin, "/api/publish", "POST", {"projectSlug":"cli-visible","html":"<html>V1</html>","changelog":"初始版本","set_live":True})[0]["version"]
        v2 = self.request(admin, "/api/publish", "POST", {"projectSlug":"cli-hidden","html":"<html>H1</html>","changelog":"初始版本","set_live":True})[0]["version"]

        # 登录普通成员并创建 API Token
        member = self.client()
        self.request(member, "/api/auth/login", "POST", {"username":"cli-member","password":"Password123!"})
        tok_res = self.request(member, "/api/tokens", "POST", {"name":"我的CLI"})[0]
        raw_token = tok_res["token"]
        tok_id = tok_res["item"]["id"]
        self.assertTrue(raw_token.startswith("hub_"))
        self.assertEqual(len(self.request(member, "/api/tokens")[0]["items"]), 1)

        # 使用 HubClient（Bearer Token）验证数据权限隔离
        cli = HubClient(base_url=f"http://127.0.0.1:{self.httpd.server_port}", token=raw_token)
        projs = cli.list_projects()
        self.assertEqual([p["slug"] for p in projs], ["cli-visible"])
        with self.assertRaises(RuntimeError):
            cli.list_versions("cli-hidden")

        # 分享参数严格校验
        self.request(admin, "/api/shares", "POST", {"project_id":p1_id,"version_id":v1["id"],"recipient":"客户A","max_views":-1}, status=400)
        self.request(admin, "/api/shares", "POST", {"project_id":p1_id,"version_id":v1["id"],"recipient":"客户A","require_passcode":True,"passcode":"12"}, status=400)
        self.request(admin, "/api/shares", "POST", {"project_id":p1_id,"version_id":v1["id"],"recipient":"客户A","carry_history_mode":"invalid"}, status=400)
        self.request(admin, "/api/shares", "POST", {"project_id":p1_id,"version_id":v2["id"],"recipient":"客户A"}, status=400)

        share = self.request(member, "/api/shares", "POST", {
            "project_id":p1_id,"version_id":v1["id"],"recipient":"客户A","passcode":"1234",
            "annotate_notify_enabled":True,"annotate_notify_members":True,"annotate_notify_interval":1800,
        })[0]["item"]
        self.assertEqual(share["annotate_notify_interval"], 1800)
        self.request(admin, f"/api/shares/{share['id']}", "PUT", {"annotate_notify_interval":600}, status=400)
        updated_share = self.request(member, f"/api/shares/{share['id']}", "PUT", {
            "annotate_notify_enabled":False,"annotate_notify_members":False,"annotate_notify_interval":3600,
        })[0]["item"]
        self.assertEqual(updated_share["annotate_notify_enabled"], 0)
        self.assertEqual(updated_share["annotate_notify_interval"], 3600)
        self.request(admin, f"/api/shares/{share['id']}", "PUT", {"version_id":v2["id"]}, status=400)

        # CLI 推送新版本并顺带更新指定分享链接
        pub_res = cli.publish_prototype("cli-visible", "<html>V2</html>", label="2.0.0", changelog="CLI推送", set_live=True, share_codes=[share["code"]])
        new_vid = pub_res["version"]["id"]
        self.assertEqual(pub_res["updated_shares"][0]["version_id"], new_vid)
        self.assertEqual(cli.list_shares("cli-visible")[0]["version_id"], new_vid)

        # 吊销 Token 后立即失效
        self.request(member, f"/api/tokens/{tok_id}", "DELETE")
        with self.assertRaises(RuntimeError):
            cli.list_projects()

        # 清理
        self.request(admin, f"/api/shares/{share['id']}", "PUT", {"is_active":False})
        self.request(admin, f"/api/versions/{new_vid}/set-live", "POST", {"is_live":False})
        self.request(admin, f"/api/versions/{v1['id']}/set-live", "POST", {"is_live":False})
        self.request(admin, f"/api/versions/{v2['id']}/set-live", "POST", {"is_live":False})
        self.request(admin, f"/api/projects/{p1_id}/archive", "POST", {"is_archived":True})
        self.request(admin, f"/api/projects/{p2_id}/archive", "POST", {"is_archived":True})
        self.request(admin, f"/api/projects/{p1_id}", "DELETE")
        self.request(admin, f"/api/projects/{p2_id}", "DELETE")


if __name__ == "__main__":
    unittest.main()
