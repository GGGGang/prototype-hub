"""Prototype Hub 基础配置、路径常量与无状态安全/解析工具函数。"""

import hashlib
import hmac
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", BASE_DIR / "data"))
UPLOADS_DIR = DATA_DIR / "uploads"
SNAPSHOTS_DIR = DATA_DIR / "snapshots"
ANNO_ATTACHMENTS_DIR = DATA_DIR / "anno_attachments"
DB_PATH = DATA_DIR / "hub.db"
SECRET_FILE = DATA_DIR / ".secret_key"
REVIEW_HTML_PATH = BASE_DIR / "review.html"
VENDOR_DIR = BASE_DIR / "vendor"

LOGIN_CODE_SECONDS = 600
LOGIN_CODE_COOLDOWN = 60
LOGIN_CODE_ATTEMPTS = 5
TRUST_DEVICE_SECONDS = 15 * 86400

LOCK_THRESHOLD = 5
LOCK_SECONDS = 600
BRUTE_FORCE_LOCK = threading.Lock()
BRUTE_FORCE_STATE = {}  # (ip, code) -> {"fails": int, "locked_until": float}


CN_TZ = timezone(timedelta(hours=8))


def local_now() -> datetime:
    return datetime.now(CN_TZ).replace(tzinfo=None)


def now_str() -> str:
    return local_now().strftime("%Y-%m-%d %H:%M:%S")


def future_str(hours: float) -> str:
    return (local_now() + timedelta(hours=float(hours))).strftime("%Y-%m-%d %H:%M:%S")


def gen_passcode() -> str:
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    return "".join(secrets.choice(alphabet) for _ in range(4))


def parse_semver(raw: str):
    """解析语义化版本号（支持 1.0.0 / v1.0.0 / 1.0 / 1），返回 (major, minor, patch) 元组。"""
    s = (raw or "").strip()
    if s.lower().startswith("v"):
        s = s[1:].strip()
    if not re.fullmatch(r"\d+(?:\.\d+){0,2}", s):
        return None
    parts = [int(p) for p in s.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def format_semver(ver: tuple) -> str:
    return f"{ver[0]}.{ver[1]}.{ver[2]}"


def next_patch_semver(ver: tuple) -> tuple:
    return (ver[0], ver[1], ver[2] + 1)


def normalize_tags(raw_tags, milestone_flag: bool = False):
    items = []
    if isinstance(raw_tags, list):
        candidates = [str(x).strip() for x in raw_tags]
    else:
        candidates = [x.strip() for x in re.split(r"[,，\s]+", str(raw_tags or ""))]
    for t in candidates:
        if t and t not in items:
            items.append(t)
    if milestone_flag and "里程碑" not in items:
        items.insert(0, "里程碑")
    is_milestone = 1 if ("里程碑" in items or milestone_flag) else 0
    return ",".join(items), is_milestone


def parse_device(ua: str) -> str:
    s = (ua or "").lower()
    if not s:
        return "未知设备"
    if "iphone" in s:
        os_name = "iPhone"
    elif "ipad" in s:
        os_name = "iPad"
    elif "android" in s:
        os_name = "Android"
    elif "macintosh" in s or "mac os x" in s:
        os_name = "Mac"
    elif "windows" in s:
        os_name = "Windows"
    elif "linux" in s:
        os_name = "Linux"
    else:
        os_name = "其他设备"

    if "micromessenger" in s:
        browser = "微信"
    elif "dingtalk" in s:
        browser = "钉钉"
    elif "edg/" in s or "edge/" in s:
        browser = "Edge"
    elif "chrome/" in s and "chromium" not in s:
        browser = "Chrome"
    elif "firefox/" in s:
        browser = "Firefox"
    elif "safari/" in s and "chrome/" not in s:
        browser = "Safari"
    else:
        browser = "浏览器"
    return f"{os_name} · {browser}"


def valid_email(email: str) -> bool:
    return len(email) <= 254 and bool(re.fullmatch(r"[^\s@,<>]+@[^\s@,<>]+\.[^\s@,<>]+", email))


def get_secret_key() -> bytes:
    env_secret = os.environ.get("HUB_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text(encoding="utf-8").strip().encode("utf-8")
    generated = secrets.token_hex(32)
    SECRET_FILE.write_text(generated, encoding="utf-8")
    return generated.encode("utf-8")


def hash_password(password: str, salt: str = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, _hex_dk = stored.split("$", 1)
        return hmac.compare_digest(hash_password(password, salt), stored)
    except Exception:
        return False


def sign_value(payload: str, secret: bytes) -> str:
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_signed_value(token: str, secret: bytes):
    if not token or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    expected = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return payload


_ALLOWED_HTML_TAGS = {
    "b", "i", "u", "s", "strong", "em", "del", "strike", "br", "p", "div",
    "ul", "ol", "li", "span", "mark", "font", "img", "a", "h1", "h2", "h3", "h4",
    "blockquote", "code", "pre",
}
_VOID_HTML_TAGS = {"br", "img"}
_DROP_CONTENT_TAGS = {"script", "style", "iframe", "object", "embed", "svg", "math"}
_ALLOWED_HTML_ATTRS = {
    "a": {"href", "title", "target", "rel"},
    "img": {"src", "alt", "title", "width", "height", "style"},
    "span": {"style"},
    "mark": {"style"},
    "font": {"color", "style"},
    "p": {"style"},
    "div": {"style"},
    "li": {"style"},
}
_ALLOWED_STYLE_PROPS = {"color", "background-color", "background", "font-weight", "font-style", "text-decoration", "width", "max-width", "height"}


def _is_safe_url(val: str, is_img: bool = False) -> bool:
    import html as _html

    s = _html.unescape(val or "").strip()
    compact = re.sub(r"[\s\x00-\x1f]+", "", s).lower()
    if not compact:
        return False
    if compact.startswith(("/", "./", "../", "#")):
        return True
    if compact.startswith(("http://", "https://")):
        return True
    if is_img and re.match(r"^data:image/(png|jpeg|jpg|webp|gif);base64,", compact):
        return True
    return False


def _sanitize_style(val: str) -> str:
    safe_parts = []
    for item in (val or "").split(";"):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        prop = k.strip().lower()
        pval = v.strip()
        if prop not in _ALLOWED_STYLE_PROPS:
            continue
        if re.search(r"url\s*\(|expression\s*\(|javascript:|behavior\s*:", pval, re.I):
            continue
        safe_parts.append(f"{prop}:{pval}")
    return "; ".join(safe_parts)


def sanitize_rich_html(raw: str) -> str:
    """基于标准库 HTMLParser 的严格白名单富文本清洗器（防实体编码/svg/事件属性 XSS 绕过）。"""
    if not raw:
        return ""
    import html as _html
    from html.parser import HTMLParser

    class _WhitelistSanitizer(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.parts = []
            self.drop_depth = 0

        def handle_starttag(self, tag, attrs):
            t = (tag or "").lower()
            if t in _DROP_CONTENT_TAGS:
                self.drop_depth += 1
                return
            if self.drop_depth > 0 or t not in _ALLOWED_HTML_TAGS:
                return
            allowed_attrs = _ALLOWED_HTML_ATTRS.get(t, set())
            out_attrs = []
            for k, v in attrs:
                ak = (k or "").lower()
                if ak not in allowed_attrs or ak.startswith("on") or v is None:
                    continue
                if ak == "href" and not _is_safe_url(v, is_img=False):
                    continue
                if ak == "src" and not _is_safe_url(v, is_img=True):
                    continue
                if ak == "style":
                    sv = _sanitize_style(v)
                    if not sv:
                        continue
                    out_attrs.append(f'style="{_html.escape(sv, quote=True)}"')
                    continue
                out_attrs.append(f'{ak}="{_html.escape(str(v), quote=True)}"')
            attr_str = (" " + " ".join(out_attrs)) if out_attrs else ""
            if t in _VOID_HTML_TAGS:
                self.parts.append(f"<{t}{attr_str}>")
            else:
                self.parts.append(f"<{t}{attr_str}>")

        def handle_startendtag(self, tag, attrs):
            t = (tag or "").lower()
            if t in _DROP_CONTENT_TAGS or self.drop_depth > 0 or t not in _ALLOWED_HTML_TAGS:
                return
            self.handle_starttag(t, attrs)

        def handle_endtag(self, tag):
            t = (tag or "").lower()
            if t in _DROP_CONTENT_TAGS:
                if self.drop_depth > 0:
                    self.drop_depth -= 1
                return
            if self.drop_depth > 0 or t not in _ALLOWED_HTML_TAGS or t in _VOID_HTML_TAGS:
                return
            self.parts.append(f"</{t}>")

        def handle_data(self, data):
            if self.drop_depth > 0:
                return
            self.parts.append(_html.escape(data, quote=False))

    parser = _WhitelistSanitizer()
    parser.feed(raw)
    parser.close()
    return "".join(parser.parts).strip()


def rich_html_to_text(raw_html: str) -> str:
    """将富文本 HTML 转为简洁纯文本摘要，用于搜索、列表兜底与邮件通知。"""
    if not raw_html:
        return ""
    import html as _html

    txt = re.sub(r"<\s*(br|/p|/div|/li|/blockquote)\s*/?>", "\n", raw_html, flags=re.I)
    txt = re.sub(r"<[^>]+>", "", txt)
    txt = _html.unescape(txt).replace("\u200b", "")
    lines = [ln.strip() for ln in txt.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()


def extract_rich_inline_images(content: str, placeholder_prefix: str = "__REPLY_IMG_", start_idx: int = 0, max_count: int = 10):
    """提取富文本内嵌 base64 图片并校验格式与体积，返回 (模板文本, [(idx, ext, bytes), ...])。"""
    import base64 as _b64

    inline_imgs = []
    img_pattern = re.compile(r'src\s*=\s*(["\'])data:image/(png|jpeg|jpg|webp);base64,([^"\']+)\1', re.I)

    def _collect(match):
        if len(inline_imgs) >= max_count:
            raise ValueError(f"单条内容最多插入 {max_count} 张图片")
        idx = start_idx + len(inline_imgs)
        fmt = match.group(2).lower()
        ext_i = "png" if fmt == "png" else ("webp" if fmt == "webp" else "jpg")
        try:
            raw_b = _b64.b64decode(match.group(3), validate=True)
        except Exception:
            raise ValueError("内嵌图片编码格式不正确")
        if len(raw_b) > 5 * 1024 * 1024:
            raise ValueError("单张图片大小不能超过 5MB")
        inline_imgs.append((idx, ext_i, raw_b))
        return f'src="{placeholder_prefix}{idx}__"'

    tpl = img_pattern.sub(_collect, content)
    if len(tpl) > 15000:
        raise ValueError("富文本内容长度不能超过 15000 个字符")
    return tpl, inline_imgs
