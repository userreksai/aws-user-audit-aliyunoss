"""阿里云 OSS 最小客户端，仅使用 Python 标准库（V4 签名，只有上传和下载单个文件）。

Lambda 采集端与汇总端各带一份相同副本（tests 会校验一致）。
错误信息只包含 OSS 返回内容中列入白名单的字段（见 _FIELDS），并抹去 AccessKey；
不输出返回原文，因为签名错误时 OSS 会回显 AccessKey ID 和待签名内容。
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import html
import http.client
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ALGORITHM = "OSS4-HMAC-SHA256"
_UNSIGNED = "UNSIGNED-PAYLOAD"


# 有助于区分 403 原因的返回字段；RAM 拒绝时后五项由 OSS 放在 AccessDeniedDetail 中。
_FIELDS = {"Message": "OSS 说明", "EC": "EC", "Endpoint": "桶的正确 Endpoint", "AuthAction": "被拒绝的操作",
           "AuthPrincipalOwnerId": "密钥所属主账号", "AuthPrincipalDisplayName": "RAM 用户 UID",
           "NoPermissionType": "拒绝类型", "PolicyType": "策略类型"}


def _hint(code, details):
    message = details.get("Message", "").lower()
    if "specified endpoint" in message or code == "PermanentRedirect":
        return "桶不在所填写的地域，请按上面的正确 Endpoint 修改 OSS 地域"
    if "bucket policy" in message:
        return "被桶的 Bucket Policy 拒绝，请检查其中的 Deny 规则或 IP 限制"
    if code == "InvalidAccessKeyId":
        return "AccessKey 不存在或已禁用"
    if code == "SignatureDoesNotMatch":
        return "AccessKey Secret 不正确"
    if details.get("NoPermissionType") == "ExplicitDeny":
        return "被某条 Deny 策略明确拒绝，再加允许权限也不会生效"
    if code in ("AccessDenied", "BucketNotBelongTo"):
        return ("请确认权限加在了这个密钥所属的 RAM 用户上、资源包含“桶名/*”，"
                "并且桶与该用户属于同一个阿里云主账号")
    return ""


class OssError(RuntimeError):
    def __init__(self, action, status=0, code="", request_id="", details=None):
        self.action, self.status, self.code, self.request_id = action, status, code, request_id
        self.details = details or {}
        text = f"OSS {action}失败：HTTP {status or '-'} {code}".rstrip()
        if request_id:
            text += f"（RequestId {request_id}）"
        for name, label in _FIELDS.items():
            if self.details.get(name):
                text += f"；{label}：{self.details[name]}"
        hint = _hint(code, self.details)
        super().__init__(text + (f"。建议：{hint}" if hint else ""))


def validate_target(region, bucket, prefix, endpoint=""):
    """校验并返回规范化的 (region, bucket, prefix, endpoint)。"""
    region, bucket, prefix, endpoint = (str(item or "").strip() for item in (region, bucket, prefix, endpoint))
    region = region[4:] if region.startswith("oss-") else region
    if not re.fullmatch(r"[a-z]{2,}(?:-[a-z0-9]+)+", region) or region.endswith("-internal"):
        raise ValueError("OSS 地域无效，应为 cn-hongkong、ap-southeast-1 这样的地域 ID")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
        raise ValueError("OSS 存储桶名称无效（3-63 位小写字母、数字和短横线，不含域名）")
    prefix = prefix.strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", prefix) or len(prefix) > 200:
        raise ValueError("OSS 目录前缀无效，只能包含字母、数字、_、- 和 /")
    endpoint = endpoint or f"oss-{region}.aliyuncs.com"
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", endpoint):
        raise ValueError("OSS Endpoint 只填写域名，不带 https:// 和路径")
    if endpoint.endswith(".aliyuncs.com") and endpoint not in (
            f"oss-{region}.aliyuncs.com", f"oss-{region}-internal.aliyuncs.com"):
        raise ValueError("OSS Endpoint 与地域不一致，且不能包含存储桶名称")
    return region, bucket, prefix, endpoint


def authorization(method, bucket, key, headers, *, region, access_key_id, access_key_secret):
    """按 OSS V4 规则计算 Authorization；headers 须已包含 x-oss-date 和 x-oss-content-sha256。"""
    lowered = {name.lower(): str(value).strip() for name, value in headers.items()}
    signed = {name: value for name, value in lowered.items()
              if name in ("content-type", "content-md5") or name.startswith("x-oss-")}
    stamp = lowered["x-oss-date"]
    scope = f"{stamp[:8]}/{region}/oss/aliyun_v4_request"
    canonical = "\n".join([
        method, urllib.parse.quote(f"/{bucket}/{key}", safe="/"), "",
        "".join(f"{name}:{signed[name]}\n" for name in sorted(signed)), "", _UNSIGNED])
    to_sign = "\n".join([ALGORITHM, stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    signing_key = ("aliyun_v4" + access_key_secret).encode()
    for part in (stamp[:8], region, "oss", "aliyun_v4_request"):
        signing_key = hmac.new(signing_key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing_key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"{ALGORITHM} Credential={access_key_id}/{scope},Signature={signature}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """不跟随跳转，避免把签名发到其他地址。"""

    def redirect_request(self, *args, **kwargs):
        return None


class OssClient:
    def __init__(self, region, bucket, access_key_id, access_key_secret, *, endpoint="",
                 opener=None, sleep=time.sleep, timeout=60, max_attempts=4):
        self.region, self.bucket, _, self.endpoint = validate_target(region, bucket, "x", endpoint)
        for name, value in (("AccessKey ID", access_key_id), ("AccessKey Secret", access_key_secret)):
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9]{10,128}", value):
                raise ValueError(f"阿里云 {name} 为空或格式无效")
        self._id, self._secret = access_key_id, access_key_secret
        # 自定义域名已经绑定到存储桶，不再加桶名前缀。
        self.host = f"{bucket}.{self.endpoint}" if self.endpoint.endswith(".aliyuncs.com") else self.endpoint
        self._open = opener or urllib.request.build_opener(_NoRedirect()).open
        self._sleep, self._timeout, self._attempts = sleep, timeout, max_attempts

    def _details(self, raw):
        details = {}
        for name in _FIELDS:
            found = re.search(rf"<{name}>([^<]{{1,500}})</{name}>", raw)
            if found:
                text = " ".join(html.unescape(found.group(1)).split())
                for secret in (self._id, self._secret):
                    text = text.replace(secret, "[已隐藏]")
                details[name] = re.sub(r"LTAI[A-Za-z0-9]+", "[已隐藏]", text)[:300]
        return details

    def _call(self, method, key, action, body=None, headers=None):
        url = f"https://{self.host}/{urllib.parse.quote(key, safe='/')}"
        error = None
        for attempt in range(1, self._attempts + 1):
            if attempt > 1:
                self._sleep(2 ** (attempt - 1))
            signed = dict(headers or {})
            signed["x-oss-content-sha256"] = _UNSIGNED
            signed["x-oss-date"] = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            signed["Authorization"] = authorization(
                method, self.bucket, key, signed, region=self.region,
                access_key_id=self._id, access_key_secret=self._secret)
            request = urllib.request.Request(url, data=body, headers=signed, method=method)
            try:
                with self._open(request, timeout=self._timeout) as response:
                    return response.read()
            except urllib.error.HTTPError as exc:
                try:
                    raw = exc.read(65536).decode("utf-8", "replace")
                except (OSError, http.client.HTTPException):
                    raw = ""
                code = re.search(r"<Code>([A-Za-z0-9.]{1,80})</Code>", raw)
                request_id = re.search(r"<RequestId>([A-Za-z0-9-]{1,80})</RequestId>", raw)
                error = OssError(action, exc.code, code.group(1) if code else "",
                                 request_id.group(1) if request_id else "", self._details(raw))
                if exc.code < 500 and exc.code != 429:
                    break
            except (OSError, http.client.HTTPException) as exc:
                error = OssError(action, 0, "网络错误 " + type(getattr(exc, "reason", exc)).__name__)
        raise error

    def put_object(self, key, body, content_type="application/json"):
        """上传整个文件；OSS 校验 Content-MD5，成功前不会出现半个文件。"""
        self._call("PUT", key, "上传", body, {
            "Content-Type": content_type,
            "Content-MD5": base64.b64encode(hashlib.md5(body).digest()).decode(),
            "x-oss-server-side-encryption": "AES256"})

    def get_object(self, key):
        return self._call("GET", key, "读取")
