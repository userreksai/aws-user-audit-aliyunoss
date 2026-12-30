"""用阿里云 STS GetCallerIdentity 查询当前 AccessKey 属于哪个 RAM 用户（仅部署检查时使用）。"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid

URL = "https://sts.aliyuncs.com/"


def _quote(value):
    return urllib.parse.quote(value, safe="~")


def signature(params, access_key_secret):
    """阿里云 RPC 签名（POST，HMAC-SHA1）。"""
    canonical = "&".join(f"{_quote(name)}={_quote(params[name])}" for name in sorted(params))
    digest = hmac.new((access_key_secret + "&").encode(), ("POST&%2F&" + _quote(canonical)).encode(), hashlib.sha1)
    return base64.b64encode(digest.digest()).decode()


def caller_identity(access_key_id, access_key_secret, *, opener=urllib.request.urlopen):
    """返回 RAM 用户的 ARN，例如 acs:ram::<主账号ID>:user/<用户名>；查询失败时返回原因，不抛出异常。"""
    params = {"Action": "GetCallerIdentity", "Version": "2015-04-01", "Format": "JSON",
              "AccessKeyId": access_key_id, "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0",
              "SignatureNonce": uuid.uuid4().hex,
              "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    params["Signature"] = signature(params, access_key_secret)
    try:
        with opener(urllib.request.Request(URL, data=urllib.parse.urlencode(params).encode()), timeout=10) as response:
            arn = json.loads(response.read())["Arn"]
        return arn if isinstance(arn, str) else "未知"
    except urllib.error.HTTPError as exc:
        # 只取错误码：原文可能回显请求内容。
        code = re.search(rb'"Code"\s*:\s*"([A-Za-z0-9.]{1,80})"', exc.read(65536))
        return f"查询失败（{code.group(1).decode() if code else exc.code}）"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return f"查询失败（{type(exc).__name__}）"
