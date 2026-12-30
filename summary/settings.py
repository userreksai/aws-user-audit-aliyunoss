"""汇总端私有配置（JSON / JSONC）。读取和校验时不访问 OSS 或 SMTP，报错信息不回显密钥。"""
from __future__ import annotations

import json
from pathlib import Path
import re

from oss_client import validate_target
from report_window import DEFAULT_END_TIME, DEFAULT_START_TIME, parse_clock
from settings_jsonc import strip_json_comments
from smtp_sender import validate_mail_config


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("配置存在重复字段")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("非 JSON 数值常量")


def _text(raw, key, default=""):
    value = raw.get(key, default)
    if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{key} 必须为无控制字符的字符串")
    return value.strip()


def load_settings(path, *, require_mail=False):
    source = Path(path).expanduser().resolve()
    try:
        raw = json.loads(strip_json_comments(source.read_text(encoding="utf-8-sig")),
                         object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (OSError, ValueError, UnicodeError):
        raise ValueError(f"无法读取有效的 UTF-8 JSON/JSONC 配置：{source}；请检查路径、权限和语法") from None
    if not isinstance(raw, dict):
        raise ValueError("配置必须为 JSON 对象")
    config = validate_mail_config(raw, require_complete=require_mail)

    for key in ("OSS_ACCESS_KEY_ID", "OSS_ACCESS_KEY_SECRET"):
        config[key] = _text(raw, key)
        if not re.fullmatch(r"[A-Za-z0-9]{10,128}", config[key]):
            raise ValueError(f"请填写有效的 {key}")
    config["OSS_REGION"], config["OSS_BUCKET"], config["OSS_PREFIX"], config["OSS_ENDPOINT"] = validate_target(
        _text(raw, "OSS_REGION"), _text(raw, "OSS_BUCKET"), _text(raw, "OSS_PREFIX", "aws-audit"),
        _text(raw, "OSS_ENDPOINT"))
    accounts = raw.get("AWS_ACCOUNTS")
    if (not isinstance(accounts, list) or not accounts
            or any(not isinstance(item, str) or not re.fullmatch(r"[0-9]{12}", item) for item in accounts)):
        raise ValueError('AWS_ACCOUNTS 必须为非空的 12 位账号 ID 数组，例如 ["111111111111", "222222222222"]')
    if len(set(accounts)) != len(accounts):
        raise ValueError("AWS_ACCOUNTS 不能重复")
    config["AWS_ACCOUNTS"] = accounts

    for key, default in (("REPORT_START_TIME", DEFAULT_START_TIME), ("REPORT_END_TIME", DEFAULT_END_TIME)):
        config[key] = _text(raw, key, default)
        parse_clock(config[key], key)

    def local_path(key, default):
        item = Path(_text(raw, key, default) or default).expanduser()
        return str(item.resolve() if item.is_absolute() else (source.parent / item).resolve())

    config["OUTPUT_DIRECTORY"] = local_path("OUTPUT_DIRECTORY", "reports")
    config["STATE_DIRECTORY"] = local_path("STATE_DIRECTORY", ".state")
    if Path(config["OUTPUT_DIRECTORY"]) == Path(config["STATE_DIRECTORY"]):
        raise ValueError("OUTPUT_DIRECTORY 与 STATE_DIRECTORY 必须分开")
    for key in ("OUTPUT_DIRECTORY", "STATE_DIRECTORY"):
        if source == Path(config[key]) or Path(config[key]) in source.parents:
            raise ValueError(f"{key} 不能包含或覆盖私有配置文件")
    if config["PDF_FONT_PATH"]:
        config["PDF_FONT_PATH"] = local_path("PDF_FONT_PATH", "")
    return config
