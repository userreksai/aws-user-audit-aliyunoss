"""OSS 日报文件格式：Lambda 写入与汇总端读取共用（两份副本必须一致，tests 会校验）。

    <前缀>/<AWS账号ID>/<报表日>/report.json

一个文件保存一个账号一个报表日的元数据和全部事件。上传是原子的，重跑同一天只覆盖当天文件。
汇总端核对账号、日期、窗口、事件条数、事件ID、分类计数和失败数，不一致时按“不完整”处理。
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json

SCHEMA = "aws-user-audit-aliyunoss/v1"
CATEGORIES = ("新增", "修改", "删除", "Secrets Manager 查看", "登录信息", "其他操作")
_EVENT_TEXT = ("event_id", "time_local", "time_utc", "actor", "region", "source", "event_name", "category",
               "description", "event_label", "result")


class ReportFormatError(ValueError):
    """文件内容与约定格式不一致。"""


def account_folder(prefix, account_id):
    return f"{prefix}/{account_id}"


def report_key(prefix, account_id, audit_date):
    return f"{account_folder(prefix, account_id)}/{audit_date}/report.json"


def encode_report(report, *, run_id=""):
    document = {"schema": SCHEMA, "run_id": run_id,
                "written_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "metadata": report["metadata"], "events": report["events"]}
    return json.dumps(document, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def decode_report(raw, *, account_id, audit_date, start, end):
    """返回 (元数据, 事件列表)；任何不一致都抛出 ReportFormatError。"""
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ReportFormatError("文件不是有效的 JSON") from None
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise ReportFormatError("文件版本与汇总程序不一致，请同时更新 Lambda 与汇总代码")
    meta, events = document.get("metadata"), document.get("events")
    if not isinstance(meta, dict) or not isinstance(events, list):
        raise ReportFormatError("缺少元数据或事件列表")
    if meta.get("account_id") != account_id:
        raise ReportFormatError("文件内的账号与所在目录不一致")
    if (meta.get("audit_date") != audit_date or meta.get("window_start_utc") != start.isoformat()
            or meta.get("window_end_utc_exclusive") != end.isoformat()):
        raise ReportFormatError("统计窗口不一致，请检查两端 REPORT_START_TIME / REPORT_END_TIME")
    if type(meta.get("complete")) is not bool or not isinstance(meta.get("counts"), dict):
        raise ReportFormatError("元数据缺少完整性或分类计数")
    for event in events:
        if (not isinstance(event, dict) or any(not isinstance(event.get(key), str) for key in _EVENT_TEXT)
                or not event["event_id"] or event["category"] not in CATEGORIES
                or type(event.get("failed")) is not bool or not isinstance(event.get("identity"), dict)):
            raise ReportFormatError("存在字段无效的事件")
    if len(events) != meta.get("total"):
        raise ReportFormatError(f"事件条数 {len(events)} 与元数据 {meta.get('total')} 不一致")
    if len({event["event_id"] for event in events}) != len(events):
        raise ReportFormatError("存在重复事件ID")
    counts = Counter(event["category"] for event in events)
    if any(counts[category] != meta["counts"].get(category, 0) for category in CATEGORIES):
        raise ReportFormatError("事件分类计数与元数据不一致")
    if sum(event["failed"] for event in events) != meta.get("failed_or_partial"):
        raise ReportFormatError("失败次数与元数据不一致")
    return meta, events
