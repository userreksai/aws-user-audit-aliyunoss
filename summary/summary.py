#!/usr/bin/env python3
"""汇总端：读取阿里云 OSS 中各账号的日报文件 → 每账号生成一份 PDF → 由本服务器合并发送一封邮件。

本程序不访问 AWS、不需要 AWS 凭据。文件由各账号的 Lambda 每天写入（见 ../lambda），对 OSS 只读。

  python summary.py --config config.json --check-config            只校验配置
  python summary.py --config config.json --check-oss               只读查看各账号文件状态
  python summary.py --config config.json --date 2026-11-27         生成 PDF，不发邮件
  python summary.py --config config.json --date 2026-11-27 --send-mail
返回码：0 完成；1 配置/启动失败；2 有账号数据不完整；3 邮件失败或投递不确定；5 PDF 生成失败
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from identity_summary import summarize_identities, summarize_identity_events
from oss_client import OssClient, OssError
from report_format import CATEGORIES, ReportFormatError, decode_report, report_key
from report_window import BEIJING, report_window
from settings import load_settings

UTC = timezone.utc
DEFAULT_CONFIG = "/usr/local/aws-user-audit-aliyunoss/config.json"


def make_client(config):
    return OssClient(config["OSS_REGION"], config["OSS_BUCKET"], config["OSS_ACCESS_KEY_ID"],
                     config["OSS_ACCESS_KEY_SECRET"], endpoint=config["OSS_ENDPOINT"])


def incomplete_report(account, message, audit_date, start, end):
    """账号文件不可用时生成“不完整、无事件”的报告，绝不当成 0 次操作。"""
    hours = (end - start).total_seconds() / 3600
    metadata = {
        "audit_date": audit_date, "timezone": "Asia/Shanghai", "account_id": account,
        "account_name": account, "account_tag": "",
        "window_mode": "configured_daily", "window_hours": hours,
        "period_label": f"北京时间前一天{start.astimezone(BEIJING):%H:%M}至报表日{end.astimezone(BEIJING):%H:%M}（{hours:g}小时）",
        "window_start_local": start.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
        "window_end_local_exclusive": end.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
        "window_start_utc": start.isoformat(), "window_end_utc_exclusive": end.isoformat(),
        "generated_at": datetime.now(UTC).astimezone(BEIJING).isoformat(timespec="seconds"),
        "data_mode": "阿里云 OSS 中转", "complete": False, "regions": [],
        "errors": [message], "warnings": [], "total": 0, "failed_or_partial": 0,
        "counts": {category: 0 for category in CATEGORIES},
    }
    return {"metadata": metadata, "actors": [], "actor_events": [], "events": []}


def load_account(config, client, account, audit_date, start, end):
    """返回 (报告, 问题说明)。

    只影响单个账号的问题（文件不存在、无该目录权限、内容校验失败）标为不完整；密钥失效、桶不存在、
    网络不通等影响全部账号的问题直接抛出 OssError，任务失败且不发邮件、不占用当日额度。
    """
    try:
        raw = client.get_object(report_key(config["OSS_PREFIX"], account, audit_date))
        meta, events = decode_report(raw, account_id=account, audit_date=audit_date, start=start, end=end)
    except OssError as exc:
        if exc.code == "NoSuchKey":
            problem = f"OSS 中没有报表日 {audit_date} 的文件；请检查该账号的 Lambda 是否按时运行成功"
        elif exc.code == "AccessDenied":
            problem = f"没有读取该账号目录的权限，或报表日 {audit_date} 的文件不存在（{exc}）"
        else:
            raise
    except ReportFormatError as exc:
        problem = f"文件校验失败：{exc}"
    else:
        metadata = dict(meta, data_mode="AWS CloudTrail LookupEvents（Lambda 采集，经阿里云 OSS 中转）")
        return {"metadata": metadata, "actors": summarize_identities(events),
                "actor_events": summarize_identity_events(events), "events": events}, None
    return incomplete_report(account, problem, audit_date, start, end), problem


def load_reports(config, client, audit_date, start, end):
    """按 AWS_ACCOUNTS 顺序返回账号报告；每个账号恰好对应一份报告。"""
    reports = []
    for account in config["AWS_ACCOUNTS"]:
        report, problem = load_account(config, client, account, audit_date, start, end)
        if not problem:
            state = "完整" if report["metadata"]["complete"] else "不完整（Lambda 采集有错误）"
            print(f"账号 {account}：{len(report['events'])} 条事件，{state}", flush=True)
        reports.append(report)
    return reports


def archive_report(report, output_dir):
    """私有归档：OUTPUT_DIRECTORY/<账号>/<报表日>/report.json（权限 0600）。"""
    meta = report["metadata"]
    folder = Path(output_dir) / re.sub(r"[^A-Za-z0-9_-]", "_", str(meta["account_id"])) / meta["audit_date"]
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, default=str)
        os.replace(temporary, folder / "report.json")
    finally:
        Path(temporary).unlink(missing_ok=True)
    return folder


def run(config, day=None, *, send_mail=False, automatic_mail=False, force_resend=False, now=None, client=None):
    from mail_delivery import _locked, deliver_reports
    from pdf_report import render_report_pdf

    supplied_clock = now
    now = now or datetime.now(UTC)
    audit_date, start, end = report_window(day, config["REPORT_START_TIME"], config["REPORT_END_TIME"], now)
    print(f"汇总报表日 {audit_date}：北京时间 {start.astimezone(BEIJING):%Y-%m-%d %H:%M:%S} 至 "
          f"{end.astimezone(BEIJING):%Y-%m-%d %H:%M:%S}（结束时刻不含）", flush=True)
    state = Path(config["STATE_DIRECTORY"])
    if state.is_symlink():
        raise ValueError("状态目录不能为符号链接")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and state.stat().st_mode & 0o077:
        raise ValueError("状态目录须仅运行用户可访问，请执行 chmod 700")
    issues = set()
    with _locked(state / "job"):
        Path(config["OUTPUT_DIRECTORY"]).mkdir(parents=True, exist_ok=True, mode=0o700)
        reports = load_reports(config, client or make_client(config), audit_date, start, end)
        pdfs = []
        for report in reports:
            meta = report["metadata"]
            account = meta["account_id"]
            if not meta["complete"]:
                issues.add("collection")
                for error in meta.get("errors", [])[:5]:
                    print(f"  账号 {account} 不完整：{error}", file=sys.stderr)
            try:
                folder = archive_report(report, config["OUTPUT_DIRECTORY"])
                pdf = folder / f"{account}-{audit_date}-aws操作审计.pdf"
                render_report_pdf(report, pdf, config.get("PDF_FONT_PATH") or None)
                pdfs.append(pdf)
                print(f"账号 {account} PDF 已生成：{pdf}", flush=True)
            except Exception as exc:
                issues.add("pdf")
                print(f"账号 {account} PDF 生成失败（{type(exc).__name__}: {exc}）；其他账号继续。", file=sys.stderr)
        if send_mail:
            if len(pdfs) != len(reports):
                issues.add("mail")
                print("邮件未发送：部分账号 PDF 生成失败，已保留其他报告。", file=sys.stderr)
            else:
                result = deliver_reports(reports, pdfs, config, config["STATE_DIRECTORY"], automatic=automatic_mail,
                                         force_resend=force_resend, now=supplied_clock or datetime.now(UTC))
                if result["status"] in {"failed", "uncertain"}:
                    issues.add("mail")
                print({"accepted": "邮件服务器已接受，所有账号 PDF 已合并为一封邮件发送。",
                       "suppressed": "邮件未重复发送：该报表已发送过，或已用完当日自动邮件额度。",
                       "disabled": "自动邮件已关闭（AUTO_MAIL_MAX_PER_DAY=0）；PDF 已生成。",
                       "failed": "邮件发送失败；PDF 已保留，请检查 SMTP 配置和网络。",
                       "uncertain": "邮件投递结果未确认；PDF 已保留，请核实收件箱后再用 --force-resend 手动重发。"}
                      .get(result["status"], "邮件状态未确认。"), flush=True)
    if "collection" in issues:
        return 2
    if "pdf" in issues:
        return 5
    if "mail" in issues:
        return 3
    return 0


def check_oss(config, day=None, *, now=None, client=None):
    """只读：列出各账号文件状态，不生成文件、不发邮件。"""
    audit_date, start, end = report_window(day, config["REPORT_START_TIME"], config["REPORT_END_TIME"], now)
    print(f"目标报表日 {audit_date}（北京时间 {start.astimezone(BEIJING):%m-%d %H:%M} 至 {end.astimezone(BEIJING):%m-%d %H:%M}）")
    client, ready = client or make_client(config), True
    for account in config["AWS_ACCOUNTS"]:
        report, problem = load_account(config, client, account, audit_date, start, end)
        meta = report["metadata"]
        ready = ready and meta["complete"]
        label = f"{meta.get('account_tag') or ''}-{account}".lstrip("-")
        print(f"  [{label}] " + (problem or f"事件 {meta['total']} 条，采集{'完整' if meta['complete'] else '不完整'}"))
    return 0 if ready else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--date", help="北京时间报表结束日期 YYYY-MM-DD；默认最近一个已结束的统计窗口")
    parser.add_argument("--send-mail", action="store_true", help="所有账号 PDF 合并为一封邮件发送")
    parser.add_argument("--automatic-mail", action="store_true", help="定时任务使用：每个北京时间自然日最多自动发送一封")
    parser.add_argument("--force-resend", action="store_true", help="核实历史投递后手动重发同一报表")
    parser.add_argument("--check-config", action="store_true", help="只校验本地配置，不访问 OSS/SMTP")
    parser.add_argument("--check-oss", action="store_true", help="只读查看各账号文件状态，不生成文件、不发邮件")
    args = parser.parse_args(argv)
    try:
        if (args.automatic_mail and not args.send_mail) or (args.force_resend and (not args.send_mail or args.automatic_mail)):
            raise ValueError("--automatic-mail 必须配合 --send-mail；--force-resend 仅用于手动发送")
        config = load_settings(args.config)
        if (args.send_mail and (not args.automatic_mail or config["AUTO_MAIL_MAX_PER_DAY"])) or \
                (args.check_config and config["AUTO_MAIL_MAX_PER_DAY"]):
            config = load_settings(args.config, require_mail=True)
        if args.check_config:
            print("配置检查通过；未访问 OSS、未发送邮件。")
            return 0
        if args.check_oss:
            return check_oss(config, args.date)
        return run(config, args.date, send_mail=args.send_mail, automatic_mail=args.automatic_mail,
                   force_resend=args.force_resend)
    except (ValueError, OssError) as exc:
        print(f"汇总任务失败：{exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"汇总任务失败：{type(exc).__name__}；已生成的报告会保留。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
