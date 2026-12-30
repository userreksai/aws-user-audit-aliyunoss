"""AWS Lambda 入口：采集本账号 CloudTrail 管理事件，写入阿里云 OSS。

一个 Lambda 对应一个 AWS 账号，每个报表日写一个文件：
    <OSS_PREFIX>/<ACCOUNT_ID>/<报表日>/report.json
统计窗口默认为北京时间 前一天10:00 ≤ 事件时间 < 当天10:00。

处理程序：lambda_function.lambda_handler（由 deploy.py 部署，环境变量也由它设置）

环境变量
  OSS_REGION / OSS_BUCKET / OSS_PREFIX   阿里云地域 ID、存储桶、目录前缀
  OSS_ENDPOINT                           可选；默认 oss-<地域>.aliyuncs.com，或填桶的自定义域名
  OSS_SECRET_ARN                         Secrets Manager 密钥 ARN；阿里云 AccessKey 只保存在那里
  ACCOUNT_ID                             本账号 12 位 ID，运行时用 STS 核对
  ACCOUNT_TAG                            可选，邮件中显示的账号标签
  REGIONS                                all（默认，已启用区域 + us-east-1）或逗号分隔的区域
  REPORT_START_TIME / REPORT_END_TIME    统计起止时刻 HH:MM，默认 10:00 / 10:00，须与汇总端一致
  REGION_CONCURRENCY                     并发查询区域数 1-16，默认 4

测试事件
  {}                       采集最近一个已结束的窗口
  {"date": "2026-11-27"}   补跑指定报表日
  {"check": true}          只上传一个 _check.json 测试文件，验证密钥、桶和网络，不查询 CloudTrail
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys

from aliyun_identity import caller_identity
import cloudtrail_collector
import report_window
from oss_client import OssClient, OssError, validate_target
from report_format import account_folder, encode_report, report_key

UTC = timezone.utc


def _env(name, default="", *, required=False):
    value = os.environ.get(name, "").strip() or default
    if required and not value:
        raise ValueError(f"缺少环境变量 {name}")
    return value


def load_settings():
    region, bucket, prefix, endpoint = validate_target(
        _env("OSS_REGION", required=True), _env("OSS_BUCKET", required=True),
        _env("OSS_PREFIX", required=True), _env("OSS_ENDPOINT"))
    settings = {
        "oss_region": region, "oss_bucket": bucket, "oss_prefix": prefix, "oss_endpoint": endpoint,
        "secret_arn": _env("OSS_SECRET_ARN", required=True),
        "account_id": _env("ACCOUNT_ID", required=True),
        "account_tag": _env("ACCOUNT_TAG"),
        "regions": _env("REGIONS", "all"),
        "start_time": _env("REPORT_START_TIME", report_window.DEFAULT_START_TIME),
        "end_time": _env("REPORT_END_TIME", report_window.DEFAULT_END_TIME),
        "region_concurrency": _env("REGION_CONCURRENCY", "4"),
    }
    if not re.fullmatch(r"[0-9]{12}", settings["account_id"]):
        raise ValueError("ACCOUNT_ID 必须为 12 位数字")
    if len(settings["account_tag"]) > 120:
        raise ValueError("ACCOUNT_TAG 不超过 120 字符")
    settings["account_name"] = settings["account_id"]
    for key, name in (("start_time", "REPORT_START_TIME"), ("end_time", "REPORT_END_TIME")):
        report_window.parse_clock(settings[key], name)
    if settings["regions"] != "all":
        regions = sorted({item.strip() for item in settings["regions"].split(",") if item.strip()})
        if not regions or any(not re.fullmatch(r"[a-z]{2,}(?:-[a-z0-9]+)+-\d+", item) for item in regions):
            raise ValueError("REGIONS 必须为 all 或逗号分隔的有效区域名")
        settings["regions"] = regions
    if not re.fullmatch(r"[1-9]|1[0-6]", settings["region_concurrency"]):
        raise ValueError("REGION_CONCURRENCY 范围 1-16")
    settings["region_concurrency"] = int(settings["region_concurrency"])
    return settings


def read_key(settings):
    """每次运行都重新读取密钥，轮换后立即生效；密钥不进入环境变量和日志。"""
    import boto3
    secret = boto3.client("secretsmanager").get_secret_value(SecretId=settings["secret_arn"])["SecretString"]
    try:
        value = json.loads(secret)
        return value["access_key_id"], value["access_key_secret"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Secrets Manager 中的阿里云密钥格式无效，请用 deploy.py --rotate-key 重新写入") from None


def make_client(settings, key=None):
    return OssClient(settings["oss_region"], settings["oss_bucket"], *(key or read_key(settings)),
                     endpoint=settings["oss_endpoint"])


def collect_account(settings, audit_date, start, end, *, session_factory=None):
    """用 Lambda 执行角色核对账号、发现区域，并发查询各区域 CloudTrail。"""
    errors, events, regions, stats = [], [], [], []
    try:
        import boto3
        from botocore.config import Config
        session = (session_factory or boto3.Session)()
        sdk = Config(retries={"mode": "standard", "total_max_attempts": 8}, connect_timeout=10, read_timeout=60)
        seed = session.region_name or os.environ.get("AWS_REGION") or "us-east-1"
        identity = session.client("sts", region_name=seed, config=sdk).get_caller_identity()
        if identity.get("Account") != settings["account_id"]:
            raise ValueError("ConfiguredAccountMismatch")
        if settings["regions"] == "all":
            partition = session.get_partition_for_region(seed)
            found = session.client("ec2", region_name=seed, config=sdk).describe_regions(AllRegions=False)
            regions = sorted({item["RegionName"] for item in found["Regions"]
                              if item.get("OptInStatus") in (None, "opt-in-not-required", "opted-in")})
            if not regions:
                raise ValueError("NoEnabledRegions")
            if partition == "aws":
                regions = sorted(set(regions) | {"us-east-1"})
        else:
            regions = list(settings["regions"])

        def one(region):
            print(f"账号 {settings['account_id']} 查询 {region}", flush=True)
            try:
                client = session.client("cloudtrail", region_name=region, config=sdk)
                rows, failures, region_stat = cloudtrail_collector.collect_region(client, region, start, end)
                note = f"{region}：CloudTrail 查询或解析失败 {len(failures)} 项；请检查权限及网络" if failures else None
                for failure in failures[:5]:
                    print(f"  {failure}", file=sys.stderr, flush=True)
                return rows, region_stat, note
            except Exception as exc:
                return [], None, f"{region}：CloudTrail 查询失败（{type(exc).__name__}）"

        with ThreadPoolExecutor(max_workers=min(settings["region_concurrency"], len(regions))) as pool:
            for rows, region_stat, note in pool.map(one, regions):
                events.extend(rows)
                if region_stat:
                    stats.append(region_stat)
                if note:
                    errors.append(note)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        errors.append(f"账号身份核验或区域发现失败（{reason}）；请核对 ACCOUNT_ID、执行角色权限及网络")
    report = cloudtrail_collector.build_report(
        events, audit_date=audit_date, start=start, end=end, account_id=settings["account_id"],
        regions=regions, errors=errors, region_stats=stats)
    report["metadata"]["account_name"] = settings["account_name"]
    report["metadata"]["account_tag"] = settings["account_tag"]
    return report


def check_target(settings, now, run_id):
    """上传测试文件；失败时返回原因和密钥所属的 RAM 用户，由 deploy.py 显示，不写入日志。"""
    key = account_folder(settings["oss_prefix"], settings["account_id"]) + "/_check.json"
    credentials = read_key(settings)
    result = {"ok": True, "check": True, "key": key, "identity": caller_identity(*credentials)}
    try:
        make_client(settings, credentials).put_object(key, json.dumps(
            {"check": True, "written_at": now.isoformat(timespec="seconds"), "run_id": run_id}).encode())
    except OssError as exc:
        result.update(ok=False, error=str(exc), endpoint=exc.details.get("Endpoint", ""))
    return result


def lambda_handler(event, context):
    event = event if isinstance(event, dict) else {}
    settings = load_settings()
    run_id = getattr(context, "aws_request_id", "") if context is not None else ""
    now = datetime.now(UTC)
    if event.get("check") is True:
        return check_target(settings, now, run_id)
    audit_date, start, end = report_window.report_window(event.get("date"), settings["start_time"],
                                                         settings["end_time"], now)
    if start < now - timedelta(days=90):
        raise ValueError("窗口超出 CloudTrail LookupEvents 90 天范围")
    # 先取得密钥再查询，配置有误时立即失败，不必等采集完成。
    client = make_client(settings)
    print(f"开始采集 账号 {settings['account_id']}；报表日 {audit_date}，"
          f"窗口 {start.isoformat()} ~ {end.isoformat()}（UTC，结束不含）", flush=True)
    report = collect_account(settings, audit_date, start, end)
    meta = report["metadata"]
    print(json.dumps({"counts": meta["counts"], "total": meta["total"], "complete": meta["complete"],
                      "errors": meta["errors"][:10]}, ensure_ascii=False), flush=True)
    key = report_key(settings["oss_prefix"], settings["account_id"], audit_date)
    client.put_object(key, encode_report(report, run_id=run_id))
    print(f"已写入 OSS：{key}，{meta['total']} 条事件", flush=True)
    return {"ok": meta["complete"], "account_id": settings["account_id"], "key": key, "audit_date": audit_date,
            "events": meta["total"], "complete": meta["complete"], "errors": len(meta["errors"])}
