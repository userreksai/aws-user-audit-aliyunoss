"""Lambda 写入 → OSS 中转 → 汇总读取，以及部署脚本的离线测试（不访问 AWS、阿里云、SMTP）。"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "lambda"), str(ROOT / "summary")]

import aliyun_identity  # noqa: E402
import cloudtrail_collector  # noqa: E402
import lambda_function as collector  # noqa: E402
import oss_client  # noqa: E402
import report_format  # noqa: E402
import settings  # noqa: E402
import summary  # noqa: E402
from identity_summary import summarize_identities  # noqa: E402
from oss_client import OssClient, OssError  # noqa: E402

try:
    import boto3  # noqa: F401
    import deploy
except ImportError:
    deploy = None

NOW = datetime(2026, 11, 27, 3, 30, tzinfo=timezone.utc)  # 北京时间 2026-11-27 11:30
START = datetime(2026, 11, 26, 2, 0, tzinfo=timezone.utc)  # 北京时间 11-26 10:00
END = datetime(2026, 11, 27, 2, 0, tzinfo=timezone.utc)  # 北京时间 11-27 10:00
A, B = "123456789012", "210987654321"
KEY_ID, KEY_SECRET = "LTAIexampleexample", "SecretExampleSecretExample0001"
ENV = {"OSS_REGION": "cn-hongkong", "OSS_BUCKET": "audit-bucket", "OSS_PREFIX": "aws-audit",
       "OSS_SECRET_ARN": "arn:aws:secretsmanager:ap-southeast-1:123456789012:secret:x", "ACCOUNT_ID": A,
       "ACCOUNT_TAG": "prod-示例"}


def events(account="123456789012"):
    """覆盖 IAM 用户、角色会话、Identity Center、失败请求、Secrets 查看、登录与普通读取。"""
    base = [
        {"eventID": "e1", "eventTime": "2026-11-26T03:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "AuthorizeSecurityGroupIngress", "awsRegion": "eu-north-1", "readOnly": False,
         "recipientAccountId": account, "sourceIPAddress": "203.0.113.1",
         "userIdentity": {"type": "IAMUser", "userName": "alice-iam", "arn": f"arn:aws:iam::{account}:user/alice-iam",
                          "principalId": "AIDA1"},
         "requestParameters": {"groupId": "sg-1"}, "responseElements": {"_return": True}},
        {"eventID": "e2", "eventTime": "2026-11-26T04:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "RunInstances", "awsRegion": "eu-north-1", "readOnly": False,
         "recipientAccountId": account, "errorCode": "UnauthorizedOperation",
         "userIdentity": {"type": "IAMUser", "userName": "alice-iam", "arn": f"arn:aws:iam::{account}:user/alice-iam",
                          "principalId": "AIDA1"}},
        {"eventID": "e3", "eventTime": "2026-11-26T05:00:00Z", "eventSource": "rds.amazonaws.com",
         "eventName": "ModifyDBInstance", "awsRegion": "us-east-1", "readOnly": False,
         "recipientAccountId": account,
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{account}:assumed-role/Ops/alice",
                          "principalId": "AROA1:alice",
                          "sessionContext": {"sessionIssuer": {"userName": "Ops", "arn": f"arn:aws:iam::{account}:role/Ops"}}},
         "requestParameters": {"dBInstanceIdentifier": "=db-1"}},
        {"eventID": "e4", "eventTime": "2026-11-26T06:00:00Z", "eventSource": "secretsmanager.amazonaws.com",
         "eventName": "GetSecretValue", "awsRegion": "eu-north-1", "readOnly": True,
         "recipientAccountId": account,
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{account}:assumed-role/Ops/bob",
                          "principalId": "AROA1:bob",
                          "sessionContext": {"sessionIssuer": {"userName": "Ops", "arn": f"arn:aws:iam::{account}:role/Ops"}}}},
        {"eventID": "e5", "eventTime": "2026-11-26T07:00:00Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "eventType": "AwsConsoleSignIn", "awsRegion": "us-east-1",
         "recipientAccountId": account, "responseElements": {"ConsoleLogin": "Success"},
         "additionalEventData": {"MFAUsed": "Yes"},
         "userIdentity": {"type": "IdentityCenterUser", "principalId": "p1",
                          "onBehalfOf": {"userId": "u-1", "identityStoreArn": "arn:aws:identitystore::1:identitystore/d-1"}}},
        {"eventID": "e6", "eventTime": "2026-11-26T08:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "DescribeInstances", "awsRegion": "eu-north-1", "readOnly": True,
         "recipientAccountId": account, "userIdentity": {"type": "IAMUser", "userName": "alice-iam"}},
    ]
    return base


def direct_report(account="123456789012", errors=None):
    report = cloudtrail_collector.build_report(
        events(account), audit_date="2026-11-27", start=START, end=END,
        account_id=account, regions=["eu-north-1", "us-east-1"], errors=errors or [])
    report["metadata"]["account_name"] = account
    report["metadata"]["account_tag"] = "prod-示例"
    return report


class FakeOss:
    def __init__(self):
        self.objects, self.error = {}, None

    def put_object(self, key, body, content_type="application/json"):
        self.objects[key] = body

    def get_object(self, key):
        if self.error:
            raise self.error
        if key not in self.objects:
            raise OssError("读取", 404, "NoSuchKey", "R1")
        return self.objects[key]


def store(oss, report):
    meta = report["metadata"]
    oss.put_object(report_format.report_key("aws-audit", meta["account_id"], meta["audit_date"]),
                   report_format.encode_report(report))


def config_for(directory, **overrides):
    from settings_jsonc import strip_json_comments
    data = json.loads(strip_json_comments((ROOT / "summary/config.example.json").read_text(encoding="utf-8")))
    data.update({"OSS_REGION": "cn-hongkong", "OSS_BUCKET": "audit-bucket", "OSS_ACCESS_KEY_ID": KEY_ID,
                 "OSS_ACCESS_KEY_SECRET": KEY_SECRET, "AWS_ACCOUNTS": [A, B], "AUTO_MAIL_MAX_PER_DAY": 0})
    data.update(overrides)
    path = Path(directory) / "config.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return settings.load_settings(path)


def captured(function, *args, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        result = function(*args, **kwargs)
    return result, out.getvalue()


def quiet(function, *args, **kwargs):
    return captured(function, *args, **kwargs)[0]


class FormatTests(unittest.TestCase):
    def decode(self, raw, account=A):
        return report_format.decode_report(raw, account_id=account, audit_date="2026-11-27", start=START, end=END)

    def test_shared_modules_are_identical(self):
        for name in ("oss_client.py", "report_format.py", "report_window.py"):
            self.assertEqual((ROOT / "lambda" / name).read_bytes(), (ROOT / "summary" / name).read_bytes(), name)

    def test_round_trip_keeps_everything_without_truncation(self):
        report = direct_report()
        report["events"][0]["parameters"] = {"policyDocument": "x" * 100_000}
        meta, decoded = self.decode(report_format.encode_report(report))
        self.assertEqual(decoded, report["events"])
        self.assertEqual(meta, report["metadata"])

    def test_inconsistent_files_are_rejected(self):
        def drop(d): d["events"].pop()
        def category(d): d["events"][0]["category"] = "删除"
        def failed(d): d["events"][0]["failed"] = not d["events"][0]["failed"]
        def duplicate(d): d["events"][1]["event_id"] = d["events"][0]["event_id"]
        def window(d): d["metadata"]["window_start_utc"] = "2026-11-26T03:00:00+00:00"
        def schema(d): d["schema"] = "old"
        def identity(d): d["events"][0]["identity"] = None
        good = json.loads(report_format.encode_report(direct_report()))
        for change in (drop, category, failed, duplicate, window, schema, identity):
            broken = copy.deepcopy(good)
            change(broken)
            with self.subTest(change.__name__), self.assertRaises(report_format.ReportFormatError):
                self.decode(json.dumps(broken).encode())
        for raw in (b"", b"[]", b"\xff"):
            with self.assertRaises(report_format.ReportFormatError):
                self.decode(raw)
        with self.assertRaises(report_format.ReportFormatError):
            self.decode(json.dumps(good).encode(), account=B)


class OssClientTests(unittest.TestCase):
    def client(self, replies, **kwargs):
        self.requests, self.sleeps = [], []

        def opener(request, timeout=None):
            self.requests.append(request)
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return contextlib.closing(io.BytesIO(reply))
        return OssClient("cn-hongkong", "audit-bucket", KEY_ID, KEY_SECRET, opener=opener,
                         sleep=self.sleeps.append, **kwargs)

    @staticmethod
    def http_error(status, code):
        body = (f"<Error><Code>{code}</Code><Message>m</Message><RequestId>RID</RequestId>"
                f"<OSSAccessKeyId>{KEY_ID}</OSSAccessKeyId></Error>").encode()
        return urllib.error.HTTPError("https://x", status, "", {}, io.BytesIO(body))

    def test_signature_matches_official_sdk(self):
        # 期望值由阿里云官方 alibabacloud-oss-v2 的 SignerV4 用相同输入生成。
        headers = {"Content-Type": "application/json", "Content-MD5": "ICy5YqxZB1uWSwcVLSNLcA==",
                   "x-oss-server-side-encryption": "AES256", "x-oss-content-sha256": "UNSIGNED-PAYLOAD",
                   "x-oss-date": "20261127T021500Z"}
        value = oss_client.authorization("PUT", "audit-bucket", "aws-audit/123456789012/2026-11-27/report.json",
                                         headers, region="cn-hongkong", access_key_id=KEY_ID, access_key_secret=KEY_SECRET)
        self.assertEqual(value, f"OSS4-HMAC-SHA256 Credential={KEY_ID}/20261127/cn-hongkong/oss/aliyun_v4_request,"
                                "Signature=29c0a698df2ad3450817b5aed7f04a9df4d14578f127df8ebf0414632040e226")

    def test_put_and_get_use_bucket_host_and_encryption(self):
        client = self.client([b"", b"data"])
        client.put_object("aws-audit/1/report.json", b"{}")
        self.assertEqual(client.get_object("aws-audit/1/report.json"), b"data")
        put, get = self.requests
        self.assertEqual(put.full_url, "https://audit-bucket.oss-cn-hongkong.aliyuncs.com/aws-audit/1/report.json")
        self.assertEqual((put.get_method(), get.get_method()), ("PUT", "GET"))
        self.assertEqual(put.headers["X-oss-server-side-encryption"], "AES256")
        self.assertNotIn(KEY_SECRET, str(put.headers))

    def test_retries_server_errors_but_not_denied(self):
        client = self.client([self.http_error(503, "ServiceUnavailable"), urllib.error.URLError(TimeoutError()), b"ok"])
        self.assertEqual(client.get_object("k"), b"ok")
        self.assertEqual(self.sleeps, [2, 4])
        client = self.client([self.http_error(403, "SignatureDoesNotMatch")])
        with self.assertRaises(OssError) as caught:
            client.get_object("k")
        self.assertEqual((caught.exception.code, caught.exception.request_id), ("SignatureDoesNotMatch", "RID"))
        self.assertNotIn(KEY_ID, str(caught.exception))

    def denied(self, inner, code="AccessDenied"):
        body = f"<Error><Code>{code}</Code>{inner}<RequestId>RID</RequestId></Error>".encode()
        client = self.client([urllib.error.HTTPError("https://x", 403, "", {}, io.BytesIO(body))])
        with self.assertRaises(OssError) as caught:
            client.put_object("k", b"{}")
        return str(caught.exception)

    def test_denied_reasons_are_distinguishable_and_never_leak_key(self):
        text = self.denied("<Message>The bucket you are attempting to access must be addressed using the specified "
                           "endpoint.</Message><Endpoint>oss-cn-hongkong.aliyuncs.com</Endpoint>")
        self.assertIn("oss-cn-hongkong.aliyuncs.com", text)
        self.assertIn("地域", text.split("建议")[1])
        self.assertIn("Bucket Policy", self.denied("<Message>Access denied by bucket policy.</Message>"))
        text = self.denied("<Message>no right</Message><AccessDeniedDetail><AuthAction>oss:PutObject</AuthAction>"
                           "<NoPermissionType>ImplicitDeny</NoPermissionType></AccessDeniedDetail><EC>0003-00000001</EC>")
        for part in ("oss:PutObject", "ImplicitDeny", "0003-00000001", "RAM 用户"):
            self.assertIn(part, text)
        text = self.denied(f"<Message>bad {KEY_ID} {KEY_SECRET} LTAIanother</Message><StringToSign>{KEY_ID}"
                           f"</StringToSign><OSSAccessKeyId>{KEY_ID}</OSSAccessKeyId>", "SignatureDoesNotMatch")
        for secret in (KEY_ID, KEY_SECRET, "LTAIanother"):
            self.assertNotIn(secret, text)

    def test_caller_identity(self):
        # 期望值由阿里云官方 aliyun-python-sdk-core 用相同输入生成。
        params = {"Action": "GetCallerIdentity", "Version": "2015-04-01", "Format": "JSON", "AccessKeyId": KEY_ID,
                  "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0", "SignatureNonce": "n-1",
                  "Timestamp": "2026-11-27T02:15:00Z"}
        self.assertEqual(aliyun_identity.signature(params, KEY_SECRET), "YL+6IoLnJaiwIBw22mwRQLtswEU=")
        arn = "acs:ram::1234567890123456:user/writer"
        reply = lambda *_, **__: contextlib.closing(io.BytesIO(json.dumps({"Arn": arn}).encode()))
        self.assertEqual(aliyun_identity.caller_identity(KEY_ID, KEY_SECRET, opener=reply), arn)
        bad = mock.Mock(side_effect=urllib.error.HTTPError("https://x", 404, "", {}, io.BytesIO(
            json.dumps({"Code": "InvalidAccessKeyId.NotFound", "Message": KEY_ID}).encode())))
        self.assertEqual(aliyun_identity.caller_identity(KEY_ID, KEY_SECRET, opener=bad),
                         "查询失败（InvalidAccessKeyId.NotFound）")

    def test_target_validation_and_custom_domain(self):
        self.assertEqual(oss_client.validate_target("oss-cn-hongkong", "b-1", "/a/b/")[:3], ("cn-hongkong", "b-1", "a/b"))
        client = OssClient("cn-hangzhou", "audit-bucket", KEY_ID, KEY_SECRET, endpoint="oss.example.com")
        self.assertEqual(client.host, "oss.example.com")
        for bad in (("", "bkt", "p"), ("cn-hongkong", "Bad_Bucket", "p"), ("cn-hongkong", "bkt", "../p"),
                    ("cn-hongkong", "bkt", "p", "https://oss-cn-hongkong.aliyuncs.com"),
                    ("cn-hongkong", "bkt", "p", "oss-cn-beijing.aliyuncs.com")):
            with self.subTest(bad), self.assertRaises(ValueError):
                oss_client.validate_target(*bad)


class LambdaTests(unittest.TestCase):
    def handle(self, event, oss, collect=None):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return NOW
        with mock.patch.dict(os.environ, ENV, clear=True), mock.patch.object(collector, "datetime", Clock), \
                mock.patch.object(collector, "make_client", lambda *_: oss), \
                mock.patch.object(collector, "read_key", lambda _: (KEY_ID, KEY_SECRET)), \
                mock.patch.object(collector, "caller_identity", lambda *_: "acs:ram::1:user/writer"), \
                mock.patch.object(collector, "collect_account", collect or (lambda *a: direct_report())):
            return quiet(collector.lambda_handler, event, mock.Mock(aws_request_id="req-1"))

    def test_handler_writes_one_file_per_account_and_day(self):
        oss, seen = FakeOss(), []

        def collect(_settings, *window):
            seen.append(window)
            return direct_report()
        result = self.handle({}, oss, collect)
        self.handle({}, oss, collect)  # 重跑覆盖同一文件
        self.assertEqual(seen[0], ("2026-11-27", START, END))
        self.assertEqual(list(oss.objects), [f"aws-audit/{A}/2026-11-27/report.json"])
        self.assertEqual((result["ok"], result["events"]), (True, 5))

    def test_check_only_writes_probe(self):
        oss = FakeOss()
        result = self.handle({"check": True}, oss, mock.Mock(side_effect=AssertionError))
        self.assertEqual(list(oss.objects), [f"aws-audit/{A}/_check.json"])
        self.assertEqual((result["ok"], result["identity"]), (True, "acs:ram::1:user/writer"))
        oss.put_object = mock.Mock(side_effect=OssError("上传", 403, "AccessDenied", "R", {"Message": "denied"}))
        result = self.handle({"check": True}, oss)
        self.assertFalse(result["ok"])
        self.assertIn("denied", result["error"])

    def test_settings_validation(self):
        for key, value in (("ACCOUNT_ID", "12345"), ("OSS_BUCKET", ""), ("OSS_SECRET_ARN", ""),
                           ("REPORT_END_TIME", "25:00"), ("REGION_CONCURRENCY", "99"), ("REGIONS", "bad region")):
            with self.subTest(key), mock.patch.dict(os.environ, dict(ENV, **{key: value}), clear=True):
                with self.assertRaises(ValueError):
                    collector.load_settings()

    def test_key_comes_from_secrets_manager_and_errors_do_not_leak(self):
        manager = mock.Mock()
        with mock.patch.dict(os.environ, ENV, clear=True), \
                mock.patch.dict("sys.modules", {"boto3": mock.Mock(client=lambda _: manager)}):
            config = collector.load_settings()
            manager.get_secret_value.return_value = {"SecretString": json.dumps(
                {"access_key_id": KEY_ID, "access_key_secret": KEY_SECRET})}
            self.assertIsInstance(collector.make_client(config), OssClient)
            manager.get_secret_value.return_value = {"SecretString": KEY_SECRET}
            with self.assertRaises(ValueError) as caught:
                collector.make_client(config)
        self.assertNotIn(KEY_SECRET, str(caught.exception))

    def test_collect_account_uses_role_and_rejects_wrong_account(self):
        session = mock.Mock(region_name="eu-north-1")
        sts, ec2, trail = mock.Mock(), mock.Mock(), mock.Mock()
        sts.get_caller_identity.return_value = {"Account": "999999999999"}
        session.client.side_effect = lambda name, **_: {"sts": sts, "ec2": ec2, "cloudtrail": trail}[name]
        settings = {"account_id": "123456789012", "account_name": "n", "account_tag": "t", "regions": "all",
                    "region_concurrency": 2}
        fake_boto = mock.Mock()
        fake_botocore = mock.Mock()
        with mock.patch.dict("sys.modules", {"boto3": fake_boto, "botocore": fake_botocore,
                                             "botocore.config": fake_botocore.config}):
            report = quiet(collector.collect_account, settings, "2026-11-27", START, END,
                           session_factory=lambda: session)
        self.assertFalse(report["metadata"]["complete"])
        self.assertIn("ConfiguredAccountMismatch", report["metadata"]["errors"][0])
        trail.lookup_events.assert_not_called()

    def test_collect_account_queries_regions_in_parallel(self):
        session = mock.Mock(region_name="eu-north-1")
        sts, ec2 = mock.Mock(), mock.Mock()
        sts.get_caller_identity.return_value = {"Account": "123456789012"}
        ec2.describe_regions.return_value = {"Regions": [{"RegionName": "eu-north-1", "OptInStatus": "opt-in-not-required"}]}
        session.get_partition_for_region.return_value = "aws"
        trails = {}

        def client(name, region_name=None, **_):
            if name == "cloudtrail":
                trail = trails.setdefault(region_name, mock.Mock())
                records = [e for e in events() if e["awsRegion"] == region_name]

                def lookup(**kwargs):
                    attribute = kwargs["LookupAttributes"][0]
                    chosen = [e for e in records if (attribute["AttributeKey"] == "ReadOnly" and e.get("readOnly") is False)
                              or (attribute["AttributeKey"] == "EventSource" and e["eventSource"] == attribute["AttributeValue"])
                              or (attribute["AttributeKey"] == "ReadOnly" and e.get("eventType") == "AwsConsoleSignIn")]
                    return {"Events": [{"EventId": e["eventID"], "CloudTrailEvent": json.dumps(e)} for e in chosen]}
                trail.lookup_events.side_effect = lookup
                return trail
            return {"sts": sts, "ec2": ec2}[name]
        session.client.side_effect = client
        settings = {"account_id": "123456789012", "account_name": "n", "account_tag": "t", "regions": "all",
                    "region_concurrency": 4}
        fake_botocore = mock.Mock()
        with mock.patch.dict("sys.modules", {"boto3": mock.Mock(), "botocore": fake_botocore,
                                             "botocore.config": fake_botocore.config}), \
                mock.patch.object(cloudtrail_collector.Pacer, "__call__", lambda self: None):
            report = quiet(collector.collect_account, settings, "2026-11-27", START, END,
                           session_factory=lambda: session)
        self.assertTrue(report["metadata"]["complete"], report["metadata"]["errors"])
        self.assertEqual(report["metadata"]["regions"], ["eu-north-1", "us-east-1"])
        self.assertEqual({e["event_id"] for e in report["events"]}, {"e1", "e2", "e3", "e4", "e5"})


class SummaryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory, self.oss = folder.name, FakeOss()
        store(self.oss, direct_report(A))
        second = direct_report(B)
        second["metadata"]["account_tag"] = "uat-示例"
        store(self.oss, second)

    def load(self, config):
        return quiet(summary.load_reports, config, self.oss, "2026-11-27", START, END)

    def test_one_pdf_per_account_and_archive(self):
        config = config_for(self.directory)
        self.assertEqual(quiet(summary.run, config, "2026-11-27", now=NOW, client=self.oss), 0)
        output = Path(config["OUTPUT_DIRECTORY"])
        pdfs = sorted(output.rglob("*.pdf"))
        self.assertEqual([p.name for p in pdfs], [f"{x}-2026-11-27-aws操作审计.pdf" for x in (A, B)])
        self.assertTrue(all(p.read_bytes().startswith(b"%PDF-") for p in pdfs))
        saved = json.loads((output / A / "2026-11-27/report.json").read_text("utf-8"))
        self.assertEqual(saved["actors"], summarize_identities(direct_report()["events"]))

    def test_one_mail_for_all_accounts_and_daily_limit(self):
        config = config_for(self.directory, AUTO_MAIL_MAX_PER_DAY=1, SMTP_HOST="smtp.example.com",
                            SMTP_USERNAME="a@example.com", SMTP_AUTH_CODE="x", MAIL_RECIPIENTS=["b@example.com"])
        with mock.patch("smtp_sender.send_reports", return_value={"smtp_accepted": True}) as send:
            for _ in range(2):
                self.assertEqual(quiet(summary.run, config, "2026-11-27", send_mail=True, automatic_mail=True,
                                       now=NOW, client=self.oss), 0)
        send.assert_called_once()
        self.assertEqual(len(send.call_args.args[1]), 2)
        body = send.call_args.args[2]
        self.assertEqual(send.call_args.kwargs["subject"], "AWS账号操作审计日报（OSS） 2026-11-27")
        self.assertLess(body.index(f"prod-示例-{A}"), body.index(f"uat-示例-{B}"))

    def test_missing_denied_or_corrupt_file_is_incomplete_not_zero(self):
        config = config_for(self.directory)
        key = report_format.report_key("aws-audit", B, "2026-11-27")
        self.oss.objects[key] = b"{"
        reports = self.load(config)
        self.assertEqual([r["metadata"]["complete"] for r in reports], [True, False])
        self.assertIn("校验失败", reports[1]["metadata"]["errors"][0])
        del self.oss.objects[key]
        self.assertIn("没有报表日", self.load(config)[1]["metadata"]["errors"][0])
        self.assertEqual(quiet(summary.run, config, "2026-11-27", now=NOW, client=self.oss), 2)
        self.oss.error = OssError("读取", 403, "AccessDenied")
        self.assertIn("权限", self.load(config)[0]["metadata"]["errors"][0])

    def test_global_oss_failure_stops_before_mail(self):
        config = config_for(self.directory)
        for code in ("InvalidAccessKeyId", "NoSuchBucket", "网络错误 TimeoutError"):
            self.oss.error = OssError("读取", 403, code)
            with self.subTest(code), mock.patch("mail_delivery.deliver_reports") as deliver:
                with self.assertRaises(OssError):
                    quiet(summary.run, config, "2026-11-27", send_mail=True, now=NOW, client=self.oss)
                deliver.assert_not_called()

    def test_collector_errors_flow_to_summary(self):
        store(self.oss, direct_report(A, errors=["eu-north-1：失败"]))
        self.assertEqual([r["metadata"]["complete"] for r in self.load(config_for(self.directory))], [False, True])

    def test_check_oss_and_config_validation(self):
        code, out = captured(summary.check_oss, config_for(self.directory), "2026-11-27", now=NOW, client=self.oss)
        self.assertEqual(code, 0)
        self.assertIn(f"[prod-示例-{A}] 事件 5 条，采集完整", out)
        for override in ({"OSS_ACCESS_KEY_SECRET": ""}, {"AWS_ACCOUNTS": []}, {"AWS_ACCOUNTS": [A, A]},
                         {"AWS_ACCOUNTS": ["01"]}, {"OSS_BUCKET": ""}, {"REPORT_END_TIME": "9:00"}):
            with self.subTest(override), self.assertRaises(ValueError):
                config_for(self.directory, **override)

    def test_units_and_paths_do_not_touch_old_service(self):
        folder = ROOT / "summary/deploy"
        self.assertEqual(sorted(p.name for p in folder.iterdir()),
                         ["aws-user-audit-aliyunoss.service", "aws-user-audit-aliyunoss.timer"])
        for path in [*folder.iterdir(), ROOT / "summary/summary.py", ROOT / "summary/run_scheduled.py"]:
            self.assertNotIn("aws-user-audit-lark", path.read_text(encoding="utf-8"))


@unittest.skipIf(deploy is None, "需要 boto3")
class DeployTests(unittest.TestCase):
    ARGS = ["--oss-region", "cn-hongkong", "--oss-bucket", "audit-bucket", "--account-tag", "prod"]
    ARN = "arn:aws:secretsmanager:ap-southeast-1:123456789012:secret:aws-user-audit-aliyunoss/oss-writer-AbCdEf"

    def setUp(self):
        from botocore.exceptions import ClientError
        self.error = lambda code, text="": ClientError({"Error": {"Code": code, "Message": text}}, "Op")
        self.cf, self.sm, self.fn, sts = (mock.Mock() for _ in range(4))
        sts.get_caller_identity.return_value = {"Account": A, "Arn": f"arn:aws:iam::{A}:user/deployer"}
        self.sm.create_secret.return_value = {"ARN": self.ARN}
        self.fn.invoke.side_effect = lambda **_: {"Payload": io.BytesIO(json.dumps(self.reply).encode()), **self.flags}
        self.reply, self.flags = {"ok": True, "key": "k"}, {}
        clients = {"cloudformation": self.cf, "secretsmanager": self.sm, "lambda": self.fn, "sts": sts}
        self.session = mock.Mock(client=lambda name, **_: clients[name])

    def deploy(self, *args, existing=None, secret=None):
        final = {"StackStatus": "CREATE_COMPLETE", "Parameters": []}
        absent = self.error("ValidationError", "Stack does not exist")
        self.cf.describe_stacks.side_effect = [{"Stacks": [existing]} if existing else absent, {"Stacks": [final]}]
        self.sm.describe_secret.side_effect = [secret or self.error("ResourceNotFoundException")]
        with mock.patch.object(deploy.boto3, "Session", return_value=self.session), \
                mock.patch.object(deploy.getpass, "getpass", side_effect=[KEY_ID, KEY_SECRET]) as prompt:
            code, out = captured(deploy.main, list(args))
        return code, out, prompt

    def test_first_deploy_keeps_key_only_in_secrets_manager(self):
        code, out, _ = self.deploy("--region", "ap-east-1", *self.ARGS)
        self.assertEqual(code, 0, out)
        self.assertIn(f"python3 {ROOT / 'deploy.py'} --region ap-east-1 --run", out)
        self.assertEqual(json.loads(self.sm.create_secret.call_args.kwargs["SecretString"]),
                         {"access_key_id": KEY_ID, "access_key_secret": KEY_SECRET})
        elsewhere = out + str(self.cf.mock_calls) + str(self.fn.mock_calls)
        self.assertNotIn(KEY_ID, elsewhere)
        self.assertNotIn(KEY_SECRET, elsewhere)
        parameters = {p["ParameterKey"]: p["ParameterValue"] for p in self.cf.create_stack.call_args.kwargs["Parameters"]}
        self.assertEqual(parameters, {"OssRegion": "cn-hongkong", "OssBucket": "audit-bucket", "OssPrefix": "aws-audit",
                                      "OssEndpoint": "", "AccountTag": "prod", "OssSecretArn": self.ARN,
                                      "ScheduleTime": "cron(20 10 * * ? *)"})
        self.assertTrue(self.fn.update_function_code.call_args.kwargs["ZipFile"].startswith(b"PK"))
        self.assertEqual(json.loads(self.fn.invoke.call_args.kwargs["Payload"]), {"check": True})

    def existing(self, status="CREATE_COMPLETE"):
        values = {"OssRegion": "cn-hongkong", "OssBucket": "old-bucket", "OssPrefix": "p", "OssEndpoint": "",
                  "AccountTag": "t", "OssSecretArn": self.ARN, "ScheduleTime": "cron(5 11 * * ? *)"}
        return {"StackStatus": status, "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()]}

    def test_update_reuses_settings_and_key(self):
        self.cf.update_stack.side_effect = self.error("ValidationError", "No updates are to be performed.")
        code, out, prompt = self.deploy(existing=self.existing(), secret={"ARN": self.ARN})
        self.assertEqual(code, 0, out)
        prompt.assert_not_called()
        self.cf.create_stack.assert_not_called()
        self.assertIn({"ParameterKey": "OssBucket", "ParameterValue": "old-bucket"},
                      self.cf.update_stack.call_args.kwargs["Parameters"])
        self.fn.update_function_code.assert_called_once()

    def test_rotate_key(self):
        code, out, _ = self.deploy("--rotate-key", existing=self.existing(), secret={"ARN": self.ARN})
        self.assertEqual(code, 0, out)
        self.sm.put_secret_value.assert_called_once()
        self.sm.create_secret.assert_not_called()

    def test_failures_are_reported(self):
        self.reply = {"ok": False, "key": "k", "identity": "acs:ram::1:user/writer", "error": "HTTP 403 AccessDenied"}
        code, out, _ = self.deploy("--region", "ap-east-1", *self.ARGS)
        self.assertEqual(code, 1)
        for part in ("AccessDenied", "acs:ram::1:user/writer", "--region ap-east-1 --rotate-key"):
            self.assertIn(part, out)
        self.reply = {"ok": False, "key": "k", "error": "HTTP 403", "endpoint": "oss-ap-southeast-1.aliyuncs.com"}
        code, out, _ = self.deploy("--region", "ap-east-1", *self.ARGS)
        self.assertEqual(code, 1)
        self.assertIn("--region ap-east-1 --oss-region ap-southeast-1", out)
        self.flags, self.reply = {"FunctionError": "Unhandled"}, {"errorMessage": "boom"}
        code, out, _ = self.deploy(*self.ARGS)
        self.assertEqual(code, 1)
        self.assertIn("boom", out)
        code, out, _ = self.deploy(existing=self.existing("ROLLBACK_COMPLETE"), secret={"ARN": self.ARN})
        self.assertEqual(code, 1)
        code, out, _ = self.deploy("--oss-endpoint", "oss-cn-hongkong-internal.aliyuncs.com", *self.ARGS)
        self.assertEqual(code, 1)

    def test_access_denied_points_to_deploy_policy(self):
        self.cf.describe_stacks.side_effect = None
        with mock.patch.object(deploy, "find_stack", side_effect=self.error("AccessDenied")):
            code, out, prompt = self.deploy(*self.ARGS)
        self.assertEqual(code, 1)
        self.assertIn("iam-deploy-policy.json", out)
        prompt.assert_not_called()

    def test_check_never_changes_anything(self):
        code, _, prompt = self.deploy("--check")
        self.assertEqual(code, 2)
        prompt.assert_not_called()
        for call in (self.cf.create_stack, self.cf.update_stack, self.sm.create_secret, self.fn.invoke,
                     self.fn.update_function_code):
            call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
