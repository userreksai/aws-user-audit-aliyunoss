#!/usr/bin/env python3
"""在 AWS CloudShell 中部署采集端：CloudTrail → Lambda → 阿里云 OSS。

  python3 deploy.py                 首次部署，或更新代码（保留现有配置和密钥）
  python3 deploy.py --rotate-key    更换阿里云 AccessKey
  python3 deploy.py --check         只查询部署状态
  python3 deploy.py --run [--date YYYY-MM-DD]   立即采集一次

阿里云 AccessKey 只能在隐藏提示中输入，直接存入 Secrets Manager；不接受命令行参数或环境变量。
"""
import argparse
import getpass
import json
from pathlib import Path
import re
import shlex
import sys
import tempfile
import warnings

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, WaiterError

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "lambda"))
from build_lambda import build  # noqa: E402
from oss_client import validate_target  # noqa: E402

NAME = "aws-user-audit-aliyunoss"
SECRET = NAME + "/oss-writer"
DEFAULT_REGION = "ap-southeast-1"
DEFAULT_PREFIX = "aws-audit"
# 错开老服务：CloudTrail LookupEvents 每账号每区域限 2 次/秒，老 Lambda 10:05 启动、最长运行 15 分钟。
DEFAULT_TIME = "10:20"
READY = ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE")


class Problem(Exception):
    pass


def missing_ok(call, code, **kwargs):
    """只有明确的“不存在”才返回 None，权限不足等错误照常抛出。"""
    try:
        return call(**kwargs)
    except ClientError as error:
        info = error.response["Error"]
        if info["Code"] != code or (code == "ValidationError" and "does not exist" not in info["Message"]):
            raise
        return None


def find_stack(cf):
    result = missing_ok(cf.describe_stacks, "ValidationError", StackName=NAME)
    return result["Stacks"][0] if result else None


def find_secret(sm):
    secret = missing_ok(sm.describe_secret, "ResourceNotFoundException", SecretId=SECRET)
    if secret and secret.get("DeletedDate"):
        raise Problem(f"密钥 {SECRET} 正在等待删除，请先在 Secrets Manager 中恢复，或等删除完成后重试。")
    return secret


def rerun(region, options):
    """可直接复制执行的完整命令。"""
    return f"python3 {shlex.quote(str(Path(__file__).resolve()))} --region {region} {options}"


def ask(label, default=""):
    try:
        return input(f"{label}{f' [{default}]' if default else ''}：").strip() or default
    except EOFError:
        raise Problem("请在交互式 CloudShell 中执行，或用命令行参数提供非敏感配置。") from None


def ask_secret(label):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(f"{label}（隐藏输入，回车提交）：").strip()
        except (EOFError, getpass.GetPassWarning):
            raise Problem("请在交互式 CloudShell 中执行，不能明文读取密钥。") from None
    if not re.fullmatch(r"[A-Za-z0-9]{10,128}", value):
        raise Problem(f"{label}为空或格式无效，未保存。")
    return value


def schedule_expression(clock):
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
        raise Problem("--time 必须为 HH:MM（北京时间）。")
    hour, minute = map(int, clock.split(":"))
    return f"cron({minute} {hour} * * ? *)"


def choose_settings(args, stack):
    """命令行参数优先，其次为现有栈的配置；首次部署时交互询问。"""
    old = {item["ParameterKey"]: item["ParameterValue"] for item in (stack or {}).get("Parameters", [])}

    def pick(value, key, label, default=""):
        if value is not None:
            return value
        return old[key] if key in old else ask(label, default)

    try:
        region, bucket, prefix, endpoint = validate_target(
            pick(args.oss_region, "OssRegion", "OSS 地域 ID（如 cn-hongkong、ap-southeast-1）"),
            pick(args.oss_bucket, "OssBucket", "OSS 存储桶名称"),
            args.oss_prefix or old.get("OssPrefix") or DEFAULT_PREFIX,
            args.oss_endpoint if args.oss_endpoint is not None else old.get("OssEndpoint", ""))
    except ValueError as error:
        raise Problem(str(error)) from None
    if endpoint.endswith("-internal.aliyuncs.com"):
        raise Problem("AWS 无法访问阿里云内网 Endpoint，请使用公网地址。")
    if endpoint == f"oss-{region}.aliyuncs.com":
        endpoint = ""  # 默认地址不写入栈参数，之后更换地域时自动跟随
    tag = pick(args.account_tag, "AccountTag", "账号标签，显示在邮件中（可留空，如 prod-支付）")
    if len(tag) > 120 or any(ord(char) < 32 for char in tag):
        raise Problem("账号标签不超过 120 字符，且不能包含控制字符。")
    schedule = schedule_expression(args.time) if args.time else old.get("ScheduleTime") or schedule_expression(DEFAULT_TIME)
    return {"OssRegion": region, "OssBucket": bucket, "OssPrefix": prefix, "OssEndpoint": endpoint,
            "AccountTag": tag, "ScheduleTime": schedule}


def save_secret(sm, secret, account, settings):
    print(f"请输入阿里云 RAM 用户的 AccessKey。建议只授权写入 "
          f"{settings['OssBucket']}/{settings['OssPrefix']}/{account}/*")
    value = json.dumps({"access_key_id": ask_secret("AccessKey ID"),
                        "access_key_secret": ask_secret("AccessKey Secret")})
    if secret:
        sm.put_secret_value(SecretId=secret["ARN"], SecretString=value)
        return secret["ARN"]
    return sm.create_secret(Name=SECRET, Description="Aliyun OSS writer key for " + NAME,
                            SecretString=value)["ARN"]


def deploy_stack(cf, stack, settings):
    request = {"StackName": NAME, "TemplateBody": (ROOT / "template.yaml").read_text(encoding="utf-8"),
               "Capabilities": ["CAPABILITY_IAM"],
               "Parameters": [{"ParameterKey": key, "ParameterValue": value} for key, value in settings.items()]}
    if stack:
        try:
            cf.update_stack(**request)
        except ClientError as error:
            if "No updates are to be performed" not in error.response["Error"]["Message"]:
                raise
            print("CloudFormation 配置没有变化。")
            return
        waiter = "stack_update_complete"
    else:
        cf.create_stack(OnFailure="ROLLBACK", **request)
        waiter = "stack_create_complete"
    print("等待 CloudFormation 完成，通常需要 1-3 分钟 ...", flush=True)
    try:
        cf.get_waiter(waiter).wait(StackName=NAME, WaiterConfig={"Delay": 5, "MaxAttempts": 240})
    except WaiterError:
        raise Problem(f"栈 {NAME} 部署失败或超时，请查看 CloudFormation 事件。") from None


def upload_code(client):
    print("上传 Lambda 代码 ...", flush=True)
    with tempfile.TemporaryDirectory() as folder:
        package = build(Path(folder) / "lambda.zip").read_bytes()
    client.get_waiter("function_updated_v2").wait(FunctionName=NAME)
    client.update_function_code(FunctionName=NAME, ZipFile=package)
    client.get_waiter("function_updated_v2").wait(FunctionName=NAME)


def invoke(client, event):
    response = client.invoke(FunctionName=NAME, Payload=json.dumps(event).encode())
    payload = json.loads(response["Payload"].read() or b"null")
    if response.get("FunctionError"):
        detail = payload.get("errorMessage", "") if isinstance(payload, dict) else ""
        raise Problem(f"Lambda 执行失败：{detail or '请查看 CloudWatch 日志'}")
    return payload


def describe(stack, secret, account, region):
    values = {item["ParameterKey"]: item["ParameterValue"] for item in stack.get("Parameters", [])}
    print(f"栈 {NAME}：{stack['StackStatus']}（{region}）")
    print(f"写入位置：oss://{values.get('OssBucket')}/{values.get('OssPrefix')}/{account}/<报表日>/report.json")
    print(f"定时：{values.get('ScheduleTime')}（北京时间）")
    print("阿里云密钥：" + (f"已保存在 Secrets Manager（{SECRET}）" if secret else "缺失，请重新运行 deploy.py"))


def run(session, args):
    region = args.region
    identity = session.client("sts", region_name=region).get_caller_identity()
    account = identity["Account"]
    print(f"AWS 账号 {account}，部署区域 {region}\n当前身份 {identity['Arn']}")
    cf = session.client("cloudformation", region_name=region)
    sm = session.client("secretsmanager", region_name=region)
    # 采集最长 15 分钟：等待同步返回，且不自动重试，避免重复执行。
    functions = session.client("lambda", region_name=region, config=Config(
        read_timeout=930, retries={"total_max_attempts": 1}))
    stack, secret = find_stack(cf), find_secret(sm)
    if args.check:
        if not stack:
            print(f"{region} 尚未部署；如果部署在其他区域，请用 --region 指定。")
            return 2
        describe(stack, secret, account, region)
        return 0 if secret and stack["StackStatus"] in READY else 1
    if args.run:
        if not stack:
            raise Problem(f"{region} 尚未部署；如果部署在其他区域，请用 --region 指定。")
        print("开始采集，可能需要几分钟，请不要关闭窗口 ...", flush=True)
        result = invoke(functions, {"date": args.date} if args.date else {})
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("ok") else 2
    if stack and stack["StackStatus"] not in READY:
        raise Problem(f"栈 {NAME} 状态为 {stack['StackStatus']}，请先在 CloudFormation 中处理"
                      "（ROLLBACK_COMPLETE 需要删除后重试）。")
    settings = choose_settings(args, stack)
    print(f"将{'更新' if stack else '新建'}栈 {NAME}，写入 "
          f"oss://{settings['OssBucket']}/{settings['OssPrefix']}/{account}/")
    if secret and not args.rotate_key:
        print("继续使用已保存的阿里云密钥。")
        settings["OssSecretArn"] = secret["ARN"]
    else:
        settings["OssSecretArn"] = save_secret(sm, secret, account, settings)
    deploy_stack(cf, stack, settings)
    upload_code(functions)
    print("验证阿里云密钥和网络：上传测试文件 _check.json ...", flush=True)
    result = invoke(functions, {"check": True})
    print(f"阿里云密钥所属用户：{result.get('identity')}")
    if not result.get("ok"):
        actual = re.fullmatch(r"oss-([a-z0-9-]+?)(?:-internal)?\.aliyuncs\.com", result.get("endpoint") or "")
        if actual and actual.group(1) != settings["OssRegion"]:
            raise Problem(f"资源已部署，但 OSS 地域填错了：桶 {settings['OssBucket']} 在 {actual.group(1)}，"
                          f"当前填写的是 {settings['OssRegion']}。\n请执行：{rerun(region, '--oss-region ' + actual.group(1))}")
        raise Problem(f"资源已部署，但写入 OSS 测试未通过。\n{result.get('error')}\n"
                      f"目标：oss://{settings['OssBucket']}/{result.get('key')}，地域 {settings['OssRegion']}\n"
                      f"换密钥：{rerun(region, '--rotate-key')}\n改地域：{rerun(region, '--oss-region 地域ID')}")
    print(f"写入 OSS 成功：{result['key']}")
    describe(find_stack(cf), True, account, region)
    print(f"部署完成。立即采集一次，请执行：\n{rerun(region, '--run')}")
    return 0


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", default=DEFAULT_REGION, help="部署 Lambda 的 AWS 区域；无论部署在哪里都会采集全部区域")
    parser.add_argument("--oss-region", help="OSS 地域 ID，例如 cn-hongkong")
    parser.add_argument("--oss-bucket")
    parser.add_argument("--oss-prefix", help=f"目录前缀，默认 {DEFAULT_PREFIX}")
    parser.add_argument("--oss-endpoint", help="可选：绑定到桶的自定义域名；传空字符串恢复默认")
    parser.add_argument("--account-tag")
    parser.add_argument("--time", help=f"每天采集的北京时间 HH:MM，默认 {DEFAULT_TIME}")
    parser.add_argument("--rotate-key", action="store_true", help="重新输入阿里云 AccessKey")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="只查询状态，不修改任何资源")
    mode.add_argument("--run", action="store_true", help="立即采集一次并写入 OSS")
    parser.add_argument("--date", help="与 --run 一起使用，补跑指定报表日 YYYY-MM-DD")
    args = parser.parse_args(argv)
    if args.date and not args.run:
        parser.error("--date 只能与 --run 一起使用")
    return args


def main(argv=None):
    args = parse(argv)
    try:
        return run(boto3.Session(), args)
    except Problem as error:
        print(error, file=sys.stderr)
    except ClientError as error:
        # 不打印原始请求，其中可能包含参数。
        print(f"AWS {error.operation_name} 失败（{error.response['Error']['Code']}），请核对当前身份的权限。",
              file=sys.stderr)
        if error.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            print("请换用管理员身份，或由管理员给当前身份附加仓库中的 iam-deploy-policy.json 后重试。", file=sys.stderr)
    except (BotoCoreError, WaiterError) as error:
        print(f"AWS SDK 错误（{type(error).__name__}），请检查登录状态和网络。", file=sys.stderr)
    except KeyboardInterrupt:
        print("\n已停止。已提交的操作可能仍在进行，请用 --check 核对。", file=sys.stderr)
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
