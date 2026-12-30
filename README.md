# aws-user-audit-aliyunoss：AWS 多账号操作审计（Lambda 采集 → 阿里云 OSS → 服务器汇总发信）

```
账号A Lambda ──写入──▶ OSS  aws-audit/<账号A>/<报表日>/report.json ┐
账号B Lambda ──写入──▶ OSS  aws-audit/<账号B>/<报表日>/report.json ┴─▶ 汇总服务器：每账号一份 PDF，合并一封邮件
```

采集规则、PDF 和邮件内容与 `aws-user-audit-lark` 相同，只把 Lark 表格换成了 OSS。两套服务可以在同一台服务器和同一个 AWS 账号中并存，互不影响。

| 北京时间 | 任务 |
| --- | --- |
| 10:05 / 10:30 | 老服务的 Lambda / 汇总（不改动） |
| **10:20** | 新 Lambda 采集并写入 OSS。CloudTrail 查询每账号每区域限 2 次/秒，所以与老 Lambda 错开 |
| **10:45** | 新汇总服务读取 OSS，生成 PDF 并发送邮件 |

统计窗口为前一天 10:00（含）至当天 10:00（不含）。

## 一、阿里云准备

1. 存储桶设为**私有**。
2. 建两个 RAM 用户，都只开 OpenAPI 访问，不要用主账号的 AccessKey：

**写入用户**（给 AWS Lambda，建议每个 AWS 账号一个）：

```json
{"Version": "1", "Statement": [{"Effect": "Allow", "Action": "oss:PutObject",
  "Resource": "acs:oss:*:*:你的桶/aws-audit/111111111111/*"}]}
```

**读取用户**（给汇总服务器）：

```json
{"Version": "1", "Statement": [
  {"Effect": "Allow", "Action": "oss:GetObject", "Resource": "acs:oss:*:*:你的桶/aws-audit/*"},
  {"Effect": "Allow", "Action": "oss:ListObjects", "Resource": "acs:oss:*:*:你的桶"}]}
```

> 2025-03-20 之后新开通 OSS 的用户，中国内地地域的桶不能用默认公网域名上传下载。这种情况请使用香港或海外地域的桶，或给桶绑定带 HTTPS 证书的自定义域名，并用 `--oss-endpoint` 和 `OSS_ENDPOINT` 填写该域名。

## 二、AWS 侧部署（每个账号执行一次）

打开目标账号的 [AWS CloudShell（新加坡）](https://ap-southeast-1.console.aws.amazon.com/cloudshell/home?region=ap-southeast-1)，执行：

```bash
d=$(mktemp -d) && git clone -q --depth 1 https://github.com/userreksai/aws-user-audit-aliyunoss.git "$d" && python3 "$d/deploy.py"
```

依次输入 OSS 地域 ID、桶名、账号标签，**看到隐藏输入提示后**再粘贴 AccessKey ID 和 Secret。部署结束时脚本会上传一个 `_check.json`，确认密钥、桶和网络可用。

执行部署的身份需要管理员权限，或由管理员附加 [`iam-deploy-policy.json`](iam-deploy-policy.json)（创建为客户管理型策略）。该策略能创建 IAM 角色并交给 Lambda 使用，实际能力接近管理员，建议部署完成后移除。

其他用法（接在 `python3 "$d/deploy.py"` 后面）：

| 参数 | 作用 |
| --- | --- |
| （无） | 再次运行即更新代码，保留原有配置和密钥 |
| `--run` 或 `--run --date 2026-11-27` | 立即采集一次，或补跑某个报表日（90 天内） |
| `--check` | 只查询状态 |
| `--rotate-key` | 更换阿里云 AccessKey |
| `--oss-bucket` / `--oss-region` / `--oss-prefix` / `--account-tag` / `--time 10:20` | 修改配置 |

测试写入失败时，脚本会显示密钥实际属于哪个 RAM 用户、OSS 给出的拒绝原因和处理建议。部署在非默认区域时，每条命令都要带上相同的 `--region`。

部署到一个 AWS 区域即可，Lambda 会查询该账号全部已启用区域。

### AccessKey 如何保存

- 只在隐藏提示中输入，不出现在屏幕、命令历史、命令行参数和仓库中。
- 直接写入 AWS Secrets Manager（`aws-user-audit-aliyunoss/oss-writer`，KMS 加密），不经过 CloudFormation 参数，也不放在 Lambda 环境变量里。
- 只有这个 Lambda 的角色被授予读取权限。账号内的管理员仍然可以读取，这一点无法避免，所以阿里云侧权限要尽量小。
- 日志和错误信息会显示 OSS 返回的拒绝原因，但会抹去 AccessKey。
- Lambda 每天读取一次密钥，这次读取会作为一条“Secrets Manager 查看”出现在审计日报里，属于正常现象。

### 创建的资源

CloudFormation 栈 `aws-user-audit-aliyunoss`：Lambda、日志组（保留 30 天）、两个 IAM 角色、一个 EventBridge Scheduler 定时计划；另有上述 Secrets Manager 密钥。Secrets Manager 按密钥数每月收费。

卸载（不会删除 OSS 上的文件）：

```bash
aws cloudformation delete-stack --region ap-southeast-1 --stack-name aws-user-audit-aliyunoss
aws secretsmanager delete-secret --region ap-southeast-1 --secret-id aws-user-audit-aliyunoss/oss-writer --recovery-window-in-days 7
```

## 三、汇总服务器

```bash
sudo apt update && sudo apt install -y git python3-venv fonts-wqy-zenhei
sudo git clone https://github.com/userreksai/aws-user-audit-aliyunoss.git /opt/aws-user-audit-aliyunoss-src
cd /opt/aws-user-audit-aliyunoss-src
sudo bash install.sh                                              # 第一次：创建 config.json
sudo nano /usr/local/aws-user-audit-aliyunoss/config.json         # 填写 OSS_*、AWS_ACCOUNTS、SMTP_*、MAIL_*
sudo bash install.sh                                              # 第二次：校验配置并启用定时任务
```

SMTP 和收件人可以从老服务的 `config.json` 复制。新服务使用独立的目录、配置、归档和 systemd 单元，不会改动 `aws-user-audit-lark`。

```bash
cd /usr/local/aws-user-audit-aliyunoss
sudo .venv/bin/python summary.py --config config.json --check-oss                    # 查看各账号文件状态
sudo .venv/bin/python summary.py --config config.json --date 2026-11-27              # 只生成 PDF
sudo .venv/bin/python summary.py --config config.json --date 2026-11-27 --send-mail  # 生成并发邮件
journalctl -u aws-user-audit-aliyunoss.service -n 100 --no-pager
```

更新：`cd /opt/aws-user-audit-aliyunoss-src && sudo git pull --ff-only && sudo bash install.sh`

- **两封日报**：新老服务同时启用时，每天各发一封。新邮件标题默认带“（OSS）”。核对一致后再停用老服务。
- **不完整**：某账号当天没有文件、没有权限或校验失败时，PDF 和邮件标记“不完整”，不会当成 0 次操作。
- **不发邮件**：密钥失效、桶不存在、OSS 连不上时任务直接失败，不占用当天的自动发信额度，修复后可手动运行。
- **返回码**：0 完成；1 配置、OSS 或启动失败；2 有账号数据不完整；3 邮件失败或结果不确定；5 PDF 生成失败。

## OSS 文件

`<前缀>/<AWS账号ID>/<报表日>/report.json`，包含该账号当天的元数据和全部事件（敏感字段已脱敏）。重跑同一天只覆盖当天文件。程序不会删除历史文件，需要自动清理时请在桶上设置生命周期规则。

## 本地测试

```bash
pip install boto3 -r summary/requirements.txt && python3 -m unittest discover -s tests -v
```

测试不访问 AWS、阿里云或 SMTP。
