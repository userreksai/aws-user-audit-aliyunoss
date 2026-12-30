#!/usr/bin/env bash
# 在汇总服务器上安装或更新新服务。只使用 aws-user-audit-aliyunoss 自己的目录和 systemd 单元，
# 不读取、不修改、不停止老服务（aws-user-audit-lark 等）。
set -euo pipefail

NAME=aws-user-audit-aliyunoss
APP=/usr/local/$NAME
SRC=$(cd "$(dirname "$0")" && pwd)/summary

[ "$(id -u)" -eq 0 ] || { echo "请用 sudo bash install.sh 运行" >&2; exit 1; }
command -v python3 >/dev/null || { echo "缺少 python3" >&2; exit 1; }

install -d -m 0755 "$APP"
if [ ! -x "$APP/.venv/bin/python" ]; then
  python3 -m venv "$APP/.venv" || { echo "请先安装：apt install python3-venv" >&2; exit 1; }
fi
"$APP/.venv/bin/python" -m pip install -q -r "$SRC/requirements.txt"
install -m 0644 "$SRC"/*.py "$SRC/requirements.txt" "$SRC/config.example.json" "$APP/"

if [ ! -e "$APP/config.json" ]; then
  install -m 0600 "$SRC/config.example.json" "$APP/config.json"
  echo "已创建 $APP/config.json。填写 OSS、AWS_ACCOUNTS、SMTP 和收件人后，再次运行本脚本启用定时任务。"
  exit 0
fi
chmod 600 "$APP/config.json"
"$APP/.venv/bin/python" "$APP/summary.py" --config "$APP/config.json" --check-config

install -m 0644 "$SRC/deploy/$NAME.service" "$SRC/deploy/$NAME.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "$NAME.timer"
echo "安装完成，定时任务已启用（每天北京时间 10:45）。安装过程没有发送邮件。"
systemctl list-timers "$NAME.timer" --no-pager || true
