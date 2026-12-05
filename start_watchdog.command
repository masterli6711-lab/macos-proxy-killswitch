#!/bin/bash
cd "$(dirname "$0")"
echo "正在启动零改动断线保护监控（自动锁定当前出口 IP，按 Ctrl+C 停止）..."
# 如需锁定固定住宅 IP，可改为: python3 watchdog_killswitch.py --ip 你的住宅IP
python3 watchdog_killswitch.py
