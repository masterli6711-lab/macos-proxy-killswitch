#!/bin/bash
cd "$(dirname "$0")"
echo "正在启动断线保护并打开设置页面 http://127.0.0.1:18899（按 Ctrl+C 停止）..."
python3 watchdog_killswitch.py --open
