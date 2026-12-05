#!/bin/bash
cd "$(dirname "$0")"
echo "正在启动断线保护代理 (按 Ctrl+C 停止)..."
python3 killswitch_proxy.py
