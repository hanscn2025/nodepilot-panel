#!/usr/bin/env bash
# 跑全部测试：agent 单元测试（Python 标准库）+ 面板集成测试（本地 wrangler dev + 空数据库）
#   bash scripts/test.sh
# 可选：WRANGLER=/path/to/wrangler 指定 wrangler；XRAY_BIN=/path/to/xray 时用真实 Xray 校验生成的配置
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== agent"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests
echo "== 面板"
node --test tests/
