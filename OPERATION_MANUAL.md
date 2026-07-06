# 欢聚付支付平台 — 收银台支付模块 测试套件操作手册

**版本**: v3.2.0  
**更新日期**: 2026-07-06  
**维护团队**: 测试架构组  

---

## 目录

1. [套件概述](#1-套件概述)
2. [目录结构](#2-目录结构)
3. [环境准备](#3-环境准备)
4. [测试用例清单](#4-测试用例清单)
5. [自动化脚本运行](#5-自动化脚本运行)
6. [手动测试指引](#6-手动测试指引)
7. [Allure 报告](#7-allure-报告)
8. [CI/CD 集成](#8-cicd-集成)
9. [常见问题排查](#9-常见问题排查)
10. [附录](#10-附录)

---

## 1. 套件概述

本套件覆盖欢聚付支付平台收银台模块 `POST /api/v1/pay/submit` 接口的完整测试，包括：

| 覆盖维度 | 用例数 | 说明 |
|---------|--------|------|
| 正向流程 | 5 | 微信/支付宝/银行卡支付成功、异步回调、失败重试 |
| 逆向异常 | 7 | 密码锁定、签名防篡改、参数校验、限额拦截 |
| 边界值 | 7 | 金额1分~5千万、各渠道限额边界、日累计、密码错误计数 |
| 异常场景 | 2 | 并发分布式锁、支付超时 |
| 安全专项 | 2 | 防重放攻击、明文密码拒绝 |

---

## 2. 目录结构

```
payment_test_suite/
├── OPERATION_MANUAL.md                  # 本操作手册
├── payment_cashier_testcases.json       # 完整测试用例集（22条，含风险等级与标签）
├── payment_cashier_testcases_validated.json  # Schema校验修复版（18条精选用例）
└── test_payment_api.py                  # Pytest + Requests + Allure 自动化脚本（17条）
```

### 文件用途说明

| 文件 | 用途 | 使用方式 |
|------|------|---------|
| `payment_cashier_testcases.json` | 手工测试参考、用例评审、测试报告附件 | 导入测试管理平台（TAPD/Jira）或直接阅读 |
| `payment_cashier_testcases_validated.json` | 精简版用例集，已通过JSON Schema校验 | 快速查阅核心用例 |
| `test_payment_api.py` | 接口自动化测试脚本 | `pytest` 命令行执行 |

---

## 3. 环境准备

### 3.1 系统要求

- Python 3.9+
- pip 22+
- 网络可访问 `https://api.huijufu.com`

### 3.2 依赖安装

```bash
pip install pytest>=7.0 requests>=2.28 allure-pytest>=2.13 cryptography>=39.0
```

或使用 requirements.txt：

```bash
# requirements.txt
pytest>=7.0
requests>=2.28
allure-pytest>=2.13
cryptography>=39.0
```

```bash
pip install -r requirements.txt
```

### 3.3 环境变量配置

```bash
# 必填：支付接口 Base URL
export PAY_BASE_URL="https://api.huijufu.com"

# 必填：RSA 密钥对（用于签名和密码加密）
export MERCHANT_PRIVATE_KEY="$(cat /path/to/merchant_private.pem)"
export RSA_PUBLIC_KEY="$(cat /path/to/rsa_public.pem)"

# 可选：超时配置（默认30秒）
export PAY_TIMEOUT=30
```

> **Windows (PowerShell)**:
> ```powershell
> $env:PAY_BASE_URL="https://api.huijufu.com"
> $env:MERCHANT_PRIVATE_KEY=$(Get-Content .\keys\merchant_private.pem -Raw)
> $env:RSA_PUBLIC_KEY=$(Get-Content .\keys\rsa_public.pem -Raw)
> ```

### 3.4 密钥文件准备

```bash
# 目录结构（推荐）
project_root/
├── keys/
│   ├── merchant_private.pem    # 商户 RSA 私钥（用于签名）
│   └── rsa_public.pem          # RSA 公钥（用于密码加密）
└── payment_test_suite/
    └── ...
```

---

## 4. 测试用例清单

### 4.1 正向流程（5条）

| ID | 标题 | 优先级 | 关键验证点 |
|----|------|--------|-----------|
| TC_PAY_001 | 验证微信支付成功 | P0 | transaction_id 以 TXN 开头长度=22，pay_time 偏差≤2s |
| TC_PAY_002 | 验证支付宝支付成功 | P1 | pay_transaction 表 channel_trade_no 落库 |
| TC_PAY_003 | 验证银行卡支付成功 | P1 | channel_id=CMB_CREDIT，bank_callback_log 生成 |
| TC_PAY_004 | 验证支付成功异步通知商户 | P0 | notify_log status=SUCCESS, retry_count=0, sign验签通过 |
| TC_PAY_005 | 验证支付失败更换渠道重试成功 | P1 | 首次 code=1001 → 支付宝重试 code=0，仅一条 pay_order 记录 |

### 4.2 逆向异常（7条）

| ID | 标题 | 优先级 | 关键验证点 |
|----|------|--------|-----------|
| TC_PAY_006 | 验证密码连续错误3次锁定30分钟 | P0 | 第3次 code=3003，is_locked=1, lock_until=+1800s |
| TC_PAY_007 | 验证请求签名校验失败拒绝 | P0 | code=4001，sec_audit_log 记录，5次触发告警 |
| TC_PAY_008 | 验证缺少必填参数逐一拒绝 | P1 | 9个必填字段逐一缺失校验 |
| TC_PAY_009 | 验证非法支付方式枚举值拒绝 | P2 | XSS/SQL注入字符转义 |
| TC_PAY_010 | 验证微信单笔超5万元限额 | P1 | 5000001分→code=2001 |
| TC_PAY_011 | 验证未实名日累计超5000元 | P1 | 490000+10001分→code=2001 |
| TC_PAY_014 | 验证order_id格式错误 | P2 | 4组参数化：长度不足/空串/无前缀/位数短缺 |

### 4.3 边界值（7条）

| ID | 标题 | 优先级 | 关键验证点 |
|----|------|--------|-----------|
| TC_PAY_012 | 验证金额边界值1分和5千万元 | P1 | amount=1通过, 0拒绝, 5000000000通过, -100拒绝 |
| TC_PAY_013 | 验证密码错误5次冻结账户 | P1 | 第5次 code=1007, status=FROZEN, 客服解冻后恢复 |
| TC_PAY_015 | 验证已实名日累计超20万元 | P1 | 19999000+2001=2001拒绝 |
| TC_PAY_016 | 验证银行卡单笔超2万元限额 | P1 | CMB_CREDIT 2000001分拒绝, ICBC_DEBIT 1000001拒绝 |
| TC_PAY_017 | 验证金额浮点数精度被拒绝 | P2 | 100.50/50000.0/1.5 均被拒绝 |
| TC_PAY_018 | 验证日累计限额跨00:00重置 | P2 | 23:59拒绝 → 00:01通过 |
| TC_PAY_019 | 验证订单状态流转完整 | P1 | INIT→SUCCESS/FAIL/CLOSED，SUCCESS不可回退 |

### 4.4 异常场景（2条）

| ID | 标题 | 优先级 | 关键验证点 |
|----|------|--------|-----------|
| TC_PAY_020 | **验证并发支付分布式锁防重复扣款** | **P0** | 5线程并发→仅1个成功，渠道调用1次，Redis锁正确释放 |
| TC_PAY_021 | 验证支付超时30秒自动取消并释放库存 | P0 | code=2004, status=CLOSED, 库存+1, 迟到回调不覆盖 |

### 4.5 安全专项（2条）

| ID | 标题 | 优先级 | 关键验证点 |
|----|------|--------|-----------|
| TC_PAY_022 | 验证防重放攻击timestamp和nonce | P0 | 过期/超前timestamp→4002, 重复nonce→4003 |
| TC_PAY_023 | 验证明文密码和HTTP传输被拒绝 | P2 | 明文→4004, HTTP→网关拦截, 日志不记录密码 |

> **高亮标记**: TC_PAY_020 和 TC_PAY_022（自动化脚本中为 TC_PAY_015）直接回归 **2025年Q4重复扣款故障**。

---

## 5. 自动化脚本运行

### 5.1 快速启动

```bash
cd payment_test_suite/

# 运行全部用例
pytest test_payment_api.py -v

# 运行指定优先级
pytest test_payment_api.py -v -m "p0"        # 仅P0（需配置markers）
pytest test_payment_api.py -k "test_wechat"   # 仅微信相关用例

# 并行执行（需安装 pytest-xdist）
pytest test_payment_api.py -v -n 4
```

### 5.2 常用参数

| 参数 | 说明 | 示例 |
|------|------|------|
| `-v` | 详细输出 | `pytest test_payment_api.py -v` |
| `-s` | 显示print输出 | `pytest test_payment_api.py -s` |
| `-k EXPR` | 按名称过滤 | `-k "idempotency"` |
| `--tb=short` | 简化回溯 | `--tb=short` |
| `--alluredir=DIR` | Allure报告目录 | `--alluredir=./allure-results` |
| `--timeout=N` | 用例超时(秒) | `--timeout=60` (需 pytest-timeout) |
| `-n N` | 并行进程数 | `-n 4` (需 pytest-xdist) |

### 5.3 运行示例

```bash
# 1. 仅运行正向用例
pytest test_payment_api.py -v -k "success"

# 2. 运行幂等性测试（回归历史故障）
pytest test_payment_api.py -v -k "idempotency"

# 3. 运行全部+P0标记+生成Allure报告
pytest test_payment_api.py -v --alluredir=./allure-results

# 4. 失败用例重试3次
pytest test_payment_api.py -v --reruns 3  # 需 pytest-rerunfailures
```

### 5.4 预期输出示例

```
test_payment_api.py::TestPaymentSubmit::test_wechat_pay_success PASSED  [  5%]
test_payment_api.py::TestPaymentSubmit::test_alipay_pay_success PASSED  [ 11%]
test_payment_api.py::TestPaymentSubmit::test_bank_card_pay_success PASSED [ 17%]
...
test_payment_api.py::TestPaymentSubmit::test_idempotency_same_order_id PASSED [ 88%]
test_payment_api.py::TestPaymentSubmit::test_pay_timeout_handling PASSED [ 94%]

================== 17 passed in 45.32s ==================
```

---

## 6. 手动测试指引

对于无法自动化的场景（如并发分布式锁精确验证、跨天重置），按以下步骤手工执行：

### 6.1 并发分布式锁测试（TC_PAY_020）

```bash
# 使用 Apache Bench 或 wrk 模拟并发
ab -n 5 -c 5 -p body.json -T application/json \
   -H "X-Signature: <签名>" \
   -H "X-Timestamp: <时间戳>" \
   -H "X-Nonce: <nonce>" \
   https://api.huijufu.com/api/v1/pay/submit
```

验证步骤：
1. 查询 `pay_order` 表该 order_id 仅 1 条记录
2. 查询 Redis `GET pay:order:ORDxxx` 锁已释放
3. 查询用户扣款流水仅 1 条

### 6.2 跨天重置测试（TC_PAY_018）

1. 23:58 发起支付使当日累计恰好达到限额
2. 23:59 确认超额被拒绝
3. 00:01 发起新支付 → 确认成功（累计重置）

---

## 7. Allure 报告

### 7.1 生成报告

```bash
# 运行并收集结果
pytest test_payment_api.py --alluredir=./allure-results

# 启动报告服务
allure serve ./allure-results

# 生成静态报告
allure generate ./allure-results -o ./allure-report --clean
```

### 7.2 报告内容

报告包含以下视图：
- **Overview**: 通过率、耗时、严重级别分布
- **Suites**: 按测试类分组（TestPaymentSubmit）
- **Behaviors**: 按 @allure.feature("收银台支付模块") 分组
  - 正向流程 / 逆向异常 / 异常场景
- **Graphs**: 优先级分布 / 耗时分布

---

## 8. CI/CD 集成

### 8.1 GitHub Actions

```yaml
# .github/workflows/payment_tests.yml
name: Payment API Tests
on:
  push:
    branches: [main, release/*]
  pull_request:
    paths:
      - 'src/payment/**'
      - 'payment_test_suite/**'

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Install dependencies
        run: pip install pytest requests allure-pytest cryptography
      - name: Run tests
        env:
          PAY_BASE_URL: ${{ secrets.PAY_BASE_URL }}
          MERCHANT_PRIVATE_KEY: ${{ secrets.MERCHANT_PRIVATE_KEY }}
          RSA_PUBLIC_KEY: ${{ secrets.RSA_PUBLIC_KEY }}
        run: |
          cd payment_test_suite
          pytest test_payment_api.py -v --alluredir=./allure-results --tb=short
      - name: Publish Allure Report
        uses: simple-elf/allure-report-action@v1.7
        if: always()
        with:
          allure_results: payment_test_suite/allure-results
          allure_history: allure-history
```

### 8.2 GitLab CI

```yaml
# .gitlab-ci.yml
payment_api_tests:
  stage: test
  image: python:3.11
  before_script:
    - pip install pytest requests allure-pytest cryptography
  script:
    - cd payment_test_suite
    - pytest test_payment_api.py -v --alluredir=./allure-results --tb=short
  artifacts:
    when: always
    paths:
      - payment_test_suite/allure-results/
```

---

## 9. 常见问题排查

| 问题 | 原因 | 解决方案 |
|------|------|---------|
| `cryptography` 导入失败 | 未安装 | `pip install cryptography` |
| `ConnectionError` | BASE_URL 不可达 | 检查网络/VPN，确认 `PAY_BASE_URL` 正确 |
| `签名校验失败 (4001)` | 私钥不匹配或签名算法错误 | 确认 `MERCHANT_PRIVATE_KEY` 与服务端公钥配对 |
| `密码格式非法 (4004)` | RSA 公钥与服务端不一致 | 确认 `RSA_PUBLIC_KEY` 与服务端私钥配对 |
| `requests.exceptions.Timeout` | 超时时间太短或网络延迟 | 增大 `PAY_TIMEOUT` 或检查网络 |
| 幂等性测试失败 | 首次支付未成功或order_id冲突 | 确认首次支付返回 SUCCESS 后再执行第二次 |
| Allure 命令未找到 | 未安装 Allure CLI | `brew install allure`(Mac) / `scoop install allure`(Win) |
| PEM 密钥格式错误 | 换行符问题 | 确保密钥包含 `-----BEGIN/END-----` 边界标记 |

---

## 10. 附录

### 10.1 错误码速查表

| code | 含义 |
|------|------|
| 0 | 成功 |
| 1001 | 余额不足 |
| 1002 | 密码错误（剩余机会提示） |
| 1003 | 账户已锁定30分钟 |
| 1004 | 金额参数非法 |
| 1005 | 支付方式不合法 |
| 1007 | 账户已冻结 |
| 2001 | 支付限额超限 |
| 2004 | 支付超时 |
| 4001 | 签名校验失败 |
| 4002 | 请求已过期 |
| 4003 | 重复请求 |
| 4004 | 密码格式非法 |

### 10.2 order_id 格式规范

```
ORD + YYYYMMDDHHmmSS + 4位随机数字
│     │                  │
│     └─ 14位时间戳       └─ 4位随机
└─ 固定前缀

示例: ORD202607061030000001
```

### 10.3 金额换算速查

| 元 | 分 |
|----|-----|
| 0.01 元 | 1 分 |
| 1.00 元 | 100 分 |
| 100.00 元 | 10000 分 |
| 5000.00 元 | 500000 分（未实名日限额） |
| 20000.00 元 | 2000000 分（银行卡单笔限额） |
| 50000.00 元 | 5000000 分（微信/支付宝单笔限额） |
| 200000.00 元 | 20000000 分（已实名日限额） |
| 50000000.00 元 | 5000000000 分（接口金额上限） |

---

> **文档维护**: 每次版本迭代后更新测试用例JSON和本手册。  
> **联系方式**: 测试架构组 | 欢聚付质量保障团队
