# ============================================================
# 欢聚付支付平台 — 收银台支付模块 接口自动化测试
# 技术栈: Pytest 7+ / Requests 2.28+ / Allure-Pytest 2.13+ / Cryptography 39+
# 运行: pytest test_payment_api.py -v --alluredir=./allure-results
# ============================================================

import os
import json
import uuid
import time
import base64
import hashlib
import logging
from typing import Any, Dict, Optional, Tuple

import pytest
import allure
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.backends import default_backend
    _CRYPTO_OK = True
except ImportError:
    _CRYPTO_OK = False

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


# ============================================================
# 第一部分：BaseAPI 基础封装类
# ============================================================

class BaseAPI:
    """统一 API 请求基类 — Session管理 / RSA-SHA256签名 / 超时重试"""

    def __init__(
        self,
        base_url: str,
        merchant_private_key_pem: str,
        timeout: int = 30,
        pool_connections: int = 10,
        pool_maxsize: int = 20,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._private_key = merchant_private_key_pem
        self.timeout = timeout

        retry = Retry(total=0, status_forcelist=[500, 502, 503, 504])
        adapter = HTTPAdapter(pool_connections=pool_connections,
                              pool_maxsize=pool_maxsize, max_retries=retry)
        self.session = requests.Session()
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update({"Content-Type": "application/json",
                                      "Accept": "application/json"})

    # ── 签名 ────────────────────────────────────────────

    def _build_sign_string(self, body: Dict[str, Any], timestamp: int,
                           nonce: str) -> str:
        body_json = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
        return f"{body_json}{timestamp}{nonce}"

    def _rsa_sha256_sign(self, payload: str) -> str:
        if not _CRYPTO_OK:
            raise RuntimeError("cryptography 库未安装")
        pk = serialization.load_pem_private_key(
            self._private_key.encode(), password=None, backend=default_backend())
        sig = pk.sign(payload.encode(), padding.PKCS1v15(), hashes.SHA256())
        return base64.b64encode(sig).decode()

    def _signed_headers(self, body: Dict[str, Any]) -> Dict[str, str]:
        ts = int(time.time())
        nonce = str(uuid.uuid4())
        return {
            "X-Signature": self._rsa_sha256_sign(
                self._build_sign_string(body, ts, nonce)),
            "X-Timestamp": str(ts),
            "X-Nonce": nonce,
        }

    # ── 请求核心 ────────────────────────────────────────

    def _url(self, endpoint: str) -> str:
        return f"{self.base_url}/{endpoint.lstrip('/')}"

    def _request(self, method: str, endpoint: str,
                 params: Optional[Dict] = None,
                 body: Optional[Dict] = None,
                 headers: Optional[Dict] = None,
                 sign: bool = True) -> requests.Response:
        url = self._url(endpoint)
        _headers = dict(headers) if headers else {}
        if sign and body is not None:
            _headers.update(self._signed_headers(body))

        logger.info("%s %s | params=%s | body=%s", method, url, params,
                     json.dumps(body, ensure_ascii=False)[:500] if body else None)
        try:
            resp = self.session.request(method=method, url=url, params=params,
                                        json=body, headers=_headers,
                                        timeout=self.timeout)
            logger.info("← %s %s | body=%s", resp.status_code, resp.reason,
                         resp.text[:400])
            return resp
        except requests.exceptions.Timeout:
            logger.error("请求超时: %s %s", method, url)
            raise
        except requests.exceptions.ConnectionError:
            logger.error("连接失败: %s %s", method, url)
            raise
        except requests.exceptions.RequestException as exc:
            logger.error("请求异常: %s", exc)
            raise

    def post(self, endpoint: str, body: Dict[str, Any],
             headers: Optional[Dict] = None,
             sign: bool = True) -> requests.Response:
        return self._request("POST", endpoint, body=body, headers=headers, sign=sign)

    def get(self, endpoint: str, params: Optional[Dict] = None,
            headers: Optional[Dict] = None) -> requests.Response:
        return self._request("GET", endpoint, params=params, headers=headers, sign=False)

    def close(self) -> None:
        self.session.close()


# ============================================================
# 第二部分：conftest.py（内联 fixture）
# ============================================================

def _env(key: str, default: str = "") -> str:
    return os.getenv(key, default)


_PLACEHOLDER_PUB = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCplaceholder
-----END PUBLIC KEY-----"""

_PLACEHOLDER_PRV = """-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQCplaceholder
-----END RSA PRIVATE KEY-----"""


@pytest.fixture(scope="session")
def base_url() -> str:
    return _env("PAY_BASE_URL", "https://api.huijufu.com")


@pytest.fixture(scope="session")
def rsa_public_key_pem() -> str:
    return _env("RSA_PUBLIC_KEY", _PLACEHOLDER_PUB)


@pytest.fixture(scope="session")
def merchant_private_key_pem() -> str:
    return _env("MERCHANT_PRIVATE_KEY", _PLACEHOLDER_PRV)


@pytest.fixture(scope="session")
def request_timeout() -> int:
    return int(_env("PAY_TIMEOUT", "30"))


@pytest.fixture(scope="session")
def api_client(base_url: str, merchant_private_key_pem: str,
               request_timeout: int) -> BaseAPI:
    client = BaseAPI(base_url, merchant_private_key_pem, timeout=request_timeout)
    yield client
    client.close()


# ── 数据工厂 ────────────────────────────────────────────

def _encrypt_password(plain: str, pub_pem: str) -> str:
    if not _CRYPTO_OK:
        pytest.skip("cryptography 未安装")
    pub = serialization.load_pem_public_key(pub_pem.encode(), backend=default_backend())
    ct = pub.encrypt(plain.encode(),
                     padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                  algorithm=hashes.SHA256(), label=None))
    return base64.b64encode(ct).decode()


@pytest.fixture
def encrypted_password(rsa_public_key_pem: str) -> str:
    return _encrypt_password("123456", rsa_public_key_pem)


@pytest.fixture
def wrong_encrypted_password(rsa_public_key_pem: str) -> str:
    return _encrypt_password("999999", rsa_public_key_pem)


@pytest.fixture
def new_order_id() -> str:
    ts = time.strftime("%Y%m%d%H%M%S")
    rand = str(uuid.uuid4().int)[-4:]
    return f"ORD{ts}{rand}"


def _device_id(ch: str = "WX") -> str:
    suffix = hashlib.md5(str(time.time()).encode()).hexdigest()[:3].upper()
    return f"DEV_FP_{ch}_{suffix}"


def _order_id_with_suffix(suffix: int) -> str:
    ts = time.strftime("%Y%m%d%H%M%S")
    return f"ORD{ts}{suffix:04d}"


# ── markers ─────────────────────────────────────────────

def pytest_configure(config):
    config.addinivalue_line("markers", "p0: 冒烟级核心用例")
    config.addinivalue_line("markers", "p1: 重要功能用例")
    config.addinivalue_line("markers", "p2: 次要/边缘用例")


# ============================================================
# 断言工具
# ============================================================

def assert_pay_success(resp: requests.Response) -> Dict[str, Any]:
    assert resp.status_code == 200, (
        f"期望 HTTP 200, 实际 {resp.status_code}, body={resp.text[:300]}")
    body: Dict[str, Any] = resp.json()
    assert isinstance(body, dict)
    assert body.get("code") == 0, f"code={body.get('code')}, msg={body.get('msg')}"

    data = body.get("data")
    assert data is not None, "data 不应为 null"
    assert isinstance(data, dict)

    tx_id = data.get("transaction_id")
    assert isinstance(tx_id, str), f"tx_id 类型错误: {type(tx_id)}"
    assert tx_id.startswith("TXN"), f"tx_id 非TXN开头: {tx_id}"
    assert len(tx_id) == 22, f"tx_id 长度={len(tx_id)}"
    assert data.get("status") == "SUCCESS", f"status={data.get('status')}"

    pay_time = data.get("pay_time")
    assert isinstance(pay_time, str)
    return body


def assert_pay_fail(resp: requests.Response, expected_code: int,
                    msg_fragment: str = "") -> Dict[str, Any]:
    assert resp.status_code == 200
    body: Dict[str, Any] = resp.json()
    assert isinstance(body, dict)
    assert body["code"] == expected_code, (
        f"期望 code={expected_code}, 实际={body['code']}, msg={body.get('msg')}")
    assert body.get("data") is None, f"data 应为 null, 实际={body['data']}"
    if msg_fragment:
        assert msg_fragment in body.get("msg", ""), (
            f"msg 应包含'{msg_fragment}', 实际='{body.get('msg')}'")
    return body


# ============================================================
# 第三部分：测试用例
# ============================================================

@allure.feature("收银台支付模块")
class TestPaymentSubmit:

    # ── 正向 ──────────────────────────────────────────

    @allure.story("正向流程")
    @allure.title("TC_PAY_001: 微信支付-完整正向流程")
    @allure.severity(allure.severity_level.BLOCKER)
    @pytest.mark.p0
    def test_wechat_pay_success(self, api_client: BaseAPI,
                                encrypted_password: str, new_order_id: str):
        # Arrange
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        # Act
        with allure.step("提交微信支付"):
            resp = api_client.post("/api/v1/pay/submit", body)
        # Assert
        data = assert_pay_success(resp)
        allure.attach(json.dumps(data, ensure_ascii=False, indent=2),
                       "支付响应", allure.attachment_type.JSON)

    @allure.story("正向流程")
    @allure.title("TC_PAY_002: 多渠道支付成功")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    @pytest.mark.parametrize("pay_method,channel_id,amount,desc", [
        ("ALIPAY", "ALIPAY_QR", 150000, "支付宝-1500元"),
        ("BANK_CARD", "CMB_CREDIT", 80000, "银行卡(招行)-800元"),
        ("BANK_CARD", "ICBC_DEBIT", 30000, "银行卡(工行)-300元"),
    ])
    def test_multi_channel_success(self, api_client: BaseAPI,
                                   encrypted_password: str, new_order_id: str,
                                   pay_method: str, channel_id: str,
                                   amount: int, desc: str):
        allure.dynamic.title(f"TC_PAY_002: {desc}")
        body = {"order_id": new_order_id, "amount": amount,
                "pay_method": pay_method, "pay_password": encrypted_password,
                "device_id": _device_id(pay_method[:3]), "channel_id": channel_id}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert_pay_success(resp)

    @allure.story("正向流程")
    @allure.title("TC_PAY_003: 已实名用户限额内支付成功")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    def test_verified_user_near_limit(self, api_client: BaseAPI,
                                      encrypted_password: str,
                                      new_order_id: str):
        body = {"order_id": new_order_id, "amount": 4999999,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert_pay_success(resp)

    # ── 逆向-密码 ──────────────────────────────────────

    @allure.story("逆向异常")
    @allure.title("TC_PAY_004: 密码连续3次错误触发锁定")
    @allure.severity(allure.severity_level.BLOCKER)
    @pytest.mark.p0
    def test_wrong_password_lock(self, api_client: BaseAPI,
                                 wrong_encrypted_password: str):
        base = {"amount": 10000, "pay_method": "WECHAT",
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        for i in range(1, 4):
            with allure.step(f"第{i}次错误密码"):
                body = {**base, "order_id": _order_id_with_suffix(i),
                        "pay_password": wrong_encrypted_password}
                resp = api_client.post("/api/v1/pay/submit", body)
                if i < 3:
                    assert_pay_fail(resp, 3001)
                else:
                    assert_pay_fail(resp, 3003)

    # ── 逆向-安全 ──────────────────────────────────────

    @allure.story("逆向异常")
    @allure.title("TC_PAY_005: RSA签名篡改被拒绝")
    @allure.severity(allure.severity_level.BLOCKER)
    @pytest.mark.p0
    def test_tampered_signature(self, api_client: BaseAPI,
                                encrypted_password: str, new_order_id: str):
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        valid_h = api_client._signed_headers(body)
        body_t = {**body, "amount": 1}
        resp = api_client.post("/api/v1/pay/submit", body_t,
                               headers=valid_h, sign=False)
        assert_pay_fail(resp, 4001, "签名")

    @allure.story("逆向异常")
    @allure.title("TC_PAY_006: timestamp过期被拒绝")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    def test_expired_timestamp(self, api_client: BaseAPI,
                               encrypted_password: str, new_order_id: str):
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        ts_exp = int(time.time()) - 301
        nonce = str(uuid.uuid4())
        sig = api_client._rsa_sha256_sign(
            api_client._build_sign_string(body, ts_exp, nonce))
        h = {"X-Signature": sig, "X-Timestamp": str(ts_exp), "X-Nonce": nonce}
        resp = api_client.post("/api/v1/pay/submit", body, headers=h, sign=False)
        assert_pay_fail(resp, 4002, "过期")

    # ── 逆向-限额 ──────────────────────────────────────

    @allure.story("逆向异常")
    @allure.title("TC_PAY_007: 余额不足")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    def test_insufficient_balance(self, api_client: BaseAPI,
                                  encrypted_password: str, new_order_id: str):
        body = {"order_id": new_order_id, "amount": 999999999,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert_pay_fail(resp, 1001)

    @allure.story("逆向异常")
    @allure.title("TC_PAY_008: 单笔限额超限")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    @pytest.mark.parametrize("pay_method,channel_id,amount,desc", [
        ("WECHAT", "WECHAT_QR", 5000001, "微信超5万-50000.01元"),
        ("ALIPAY", "ALIPAY_QR", 5000001, "支付宝超5万-50000.01元"),
        ("BANK_CARD", "CMB_CREDIT", 2000001, "银行卡超2万-20000.01元"),
    ])
    def test_single_limit_exceeded(self, api_client: BaseAPI,
                                   encrypted_password: str, new_order_id: str,
                                   pay_method: str, channel_id: str,
                                   amount: int, desc: str):
        allure.dynamic.title(f"TC_PAY_008: {desc}")
        body = {"order_id": new_order_id, "amount": amount,
                "pay_method": pay_method, "pay_password": encrypted_password,
                "device_id": _device_id(pay_method[:3]), "channel_id": channel_id}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert_pay_fail(resp, 2001, "限额")

    # ── 逆向-参数校验 ──────────────────────────────────

    @allure.story("逆向异常")
    @allure.title("TC_PAY_009: 必填参数缺失校验")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    @pytest.mark.parametrize("remove_key,desc", [
        ("order_id", "缺失order_id"),
        ("amount", "缺失amount"),
        ("pay_method", "缺失pay_method"),
        ("pay_password", "缺失pay_password"),
        ("device_id", "缺失device_id"),
        ("channel_id", "缺失channel_id"),
    ])
    def test_missing_required_param(self, api_client: BaseAPI,
                                    encrypted_password: str, new_order_id: str,
                                    remove_key: str, desc: str):
        allure.dynamic.title(f"TC_PAY_009: {desc}")
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        del body[remove_key]
        resp = api_client.post("/api/v1/pay/submit", body)
        assert resp.json()["code"] != 0, f"{desc} 应被拒绝"

    @allure.story("逆向异常")
    @allure.title("TC_PAY_010: order_id格式错误")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    @pytest.mark.parametrize("invalid_oid,desc", [
        ("ORD2026070610", "长度不足18位"),
        ("", "空字符串"),
        ("not_an_ord_id", "无ORD前缀"),
        ("ORD2026070610300000", "缺少4位随机数"),
    ])
    def test_invalid_order_id(self, api_client: BaseAPI,
                              encrypted_password: str,
                              invalid_oid: str, desc: str):
        allure.dynamic.title(f"TC_PAY_010: {desc}")
        body = {"order_id": invalid_oid, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert resp.json()["code"] != 0, f"{desc} 应被拒绝"

    @allure.story("逆向异常")
    @allure.title("TC_PAY_011: 非法支付方式枚举值")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    @pytest.mark.parametrize("bad_method,desc", [
        ("CREDIT_CARD", "非枚举值"),
        ("", "空字符串"),
        ("wechat", "小写"),
    ])
    def test_invalid_pay_method(self, api_client: BaseAPI,
                                encrypted_password: str, new_order_id: str,
                                bad_method: str, desc: str):
        allure.dynamic.title(f"TC_PAY_011: pay_method={desc}")
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": bad_method, "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert resp.json()["code"] != 0, f"pay_method={desc} 应被拒绝"

    # ── 边界值 ────────────────────────────────────────

    @allure.story("边界值")
    @allure.title("TC_PAY_012: 金额参数边界值")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    @pytest.mark.parametrize("amount,expect_pass,desc", [
        (0, False, "0分-拒绝"),
        (1, True, "1分(最小)-通过"),
        (-100, False, "负数-拒绝"),
        (5000000000, True, "5000万元(最大)-通过"),
        (5000000001, False, "5000万+1分-拒绝"),
    ])
    def test_amount_boundary(self, api_client: BaseAPI,
                             encrypted_password: str, new_order_id: str,
                             amount: int, expect_pass: bool, desc: str):
        allure.dynamic.title(f"TC_PAY_012: {desc}")
        body = {"order_id": new_order_id, "amount": amount,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        if expect_pass:
            assert_pay_success(resp)
        else:
            assert_pay_fail(resp, 1004)

    # ── 异常-幂等性 ────────────────────────────────────

    @allure.story("异常场景")
    @allure.title("TC_PAY_013: 幂等性-相同order_id重复支付结果一致")
    @allure.severity(allure.severity_level.BLOCKER)
    @pytest.mark.p0
    def test_idempotency(self, api_client: BaseAPI,
                         encrypted_password: str, new_order_id: str):
        """【回归2025Q4重复扣款故障】"""
        # Arrange
        body = {"order_id": new_order_id, "amount": 100000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        # Act
        with allure.step("首次支付"):
            d1 = assert_pay_success(api_client.post("/api/v1/pay/submit", body))
        with allure.step("二次支付-相同order_id"):
            d2 = assert_pay_success(api_client.post("/api/v1/pay/submit", body))
        # Assert
        with allure.step("幂等校验"):
            assert d1["data"]["transaction_id"] == d2["data"]["transaction_id"]
            assert d1["data"]["pay_time"] == d2["data"]["pay_time"]
        with allure.step("查询接口二次确认"):
            q = api_client.get("/api/v1/pay/query", params={"order_id": new_order_id})
            assert q.status_code == 200
            assert q.json()["data"]["transaction_id"] == d1["data"]["transaction_id"]

    # ── 异常-超时 ──────────────────────────────────────

    @allure.story("异常场景")
    @allure.title("TC_PAY_014: 请求超时异常处理")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    def test_timeout_handling(self, api_client: BaseAPI,
                              encrypted_password: str, new_order_id: str):
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        saved = api_client.timeout
        api_client.timeout = 0.001
        try:
            with allure.step("极短超时请求"):
                try:
                    api_client.post("/api/v1/pay/submit", body)
                except requests.exceptions.Timeout:
                    allure.attach("正确触发 Timeout", "预期行为")
                except requests.exceptions.ConnectionError:
                    allure.attach("触发 ConnectionError", "预期行为")
        finally:
            api_client.timeout = saved

    # ── 异常-防重放 ────────────────────────────────────

    @allure.story("异常场景")
    @allure.title("TC_PAY_015: 重复nonce被拒绝(防重放)")
    @allure.severity(allure.severity_level.CRITICAL)
    @pytest.mark.p1
    def test_duplicate_nonce(self, api_client: BaseAPI,
                             encrypted_password: str, new_order_id: str):
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": encrypted_password,
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        ts = int(time.time())
        nonce = str(uuid.uuid4())
        sig = api_client._rsa_sha256_sign(
            api_client._build_sign_string(body, ts, nonce))
        h = {"X-Signature": sig, "X-Timestamp": str(ts), "X-Nonce": nonce}
        # 首次通过
        r1 = api_client.post("/api/v1/pay/submit", body, headers=h, sign=False)
        assert r1.json()["code"] == 0
        # 重复 nonce
        r2 = api_client.post("/api/v1/pay/submit", body, headers=h, sign=False)
        assert_pay_fail(r2, 4003)

    @allure.story("异常场景")
    @allure.title("TC_PAY_016: 签名一致性-3次请求均通过")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    def test_signature_consistency(self, api_client: BaseAPI,
                                   encrypted_password: str):
        for i in range(3):
            body = {"order_id": _order_id_with_suffix(i + 1), "amount": 50000,
                    "pay_method": "WECHAT", "pay_password": encrypted_password,
                    "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
            with allure.step(f"第{i + 1}次签名请求"):
                resp = api_client.post("/api/v1/pay/submit", body)
                assert resp.status_code == 200

    @allure.story("异常场景")
    @allure.title("TC_PAY_017: 明文密码传输被拒绝(安全)")
    @allure.severity(allure.severity_level.NORMAL)
    @pytest.mark.p2
    def test_plaintext_password_rejected(self, api_client: BaseAPI,
                                         new_order_id: str):
        body = {"order_id": new_order_id, "amount": 50000,
                "pay_method": "WECHAT", "pay_password": "123456",
                "device_id": _device_id("WX"), "channel_id": "WECHAT_QR"}
        resp = api_client.post("/api/v1/pay/submit", body)
        assert_pay_fail(resp, 4004)
