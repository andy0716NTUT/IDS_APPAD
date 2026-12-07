from __future__ import annotations

import math
import warnings
from dataclasses import dataclass
from typing import Any

from ckks_homomorphic_encryption import CKKSEncryptor


@dataclass
class EncryptedInput:
    """Client-side encryption output; no labels or hidden decrypt operations."""

    zero: Any
    values: dict[str, Any]
    plain_part: float


class LogisticRegressionCKKS:
    """
    CKKS 版 Logistic Regression 推論。

    流程：
    1) 對敏感欄位做 CKKS 加密
    2) 在密文域做線性組合 z = w·x + b（敏感欄位走同態計算）
    3) 在密文域用低階多項式近似 sigmoid
    4) 解密得到機率
    """

    def __init__(
        self,
        encryptor: CKKSEncryptor | None = None,
        weights: dict[str, float] | None = None,
        bias: float | None = None,
    ) -> None:
        self.encryptor = encryptor or CKKSEncryptor()
        self.weights = weights or {
            "session_duration": 0.003,
            "failed_attempts": 0.6,
            "behavioral_score": -0.04,
        }
        self.bias = -1.5 if bias is None else float(bias)

    @staticmethod
    def _sigmoid_plain(z: float) -> float:
        z = max(-60.0, min(60.0, z))
        return 1.0 / (1.0 + math.exp(-z))

    def _sigmoid_poly_encrypted(self, z_enc):
        # 3rd-order approximation around 0: sigmoid(x) ≈ 0.5 + 0.197x - 0.004x^3
        z2 = z_enc * z_enc
        z3 = z2 * z_enc
        return (z_enc * 0.197) + (z3 * -0.004) + 0.5

    @staticmethod
    def _to_encryptable_scalar(value: Any) -> float:
        """
        Convert arbitrary field values into a numeric scalar for CKKS encryption.
        Non-numeric values are represented by UTF-8 byte length to keep privacy accounting consistent.
        """
        try:
            return float(value)
        except (TypeError, ValueError):
            return float(len(str(value).encode("utf-8")))

    def encrypt_input(self, record: dict[str, Any], sensitive_fields: set[str]) -> EncryptedInput:
        """Encryption boundary shared by legacy inference and research tools."""
        zero = self.encryptor.encrypt(0.0)
        encrypted = {
            key: self.encryptor.encrypt(self._to_encryptable_scalar(record[key]))
            for key in sorted(sensitive_fields) if key in record
        }
        plain_part = float(self.bias)
        for feature, weight in self.weights.items():
            if feature not in encrypted:
                plain_part += weight * float(record.get(feature, 0.0) or 0.0)
        return EncryptedInput(zero, encrypted, plain_part)

    def encrypted_logit(self, prepared: EncryptedInput):
        """Only homomorphic operations; the evaluator does not decrypt."""
        z = prepared.zero
        for feature, weight in self.weights.items():
            if feature in prepared.values:
                z = z + prepared.values[feature] * weight
        return z + prepared.plain_part

    def evaluate_encrypted(self, prepared: EncryptedInput):
        """Strict ciphertext logit + cubic sigmoid. Errors propagate.

        Research callers separately time final client decryption, retain the raw
        score, and record failure; they never silently switch to plaintext.
        """
        return self._sigmoid_poly_encrypted(self.encrypted_logit(prepared))

    def predict_proba(
        self,
        record: dict[str, Any],
        sensitive_fields: set[str] | None = None,
        capture_encrypted_payload: bool = False,
    ) -> tuple[float, float, list[str]] | tuple[float, float, list[str], dict[str, Any]]:
        """
        回傳 (probability, z_plain_for_logging, encrypted_feature_list)。
        """
        sensitive = sensitive_fields or set()

        prepared = self.encrypt_input(record, sensitive)
        z_plain_part = prepared.plain_part
        encrypted_sensitive_values = prepared.values
        encrypted_feature_list = list(prepared.values)
        z_enc = self.encrypted_logit(prepared)

        # 優先走密文 sigmoid；若底層不支援，fallback 成先解密 z 再算 sigmoid。
        try:
            prob_enc = self._sigmoid_poly_encrypted(z_enc)
            prob = float(self.encryptor.decrypt(prob_enc))
        except Exception as exc:
            # 此 fallback 會讓激活函數在明文域計算，使 CKKS 結果與明文完全一致。
            # 過去因模數鏈深度不足而「靜默」觸發，這裡改為發出警告以便察覺。
            warnings.warn(
                "CKKS 密文 sigmoid 失敗，已退回明文 sigmoid（激活函數未在密文域計算）："
                f"{type(exc).__name__}: {exc}",
                RuntimeWarning,
                stacklevel=2,
            )
            z_value = float(self.encryptor.decrypt(z_enc))
            prob = self._sigmoid_plain(z_value)

        prob = max(0.0, min(1.0, prob))
        if capture_encrypted_payload:
            return round(prob, 4), float(z_plain_part), encrypted_feature_list, encrypted_sensitive_values

        return round(prob, 4), float(z_plain_part), encrypted_feature_list
