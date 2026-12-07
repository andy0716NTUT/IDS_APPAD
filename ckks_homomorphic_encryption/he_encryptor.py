from __future__ import annotations

from typing import Any
from time import perf_counter_ns


class CKKSEncryptor:
    """
    使用 TenSEAL 實作的 CKKS 同態加密封裝。

    - 對數值型資料（int / float / numpy scalar）做加密
    - 回傳的是 CKKS 向量密文（預設以單一元素向量承載 scalar）

    使用前請先安裝依賴：
        pip install tenseal
    """

    def __init__(
        self,
        poly_modulus_degree: int = 16384,
        coeff_mod_bit_sizes: list[int] | None = None,
        global_scale_bits: int = 40,
        n_threads: int | None = None,
    ) -> None:
        try:
            import tenseal as ts  # type: ignore
        except ImportError as e:  # pragma: no cover - 明確錯誤訊息
            raise ImportError(
                "需要安裝 tenseal 套件才能使用 CKKSEncryptor，"
                "請先執行: pip install tenseal"
            ) from e

        # 模數鏈需保留足夠乘法深度，密文域 3 階多項式 sigmoid 才能完整運算
        # （z^2、z^3 與兩次常數乘各消耗一層）。深度不足會在 rescale 時拋出
        # "scale out of bounds"，導致 sigmoid 退回明文計算。
        bit_sizes = coeff_mod_bit_sizes or [60, 40, 40, 40, 40, 60]
        self._ts = ts
        self.parameters = {
            "poly_modulus_degree": poly_modulus_degree,
            "coeff_mod_bit_sizes": list(bit_sizes),
            "global_scale_bits": global_scale_bits,
            "packing": "one_scalar_per_ciphertext",
            "n_threads": n_threads,
        }
        self.initialization_timings_ns = {}
        started = perf_counter_ns()
        self.context = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=poly_modulus_degree,
            coeff_mod_bit_sizes=bit_sizes,
            **({"n_threads": n_threads} if n_threads is not None else {}),
        )
        # TenSEAL context creation includes default key creation. Do not
        # mislabel this as key-free parameter initialization.
        self.initialization_timings_ns["context_with_default_keys"] = perf_counter_ns() - started
        self.context.global_scale = 2 ** global_scale_bits
        started = perf_counter_ns()
        self.context.generate_galois_keys()
        self.initialization_timings_ns["galois_keys"] = perf_counter_ns() - started
        started = perf_counter_ns()
        self.context.generate_relin_keys()
        self.initialization_timings_ns["explicit_relin_keys"] = perf_counter_ns() - started

    # 給 AdaptiveModule 用的介面
    def encrypt(self, value: Any):
        """
        將單一數值加密成 CKKS 密文向量（長度 1）。
        對非數值類型（例如字串）會先嘗試轉成 float，不行就直接丟出錯誤。
        """
        try:
            numeric_value = float(value)
        except (TypeError, ValueError) as e:
            raise TypeError(
                f"CKKSEncryptor 目前只支援數值型資料，收到的值為: {value!r}"
            ) from e

        return self._ts.ckks_vector(self.context, [numeric_value])

    def public_context_bytes(self) -> bytes:
        """匯出不含私鑰的公開 context（給 Server 用）。"""
        ctx_copy = self.context.copy()
        ctx_copy.make_context_public()
        return ctx_copy.serialize()

    # 方便你之後要 demo 解密或驗證結果時使用（目前 Week6 流程暫時沒用到）
    def decrypt(self, ciphertext):
        decrypted = ciphertext.decrypt()
        if len(decrypted) == 1:
            return float(decrypted[0])
        return [float(v) for v in decrypted]

