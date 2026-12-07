# adaptive_module.py
from typing import Dict, List

class AdaptiveModule:
    def __init__(self, encryptor=None):
        """Inject a real encryptor when protection is requested."""
        self.encryptor = encryptor

    def protect(
        self,
        x: Dict[str, float],
        flag: bool,
        sensitive_idx: List[str]
    ) -> Dict:
        plain = {}
        encrypted = {}

        for k, v in x.items():
            if flag and k in sensitive_idx:
                encrypted[k] = self._encrypt(v)
            else:
                plain[k] = v

        return {
            "plain": plain,
            "encrypted": encrypted
        }

    def _encrypt(self, value):
        if self.encryptor:
            return self.encryptor.encrypt(value)
        raise RuntimeError("HE protection requires an encryptor; refusing fake ciphertext")
