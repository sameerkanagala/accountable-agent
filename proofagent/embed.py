"""Local, deterministic embeddings: mean-pooled static word vectors (WordLlama, 256d).

The vectors ship inside the `wordllama` wheel, so nothing is downloaded and the
exact weights can be hashed into every receipt. To use another model, provide an
object with the same members: `name`, `version`, `sha256`, `encode(texts)`.
"""
import hashlib
import importlib.util
from functools import cached_property
from importlib.metadata import version
from pathlib import Path

import numpy as np
from safetensors import safe_open
from tokenizers import Tokenizer


class Embedder:
    name = "wordllama-l2_supercat-256"
    version = version("wordllama")

    def __init__(self):
        root = Path(importlib.util.find_spec("wordllama").origin).parent
        self._weights = root / "weights/l2_supercat_256.safetensors"
        self._tok_file = root / "tokenizers/l2_supercat_tokenizer_config.json"
        self._tok = Tokenizer.from_file(str(self._tok_file)).compile()
        with safe_open(str(self._weights), "np") as f:
            self._vectors = f.get_tensor("embedding.weight").astype(np.float32)

    @cached_property
    def sha256(self) -> str:
        h = hashlib.sha256()
        for path in (self._weights, self._tok_file):
            h.update(hashlib.sha256(path.read_bytes()).digest())
        return h.hexdigest()

    def encode(self, texts: list[str]) -> np.ndarray:
        rows = []
        for text in texts:
            ids = self._tok.encode(text.lower(), add_special_tokens=False).ids
            v = self._vectors[ids].mean(axis=0) if ids else np.zeros(self._vectors.shape[1], np.float32)
            rows.append(v / (np.linalg.norm(v) or 1.0))
        return np.stack(rows)
