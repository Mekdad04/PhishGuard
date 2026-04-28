"""
Singleton ML model manager with lazy loading, simple versioning, and
a graceful fallback when models are missing.
"""

import os
import threading
from pathlib import Path
from typing import List, Optional, Tuple

import joblib
import numpy as np
from scipy.sparse import hstack

from app.core.config import settings
from app.utils.feature_extractor import extract_url_features, URL_FEATURE_NAMES


class ModelManager:
    """Lazy-loading singleton holding trained ML artifacts."""

    _lock = threading.Lock()

    def __init__(self):
        self.models_dir = Path(settings.MODELS_DIR)
        self._email_model = None
        self._word_vec = None
        self._char_vec = None
        self._url_model = None
        self._loaded = False
        self._version = "v0"

    # ---- Loading ----

    def _load_once(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            try:
                email_path = self.models_dir / "email_model.pkl"
                vec_path = self.models_dir / "vectorizer.pkl"
                url_path = self.models_dir / "url_model.pkl"

                self._email_model = joblib.load(email_path)
                vec_data = joblib.load(vec_path)
                if isinstance(vec_data, tuple) and len(vec_data) == 2:
                    self._word_vec, self._char_vec = vec_data
                else:
                    self._word_vec, self._char_vec = vec_data, None
                self._url_model = joblib.load(url_path)
                self._version = self._detect_version()
                self._loaded = True
            except Exception:
                self._loaded = False

    def _detect_version(self) -> str:
        version_file = self.models_dir / "VERSION"
        if version_file.exists():
            try:
                return version_file.read_text(encoding="utf-8").strip() or "v1"
            except Exception:
                return "v1"
        return "v1"

    def reload(self) -> None:
        """Force re-loading models from disk (used after retraining)."""
        with self._lock:
            self._email_model = None
            self._word_vec = None
            self._char_vec = None
            self._url_model = None
            self._loaded = False
        self._load_once()

    # ---- Public API ----

    def is_available(self) -> bool:
        self._load_once()
        return self._loaded

    @property
    def version(self) -> str:
        self._load_once()
        return self._version

    def predict_email(self, text: str) -> Tuple[int, float]:
        self._load_once()
        if not self._loaded:
            raise RuntimeError("Email model not available")
        X = self._transform_email(text)
        label = int(self._email_model.predict(X)[0])
        proba = float(self._email_model.predict_proba(X)[0][label])
        return label, proba

    def predict_url(self, url: str) -> Tuple[int, float]:
        self._load_once()
        if not self._loaded:
            raise RuntimeError("URL model not available")
        X = np.array([extract_url_features(url)])
        label = int(self._url_model.predict(X)[0])
        proba = float(self._url_model.predict_proba(X)[0][label])
        return label, proba

    def top_email_features(self, text: str, top_n: int = 5) -> List[str]:
        self._load_once()
        if not self._loaded:
            return []
        X_word = self._word_vec.transform([text])
        names = self._word_vec.get_feature_names_out()
        n = len(names)
        coefs = self._email_model.coef_[0][:n]
        scores = X_word.toarray()[0]
        weighted = scores * coefs
        top_idx = np.argsort(np.abs(weighted))[::-1][:top_n]
        return [
            f"'{names[i]}' ({'phishing' if weighted[i] > 0 else 'safe'})"
            for i in top_idx if scores[i] > 0
        ]

    def url_feature_importance(self, url: str) -> List[str]:
        self._load_once()
        if not self._loaded:
            return []
        features = extract_url_features(url)
        importances = self._url_model.feature_importances_
        triggered = sorted(
            [
                (name, val, imp)
                for val, imp, name in zip(features, importances, URL_FEATURE_NAMES)
                if val > 0 and imp > 0.03
            ],
            key=lambda x: x[2],
            reverse=True,
        )
        return [f"{n}={v:.0f} (importance: {i:.2f})" for n, v, i in triggered[:6]]

    # ---- Helpers ----

    def _transform_email(self, text: str):
        X_word = self._word_vec.transform([text])
        if self._char_vec is not None:
            return hstack([X_word, self._char_vec.transform([text])])
        return X_word


# Global instance
manager = ModelManager()
