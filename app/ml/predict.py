"""
Thin compatibility layer over the singleton ModelManager. Existing services
keep importing from here so we avoid touching their call sites.
"""

from typing import List, Tuple

from app.ml.model_manager import manager


def models_available() -> bool:
    return manager.is_available()


def predict_email(text: str) -> Tuple[int, float]:
    return manager.predict_email(text)


def predict_url(url: str) -> Tuple[int, float]:
    return manager.predict_url(url)


def get_top_email_features(text: str, top_n: int = 5) -> List[str]:
    return manager.top_email_features(text, top_n=top_n)


def get_url_feature_importance(url: str) -> List[str]:
    return manager.url_feature_importance(url)


def reload_models() -> None:
    manager.reload()


def model_version() -> str:
    return manager.version
