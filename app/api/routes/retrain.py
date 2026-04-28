from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import require_roles
from app.db.database import get_high_confidence_logs
from app.db.models import ROLE_ADMIN
from app.ml.predict import model_version, reload_models


router = APIRouter(prefix="/api", tags=["ml"])


@router.post("/retrain")
def retrain(_=Depends(require_roles(ROLE_ADMIN))):
    """
    Trigger a retrain pass using high-confidence stored logs as labeled samples.
    For safety this endpoint reloads the existing models from disk if a full
    retraining pipeline is not configured. The training scripts under
    app/ml/train_*_model.py can be invoked separately to actually rebuild
    artifacts on disk.
    """
    samples = get_high_confidence_logs(min_confidence=0.85, limit=5000)
    used = len(samples)

    # Reload artifacts so any externally trained models become active.
    reload_models()
    return {
        "ok": True,
        "samples_considered": used,
        "model_version": model_version(),
        "note": "Retraining pipeline is staged. Run app/ml/train_*_model.py to "
                "rebuild on-disk artifacts; this endpoint reloads them into memory.",
    }
