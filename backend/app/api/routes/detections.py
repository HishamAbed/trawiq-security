"""Detection ingestion endpoints for Rules and ML components."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import (
    get_alert_engine,
    get_app_settings,
    get_current_tenant_id,
    get_database_session,
)
from app.api.error_handlers import classify_db_error, log_db_error
from app.core.config import Settings
from app.schemas.detection import (
    DetectionIngestionResponse,
    MLDetectionBatchRequest,
    RuleDetectionBatchRequest,
)
from app.services.alert_engine import AlertEngine
from app.services.ingestion import (
    FlowReferenceError,
    ingest_ml_detections,
    ingest_rule_detections,
)

router = APIRouter(prefix="/api/v1/detections", tags=["Detections"])


@router.post(
    "/rules",
    response_model=DetectionIngestionResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_rules_events(
    payload: RuleDetectionBatchRequest,
    db: Session = Depends(get_database_session),
    settings: Settings = Depends(get_app_settings),
    alert_engine: AlertEngine = Depends(get_alert_engine),
    tenant_id: int = Depends(get_current_tenant_id),
) -> DetectionIngestionResponse:
    """Receive and process rule-based detection events."""
    if len(payload.events) > settings.max_detection_batch_size:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Batch size {len(payload.events)} exceeds configured limit "
                f"of {settings.max_detection_batch_size}."
            ),
        )

    try:
        return ingest_rule_detections(db, payload.events, alert_engine, tenant_id)
    except FlowReferenceError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except (IntegrityError, OperationalError, SQLAlchemyError) as exc:
        db.rollback()
        log_db_error(exc, context="rules detection ingestion")
        http_status, message = classify_db_error(exc)
        raise HTTPException(status_code=http_status, detail=message) from exc


@router.post(
    "/ml",
    response_model=DetectionIngestionResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_ml_events(
    payload: MLDetectionBatchRequest,
    db: Session = Depends(get_database_session),
    settings: Settings = Depends(get_app_settings),
    alert_engine: AlertEngine = Depends(get_alert_engine),
    tenant_id: int = Depends(get_current_tenant_id),
) -> DetectionIngestionResponse:
    """Receive and process ML detection results."""
    if len(payload.events) > settings.max_detection_batch_size:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Batch size {len(payload.events)} exceeds configured limit "
                f"of {settings.max_detection_batch_size}."
            ),
        )

    try:
        return ingest_ml_detections(db, payload.events, alert_engine, tenant_id)
    except FlowReferenceError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except (IntegrityError, OperationalError, SQLAlchemyError) as exc:
        db.rollback()
        log_db_error(exc, context="ml detection ingestion")
        http_status, message = classify_db_error(exc)
        raise HTTPException(status_code=http_status, detail=message) from exc

