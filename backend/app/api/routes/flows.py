"""Network flow ingestion endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_current_tenant_id, get_database_session
from app.api.error_handlers import classify_db_error, log_db_error
from app.core.config import Settings
from app.schemas.flow import FlowBatchRequest, FlowIngestionResponse
from app.services.ingestion import ingest_flows

router = APIRouter(prefix="/api/v1/flows", tags=["Flows"])


@router.post(
    "",
    response_model=FlowIngestionResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_flow_batch(
    payload: FlowBatchRequest,
    db: Session = Depends(get_database_session),
    settings: Settings = Depends(get_app_settings),
    tenant_id: int = Depends(get_current_tenant_id),
) -> FlowIngestionResponse:
    """Ingest a batch of normalized network flow records."""
    if len(payload.flows) > settings.max_flow_batch_size:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Batch size {len(payload.flows)} exceeds configured limit "
                f"of {settings.max_flow_batch_size}."
            ),
        )

    try:
        return ingest_flows(db, payload.flows, tenant_id)
    except (IntegrityError, OperationalError, SQLAlchemyError) as exc:
        db.rollback()
        log_db_error(exc, context="flow batch ingestion")
        http_status, message = classify_db_error(exc)
        raise HTTPException(status_code=http_status, detail=message) from exc

