"""SQLite storage for sanitized dashboard snapshots and ordered events."""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import JSON, ForeignKey, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    created: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String)
    summary: Mapped[dict] = mapped_column(JSON)
    result: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))


class EventRow(Base):
    __tablename__ = "scan_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    payload: Mapped[dict] = mapped_column(JSON)


class ReviewerFindingRow(Base):
    __tablename__ = "reviewer_findings"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    endpoint_ref: Mapped[str] = mapped_column(String, primary_key=True)
    category: Mapped[str] = mapped_column(String, primary_key=True)
    revision: Mapped[int]
    created_at: Mapped[str]
    updated_at: Mapped[str]
    decision: Mapped[dict] = mapped_column(JSON)


class ReviewerFindingEventRow(Base):
    __tablename__ = "reviewer_finding_events"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    endpoint_ref: Mapped[str] = mapped_column(String, primary_key=True)
    category: Mapped[str] = mapped_column(String, primary_key=True)
    revision: Mapped[int] = mapped_column(primary_key=True)
    changed_at: Mapped[str]
    reason: Mapped[str]
    before: Mapped[dict] = mapped_column(JSON)
    after: Mapped[dict] = mapped_column(JSON)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


class ScanStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(f"sqlite:///{path.as_posix()}")
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as session:
            unfinished = session.scalars(select(ScanRow).where(ScanRow.status.in_(
                ("created", "opening", "ready", "collecting", "crawling", "awaiting_approval", "discovering",
                 "analyzing", "finishing", "saving"),
            )))
            for row in unfinished:
                finished_at = utc_now()
                row.summary = row.summary | {"finished_at": finished_at, "last_active_status": row.status}
                row.status = "interrupted"
                session.add(EventRow(scan_id=row.id, payload={
                    "at": finished_at, "type": "interrupted", "status": "interrupted",
                    "details": {"reason": "server_restarted"},
                }))
            session.commit()

    def save(self, scan_id: str, status: str, summary: dict, *, event: dict | None = None,
             result: dict | None = None) -> None:
        with Session(self.engine) as session:
            row = session.get(ScanRow, scan_id)
            if row is None:
                row = ScanRow(id=scan_id, created=utc_now(), status=status, summary=summary)
                session.add(row)
                session.flush()
            else:
                row.status, row.summary = status, summary
            if result is not None:
                row.result = result
            if event is not None:
                session.add(EventRow(scan_id=scan_id, payload={"at": utc_now(), **event}))
            session.commit()

    @staticmethod
    def _summary(row: ScanRow) -> dict:
        return row.summary | {"id": row.id, "created": row.created, "status": row.status}

    def history(self, offset: int) -> list[dict]:
        with Session(self.engine) as session:
            rows = session.scalars(select(ScanRow).order_by(ScanRow.created.desc()).offset(offset).limit(50))
            return [self._summary(row) for row in rows]

    def get(self, scan_id: str, *, include_result: bool = False) -> dict | None:
        with Session(self.engine) as session:
            row = session.get(ScanRow, scan_id)
            if row is None:
                return None
            summary = self._summary(row)
            if include_result:
                summary["result"] = row.result
            return summary

    def events(self, scan_id: str, after: int) -> list[dict]:
        with Session(self.engine) as session:
            rows = session.scalars(select(EventRow).where(EventRow.scan_id == scan_id, EventRow.id > after)
                                   .order_by(EventRow.id).limit(100))
            return [row.payload | {"id": row.id} for row in rows]
