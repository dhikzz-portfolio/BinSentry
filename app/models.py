"""SQLAlchemy persistence for metadata-only static analysis reports."""
from datetime import datetime, timezone
import os
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, create_engine
from sqlalchemy.types import TypeDecorator

class UTCDateTime(TypeDecorator):
    impl = DateTime
    cache_ok = True

    def load_dialect_impl(self, dialect):
        return dialect.type_descriptor(DateTime(timezone=True))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

DATABASE_URL = os.getenv("BINSENTRY_DATABASE_URL", "sqlite:///./binsentry.db")
kwargs = {"connect_args": {"check_same_thread": False}} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, **kwargs)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
class Base(DeclarativeBase): pass
class Sample(Base):
    __tablename__ = "scan_reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    profile: Mapped[str] = mapped_column(String(64), nullable=False, default="static-v2")
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")
    verdict: Mapped[str] = mapped_column(String(32), default="no_signals")
    risk_level: Mapped[str] = mapped_column(String(32), default="CLEAN")
    score: Mapped[int] = mapped_column(Integer, default=0)
    entropy: Mapped[float] = mapped_column(Float, default=0.0)
    spoofed: Mapped[bool] = mapped_column(Boolean, default=False)
    analysis_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=lambda: datetime.now(timezone.utc), nullable=False)
    iocs: Mapped[list["ExtractedIOC"]] = relationship(cascade="all, delete-orphan", back_populates="report")
    yara_matches: Mapped[list["YaraMatch"]] = relationship(cascade="all, delete-orphan", back_populates="report")
    __table_args__ = (Index("uq_report_sha_profile", "sha256", "profile", unique=True),)
class ExtractedIOC(Base):
    __tablename__ = "extracted_iocs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("scan_reports.id", ondelete="CASCADE"), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16)); value: Mapped[str] = mapped_column(Text); defanged: Mapped[str] = mapped_column(Text)
    report: Mapped[Sample] = relationship(back_populates="iocs")
    __table_args__ = (Index("uq_ioc_report_type_value", "report_id", "ioc_type", "value", unique=True),)
class YaraMatch(Base):
    __tablename__ = "yara_matches"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("scan_reports.id", ondelete="CASCADE"), index=True)
    rule_name: Mapped[str] = mapped_column(String(128)); severity: Mapped[int] = mapped_column(Integer)
    report: Mapped[Sample] = relationship(back_populates="yara_matches")
    __table_args__ = (Index("uq_yara_report_rule", "report_id", "rule_name", unique=True),)
def init_db():
    # Migrate the shipped development SQLite database before metadata creation.
    if DATABASE_URL.startswith("sqlite"):
        from sqlalchemy import inspect, text
        tables = inspect(engine).get_table_names()
        if "scan_reports" in tables:
            cols = {c["name"] for c in inspect(engine).get_columns("scan_reports")}
            if "profile" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE scan_reports ADD COLUMN profile VARCHAR(64) NOT NULL DEFAULT 'static-v1'"))
    Base.metadata.create_all(engine)
    Index("uq_report_sha_profile", Sample.sha256, Sample.profile, unique=True).create(engine, checkfirst=True)
