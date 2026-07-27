from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime

db = SQLAlchemy()


# ==========================
# User Model
# ==========================
class User(UserMixin, db.Model):
    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(db.String(80), unique=True, nullable=False)

    email = db.Column(db.String(120), unique=True, nullable=False)

    password = db.Column(db.String(255), nullable=False)

    role = db.Column(db.String(20), nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Documents uploaded by this user
    documents = db.relationship(
        "Document",
        foreign_keys="Document.uploaded_by",
        backref="owner",
        lazy=True
    )

    # Documents verified by this user
    verified_documents = db.relationship(
        "Document",
        foreign_keys="Document.verified_by",
        backref="verifier",
        lazy=True
    )

    # Audit logs created by this user
    audit_logs = db.relationship(
        "AuditLog",
        backref="user",
        lazy=True
    )


# ==========================
# Document Model
# ==========================
class Document(db.Model):
    __tablename__ = "document"

    id = db.Column(db.Integer, primary_key=True)

    filename = db.Column(db.String(255), nullable=False)

    original_name = db.Column(db.String(255), nullable=False)

    sha256_hash = db.Column(db.String(64), nullable=False)

    signature_file = db.Column(db.String(255))

    uploaded_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    uploaded_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    signed_at = db.Column(db.DateTime)

    status = db.Column(
        db.String(20),
        default="Pending"
    )

    verified_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    verified_at = db.Column(db.DateTime)

    audit_logs = db.relationship(
        "AuditLog",
        backref="document",
        lazy=True,
        cascade="all, delete-orphan"
    )


# ==========================
# Audit Log Model
# ==========================
class AuditLog(db.Model):
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)

    document_id = db.Column(
        db.Integer,
        db.ForeignKey("document.id"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    action = db.Column(
        db.String(50),
        nullable=False
    )

    ip_address = db.Column(db.String(45))

    timestamp = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    details = db.Column(db.Text)