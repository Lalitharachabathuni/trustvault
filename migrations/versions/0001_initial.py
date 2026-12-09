"""Create vault tables and restrict runtime database privileges."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def uuid(name, *, pk=False, ref=None, nullable=False):
    constraints = [sa.ForeignKey(ref)] if ref else []
    return sa.Column(name, sa.Uuid(), *constraints, primary_key=pk, nullable=nullable)


def ts(name, *, nullable=False):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def string(name, length, *, pk=False, nullable=False):
    return sa.Column(name, sa.String(length), primary_key=pk, nullable=nullable)


def upgrade():
    op.create_table(
        "users",
        uuid("id", pk=True),
        sa.Column("email", sa.String(254), unique=True, nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("is_admin", sa.Boolean(), server_default=sa.false(), nullable=False),
        ts("created_at"),
    )
    op.create_table(
        "sessions",
        string("id_hash", 64, pk=True),
        uuid("user_id", ref="users.id"),
        ts("created_at"),
        ts("expires_at"),
    )
    op.create_table(
        "documents",
        uuid("id", pk=True),
        uuid("owner_id", ref="users.id"),
        string("title", 120),
        string("filename", 160),
        string("mime", 80),
        sa.Column("size", sa.Integer(), nullable=False),
        string("sha256", 64),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        ts("created_at"),
        ts("deleted_at", nullable=True),
        sa.CheckConstraint("size BETWEEN 1 AND 10485760", name="ck_document_size"),
    )
    op.create_table(
        "shares",
        uuid("id", pk=True),
        uuid("document_id", ref="documents.id"),
        uuid("grantee_id", ref="users.id"),
        sa.Column("level", sa.Enum("view", "download", name="share_level"), nullable=False),
        uuid("granted_by", ref="users.id"),
        ts("granted_at"),
        ts("revoked_at", nullable=True),
    )
    op.create_index(
        "uq_active_share",
        "shares",
        ["document_id", "grantee_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_table(
        "audit_log",
        sa.Column("seq", sa.BigInteger(), primary_key=True, autoincrement=False),
        ts("ts"),
        uuid("actor_id", nullable=True),
        string("action", 24),
        uuid("document_id", nullable=True),
        string("doc_title", 120, nullable=True),
        uuid("target_user_id", nullable=True),
        sa.Column("outcome", sa.Enum("allowed", "denied", name="audit_outcome"), nullable=False),
        sa.Column("detail", JSONB(), nullable=False),
        string("prev_hash", 64),
        string("entry_hash", 64),
    )
    op.create_table(
        "rate_buckets",
        string("key", 64, pk=True),
        sa.Column("window", sa.BigInteger(), primary_key=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
    )
    for table, column in (
        ("sessions", "user_id"),
        ("sessions", "expires_at"),
        ("documents", "owner_id"),
        ("shares", "grantee_id"),
        ("audit_log", "actor_id"),
        ("audit_log", "document_id"),
        ("rate_buckets", "window"),
    ):
        op.create_index(f"ix_{table}_{column}", table, [column])

    op.execute("""
        CREATE FUNCTION reject_audit_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_log is append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER audit_append_only
        BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
        FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_mutation()
    """)
    op.execute("GRANT USAGE ON SCHEMA public TO trustvault_app")
    op.execute("REVOKE ALL ON audit_log FROM PUBLIC, trustvault_app")
    op.execute("GRANT SELECT, INSERT ON audit_log TO trustvault_app")
    op.execute(
        "GRANT SELECT, INSERT (id, email, password_hash, created_at) ON users TO trustvault_app"
    )
    op.execute("GRANT SELECT, INSERT, DELETE ON sessions TO trustvault_app")
    op.execute("GRANT SELECT, INSERT, UPDATE (deleted_at) ON documents TO trustvault_app")
    op.execute("GRANT SELECT, INSERT, UPDATE (revoked_at) ON shares TO trustvault_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON rate_buckets TO trustvault_app")


def downgrade():
    raise RuntimeError("Downgrade would erase vault and audit data. Restore a backup instead.")
