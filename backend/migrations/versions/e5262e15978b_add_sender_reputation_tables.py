"""add_sender_reputation_tables

Revision ID: e5262e15978b
Revises: e5e7782dfb0d
Create Date: 2026-05-11 21:54:51.979491
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'e5262e15978b'
down_revision: Union[str, None] = 'e5e7782dfb0d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('known_senders',
        sa.Column('email', sa.String(320), nullable=False),
        sa.Column('display_name', sa.String(200), nullable=True),
        sa.Column('domain', sa.String(255), nullable=False),
        sa.Column('source', sa.String(20), nullable=False, server_default='manual',
                  comment='manual, auto_learned, imported'),
        sa.Column('is_verified', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('confirmed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('email')
    )
    op.create_index(op.f('ix_known_senders_email'), 'known_senders', ['email'], unique=True)
    op.create_index(op.f('ix_known_senders_domain'), 'known_senders', ['domain'], unique=False)
    op.create_index(op.f('ix_known_senders_id'), 'known_senders', ['id'], unique=False)
    op.create_index(op.f('ix_known_senders_created_at'), 'known_senders', ['created_at'], unique=False)

    op.create_table('blocked_senders',
        sa.Column('email', sa.String(320), nullable=True),
        sa.Column('domain', sa.String(255), nullable=True),
        sa.Column('pattern_type', sa.String(20), nullable=False, server_default='exact',
                  comment='exact, domain, wildcard'),
        sa.Column('reason', sa.String(500), nullable=True),
        sa.Column('reported_by', sa.String(200), nullable=True),
        sa.Column('source', sa.String(20), nullable=False, server_default='manual',
                  comment='manual, threat_intel, community, imported'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_blocked_senders_email'), 'blocked_senders', ['email'], unique=False)
    op.create_index(op.f('ix_blocked_senders_domain'), 'blocked_senders', ['domain'], unique=False)
    op.create_index(op.f('ix_blocked_senders_id'), 'blocked_senders', ['id'], unique=False)
    op.create_index(op.f('ix_blocked_senders_created_at'), 'blocked_senders', ['created_at'], unique=False)

    op.create_table('domain_reputation',
        sa.Column('domain', sa.String(255), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('total_emails', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('suspicious_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('malicious_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('reputation_score', sa.Float(), nullable=True),
        sa.Column('category', sa.String(20), nullable=False, server_default='unknown',
                  comment='unknown, known_good, suspicious, malicious'),
        sa.Column('last_whois_lookup', sa.DateTime(timezone=True), nullable=True),
        sa.Column('whois_data', sa.JSON(), nullable=True),
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('domain')
    )
    op.create_index(op.f('ix_domain_reputation_domain'), 'domain_reputation', ['domain'], unique=True)
    op.create_index(op.f('ix_domain_reputation_id'), 'domain_reputation', ['id'], unique=False)
    op.create_index(op.f('ix_domain_reputation_created_at'), 'domain_reputation', ['created_at'], unique=False)

    op.create_table('sender_history',
        sa.Column('analysis_id', sa.UUID(), nullable=False),
        sa.Column('sender_email', sa.String(320), nullable=False),
        sa.Column('sender_domain', sa.String(255), nullable=False),
        sa.Column('sender_name', sa.String(200), nullable=True),
        sa.Column('is_first_contact', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('verdict', sa.String(20), nullable=False, server_default='unknown',
                  comment='safe, suspicious, malicious, unknown'),
        sa.Column('matched_rules', sa.JSON(), nullable=True),
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['analysis_id'], ['analyses.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_sender_history_email'), 'sender_history', ['sender_email'], unique=False)
    op.create_index(op.f('ix_sender_history_domain'), 'sender_history', ['sender_domain'], unique=False)
    op.create_index(op.f('ix_sender_history_id'), 'sender_history', ['id'], unique=False)
    op.create_index(op.f('ix_sender_history_created_at'), 'sender_history', ['created_at'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_sender_history_created_at'), table_name='sender_history')
    op.drop_index(op.f('ix_sender_history_id'), table_name='sender_history')
    op.drop_index(op.f('ix_sender_history_domain'), table_name='sender_history')
    op.drop_index(op.f('ix_sender_history_email'), table_name='sender_history')
    op.drop_table('sender_history')
    op.drop_index(op.f('ix_domain_reputation_created_at'), table_name='domain_reputation')
    op.drop_index(op.f('ix_domain_reputation_id'), table_name='domain_reputation')
    op.drop_index(op.f('ix_domain_reputation_domain'), table_name='domain_reputation')
    op.drop_table('domain_reputation')
    op.drop_index(op.f('ix_blocked_senders_created_at'), table_name='blocked_senders')
    op.drop_index(op.f('ix_blocked_senders_id'), table_name='blocked_senders')
    op.drop_index(op.f('ix_blocked_senders_domain'), table_name='blocked_senders')
    op.drop_index(op.f('ix_blocked_senders_email'), table_name='blocked_senders')
    op.drop_table('blocked_senders')
    op.drop_index(op.f('ix_known_senders_created_at'), table_name='known_senders')
    op.drop_index(op.f('ix_known_senders_id'), table_name='known_senders')
    op.drop_index(op.f('ix_known_senders_domain'), table_name='known_senders')
    op.drop_index(op.f('ix_known_senders_email'), table_name='known_senders')
    op.drop_table('known_senders')
