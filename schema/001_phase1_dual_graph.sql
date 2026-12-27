-- OAS-DI Phase 1 Dual-Graph & Governance Schema (PostgreSQL 16+)
-- Clean-room schema. License: Apache-2.0 (Proposed).
-- Status: PLANNED DDL (not yet executed against a live PostgreSQL instance).

CREATE TABLE IF NOT EXISTS authorization_charters (
    auth_id             UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    authority_id        TEXT NOT NULL,
    max_level           TEXT NOT NULL CHECK (max_level IN ('L1', 'L2', 'L3')),
    allowed_assets      JSONB NOT NULL DEFAULT '[]'::jsonb,
    excluded_assets     JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_categories  JSONB NOT NULL DEFAULT '[]'::jsonb,
    valid_from          TIMESTAMPTZ NOT NULL,
    valid_until         TIMESTAMPTZ NOT NULL,
    revoked             BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at          TIMESTAMPTZ,
    public_key_ed25519  BYTEA NOT NULL,
    signature_ed25519   BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (valid_until > valid_from)
);

-- Graph A: Asset & Exposure Graph (Shared across authorized assessments of a tenant)
CREATE TABLE IF NOT EXISTS graph_a_nodes (
    node_id             UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    auth_id             UUID NOT NULL REFERENCES authorization_charters(auth_id),
    node_type           TEXT NOT NULL CHECK (node_type IN (
        'authorized_environment', 'asset', 'host', 'application',
        'service', 'api', 'software', 'configuration',
        'vulnerability', 'security_control'
    )),
    canonical_key       TEXT NOT NULL,
    criticality         TEXT NOT NULL DEFAULT 'ASSUMED' CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'ASSUMED')),
    properties          JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_actor_id     TEXT NOT NULL,
    provenance_hash     TEXT NOT NULL CHECK (length(provenance_hash) = 64),
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_until         TIMESTAMPTZ,
    UNIQUE (tenant_id, node_type, canonical_key)
);

CREATE TABLE IF NOT EXISTS graph_a_edges (
    edge_id             UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    src_node_id         UUID NOT NULL REFERENCES graph_a_nodes(node_id) ON DELETE RESTRICT,
    dst_node_id         UUID NOT NULL REFERENCES graph_a_nodes(node_id) ON DELETE RESTRICT,
    edge_type           TEXT NOT NULL CHECK (edge_type IN (
        'owns', 'contains', 'depends_on', 'runs',
        'exposes', 'affected_by', 'protected_by'
    )),
    source_actor_id     TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (src_node_id <> dst_node_id),
    UNIQUE (src_node_id, dst_node_id, edge_type)
);

-- Content-Addressed Evidence Registry (M10 — WORM semantics)
CREATE TABLE IF NOT EXISTS evidence_objects (
    evidence_id         UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    auth_id             UUID NOT NULL REFERENCES authorization_charters(auth_id),
    sha256_hash         TEXT NOT NULL CHECK (sha256_hash ~ '^[0-9a-f]{64}$'),
    byte_length         BIGINT NOT NULL CHECK (byte_length >= 0),
    media_type          TEXT NOT NULL,
    collector_agent_id  TEXT NOT NULL,
    captured_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retention_until     TIMESTAMPTZ,
    storage_uri         TEXT NOT NULL,
    UNIQUE (tenant_id, sha256_hash)
);

-- Graph B: Assessment & Evidence Graph
CREATE TABLE IF NOT EXISTS graph_b_nodes (
    node_id             UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    auth_id             UUID NOT NULL REFERENCES authorization_charters(auth_id),
    node_type           TEXT NOT NULL CHECK (node_type IN (
        'assessment', 'objective', 'task', 'observation',
        'finding', 'evidence', 'verification', 'risk',
        'remediation', 'retest_result'
    )),
    version             INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    verification_status TEXT CHECK (verification_status IN (
        'Unverified', 'Under review', 'Verified', 'Rejected',
        'Duplicate', 'Cannot confirm', 'Remediated', 'Retest pending'
    )),
    confidence          NUMERIC(4,3) CHECK (confidence >= 0 AND confidence <= 1),
    discoverer_agent_id TEXT,
    verifier_agent_id   TEXT,
    properties          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Hard anti-circular self-verification constraint
    CHECK (
        node_type <> 'verification'
        OR (discoverer_agent_id IS NOT NULL AND verifier_agent_id IS NOT NULL AND verifier_agent_id <> discoverer_agent_id)
    ),
    -- No finding may exceed 0.50 confidence while still Unverified
    CHECK (
        node_type <> 'finding'
        OR verification_status IS NULL
        OR verification_status <> 'Unverified'
        OR confidence IS NULL
        OR confidence <= 0.500
    )
);

CREATE TABLE IF NOT EXISTS graph_b_edges (
    edge_id             UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    src_node_id         UUID NOT NULL REFERENCES graph_b_nodes(node_id) ON DELETE RESTRICT,
    dst_node_id         UUID NOT NULL REFERENCES graph_b_nodes(node_id) ON DELETE RESTRICT,
    edge_type           TEXT NOT NULL CHECK (edge_type IN (
        'derived_from', 'supports', 'contradicts', 'associated_with',
        'verified_by', 'affected_by', 'remediated_by', 'retested_through', 'supersedes'
    )),
    source_actor_id     TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (src_node_id <> dst_node_id),
    UNIQUE (src_node_id, dst_node_id, edge_type)
);

-- Cross-Graph Anchor Table (Links Graph B Findings/Observations/Verifications to Graph A Assets)
CREATE TABLE IF NOT EXISTS graph_anchors (
    graph_b_node_id     UUID NOT NULL REFERENCES graph_b_nodes(node_id) ON DELETE RESTRICT,
    graph_a_node_id     UUID NOT NULL REFERENCES graph_a_nodes(node_id) ON DELETE RESTRICT,
    anchor_type         TEXT NOT NULL CHECK (anchor_type IN ('anchored_to', 'observed_on', 'reproduced_on')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (graph_b_node_id, graph_a_node_id, anchor_type)
);

-- Append-Only Hash-Chained Audit Ledger (M15)
CREATE TABLE IF NOT EXISTS audit_events (
    seq_id              BIGSERIAL PRIMARY KEY,
    prev_hash           TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    event_hash          TEXT NOT NULL UNIQUE CHECK (event_hash ~ '^[0-9a-f]{64}$'),
    actor_id            TEXT NOT NULL,
    action              TEXT NOT NULL,
    target_ref          TEXT NOT NULL,
    decision            TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'HALT', 'ERROR', 'INFO')),
    reason              TEXT NOT NULL,
    timestamp_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
