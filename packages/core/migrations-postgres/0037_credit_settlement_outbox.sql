SET search_path TO octafuse_gateway;

CREATE TABLE credit_settlement_outbox (
  request_id VARCHAR(36) PRIMARY KEY,
  payload TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  due_ms BIGINT NOT NULL DEFAULT 0,
  lease VARCHAR(36),
  created_ms BIGINT NOT NULL
);
CREATE INDEX credit_outbox_due ON credit_settlement_outbox (due_ms, request_id);
CREATE INDEX credit_outbox_lease ON credit_settlement_outbox (lease);
