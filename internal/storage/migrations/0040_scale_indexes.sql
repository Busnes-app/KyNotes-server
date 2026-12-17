CREATE INDEX IF NOT EXISTS idx_comments_container_seq ON comments(container_id, change_seq);
CREATE INDEX IF NOT EXISTS idx_conflicts_container_seq ON conflicts(container_id, change_seq);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_container_status ON upload_sessions(container_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_object_versions_org_digest ON object_versions(org_id, blob_digest);
CREATE INDEX IF NOT EXISTS idx_containers_org ON containers(org_id);
