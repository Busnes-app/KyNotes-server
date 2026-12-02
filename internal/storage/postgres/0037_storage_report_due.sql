ALTER TABLE org_usage ADD COLUMN report_after BIGINT NOT NULL DEFAULT 0;
CREATE INDEX org_usage_report_due ON org_usage(report_after);

CREATE FUNCTION dirty_org_usage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 NEW.report_after := 0;
 RETURN NEW;
END $$;
CREATE TRIGGER org_usage_bytes_dirty BEFORE UPDATE OF bytes ON org_usage
 FOR EACH ROW WHEN (OLD.bytes IS DISTINCT FROM NEW.bytes) EXECUTE FUNCTION dirty_org_usage();

CREATE FUNCTION dirty_org_report() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE org_usage SET report_after=0
 WHERE org_id=CASE WHEN TG_OP='DELETE' THEN OLD.org_id ELSE NEW.org_id END AND report_after<>0;
 RETURN NULL;
END $$;
CREATE TRIGGER upload_sessions_report_dirty AFTER INSERT OR DELETE OR UPDATE OF status,declared_bytes,expires_at,kind,finalized_digest,container_id ON upload_sessions
 FOR EACH ROW EXECUTE FUNCTION dirty_org_report();
CREATE TRIGGER sealed_share_links_report_dirty AFTER INSERT OR DELETE OR UPDATE OF ciphertext,expires_at,revoked_at ON sealed_share_links
 FOR EACH ROW EXECUTE FUNCTION dirty_org_report();
CREATE TRIGGER blobs_report_dirty AFTER INSERT OR DELETE OR UPDATE OF digest,size_bytes ON blobs
 FOR EACH ROW EXECUTE FUNCTION dirty_org_report();
CREATE TRIGGER containers_report_dirty AFTER DELETE OR UPDATE OF deleted_at ON containers
 FOR EACH ROW EXECUTE FUNCTION dirty_org_report();
CREATE TRIGGER org_pool_report_dirty AFTER INSERT OR UPDATE OR DELETE ON org_pool
 FOR EACH ROW EXECUTE FUNCTION dirty_org_report();

CREATE FUNCTION dirty_org_status_report() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE org_usage SET report_after=0 WHERE org_id=NEW.id AND report_after<>0;
 RETURN NULL;
END $$;
CREATE TRIGGER orgs_status_report_dirty AFTER UPDATE OF status,enabled,home_region ON orgs
 FOR EACH ROW WHEN ((OLD.status,OLD.enabled,OLD.home_region) IS DISTINCT FROM (NEW.status,NEW.enabled,NEW.home_region))
 EXECUTE FUNCTION dirty_org_status_report();
