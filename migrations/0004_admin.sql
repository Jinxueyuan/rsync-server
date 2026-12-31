-- Admin surface: account disabling (see /api/v1/admin/*, gated by the
-- ADMIN_TOKEN secret; endpoints are 404 when it is not configured).
ALTER TABLE users ADD COLUMN disabled_at INTEGER;
