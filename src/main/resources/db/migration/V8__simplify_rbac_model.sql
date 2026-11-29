-- Roles are global; this nullable column was never mapped or used by the application.
ALTER TABLE role
    DROP COLUMN tenant_id;

-- Remove the synthetic catalog and links while preserving roles and the
-- permission model for the real membership-administration operations below.
DELETE FROM role_permissions;
DELETE FROM permission;

INSERT INTO permission (name) VALUES
('MEMBERSHIP_REQUEST_READ'),
('MEMBERSHIP_REQUEST_APPROVE');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM role r
JOIN permission p ON p.name IN ('MEMBERSHIP_REQUEST_READ', 'MEMBERSHIP_REQUEST_APPROVE')
WHERE r.name = 'ADMIN'
ON CONFLICT (role_id, permission_id) DO NOTHING;
