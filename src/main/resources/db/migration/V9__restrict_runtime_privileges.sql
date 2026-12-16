-- The runtime role placeholder is validated before Flyway starts.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM "${auth_runtime_role}", PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM "${auth_runtime_role}", PUBLIC;

ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM "${auth_runtime_role}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM "${auth_runtime_role}";

GRANT SELECT ON TABLE public.role, public.permission, public.role_permissions TO "${auth_runtime_role}";
GRANT SELECT, INSERT ON TABLE public.tenant, public.users, public.user_roles TO "${auth_runtime_role}";
GRANT SELECT, INSERT, DELETE ON TABLE public.membership_request TO "${auth_runtime_role}";
GRANT SELECT, INSERT, UPDATE ON TABLE public.refresh_token TO "${auth_runtime_role}";
