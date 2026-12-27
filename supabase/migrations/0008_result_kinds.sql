-- 0005 added the extended tool set to scan_jobs_tool_check but did NOT widen the result-kind
-- constraint, so results whose kind is one of the extended kinds (technology, parameter,
-- certificate, credential, screenshot) were rejected with "new row for relation results violates
-- check constraint". That silently broke saving for testssl (certificate), whatweb/httpx
-- (technology), arjun (parameter) and hydra/netexec (credential). This widens the constraint to the
-- full RESULT_KINDS set in packages/shared/src/types.ts.
alter table public.results drop constraint if exists results_kind_check;
alter table public.results add constraint results_kind_check
  check (kind in (
    'host', 'port', 'service', 'subdomain', 'url', 'directory', 'share', 'vulnerability',
    'technology', 'parameter', 'certificate', 'credential', 'screenshot'
  ));
