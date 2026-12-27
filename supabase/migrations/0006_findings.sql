-- ───────────── Findings layer ─────────────
-- A scanner produces *results* (observations). A tester promotes one or more results into a
-- *finding*: a triaged, rated, owned issue with a lifecycle, evidence and remediation. This keeps
-- the project's "scanners suggest, people confirm" posture — a result is never a confirmed finding.
-- Access rules live here (RLS), exactly like every other table.

create type public.finding_status as enum
  ('new', 'triaged', 'confirmed', 'false_positive', 'remediated', 'accepted_risk');

create table public.findings (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null references public.projects(id) on delete cascade,
  title text not null,
  description text,
  -- Severity is set by the tester; if a CVSS vector is given the UI derives it, but it is stored
  -- plainly here so a finding without a vector still has a severity.
  severity text not null default 'medium' check (severity in ('info','low','medium','high','critical','unknown')),
  cvss_vector text,
  cvss_score numeric(3,1) check (cvss_score is null or (cvss_score >= 0 and cvss_score <= 10)),
  cwe text,       -- e.g. "CWE-89"
  owasp text,     -- e.g. "A03:2021-Injection"
  status public.finding_status not null default 'new',
  assigned_to uuid references public.profiles(id) on delete set null,
  remediation text,
  created_by uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index findings_project_idx on public.findings (project_id, created_at desc);

-- Which raw results back this finding (a finding can aggregate several).
create table public.finding_results (
  finding_id uuid not null references public.findings(id) on delete cascade,
  result_id uuid not null references public.results(id) on delete cascade,
  project_id uuid not null references public.projects(id) on delete cascade, -- denormalised for simple RLS
  primary key (finding_id, result_id)
);

-- Evidence a tester attaches: a request/response pair, a reproduction step, a note, or a link to a
-- screenshot (binary screenshots themselves belong to the Storage layer; here we keep text + URLs).
create table public.finding_evidence (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references public.findings(id) on delete cascade,
  project_id uuid not null references public.projects(id) on delete cascade,
  kind text not null check (kind in ('request','response','step','note','log','screenshot_url')),
  label text,
  content text not null,
  created_by uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);
create index finding_evidence_idx on public.finding_evidence (finding_id, created_at);

create table public.finding_comments (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references public.findings(id) on delete cascade,
  project_id uuid not null references public.projects(id) on delete cascade,
  author uuid not null references public.profiles(id) on delete cascade,
  body text not null,
  created_at timestamptz not null default now()
);
create index finding_comments_idx on public.finding_comments (finding_id, created_at);

-- Keep updated_at fresh.
create function public.touch_finding() returns trigger
language plpgsql set search_path = public as $$
begin new.updated_at = now(); return new; end $$;
create trigger findings_touch before update on public.findings
  for each row execute function public.touch_finding();

-- ───────────── RLS ─────────────
alter table public.findings enable row level security;
alter table public.finding_results enable row level security;
alter table public.finding_evidence enable row level security;
alter table public.finding_comments enable row level security;

-- findings: any project member can read and triage; the creator is recorded; only a Team Lead deletes.
create policy findings_select on public.findings for select to authenticated
  using (public.can_access_project(project_id));
create policy findings_insert on public.findings for insert to authenticated
  with check (public.can_access_project(project_id) and created_by = auth.uid());
create policy findings_update on public.findings for update to authenticated
  using (public.can_access_project(project_id)) with check (public.can_access_project(project_id));
create policy findings_delete on public.findings for delete to authenticated
  using (public.is_team_lead());

-- links
create policy finding_results_select on public.finding_results for select to authenticated
  using (public.can_access_project(project_id));
create policy finding_results_insert on public.finding_results for insert to authenticated
  with check (public.can_access_project(project_id));
create policy finding_results_delete on public.finding_results for delete to authenticated
  using (public.can_access_project(project_id));

-- evidence: members add; the author is recorded; author or Team Lead removes.
create policy evidence_select on public.finding_evidence for select to authenticated
  using (public.can_access_project(project_id));
create policy evidence_insert on public.finding_evidence for insert to authenticated
  with check (public.can_access_project(project_id) and created_by = auth.uid());
create policy evidence_delete on public.finding_evidence for delete to authenticated
  using (public.can_access_project(project_id) and (created_by = auth.uid() or public.is_team_lead()));

-- comments: members add; the author is recorded; author or Team Lead removes.
create policy comments_select on public.finding_comments for select to authenticated
  using (public.can_access_project(project_id));
create policy comments_insert on public.finding_comments for insert to authenticated
  with check (public.can_access_project(project_id) and author = auth.uid());
create policy comments_delete on public.finding_comments for delete to authenticated
  using (public.can_access_project(project_id) and (author = auth.uid() or public.is_team_lead()));

-- ───────────── grants (column-level where a user must not set a field freely) ─────────────
grant select, delete on public.findings to authenticated;
grant insert (project_id, title, description, severity, cvss_vector, cvss_score, cwe, owasp, status, assigned_to, remediation, created_by) on public.findings to authenticated;
grant update (title, description, severity, cvss_vector, cvss_score, cwe, owasp, status, assigned_to, remediation) on public.findings to authenticated;

grant select, insert, delete on public.finding_results to authenticated;
grant select, delete on public.finding_evidence to authenticated;
grant insert (finding_id, project_id, kind, label, content, created_by) on public.finding_evidence to authenticated;
grant select, delete on public.finding_comments to authenticated;
grant insert (finding_id, project_id, author, body) on public.finding_comments to authenticated;

grant all on public.findings, public.finding_results, public.finding_evidence, public.finding_comments to service_role;

-- ───────────── Realtime ─────────────
alter publication supabase_realtime add table public.findings, public.finding_evidence, public.finding_comments;
