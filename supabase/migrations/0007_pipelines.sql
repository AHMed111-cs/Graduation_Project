-- ───────────── Recon pipelines ─────────────
-- A pipeline chains tools: one click walks a seed target from recon to parsed findings. The worker
-- seeds the first stage and, as each stage finishes, derives the next stage's targets from the
-- results so far (see packages/shared/src/pipeline.ts). Every derived target still goes through the
-- same worker-side scope check as a manual scan. Users only create a pipeline row; the worker
-- (service role) creates all the jobs, so no new user-writable job columns are exposed.

create type public.pipeline_status as enum ('queued', 'running', 'completed', 'failed');

create table public.scan_pipelines (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null references public.projects(id) on delete cascade,
  kind text not null default 'recon',
  seed_target text not null,
  status public.pipeline_status not null default 'queued',
  created_by uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  started_at timestamptz,
  finished_at timestamptz
);
create index scan_pipelines_queue_idx on public.scan_pipelines (created_at) where status = 'queued';
create index scan_pipelines_project_idx on public.scan_pipelines (project_id, created_at desc);

-- Jobs can belong to a pipeline stage. Manual jobs leave these null.
alter table public.scan_jobs add column pipeline_id uuid references public.scan_pipelines(id) on delete cascade;
alter table public.scan_jobs add column stage integer;
create index scan_jobs_pipeline_idx on public.scan_jobs (pipeline_id, stage);

-- Atomically claim the oldest queued pipeline (same pattern as claim_next_job).
create function public.claim_next_pipeline() returns setof public.scan_pipelines
language sql security definer set search_path = public as $$
  update public.scan_pipelines p set status = 'running', started_at = now()
  where p.id = (
    select id from public.scan_pipelines where status = 'queued'
    order by created_at for update skip locked limit 1
  )
  returning p.*
$$;
revoke all on function public.claim_next_pipeline() from public, anon, authenticated;
grant execute on function public.claim_next_pipeline() to service_role;

-- ───────────── RLS ─────────────
alter table public.scan_pipelines enable row level security;
-- members see pipelines on their projects; members create one (as themselves, queued); lead deletes.
create policy pipelines_select on public.scan_pipelines for select to authenticated
  using (public.can_access_project(project_id));
create policy pipelines_insert on public.scan_pipelines for insert to authenticated
  with check (public.can_access_project(project_id) and created_by = auth.uid() and status = 'queued');
create policy pipelines_delete on public.scan_pipelines for delete to authenticated
  using (public.is_team_lead());

-- ───────────── grants ─────────────
grant select, delete on public.scan_pipelines to authenticated;
grant insert (project_id, kind, seed_target, created_by) on public.scan_pipelines to authenticated;
grant all on public.scan_pipelines to service_role;

-- ───────────── Realtime ─────────────
alter publication supabase_realtime add table public.scan_pipelines;
