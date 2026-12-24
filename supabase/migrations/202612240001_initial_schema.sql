-- 실습 서류 제출: 초기 데이터 구조
-- Apply only to the new project after reviewing this file.
-- No anonymous table access is granted. Public submissions must go through
-- a validated Edge Function; private files are served only to approved admins.

create table if not exists public.trainee_submissions (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 1 and 40),
  birth_date text not null check (birth_date ~ '^[0-9]{6}$'),
  gender text not null check (gender in ('여', '남')),
  phone text not null check (phone ~ '^01[016789][0-9]{7,8}$'),
  education_institution text not null check (char_length(trim(education_institution)) between 1 and 100),
  submitted_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

create table if not exists public.trainee_submission_files (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null references public.trainee_submissions(id) on delete cascade,
  original_file_name text not null check (char_length(original_file_name) between 1 and 255),
  storage_path text not null unique,
  mime_type text not null check (mime_type in ('application/pdf', 'image/jpeg', 'image/png')),
  file_size bigint not null check (file_size between 1 and 20971520),
  created_at timestamptz not null default now()
);

create table if not exists public.admin_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('super_admin', 'admin')),
  is_active boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.admin_applications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  name text not null check (char_length(trim(name)) between 1 and 40),
  email text not null,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  applied_at timestamptz not null default now(),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz
);

create table if not exists public.admin_audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references auth.users(id),
  action text not null,
  submission_id uuid references public.trainee_submissions(id) on delete set null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists trainee_submissions_submitted_at_idx
  on public.trainee_submissions (submitted_at desc);
create index if not exists trainee_submissions_name_idx
  on public.trainee_submissions (name);
create index if not exists trainee_submissions_school_idx
  on public.trainee_submissions (education_institution);
create index if not exists trainee_submission_files_submission_id_idx
  on public.trainee_submission_files (submission_id);
create index if not exists admin_applications_status_idx
  on public.admin_applications (status, applied_at desc);

alter table public.trainee_submissions enable row level security;
alter table public.trainee_submission_files enable row level security;
alter table public.admin_members enable row level security;
alter table public.admin_applications enable row level security;
alter table public.admin_audit_logs enable row level security;

-- Approved admins can view submissions and file metadata.
drop policy if exists "active admins read submissions" on public.trainee_submissions;
create policy "active admins read submissions"
  on public.trainee_submissions for select to authenticated
  using (exists (
    select 1 from public.admin_members m
    where m.user_id = (select auth.uid()) and m.is_active = true
  ));

drop policy if exists "active admins read submission files" on public.trainee_submission_files;
create policy "active admins read submission files"
  on public.trainee_submission_files for select to authenticated
  using (exists (
    select 1 from public.admin_members m
    where m.user_id = (select auth.uid()) and m.is_active = true
  ));

-- A user can see only their own admin membership and application.
drop policy if exists "users read own admin membership" on public.admin_members;
create policy "users read own admin membership"
  on public.admin_members for select to authenticated
  using (user_id = (select auth.uid()));

drop policy if exists "users read own admin application" on public.admin_applications;
create policy "users read own admin application"
  on public.admin_applications for select to authenticated
  using (user_id = (select auth.uid()));

-- Only active super admins can inspect other users' applications or audit logs.
drop policy if exists "super admins read applications" on public.admin_applications;
create policy "super admins read applications"
  on public.admin_applications for select to authenticated
  using (exists (
    select 1 from public.admin_members m
    where m.user_id = (select auth.uid()) and m.role = 'super_admin' and m.is_active = true
  ));

drop policy if exists "super admins read audit logs" on public.admin_audit_logs;
create policy "super admins read audit logs"
  on public.admin_audit_logs for select to authenticated
  using (exists (
    select 1 from public.admin_members m
    where m.user_id = (select auth.uid()) and m.role = 'super_admin' and m.is_active = true
  ));

-- Explicit grants complement RLS. Mutations stay server-side until their
-- validating Edge Functions are deployed.
revoke all on public.trainee_submissions from anon, authenticated;
revoke all on public.trainee_submission_files from anon, authenticated;
revoke all on public.admin_members from anon, authenticated;
revoke all on public.admin_applications from anon, authenticated;
revoke all on public.admin_audit_logs from anon, authenticated;
grant select on public.trainee_submissions to authenticated;
grant select on public.trainee_submission_files to authenticated;
grant select on public.admin_members to authenticated;
grant select on public.admin_applications to authenticated;
grant select on public.admin_audit_logs to authenticated;

-- Create the app's private file bucket. The Edge Function uses server-only
-- credentials for uploads; no browser insert/update/delete policy is created.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'trainee-submissions',
  'trainee-submissions',
  false,
  20971520,
  array['application/pdf', 'image/jpeg', 'image/png']::text[]
)
on conflict (id) do nothing;

drop policy if exists "active admins read trainee files" on storage.objects;
create policy "active admins read trainee files"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'trainee-submissions'
    and exists (
      select 1 from public.admin_members m
      where m.user_id = (select auth.uid()) and m.is_active = true
    )
  );

comment on table public.trainee_submissions is
  'Sensitive trainee submission data; submit only through the validated Edge Function.';
comment on table public.admin_members is
  'Admin access allowlist. Initial super admin must be bootstrapped by a trusted server-side process.';
comment on table public.admin_audit_logs is
  'Administrative audit trail; write through trusted server-side functions.';

