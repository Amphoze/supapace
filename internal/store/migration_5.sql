alter table operation drop constraint operation_kind_check;
alter table operation add constraint operation_kind_check check (kind in
  ('create','restart','delete','purge','restore','settings','rekey-login','service'));
alter table project add column svc_admit jsonb not null default '{}',              -- service -> {"mem_mb","pids"} admitted for it
                    add column storage_read_only boolean not null default false,   -- over its object quota
                    add column storage_sign_kid text not null default '',          -- the URL-signing key id of its captured rows
                    add column functions_asleep boolean not null default false;    -- its runtime is stopped for idleness
create table function (
  ref text not null references project(ref),
  slug text not null check (slug ~ '^[A-Za-z][A-Za-z0-9_-]{0,63}$'),
  version bigint not null check (version > 0),
  verify_jwt boolean not null,
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  bytes bigint not null check (bytes > 0),
  created_at timestamptz not null default now(),
  primary key (ref, slug, version));
