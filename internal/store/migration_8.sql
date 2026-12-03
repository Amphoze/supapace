-- Schema version 8: the project MCP endpoint. A row of mcp_project is the project's switch.
-- A token is stored as the SHA-256 of its text; it belongs to one member of one project, in
-- that member's role, and goes with the membership.
create table mcp_project (
  ref text primary key references project(ref),
  enabled_at timestamptz not null default now()
);
create table mcp_token (
  id text primary key check (id ~ '^[0-9a-f]{16}$'),
  ref text not null,
  issuer text not null,
  subject text not null,
  role text not null check (role in ('owner','developer','read_only')),
  hash bytea not null unique check (length(hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  read_only boolean not null default false, -- a token that cannot write, whatever its member's role
  foreign key (ref, issuer, subject) references member (ref, issuer, subject) on delete cascade
);
create index mcp_token_ref on mcp_token (ref);
