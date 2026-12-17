-- Schema version 13: a project's Auth server key, and the node's default mailer.
-- project_key.class gains 'auth': the public half of the key a project's Auth
-- server signs its tokens with.
-- node_smtp: the mailer a project's Auth server sends through when its own
-- settings name none; password is sealed with the node key by the writer.
-- project.auth_applied: the stamp of the Auth settings the project's node side
-- last applied (a digest of no secret); '' for none.
alter table project_key drop constraint project_key_class_check;
alter table project_key add constraint project_key_class_check check (class in ('anon','service_role','issuer','auth'));
create table node_smtp (
  singleton   boolean primary key default true check (singleton),
  host        text not null check (length(host) between 1 and 253),
  port        integer not null check (port in (465, 587)),
  username    text not null check (length(username) between 1 and 255),
  password    bytea not null check (length(password) between 29 and 1052),
  from_addr   text not null check (length(from_addr) between 3 and 254),
  sender_name text not null default '' check (length(sender_name) <= 255),
  updated_at  timestamptz not null default now()
);
alter table project add column auth_applied text not null default '';
