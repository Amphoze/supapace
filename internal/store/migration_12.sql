-- Schema version 12: a project's move between nodes. parked: stopped by this node for a move,
-- its files kept; moved: released to another node (moved_to), its row and keys kept until
-- keep_until; importing: being restored here from another node's location; fenced: stopped
-- because the fleet's ledger says another node owns it (a fence operation stops it). foreign_object holds a signed record's
-- rows: one set and its archive in another node's location (loc, that node's fleet name).
-- admitted_epoch: the control-plane epoch in which the project last passed the fleet's gate on
-- this node (0: never); a row of an earlier epoch that passed in this one is served across a
-- restart while the ledger does not answer.
alter table project drop constraint project_state_check;
alter table project add constraint project_state_check check (state in
  ('provisioning','active','restarting','restoring','deleting','deleted','purged','aborted',
   'parked','moved','importing','fenced'));
alter table operation drop constraint operation_kind_check;
alter table operation add constraint operation_kind_check check (kind in
  ('create','restart','delete','purge','restore','settings','rekey-login','service',
   'move-out','move-resume','move-cleanup','import','import-promote','import-wipe','fence'));
alter table project add column moved_to text, add column keep_until timestamptz,
  add column admitted_epoch bigint not null default 0 check (admitted_epoch >= 0);
create table foreign_object (
  subject text not null references project(ref),
  loc text not null check (loc ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  key text not null,
  version_id text not null default '',
  sha256 bytea,
  size bigint not null check (size >= 0),
  primary key (subject, loc, key)
);
