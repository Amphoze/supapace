-- Schema version 10: a project's place in a fleet. owner_epoch is the epoch of the project's
-- claim in the fleet's ledger (0: not claimed; a node in no fleet keeps 0). fleet_token holds
-- what this node signed for the ledger, kept until the coordinator has published it: claims,
-- releases, tombstones; and, kept here only, the node's own enrolment as last read valid
-- (ref '', epoch 0, kind enrol), its own loss declaration once a read found it valid ('', 0,
-- lost), a project's mark to read its keys again (recheck), an import's offer and a move's bundle.
alter table project add column owner_epoch bigint not null default 0 check (owner_epoch >= 0);
create table fleet_token (
  ref   text   not null check (ref = '' or ref ~ '^[a-z0-9]{20}$'),
  epoch bigint not null check (epoch >= 0),
  kind  text   not null check (kind ~ '^[a-z]{1,16}$'),
  body  bytea  not null check (octet_length(body) between 1 and 8388608),
  created_at timestamptz not null default now(),
  published_at timestamptz,
  primary key (ref, epoch, kind)
);
