-- Schema version 7: since when the repository holds something the off-site store does not
-- (null: nothing; a replication runs only then). Rows already there are due once.
alter table backup_state add column repl_due_since timestamptz;
update backup_state set repl_due_since = now();
