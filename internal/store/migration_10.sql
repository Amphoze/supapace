-- Schema version 10: browser log-outs. A row refuses the dashboard sessions of (issuer, subject)
-- made in one browser ('' : every browser) before not_before. Rows older than the longest session go.
create table browser_logout (
  issuer text not null, subject text not null,
  browser text not null check (browser = '' or browser ~ '^[A-Za-z0-9_-]{22}$'),
  not_before timestamptz not null,
  primary key (issuer, subject, browser)
);
