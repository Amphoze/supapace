-- Schema version 11: dashboard admins. A row lets the principal change any live project's members
-- from the dashboard. The operator adds and removes rows; the dashboard file carries them.
create table dashboard_admin (
  issuer  text not null check (length(issuer)  between 1 and 255),
  subject text not null check (length(subject) between 1 and 255),
  added_at timestamptz not null default now(),
  primary key (issuer, subject)
);
