-- Schema version 12: the dashboard's directory of people and its invitations.
-- person: the e-mail address the latest dashboard sign-in of a principal carried
-- (a label); an address belongs to at most one subject of an issuer.
-- invite: a role in a project for whoever signs in from the issuer with the
-- address, until expires_at. by_issuer and by_subject name the dashboard admin
-- who wrote it; both null: the operator on the root socket.
create table person (
  issuer  text not null check (length(issuer)  between 1 and 255),
  subject text not null check (length(subject) between 1 and 255),
  email   text not null check (length(email) between 3 and 254 and email = lower(email)),
  seen_at timestamptz not null default now(),
  primary key (issuer, subject),
  unique (issuer, email)
);
create table invite (
  ref        text not null references project(ref) on delete cascade,
  issuer     text not null check (length(issuer) between 1 and 255),
  email      text not null check (length(email) between 3 and 254 and email = lower(email)),
  role       text not null check (role in ('owner', 'developer', 'read_only')),
  by_issuer  text check (length(by_issuer)  between 1 and 255),
  by_subject text check (length(by_subject) between 1 and 255),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  primary key (ref, issuer, email),
  check ((by_issuer is null) = (by_subject is null))
);
create index invite_person on invite (issuer, email);
