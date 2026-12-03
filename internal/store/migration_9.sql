-- Schema version 9: the dashboard issuer's flow. 'implicit' is the flow every row had before;
-- 'code' is the authorization-code flow, whose token endpoint the daemon calls: token_url is
-- that endpoint, client_secret the client's secret sealed with the node key (null: a public
-- client), token_ca the PEM of the only authority trusted for that endpoint ('': the system's).
-- shared_with_projects: the operator accepted, at this registration, that a key of the set is
-- also an issuer key of a project.
alter table dashboard_issuer
  add column shared_with_projects boolean not null default false,
  add column flow text not null default 'implicit' check (flow in ('implicit','code')),
  add column token_url text not null default '',
  add column client_secret bytea,
  add column token_ca text not null default '',
  add constraint dashboard_issuer_code check ((flow = 'code') = (token_url <> '')),
  add constraint dashboard_issuer_implicit check (flow = 'code' or (client_secret is null and token_ca = ''));
