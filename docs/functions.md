# Edge Functions

A project with functions enabled gets its own function runtime on the node: the
pinned edge runtime image, at the project's uid, on the node's functions network.
Clients call a function at `https://<ref>.<domain>/functions/v1/<name>[/...]`,
with the client libraries as on any Supabase project.

## Building a bundle

The node never builds code and never sees source. A function is deployed as a
pre-built eszip bundle, made with the node's pinned runtime image on your own
machine (or on the node, which has the image once the services' images are pulled; the
command below runs it without a network and leaves no container):

```
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e DENO_DIR=/tmp/deno \
  -v "$PWD/hello":/src:ro -v "$PWD/out":/out \
  public.ecr.aws/supabase/edge-runtime:v1.79.1@sha256:185b4039d8e8ffe0a3a41b425bd299a51100a590d04e05aa4c2be1d66d09cb5d \
  bundle --entrypoint /src/index.ts --output /out/bundle.eszip --checksum sha256
```

- `--checksum sha256` is required: a bundle without module checksums is refused
  (without them the runtime would run a module whose bytes changed).
- `--network none` works for a function whose imports are all local files. A
  function that imports from a registry (`npm:`, `jsr:`, a URL) needs a network
  while it is bundled; the bundle then runs without one.
- A bundle is at most 1/64 of the runtime's memory: 8 MiB at the default
  512 MiB, never more than 20 MiB. The runtime reads a function's whole bundle for
  every request it serves, up to 32 at once.

## Deploying

```
supapace functions deploy REF hello --bundle out/bundle.eszip [--no-verify-jwt]
supapace functions list REF
supapace functions delete REF hello
```

Each deploy is a new version; `deploy` and `delete` return once the gateway
serves the change, and requests that arrive after that run the new version.
Nothing restarts. At most 64 functions a project. A name is a letter, then
letters, digits, `_` or `-`, at most 64 characters.

`verify_jwt` (the default): a request needs the project's key, as every other
API call (the `apikey` header or parameter; a user's token in `Authorization`).
As upstream, the anon or service key alone in `Authorization: Bearer` is also the
key, with no `apikey`; a user's token alone is not (`no_apikey`). Without a valid key
nothing reaches, or starts, the runtime. A browser's CORS
preflight of such a function is answered by the gateway itself (any origin; the
client libraries' headers), and so is one of a name the project does not have.
With `--no-verify-jwt` the function is called without a key and gets the request's
own `Authorization` and `apikey` headers; its own code decides who may call it, and
it answers its own preflights. Anyone can then start the project's runtime and
spend the project's request rate.

## Environment

```
supapace functions env set REF NAME=VALUE...
supapace functions env unset REF NAME...
supapace functions env list REF
```

Every function of the project reads the variables with `Deno.env.get`. Values are
write-only: no command shows them again. Names beginning `SUPABASE_`, `SP_` or `SB_`
(in any case) are the platform's and the runtime's and are refused. The platform
sets `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` and
`SUPABASE_FUNCTION_SLUG`. Names and values together are at most 64 KiB. `env set`
and `env unset` return once the gateway serves the change: every request after
that runs with the new values, and none is refused while it lands; nothing restarts. `env set` takes the values on
its command line: they are in the node's process list while it runs and in the
shell's history unless you keep them out of it.

## Limits

- A project's function requests in flight: 64; the runtime itself takes 32 at a
  time and queues 32 for at most 5 s, then answers 429.
- Per request: 150 MiB of memory, 1 s of CPU (2 s hard), 400 s of wall time; a
  function's `/tmp` holds 16 MiB.
- A response body is at most 64 MiB; a response must begin within 30 s and end
  within 60 s.
- With one CPU per project, a CPU-bound function delays the project's other
  functions. A function that exhausts the runtime's memory ends the runtime for
  every function of the project: requests answer 502 until the daemon starts it
  again, within about a minute (later after repeated ends: 10 s, doubling to
  10 min, between restarts).
- A runtime that serves nothing for 400 s and five minutes (no request in
  flight, no socket open) is stopped; the next request starts it again and waits
  for the start, about 2 s. Requests that arrive together wait for one start. A
  request without a valid key to a `verify_jwt` function, or to a name that is not
  deployed, starts nothing.

## Keys and rotation

The platform gives every function `SUPABASE_ANON_KEY` and
`SUPABASE_SERVICE_ROLE_KEY`. When the operator rotates the project's service key,
the next request runs with the new `SUPABASE_SERVICE_ROLE_KEY` (no worker keeps
the old one), and a `verify_jwt` function accepts the new key and refuses the old.
A function that copied the old key into its own variable (`functions env set`)
keeps that copy: read the platform's variable instead. For about a second after a
rotation a function call can be answered `403`, a WebSocket `502` (the gateway
takes the change at its next reload); a retry succeeds. Between the rotation and
the moment the functions get the new key (at once as a rule; when the project is
busy, the daemon's next round, and the operator's answer says `functions: owed`)
they still hold the old one: their own calls with it are refused, and a function
that checks its callers against its own `SUPABASE_SERVICE_ROLE_KEY` still
accepts the old key.

## WebSockets

A function may accept a WebSocket upgrade (`Deno.upgradeWebSocket`). Three things
differ from a plain request:

1. A socket lasts at most until its worker's wall time (400 s from the worker's
   creation); the runtime then ends the session and the gateway closes the
   client's socket.
2. When the runtime refuses an upgrade (an error in the function, a full queue),
   the client gets the gateway's `502 upstream_unavailable`, not the function's
   answer. The gateway's own refusals (a missing key: 401; too many sockets: 429)
   come before the runtime is reached.
3. Open sockets do not count against the runtime's 32 requests; the gateway's
   socket caps bound them: the project's 64, and the node's caps per source and in
   all. A project's sockets (functions and Realtime together) share one count and
   one byte rate each way: a project with 64 or more Realtime sockets open gets
   no function socket.

The upgrade request reaches the function with no subprotocol and no extension;
from the client's headers, only `Authorization` and `apikey` (as for a plain
request) pass.
