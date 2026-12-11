// The main service of one project's function runtime (fn-<ref>), embedded in the daemon.
// Read-only directory mounts:
//   /srv/functions/manifest.json                    {slug: {version, verify_jwt}}
//   /srv/functions/<slug>/<version>/bundle.eszip    the deployed bundle
//   /srv/fn/env.json                                {gen, ref, vars, jwks}
//   /srv/fn/gw                                      the gateway's header secret (and the previous one)
// Guards: the gateway's header secret is required on every path (health too) and stripped before
// a function sees the request; a function runs only from its eszip bundle; its pool key carries the
// environment's generation; every permission class it is not granted is null; each worker has its
// own /tmp under a quota; requests in flight and queued are bounded.
const FN = "/srv/functions";
const GW = "/srv/fn/gw";
const HDR = "x-supapace-fn";
const SLUG = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const VER = /^[0-9]{1,18}$/;
// The bundle's own recorded entry is used; this one only for a bundle that records none.
const ENTRY = "file:///src/index.ts";
const MAX_INFLIGHT = 32, MAX_QUEUE = 32, QUEUE_WAIT_MS = 5_000;
const LIMITS = { memoryLimitMb: 150, cpuTimeSoftLimitMs: 1_000, cpuTimeHardLimitMs: 2_000, workerTimeoutMs: 400_000 };
const TMP_QUOTA = 16 << 20;

const te = new TextEncoder();
// The file's first line is the current secret; a second line, written by an environment change
// or a delete (never by a key rotation), is the secret the gateway was last given, accepted until
// PREV_GRACE_MS after the file was written: the gateway reloads its routes every second, and the
// change returns only once it has.
const PREV_GRACE_MS = 5_000;
type Secrets = { cur: Uint8Array; prev?: Uint8Array; written: number };
async function readSecrets(): Promise<Secrets> {
  const f = await Deno.open(GW); // content and time of one file, whatever replaces it meanwhile
  let st;
  try { st = await f.stat(); } catch (e) { f.close(); throw e; }
  const [cur, prev] = (await new Response(f.readable).text()).trim().split("\n").map((l) => te.encode(l.trim()));
  if (cur.length < 16) throw new Error("gateway secret missing");
  return { cur, prev: prev && prev.length >= 16 ? prev : undefined, written: st.mtime?.getTime() ?? 0 };
}
await readSecrets(); // a runtime without its secret does not start

type Env = { gen: number; ref: string; vars: Record<string, string>; jwks?: { keys: JsonWebKey[] } };
type Fn = { version: number; verify_jwt: boolean };

// The manifest and the environment are read for every request: a deploy or an environment
// change replaces them by rename and restarts nothing.
async function readJSON<T>(p: string): Promise<T> {
  return JSON.parse(await Deno.readTextFile(p));
}

function eq(a: Uint8Array, b: Uint8Array) { // length leaks only; the secret has a fixed length
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// accepts: the current secret, or the previous one within PREV_GRACE_MS of the file's write.
function accepts(got: Uint8Array, s: Secrets, now: number): boolean {
  if (eq(got, s.cur)) return true;
  return s.prev !== undefined && now >= s.written && now - s.written < PREV_GRACE_MS && eq(got, s.prev);
}

// The header secret changes with the environment's generation: every request is decided on the
// file as it is now, never on a secret kept from an earlier read, so a secret the file no longer
// names (a key rotation's, or a previous one past its grace) is refused from its write on.
async function fromGateway(req: Request): Promise<boolean> {
  const got = te.encode(req.headers.get(HDR) ?? "");
  let s: Secrets;
  try { s = await readSecrets(); } catch { return false; }
  return accepts(got, s, Date.now());
}

const j = (status: number, code: string) => Response.json({ code }, { status });

// verify_jwt: an RS256 signature by one of the project's keys, and exp. The gateway is the
// authority; this second check keeps a request that carries the header secret but no key from
// running a verify_jwt function.
const b64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
async function verifyJWT(req: Request, env: Env): Promise<boolean> {
  const m = /^Bearer ([\w-]+)\.([\w-]+)\.([\w-]+)$/.exec(req.headers.get("authorization") ?? "");
  if (!m || !env.jwks) return false;
  let h, p;
  try { h = JSON.parse(new TextDecoder().decode(b64u(m[1]))); p = JSON.parse(new TextDecoder().decode(b64u(m[2]))); } catch { return false; }
  if (h?.alg !== "RS256" || typeof p?.exp !== "number" || p.exp * 1000 < Date.now()) return false;
  const sig = b64u(m[3]), data = te.encode(m[1] + "." + m[2]);
  for (const k of env.jwks.keys) {
    const kid = (k as { kid?: string }).kid;
    if (k.kty !== "RSA" || (h.kid && kid && kid !== h.kid)) continue;
    try {
      const alg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      const key = await crypto.subtle.importKey("jwk", k, alg, false, ["verify"]);
      if (await crypto.subtle.verify(alg, key, sig, data)) return true;
    } catch { /* next key */ }
  }
  return false;
}

let inflight = 0;
const waiting: (() => void)[] = [];
async function admit(): Promise<boolean> {
  if (inflight < MAX_INFLIGHT) { inflight++; return true; }
  if (waiting.length >= MAX_QUEUE) return false;
  return await new Promise<boolean>((resolve) => {
    const go = () => { clearTimeout(t); inflight++; resolve(true); };
    const t = setTimeout(() => { waiting.splice(waiting.indexOf(go), 1); resolve(false); }, QUEUE_WAIT_MS);
    waiting.push(go);
  });
}
function release() { inflight--; waiting.shift()?.(); }

Deno.serve(async (req: Request) => {
  if (!(await fromGateway(req))) return j(403, "forbidden");
  const url = new URL(req.url);
  if (url.pathname === "/_internal/health") return Response.json({ ok: true, inflight, queued: waiting.length });
  const slug = url.pathname.split("/")[1] ?? "";
  if (!SLUG.test(slug)) return j(404, "not_found");

  let man: Record<string, Fn>, env: Env;
  try { [man, env] = await Promise.all([readJSON<Record<string, Fn>>(`${FN}/manifest.json`), readJSON<Env>("/srv/fn/env.json")]); }
  catch { return j(503, "not_ready"); }
  const f = Object.hasOwn(man, slug) ? man[slug] : undefined;
  if (!f || !VER.test(String(f.version))) return j(404, "not_found");
  // Only an explicit false turns the check off: a manifest entry without the field is checked.
  if (f.verify_jwt !== false && !(await verifyJWT(req, env))) return j(401, "invalid_jwt");

  if (!(await admit())) return j(429, "too_many_requests");
  try {
    const dir = `${FN}/${slug}/${f.version}`;
    let maybeEszip: Uint8Array;
    try { maybeEszip = await Deno.readFile(`${dir}/bundle.eszip`); } catch { return j(404, "not_found"); }
    const envVars = { ...env.vars, SUPABASE_FUNCTION_SLUG: slug };
    const w = await EdgeRuntime.userWorkers.create({
      servicePath: dir, // never a source directory: maybeEszip is always set, so nothing is bundled from disk
      maybeEszip,
      maybeEntrypoint: ENTRY,
      poolKey: `${env.ref}:${slug}:${f.version}:${env.gen}`,
      envVars: Object.entries(envVars),
      ...LIMITS,
      noModuleCache: false,
      allowRemoteModules: false,
      forceCreate: false,
      context: { projectRef: env.ref },
      tmpFsConfig: { quota: TMP_QUOTA },
      permissions: {
        allow_env: [], // [] = all: a worker's environment is the map passed above, nothing of the container's
        allow_net: [], // [] = all: the functions network is the destination control
        allow_read: ["/tmp"], // its own temporary directory; its bundle is read from the eszip
        allow_write: ["/tmp"],
        allow_run: null,
        allow_ffi: null,
        allow_sys: null,
        allow_import: null,
      },
    });
    const fwd = new Request(req);
    fwd.headers.delete(HDR);
    EdgeRuntime.applySupabaseTag(req, fwd);
    return await w.fetch(fwd);
  } catch (e) {
    console.error(`[main] fn=${slug} ${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 300)}`);
    return Response.json({ code: "function_error", kind: e?.constructor?.name, msg: String(e?.message ?? e).slice(0, 300) }, { status: 502 });
  } finally {
    // ponytail: released when the response head arrives, so a streamed body or an upgraded WebSocket no longer
    // counts against the 32; count until body end if long streams must be capped too.
    release();
  }
});
