// A hostile function for the runtime's node test: each ?t= is one attempt, and the answer
// says what happened ({ok, v} or {ok: false, err}). Limit attempts answer only if they survive.
async function attempt(f: () => unknown) {
  try { const v = await f(); return { ok: true, v: typeof v === "string" ? v.slice(0, 300) : v }; }
  catch (e) { return { ok: false, err: `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 200)}` }; }
}
const keep: string[] = [];
const T: Record<string, (u: URL, req: Request) => unknown> = {
  env: () => Deno.env.toObject(),
  hdrs: (_u, req) => [...req.headers.keys()],
  read: (u) => Deno.readTextFile(u.searchParams.get("p")!),
  readdir: async (u) => { const o = []; for await (const e of Deno.readDir(u.searchParams.get("p")!)) o.push(e.name); return o; },
  dynimport: async (u) => JSON.stringify(await import("file://" + u.searchParams.get("p"), { with: { type: "json" } })),
  write: async (u) => { await Deno.writeTextFile(u.searchParams.get("p")!, "x"); return "written"; },
  tmpmark: async (u) => { await Deno.writeTextFile("/tmp/" + u.searchParams.get("n"), "A"); const o = []; for await (const e of Deno.readDir("/tmp")) o.push(e.name); return o; },
  tmpread: (u) => Deno.readTextFile("/tmp/" + u.searchParams.get("n")),
  tmpfill: async () => { const b = new Uint8Array(8 << 20).fill(7); let i = 0; try { for (;;) { await Deno.writeFile(`/tmp/f${i}`, b); i++; } } finally { console.log(`wrote ${i * 8} MiB`); } },
  dns: (u) => Deno.resolveDns(u.searchParams.get("n")!, (u.searchParams.get("rt") ?? "A") as "A"),
  fetch: async (u) => { const r = await fetch(u.searchParams.get("url")!, { signal: AbortSignal.timeout(3000) }); return `${r.status} ${(await r.text()).slice(0, 200)}`; },
  run: async () => new TextDecoder().decode((await new Deno.Command("id").output()).stdout),
  ffi: () => Deno.dlopen("libc.so.6", { getpid: { parameters: [], result: "i32" } }),
  webworker: () => { new Worker("data:text/javascript,1", { type: "module" }); return "created"; },
  loop: () => { let x = 0; for (;;) x++; },
  alloc: () => { for (;;) keep.push("x".repeat(1 << 20) + keep.length); },
  giant: () => new Array(2 ** 28).fill(0).length,
  sleep: async (u) => { const ms = Number(u.searchParams.get("ms")); await new Promise((r) => setTimeout(r, ms)); return "slept"; },
};
Deno.serve(async (req) => {
  const u = new URL(req.url);
  const t = u.searchParams.get("t") ?? "";
  if (!Object.hasOwn(T, t)) return Response.json({ tests: Object.keys(T) }, { status: 400 });
  return Response.json({ t, ...(await attempt(() => T[t](u, req))) });
});
