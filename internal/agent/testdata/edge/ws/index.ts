// A WebSocket echo for the invoke node test; a plain request gets its own
// headers' names and the variable MY_VAR.
Deno.serve((req) => {
  if (req.headers.get("upgrade") === "websocket") {
    const { socket, response } = Deno.upgradeWebSocket(req);
    socket.onmessage = (e) => socket.send(e.data);
    return response;
  }
  return Response.json({ hdrs: [...req.headers.keys()], my: Deno.env.get("MY_VAR") ?? null });
});
