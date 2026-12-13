package gateway

import "html/template"

// The sign-in host's page: the viewer's projects, and for a dashboard admin
// the members of every project of the node. Like the gateway's other pages
// it is a constant template with one style and one script, both constants
// admitted by their hashes; the script only filters what the page already
// shows and copies the viewer's subject. Every string of a request or of the
// dashboard file goes through the template's escaping.

// The colours, sizes and shapes are those of the dashboard the projects open
// in (its light and dark themes, resolved to plain values), and so are its
// body, heading and code fonts, which the sign-in host serves (dashfont.go).
const pickerStyle = `@font-face{font-family:Inter;src:url(/-/font/inter.woff2) format("woff2");font-weight:100 900;font-display:swap}
@font-face{font-family:Manrope;src:url(/-/font/manrope.woff2) format("woff2");font-weight:200 800;font-display:swap}
@font-face{font-family:"Source Code Pro";src:url(/-/font/source-code-pro.woff2) format("woff2");font-weight:200 900;font-display:swap}
:root{color-scheme:light dark;--bg:#fdfdfd;--card:#fff;--fg:#030303;--fg2:#464646;--fg3:#696969;--muted:rgb(3 3 3/.027);--line:rgb(3 3 3/.081);--strong:rgb(3 3 3/.146);--hover:rgb(3 3 3/.298);--field:rgb(0 0 0/.015);--go:#0e7e4e;--go-hover:#007243;--go-fg:#fafcfb;--brand-ink:#097c4f;--brand-line:#16b674;--no:#ab413e;--no-hover:#9d3533;--no-fg:#fff9f8;--ring:rgb(48 186 121/.55);--drop:rgb(0 0 0/.04)}
@media(prefers-color-scheme:dark){:root{--bg:#131413;--card:#181a19;--fg:#edefee;--fg2:#bcbdbc;--fg3:#989a99;--muted:rgb(237 239 238/.033);--line:rgb(237 239 238/.075);--strong:rgb(237 239 238/.135);--hover:rgb(237 239 238/.28);--field:rgb(0 0 0/.12);--go:#006338;--go-hover:#076e43;--go-fg:#edefee;--brand-ink:#85e0ba;--brand-line:#006239;--no:#b54a46;--no-hover:#c35651;--ring:rgb(74 205 139/.55);--drop:rgb(0 0 0/.2)}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 Inter,Circular,custom-font,"Helvetica Neue",Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
code{font:12px/1.5 "Source Code Pro","Office Code Pro",Menlo,monospace;overflow-wrap:anywhere}
a{color:inherit}
:focus-visible{outline:2px solid var(--ring);outline-offset:1px}
h1,h2{font-family:Manrope,Inter,Circular,custom-font,"Helvetica Neue",Helvetica,Arial,sans-serif;font-weight:500;margin:0}
h1{font-size:24px;line-height:32px}
h2{font-size:18px;line-height:28px}
p{margin:0}
.soft{color:var(--fg2)}
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;min-height:48px;padding:8px 16px;border-bottom:1px solid var(--line)}
.brand{font-weight:500}
.node{padding-left:12px;border-left:1px solid var(--line);color:var(--fg2)}
.who{margin-left:auto;font-size:12px;color:var(--fg2)}
main{max-width:1200px;margin:0 auto;padding:32px 24px 64px}
.head{display:flex;flex-wrap:wrap;align-items:end;gap:8px}
.head div{margin-right:auto}
input,select{font:inherit;color:inherit;height:34px;min-width:0;padding:0 12px;background:var(--field);border:1px solid var(--strong);border-radius:6px}
select{background:var(--card)}
input::placeholder{color:var(--fg3)}
input:hover,select:hover{border-color:var(--hover)}
#q{width:256px;max-width:100%;height:26px;padding:0 10px;font-size:12px}
button,.btn,.bar a,.rm>summary{display:inline-flex;align-items:center;height:26px;padding:0 10px;font:inherit;font-size:12px;color:var(--fg);white-space:nowrap;text-decoration:none;cursor:pointer;background:var(--card);border:1px solid var(--strong);border-radius:6px;box-shadow:0 1px 3px var(--drop)}
button:hover,.btn:hover,.bar a:hover,.rm>summary:hover{background:linear-gradient(var(--muted),var(--muted)) var(--card);border-color:var(--hover)}
.go,.no{border-color:transparent}
.go{background:var(--go);color:var(--go-fg)}
.go:hover{background:var(--go-hover);border-color:transparent}
.no{background:var(--no);color:var(--no-fg)}
.no:hover{background:var(--no-hover);border-color:transparent}
.grid{list-style:none;margin:24px 0 0;padding:0;display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(280px,1fr))}
.card{display:flex;flex-direction:column;gap:2px;min-height:176px;padding:20px;background:var(--card);border:1px solid var(--line);border-radius:6px;text-decoration:none;transition:background .15s ease-in-out,border-color .15s ease-in-out}
.card:hover{background:linear-gradient(var(--muted),var(--muted)) var(--card);border-color:var(--strong)}
.card b,.proj>summary b{font-weight:400;overflow-wrap:anywhere}
.card code{color:var(--fg3)}
.card .role{margin-top:auto;align-self:start}
.role,.tag{display:inline-flex;font-size:9px;line-height:1;font-weight:500;letter-spacing:.07em;text-transform:uppercase;white-space:nowrap;padding:3px 5.5px;color:var(--fg2);background:var(--card);border:1px solid var(--strong);border-radius:99px}
.role.owner{color:var(--brand-ink);background:rgb(62 207 142/.1);border-color:var(--brand-line)}
.tag{margin-left:8px;vertical-align:middle}
.empty{margin-top:24px;padding:24px;max-width:640px;color:var(--fg2);border:1px dashed var(--strong);border-radius:6px}
.empty p+p{margin-top:8px}
#access{margin-top:48px;padding-top:32px;border-top:1px solid var(--line)}
#access>p{max-width:640px;margin-top:4px}
#access>.proj+p{margin-top:16px}
#access>.note{margin-top:16px;padding:12px 16px;color:var(--fg);background:rgb(62 207 142/.1);border:1px solid var(--brand-line);border-radius:6px}
#access>.note.bad{background:rgb(181 74 70/.1);border-color:var(--no)}
.grant{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,3fr) minmax(0,2fr) auto;gap:12px;align-items:end;margin-top:24px;padding:20px;background:var(--card);border:1px solid var(--line);border-radius:6px}
.grant .go{height:34px;padding:0 12px;font-size:14px}
label{display:grid;gap:8px;color:var(--fg2)}
label>*{color:var(--fg);width:100%}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;max-width:640px;margin:16px 0 0;font-size:12px;color:var(--fg2)}
dd{margin:0;color:var(--fg3)}
.proj{margin-top:12px;background:var(--card);border:1px solid var(--line);border-radius:6px}
.proj>summary{list-style:none;display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 12px;padding:12px 20px;cursor:pointer}
.proj>summary::-webkit-details-marker{display:none}
.proj>summary::before{content:"";align-self:center;padding:2.5px;border:solid var(--fg3);border-width:0 1.5px 1.5px 0;transform:rotate(-45deg)}
.proj[open]>summary::before{transform:rotate(45deg)}
.proj>summary .soft:last-child{margin-left:auto;font-size:12px;color:var(--fg3)}
.members{list-style:none;margin:0;padding:0}
.members li{display:grid;grid-template-columns:1fr auto auto;gap:8px 12px;align-items:center;padding:12px 20px;border-top:1px solid var(--line)}
.members form{display:flex;align-items:center;gap:8px}
.members select{height:26px;padding:0 8px;font-size:12px}
.rm>summary{list-style:none}
.rm>summary::-webkit-details-marker{display:none}
.rm[open]{grid-column:1/-1;padding:16px;background:var(--muted);border:1px solid var(--line);border-radius:6px}
.rm[open]>summary{height:auto;padding:0;font-size:14px;font-weight:500;background:none;border:0;box-shadow:none}
.rm form{display:grid;gap:12px;max-width:640px;margin-top:8px;color:var(--fg2)}
.rm button{justify-self:start}
footer{max-width:1200px;margin:0 auto;padding:0 24px 48px;font-size:12px;color:var(--fg3)}
footer button{margin-left:8px}
@media(max-width:640px){main{padding:24px 16px 48px}footer{padding:0 16px 32px}.who{margin-left:0;margin-right:auto}.card{min-height:128px}.grant{grid-template-columns:1fr}.members li{grid-template-columns:1fr}.members form{flex-wrap:wrap}#q{width:100%}}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}`

const pickerScript = `(function(){var d=document,q=d.getElementById("q"),c=d.getElementById("copy");
if(c){c.hidden=false;c.onclick=function(){navigator.clipboard.writeText(d.getElementById("subject").textContent).then(function(){c.textContent="Copied"})}}
if(!q)return;q.hidden=false;q.oninput=function(){var s=q.value.trim().toLowerCase(),n=0;
d.querySelectorAll("[data-find]").forEach(function(e){var h=s&&e.getAttribute("data-find").toLowerCase().indexOf(s)<0;e.hidden=h;if(!h)n++});
d.getElementById("none").hidden=n>0}})()`

var pickerStyleHash, pickerScriptHash = cspHash(pickerStyle), cspHash(pickerScript)

// pickerPolicy is the page's content policy: its own script and style, a
// font of this origin, and a form to this origin for an admin only
// (formAction 'self'; 'none' otherwise).
func pickerPolicy(formAction string) string {
	return "default-src 'none'; script-src " + pickerScriptHash + "; style-src " + pickerStyleHash +
		"; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action " + formAction
}

// adminMemberPath takes the admin's forms.
const adminMemberPath = "/-/admin/member"

type pickerData struct {
	Name, Subject, Node string
	Projects            []pickerProject // the viewer's own; sorted by name, then ref
	Admin               *pickerAdmin    // nil unless the viewer is an admin
}

type pickerProject struct{ URL, Name, Ref, Role string } // Role: owner | developer | read-only

type pickerAdmin struct {
	Token    string         // the form token
	Notice   string         // fixed words of the last change's outcome; "" none
	Failed   bool           // the notice reports a refusal or a failure
	Projects []adminProject // every project of the file; sorted by name, then ref
}

type adminProject struct {
	Name, Ref string
	Members   []adminMember // owners first, then developers, then read-only; by subject within a role
}

type adminMember struct {
	Iss, Sub, Role string // Role as stored: owner | developer | read_only
	Other          bool   // a member under an issuer that is not the node's current one
	You            bool   // the viewer
}

var pickerPage = template.Must(template.New("picker").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Projects</title><style>` + pickerStyle + `</style>
<header class="bar"><span class="brand">supapace</span><span class="node">{{.Node}}</span>{{if .Name}}<span class="who">Signed in as <bdi>{{.Name}}</bdi></span>{{end}}<a href="/-/auth/logout">Log out</a></header>
<main>
<div class="head"><div><h1>Projects</h1><p class="soft">{{len .Projects}} project{{if ne (len .Projects) 1}}s{{end}} shared with you on this node</p></div>{{if or .Projects .Admin}}<input id="q" type="search" placeholder="Search projects" aria-label="Search projects" hidden>{{end}}{{if .Admin}}<a class="btn" href="#access">Manage access</a>{{end}}</div>
{{if .Projects}}<ul class="grid">{{range .Projects}}
<li data-find="{{.Name}} {{.Ref}}"><a class="card" href="{{.URL}}"><b>{{.Name}}</b><code>{{.Ref}}</code><span class="role {{.Role}}">{{template "role" .Role}}</span></a></li>{{end}}
</ul>
<p id="none" class="empty" hidden>No project matches that search.</p>{{else}}<div class="empty"><p>` + textNoProject + `</p>{{if .Admin}}<p>As an admin you can give yourself access below.</p>{{else}}<p>They need your subject, shown at the foot of this page.</p>{{end}}</div><p id="none" hidden></p>{{end}}
{{with .Admin}}<section id="access">
<h2>Access</h2>
<p class="soft">You are an admin of this node. You decide who can open each project, and what they can do in it.</p>
{{if .Notice}}<p class="note{{if .Failed}} bad{{end}}" role="status">{{.Notice}}</p>{{end}}
{{if .Projects}}<form class="grant" method="post" action="` + adminMemberPath + `"><input type="hidden" name="token" value="{{.Token}}">
<label>Project<select name="ref">{{range .Projects}}<option value="{{.Ref}}">{{.Name}} ({{.Ref}})</option>{{end}}</select></label>
<label>Person's subject<input name="subject" required maxlength="255" autocomplete="off" spellcheck="false"></label>
<label>Role<select name="role"><option value="owner">Owner</option><option value="developer" selected>Developer</option><option value="read_only">Read-only</option></select></label>
<button class="go">Grant access</button></form>
<dl><dt>Subject</dt><dd>How the sign-in service names a person. They find theirs at the foot of this page after signing in.</dd><dt>Owner</dt><dd>Reads and writes everything, and can reveal the project's secret key.</dd><dt>Developer</dt><dd>Reads and writes everything, but cannot reveal the secret key.</dd><dt>Read-only</dt><dd>Reads, and changes nothing.</dd></dl>
{{$token := .Token}}{{range .Projects}}{{$p := .}}<details class="proj" data-find="{{.Name}} {{.Ref}}"><summary><b>{{.Name}}</b><code class="soft">{{.Ref}}</code><span class="soft">{{if not .Members}}No members{{else if eq (len .Members) 1}}1 member{{else}}{{len .Members}} members{{end}}</span></summary>
{{if .Members}}<ul class="members">{{range .Members}}
<li><span><code>{{.Sub}}</code>{{if .You}}<span class="tag">you</span>{{end}}{{if .Other}}<span class="tag">earlier sign-in service</span>{{end}}</span>
<form method="post" action="` + adminMemberPath + `"><input type="hidden" name="token" value="{{$token}}"><input type="hidden" name="ref" value="{{$p.Ref}}"><input type="hidden" name="issuer" value="{{.Iss}}"><input type="hidden" name="subject" value="{{.Sub}}"><select name="role" aria-label="Role of {{.Sub}}"><option value="owner"{{if eq .Role "owner"}} selected{{end}}>Owner</option><option value="developer"{{if eq .Role "developer"}} selected{{end}}>Developer</option><option value="read_only"{{if eq .Role "read_only"}} selected{{end}}>Read-only</option></select><button aria-label="Change role of {{.Sub}}">Change role</button></form>
<details class="rm"><summary>Remove<span class="vh"> {{.Sub}}</span></summary><form method="post" action="` + adminMemberPath + `"><input type="hidden" name="token" value="{{$token}}"><input type="hidden" name="ref" value="{{$p.Ref}}"><input type="hidden" name="issuer" value="{{.Iss}}"><input type="hidden" name="subject" value="{{.Sub}}"><input type="hidden" name="role" value="none"><p>This person can no longer open <b>{{$p.Name}}</b>. {{template "cost" .Role}}</p><button class="no">Remove access</button></form></details></li>{{end}}
</ul>{{end}}</details>{{end}}
<p class="soft">` + textLowered + `</p>{{else}}<p>This node has no project yet.</p>{{end}}
</section>{{end}}
</main>
<footer>Your subject at the sign-in service: <code id="subject">{{.Subject}}</code><button id="copy" hidden>Copy</button></footer>
<script>` + pickerScript + `</script>
{{define "role"}}{{if eq . "owner"}}Owner{{else if eq . "developer"}}Developer{{else}}Read-only{{end}}{{end}}
{{define "cost"}}{{if eq . "owner"}}` + textCostOwner + `{{else if eq . "developer"}}` + textCostDeveloper + `{{else}}` + textCostReadOnly + `{{end}}{{end}}
`))

// What a removal or a lowered role also changes: what the daemon's member
// change replaces and ends.
const (
	textCostOwner     = "The project's secret key and the database password that role was given are replaced: anything that uses the old ones stops working until it is given the new ones."
	textCostDeveloper = "The database password that role was given is replaced: anything that connects with the old one stops working until it is given the new one. The secret key stays."
	textCostReadOnly  = "The read-only database password is replaced, and the open sessions and scheduled jobs of the read-only login end, for every read-only member."
	textLowered       = "Lowering a role does the same to what the former role could see. Granting or raising a role replaces nothing. A change of role and a removal both end the MCP tokens issued to that person for the project."
)
