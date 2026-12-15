package gateway

import "html/template"

// The sign-in host's two pages: / — the viewer's projects — and /team — for
// a dashboard admin, the node's people, their access and the invitations,
// with the sheets that change them. Like the gateway's other pages they are a
// constant template with one style and one script, both constants admitted
// by their hashes; the script only folds the sidebar, filters what the page
// already shows and copies the viewer's subject. Without it every page works:
// the sidebar stays open and the sheets open by their fragment (:target).
// Every string of a request or of the dashboard file goes through the
// template's escaping; no element id is built from one. The sheets' forms
// and role selects are autocomplete="off": a browser that restores form
// values on a reload restores them by position, which may be another
// person's or another project's row; each select shows the stored role.

// The colours, sizes and shapes are those of the dashboard the projects open
// in (its light and dark themes, resolved to plain values), and so are its
// body, heading and code fonts, which the sign-in host serves (dashfont.go).
const pickerStyle = `@font-face{font-family:Inter;src:url(/-/font/inter.woff2) format("woff2");font-weight:100 900;font-display:swap}
@font-face{font-family:Manrope;src:url(/-/font/manrope.woff2) format("woff2");font-weight:200 800;font-display:swap}
@font-face{font-family:"Source Code Pro";src:url(/-/font/source-code-pro.woff2) format("woff2");font-weight:200 900;font-display:swap}
:root{color-scheme:light dark;--bg:#fdfdfd;--card:#fff;--fg:#030303;--fg2:#464646;--fg3:#696969;--muted:rgb(3 3 3/.027);--line:rgb(3 3 3/.081);--strong:rgb(3 3 3/.146);--hover:rgb(3 3 3/.298);--field:rgb(0 0 0/.015);--go:#0e7e4e;--go-hover:#007243;--go-fg:#fafcfb;--brand-ink:#097c4f;--brand-line:#16b674;--no:#ab413e;--no-hover:#9d3533;--no-fg:#fff9f8;--ring:rgb(48 186 121/.55);--drop:rgb(0 0 0/.04);--scrim:rgb(0 0 0/.4)}
@media(prefers-color-scheme:dark){:root{--bg:#131413;--card:#181a19;--fg:#edefee;--fg2:#bcbdbc;--fg3:#989a99;--muted:rgb(237 239 238/.033);--line:rgb(237 239 238/.075);--strong:rgb(237 239 238/.135);--hover:rgb(237 239 238/.28);--field:rgb(0 0 0/.12);--go:#006338;--go-hover:#076e43;--go-fg:#edefee;--brand-ink:#85e0ba;--brand-line:#006239;--no:#b54a46;--no-hover:#c35651;--ring:rgb(74 205 139/.55);--drop:rgb(0 0 0/.2);--scrim:rgb(0 0 0/.6)}}
*{box-sizing:border-box}
[hidden]{display:none!important}
html,body{height:100%}
body{margin:0;display:flex;flex-direction:column;background:var(--bg);color:var(--fg);font:14px/1.5 Inter,Circular,custom-font,"Helvetica Neue",Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
code{font:12px/1.5 "Source Code Pro","Office Code Pro",Menlo,monospace;overflow-wrap:anywhere}
a{color:inherit}
:focus-visible{outline:2px solid var(--ring);outline-offset:1px}
h1,h2{font-family:Manrope,Inter,Circular,custom-font,"Helvetica Neue",Helvetica,Arial,sans-serif;font-weight:500;margin:0}
h1{font-size:24px;line-height:32px}
h2{font-size:18px;line-height:28px}
p{margin:0}
.soft{color:var(--fg2)}
.bar{flex:none;display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;min-height:48px;padding:8px 16px;border-bottom:1px solid var(--line)}
.brand{font-weight:500}
.node{padding-left:12px;border-left:1px solid var(--line);color:var(--fg2)}
.who{margin-left:auto;font-size:12px;color:var(--fg2);overflow-wrap:anywhere}
.shell{flex:1;min-height:0;display:flex}
.side{flex:none;display:flex;flex-direction:column;gap:2px;width:208px;padding:12px 8px;border-right:1px solid var(--line);overflow:hidden;transition:width .15s ease-in-out}
.nav{display:flex;align-items:center;gap:12px;width:100%;height:34px;padding:0 10px;font:inherit;color:var(--fg2);white-space:nowrap;text-decoration:none;cursor:pointer;background:none;border:0;border-radius:6px;box-shadow:none}
.nav:hover{color:var(--fg);background:var(--muted)}
.nav[aria-current=page]{color:var(--fg);background:var(--line)}
.i{flex:none}
#fold{margin-top:auto}
.fold .side{width:57px}
.fold .nav span{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
main{flex:1;min-width:0;overflow:auto}
.page{max-width:1200px;margin:0 auto;padding:32px 24px 64px}
.head{display:flex;flex-wrap:wrap;align-items:end;gap:8px}
.head>div{margin-right:auto}
.tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:24px}
.tools .go{margin-left:auto}
input,select{font:inherit;color:inherit;height:34px;min-width:0;padding:0 12px;background:var(--field);border:1px solid var(--strong);border-radius:6px}
select{background:var(--card)}
input::placeholder{color:var(--fg3)}
input:hover,select:hover{border-color:var(--hover)}
#q{width:256px;max-width:100%;height:26px;padding:0 10px;font-size:12px}
button,.btn,.bar a{display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px;font:inherit;font-size:12px;color:var(--fg);white-space:nowrap;text-decoration:none;cursor:pointer;background:var(--card);border:1px solid var(--strong);border-radius:6px;box-shadow:0 1px 3px var(--drop)}
button:hover,.btn:hover,.bar a:hover{background:linear-gradient(var(--muted),var(--muted)) var(--card);border-color:var(--hover)}
.go{border-color:transparent;background:var(--go);color:var(--go-fg)}
.go:hover{background:var(--go-hover);border-color:transparent}
.grid{list-style:none;margin:24px 0 0;padding:0;display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(280px,1fr))}
.card{display:flex;flex-direction:column;gap:2px;min-height:176px;padding:20px;background:var(--card);border:1px solid var(--line);border-radius:6px;text-decoration:none;transition:background .15s ease-in-out,border-color .15s ease-in-out}
.card:hover{background:linear-gradient(var(--muted),var(--muted)) var(--card);border-color:var(--strong)}
.card b{font-weight:400;overflow-wrap:anywhere}
.card code{color:var(--fg3)}
.card .role{margin-top:auto;align-self:start}
.role,.tag{display:inline-flex;font-size:9px;line-height:1;font-weight:500;letter-spacing:.07em;text-transform:uppercase;white-space:nowrap;padding:3px 5.5px;color:var(--fg2);background:var(--card);border:1px solid var(--strong);border-radius:99px}
.role.owner{color:var(--brand-ink);background:rgb(62 207 142/.1);border-color:var(--brand-line)}
.tag{margin-left:8px;vertical-align:middle}
.empty{margin-top:24px;padding:24px;max-width:640px;color:var(--fg2);border:1px dashed var(--strong);border-radius:6px;overflow-wrap:anywhere}
.empty p+p{margin-top:8px}
footer{padding-top:48px;font-size:12px;color:var(--fg3)}
footer button{margin-left:8px}
.note{margin-bottom:24px;padding:12px 16px;color:var(--fg);background:rgb(62 207 142/.1);border:1px solid var(--brand-line);border-radius:6px}
.note.bad{background:rgb(181 74 70/.1);border-color:var(--no)}
table{width:100%;margin-top:16px;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--line);border-radius:6px}
th{padding:12px 16px;text-align:left;font:400 11px/16px "Source Code Pro","Office Code Pro",Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--fg3);border-bottom:1px solid var(--line)}
td{padding:12px 16px;vertical-align:middle;border-top:1px solid var(--line)}
tbody tr:first-child td{border-top:0}
.m{display:flex;align-items:center;gap:12px;min-width:0}
.m>div{min-width:0;overflow-wrap:anywhere}
.m small{display:block;font-size:12px;color:var(--fg3)}
.av{flex:none;display:grid;place-items:center;width:32px;height:32px;font-size:12px;color:var(--fg2);border:1px solid var(--strong);border-radius:50%}
.chips{display:flex;flex-wrap:wrap;gap:4px}
.chip{display:inline-block;max-width:100%;padding:1px 8px;font-size:12px;line-height:18px;color:var(--fg2);background:var(--muted);border:1px solid var(--line);border-radius:99px;overflow-wrap:anywhere}
.chip.owner{color:var(--brand-ink);background:rgb(62 207 142/.1);border-color:var(--brand-line)}
td small{display:block;margin-top:4px;font-size:12px;color:var(--fg3)}
.act{width:1%;text-align:right;white-space:nowrap}
.act form{display:inline}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.sheet{display:none;position:fixed;inset:0;z-index:10}
.sheet:target{display:block}
.scrim{position:absolute;inset:0;background:var(--scrim)}
.panel{position:absolute;top:0;right:0;bottom:0;display:flex;flex-direction:column;width:min(640px,100%);background:var(--card);border-left:1px solid var(--line);box-shadow:-8px 0 24px var(--drop);animation:in .2s ease-out}
@keyframes in{from{transform:translateX(32px);opacity:0}}
.panel>form{flex:1;min-height:0;display:flex;flex-direction:column}
.ph{display:flex;align-items:start;gap:16px;padding:20px 24px;border-bottom:1px solid var(--line)}
.ph>div{flex:1;min-width:0;overflow-wrap:anywhere}
.ph h2{font-size:16px;line-height:24px}
.x{display:grid;place-items:center;width:26px;height:26px;color:var(--fg2);border-radius:6px}
.x:hover{color:var(--fg);background:var(--muted)}
.pb{flex:1;min-height:0;overflow:auto;display:grid;align-content:start;gap:24px;padding:24px}
.pf{display:flex;justify-content:end;gap:8px;padding:12px 24px;border-top:1px solid var(--line)}
label{display:grid;gap:8px;color:var(--fg2)}
.f{display:grid;grid-template-columns:160px minmax(0,1fr);gap:8px 16px;align-items:start;color:var(--fg2)}
.f>span:first-child{padding-top:7px}
.f>*{min-width:0}
.rcs{border:1px solid var(--strong);border-radius:6px}
.rc{display:flex;gap:12px;padding:12px 16px;color:var(--fg);cursor:pointer}
.rc+.rc{border-top:1px solid var(--strong)}
.rc:has(:checked){background:var(--muted)}
.rc input{flex:none;width:16px;height:16px;margin:2px 0 0;padding:0;accent-color:var(--go)}
.rc span span{display:block;color:var(--fg2)}
.rc b{font-weight:400}
.rows form{display:grid;grid-template-columns:minmax(0,1fr) 140px auto;gap:12px;align-items:center;padding:12px 0;border-top:1px solid var(--line)}
.rows form:first-child{border-top:0;padding-top:0}
.rows select{height:26px;padding:0 8px;font-size:12px}
.pn{display:grid;min-width:0;overflow-wrap:anywhere}
.pn code{color:var(--fg3)}
.cost{display:grid;gap:12px;padding:16px;font-size:12px;color:var(--fg2);background:var(--muted);border:1px solid var(--line);border-radius:6px}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:0}
dt{color:var(--fg)}
dd{margin:0}
@media(max-width:640px){html,body{height:auto}body{display:block}.shell{display:block}.side{flex-direction:row;width:auto;padding:8px 12px;border-right:0;border-bottom:1px solid var(--line);overflow-x:auto}.fold .side{width:auto}.fold .nav span{position:static;width:auto;height:auto;clip-path:none}.nav{width:auto}#fold{display:none!important}main{overflow:visible}.page{padding:24px 16px 48px}.who{order:1;flex-basis:100%;margin-left:0}.bar a{margin-left:auto}.card{min-height:128px}#q{width:100%}.tools .go{margin-left:0}thead{display:none}table,tbody,tr,td{display:block}tr{padding:8px 0;border-top:1px solid var(--line)}tbody tr:first-child{border-top:0}td{padding:4px 16px;border:0}.act{width:auto;text-align:left}.f{grid-template-columns:1fr}.f>span:first-child{padding-top:0}.rows form{grid-template-columns:1fr auto}.pn{grid-column:1/-1}}`

const pickerScript = `(function(){var d=document,b=d.body,f=d.getElementById("fold"),q=d.getElementById("q"),c=d.getElementById("copy");
function st(v){try{return v==null?localStorage.getItem("sp-nav"):localStorage.setItem("sp-nav",v)}catch(e){}}
function set(x){b.classList.toggle("fold",x);f.setAttribute("aria-expanded",x?"false":"true")}
set(st()==="1");f.hidden=false;f.onclick=function(){var x=!b.classList.contains("fold");set(x);st(x?"1":"0")};
if(c){c.hidden=false;c.onclick=function(){navigator.clipboard.writeText(d.getElementById("subject").textContent).then(function(){c.textContent="Copied"})}}
if(!q)return;q.hidden=false;q.oninput=function(){var s=q.value.trim().toLowerCase(),n=0;
d.querySelectorAll("[data-find]").forEach(function(e){var h=s&&e.getAttribute("data-find").toLowerCase().indexOf(s)<0;e.hidden=h;if(!h)n++});
d.getElementById("none").hidden=n>0}})()`

var pickerStyleHash, pickerScriptHash = cspHash(pickerStyle), cspHash(pickerScript)

// pickerPolicy is the pages' content policy: their own script and style, a
// font of this origin, and a form to this origin on the Team page only
// (formAction 'self'; 'none' on /).
func pickerPolicy(formAction string) string {
	return "default-src 'none'; script-src " + pickerScriptHash + "; style-src " + pickerStyleHash +
		"; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action " + formAction
}

// adminMemberPath takes the Team page's forms.
const adminMemberPath = "/-/admin/member"

type pickerData struct {
	Who      string // the header's: the session's e-mail, else its name, else its subject
	Subject  string
	Email    string // the session's; "" when its token had none
	Node     string
	Team     bool            // the page is /team
	Admin    bool            // the viewer is a dashboard admin: the sidebar offers Team
	Projects []pickerProject // on /, the viewer's own; sorted by name, then ref
	T        *teamData       // on /team, the Team page
}

type pickerProject struct{ URL, Name, Ref, Role string } // Role: owner | developer | read-only

type teamData struct {
	Token    string         // the form token
	Notice   string         // fixed words of the last change's outcome; "" none
	Failed   bool           // the notice reports a refusal or a failure
	Projects []adminProject // every project of the file; sorted by name, then ref
	People   []teamPerson
	Invites  []teamInvite
	Partial  bool // the sheets offer each person's own projects only (maxTeamForms)
}

type adminProject struct{ Name, Ref string }

// teamPerson is one row of the Team page: a principal that is a member of a
// project or an admin.
type teamPerson struct {
	ID         string // p-<n>: the person's sheet
	Iss, Sub   string
	Email      string // the label of the file; "" unknown
	Initial    string
	Find       string // what the filter matches
	You, Admin bool
	Other      bool              // under an issuer that is not the node's current one
	Access     []teamAccess      // the projects of which they are a member, in the page's order
	More       int               // the access chips not shown (all but two)
	Roles      []teamAccess      // every project of the node; Role "" where none
	roles      map[string]string // ref → role
}

type teamAccess struct{ Name, Ref, Role string } // Role as stored: owner | developer | read_only, or ""

type teamInvite struct{ Email, Initial, Role, Name, Ref, Expires, Find string }

var pickerPage = template.Must(template.New("picker").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{if .Team}}Team{{else}}Projects{{end}}</title><style>` + pickerStyle + `</style>
<header class="bar"><span class="brand">supapace</span><span class="node">{{.Node}}</span><span class="who">Signed in as <bdi>{{.Who}}</bdi></span><a href="/-/auth/logout">Log out</a></header>
<div class="shell"><nav class="side" aria-label="Sections"><a class="nav" href="/"{{if not .Team}} aria-current="page"{{end}}>{{template "i-projects"}}<span>Projects</span></a>{{if .Admin}}<a class="nav" href="/team"{{if .Team}} aria-current="page"{{end}}>{{template "i-team"}}<span>Team</span></a>{{end}}<button id="fold" class="nav" type="button" aria-expanded="true" hidden>{{template "i-fold"}}<span>Collapse menu</span></button></nav>
<main><div class="page">
{{if .Team}}{{template "team" .T}}{{else}}{{template "projects" .}}{{end}}
</div></main></div>
{{with .T}}{{template "sheets" .}}{{end}}
<script>` + pickerScript + `</script>
{{define "projects"}}<div class="head"><div><h1>Projects</h1><p class="soft">{{len .Projects}} project{{if ne (len .Projects) 1}}s{{end}} shared with you on this node</p></div>{{if .Projects}}<input id="q" type="search" placeholder="Search projects" aria-label="Search projects" hidden>{{end}}</div>
{{if .Projects}}<ul class="grid">{{range .Projects}}
<li data-find="{{.Name}} {{.Ref}}"><a class="card" href="{{.URL}}"><b>{{.Name}}</b><code>{{.Ref}}</code><span class="role {{.Role}}">{{template "role" .Role}}</span></a></li>{{end}}
</ul>
<p id="none" class="empty" hidden>No project matches that search.</p>{{else}}<div class="empty">{{if .Email}}<p>No project is shared with <bdi>{{.Email}}</bdi> yet. Ask an admin of this node to invite this address; if you were just invited, reload in a few seconds, and if it is still not shared, log out and sign in again.</p>{{else}}<p>` + textNoProject + `</p>{{end}}{{if .Admin}}<p>As an admin you can give yourself access on the <a href="/team">Team</a> page.</p>{{else if not .Email}}<p>They need your subject, shown at the foot of this page.</p>{{end}}</div>{{end}}
{{if not .Email}}<footer>Your subject at the sign-in service: <code id="subject">{{.Subject}}</code><button id="copy" hidden>Copy</button></footer>{{end}}{{end}}
{{define "team"}}{{if .Notice}}<p class="note{{if .Failed}} bad{{end}}" role="status">{{.Notice}}</p>{{end}}<div class="head"><div><h1>Team</h1><p class="soft">Manage team members and invitations</p></div></div>
<div class="tools"><input id="q" type="search" placeholder="Filter members" aria-label="Filter members" hidden>{{if .Projects}}<a class="btn go" href="#invite">{{template "i-invite"}}Invite member</a>{{end}}</div>
<table><thead><tr><th scope="col">Member</th><th scope="col">Access</th><th scope="col"><span class="vh">Actions</span></th></tr></thead><tbody>{{range .People}}
<tr data-find="{{.Find}}"><td><div class="m"><span class="av" aria-hidden="true">{{.Initial}}</span><div>{{if .Email}}<bdi>{{.Email}}</bdi>{{else}}<code>{{.Sub}}</code>{{end}}{{if .You}}<span class="tag">you</span>{{end}}{{if .Admin}}<span class="tag">admin</span>{{end}}{{if .Other}}<span class="tag">earlier sign-in service</span>{{end}}{{if not .Email}}<small>has not signed in since e-mails are recorded</small>{{end}}</div></div></td>
<td><div class="chips">{{range $i, $a := .Access}}{{if lt $i 2}}<span class="chip {{.Role}}">{{template "role" .Role}} · {{.Name}}</span>{{end}}{{else}}<span class="soft">No access</span>{{end}}{{if .More}}<span class="chip">+{{.More}} more</span>{{end}}</div></td>
<td class="act">{{if $.Projects}}<a class="btn" href="#{{.ID}}">Manage access<span class="vh"> of {{template "label" .}}</span></a>{{end}}</td></tr>{{end}}{{range .Invites}}
<tr data-find="{{.Find}}"><td><div class="m"><span class="av" aria-hidden="true">{{.Initial}}</span><div><bdi>{{.Email}}</bdi><span class="tag">invited</span></div></div></td>
<td><div class="chips"><span class="chip {{.Role}}">{{template "role" .Role}} · {{.Name}}</span></div><small>Invitation expires {{.Expires}}</small></td>
<td class="act"><form method="post" action="` + adminMemberPath + `"><input type="hidden" name="token" value="{{$.Token}}"><input type="hidden" name="ref" value="{{.Ref}}"><input type="hidden" name="email" value="{{.Email}}"><input type="hidden" name="role" value="none"><button>Cancel invitation<span class="vh"> of {{.Email}} to {{.Name}}</span></button></form></td></tr>{{end}}
</tbody></table>
<p id="none" class="empty" hidden>No member matches that filter.</p>{{if not .Projects}}<p class="empty">This node has no project yet.</p>{{end}}{{end}}
{{define "sheets"}}{{if .Projects}}{{$tok := .Token}}<div class="sheet" id="invite" role="dialog" aria-labelledby="invite-t"><a class="scrim" href="#" tabindex="-1" aria-label="Close"></a><div class="panel"><form method="post" action="` + adminMemberPath + `" autocomplete="off"><input type="hidden" name="token" value="{{$tok}}">
<div class="ph"><div><h2 id="invite-t">Invite a team member</h2><p class="soft">No mail is sent: tell them to sign in at this address.</p></div><a class="x" href="#" aria-label="Close">{{template "i-x"}}</a></div>
<div class="pb"><div class="f" role="radiogroup" aria-labelledby="role-t"><span id="role-t">Role</span><div class="rcs"><label class="rc"><input type="radio" name="role" value="owner"><span><b>Owner</b><span>` + textRoleOwner + `</span></span></label><label class="rc"><input type="radio" name="role" value="developer" checked><span><b>Developer</b><span>` + textRoleDeveloper + `</span></span></label><label class="rc"><input type="radio" name="role" value="read_only"><span><b>Read-only</b><span>` + textRoleReadOnly + `</span></span></label></div></div>
<label class="f"><span>Project</span><select name="ref">{{range .Projects}}<option value="{{.Ref}}">{{.Name}} ({{.Ref}})</option>{{end}}</select></label>
<label class="f"><span>E-mail address</span><input type="email" name="email" required maxlength="254" placeholder="name@company.example" autocomplete="off" spellcheck="false"></label>
<p class="soft">` + textInviteMember + `</p></div>
<div class="pf"><a class="btn" href="#">Cancel</a><button class="go">Send invitation</button></div></form></div></div>{{$ps := .Projects}}{{range .People}}{{$p := .}}
<div class="sheet" id="{{.ID}}" role="dialog" aria-labelledby="{{.ID}}-t"><a class="scrim" href="#" tabindex="-1" aria-label="Close"></a><div class="panel">
<div class="ph"><div><h2 id="{{.ID}}-t">Manage access — {{template "label" .}}</h2><p class="soft">Each project is saved on its own: Save changes that project's role and nothing else.</p></div><a class="x" href="#" aria-label="Close">{{template "i-x"}}</a></div>
<div class="pb"><div class="rows">{{range .Roles}}<form method="post" action="` + adminMemberPath + `" autocomplete="off"><input type="hidden" name="token" value="{{$tok}}"><input type="hidden" name="ref" value="{{.Ref}}"><input type="hidden" name="issuer" value="{{$p.Iss}}"><input type="hidden" name="subject" value="{{$p.Sub}}"><span class="pn"><b>{{.Name}}</b><code>{{.Ref}}</code></span><select name="role" aria-label="Role in {{.Name}}" autocomplete="off"><option value="none"{{if not .Role}} selected{{end}}>No access</option><option value="read_only"{{if eq .Role "read_only"}} selected{{end}}>Read-only</option><option value="developer"{{if eq .Role "developer"}} selected{{end}}>Developer</option><option value="owner"{{if eq .Role "owner"}} selected{{end}}>Owner</option></select><button>Save<span class="vh"> the role in {{.Name}}</span></button></form>{{end}}</div>{{if $.Partial}}<p class="soft">This node has too many people and projects to list every project here: give access to another project with Invite member.</p>{{end}}
<div class="cost"><p>` + textCostIntro + `</p><dl><dt>Owner</dt><dd>` + textCostOwner + `</dd><dt>Developer</dt><dd>` + textCostDeveloper + `</dd><dt>Read-only</dt><dd>` + textCostReadOnly + `</dd></dl><p>` + textLowered + `</p></div></div>
<div class="pf"><a class="btn" href="#">Close</a></div></div></div>{{end}}{{end}}{{end}}
{{define "label"}}{{if .Email}}{{.Email}}{{else}}{{.Sub}}{{end}}{{end}}
{{define "role"}}{{if eq . "owner"}}Owner{{else if eq . "developer"}}Developer{{else}}Read-only{{end}}{{end}}
{{define "i-projects"}}<svg class="i" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>{{end}}
{{define "i-team"}}<svg class="i" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>{{end}}
{{define "i-fold"}}<svg class="i" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 3v18"/></svg>{{end}}
{{define "i-invite"}}<svg class="i" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6M22 11h-6"/></svg>{{end}}
{{define "i-x"}}<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>{{end}}
`))

// The roles in one line each, as the invitation sheet offers them.
const (
	textRoleOwner     = "Reads and writes everything, can reveal the project's secret key and can reset its database password."
	textRoleDeveloper = "Reads and writes everything, and can reveal the project's secret key."
	textRoleReadOnly  = "Reads, and changes nothing."
)

// What a removal or a lowered role also changes: what the daemon's member
// change replaces and ends, and what stays valid.
const (
	textCostIntro     = "Removing access, or lowering a role, does this to what that role was given:"
	textDBKnown       = `The database password this person knows stays valid: an owner can change it with "Reset database password" under Database Settings in the dashboard.`
	textCostOwner     = "The project's secret key is replaced: anything that uses the old one stops working until it is given the new one. " + textDBKnown
	textCostDeveloper = textDBKnown + " The project's secret key, which a developer can read, stays valid until the platform's operator rotates it."
	textCostReadOnly  = "The read-only database password is replaced, and the open sessions and scheduled jobs of the read-only login end, for every read-only member."
	textInviteMember  = "If this address already has a role in the project, the role changes at once; a lower role changes what the former one was given as Manage access says. If the node has not recorded this address for a member yet, the invitation gives that member the role the next time they sign in with it, in the same way."
	textLowered       = "Lowering a role does the same to what the former role could see. Granting or raising a role replaces nothing. A change of role and a removal both end the MCP tokens issued to that person for the project."
)
