PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>p2pssh</title><style>
:root{--side:#12343b;--bg:#f4f7f7;--card:#fff;--ink:#142124;--mute:#617277;--mine:#cdeee4;--line:#dbe4e5;--go:#0f7a68;--warn:#e8a317;color-scheme:light}
@media(prefers-color-scheme:dark){:root{--side:#0e262c;--bg:#131b1d;--card:#1d282b;--ink:#e7eeef;--mute:#93a5a9;--mine:#17493f;--line:#2c3a3e;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;height:100vh;display:grid;grid-template-columns:290px 1fr;font:15px/1.45 "Segoe UI Variable","Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--ink)}
button,input{font:inherit;border-radius:8px;border:1px solid var(--line);padding:9px 14px;background:var(--card);color:var(--ink)}
button{cursor:pointer;font-weight:600}.go{background:var(--go);border-color:var(--go);color:#fff}button:disabled{opacity:.45;cursor:default}:focus-visible{outline:3px solid var(--warn)}
aside{background:var(--side);color:#e8f1f2;display:flex;flex-direction:column;min-height:0;padding:16px;gap:12px}
#peers{flex:1;overflow:auto}.peer{display:block;width:100%;text-align:left;background:none;border:0;color:inherit;margin-bottom:2px}.peer.on{background:#ffffff1f}
.peer small{display:block;font-weight:400;opacity:.7}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#6d868b;margin-right:8px}.dot.up{background:#4ade9b}
aside form{display:flex;gap:6px}aside input{min-width:0;flex:1}
main{display:flex;flex-direction:column;min-width:0;min-height:0}header{display:flex;gap:12px;align-items:center;padding:12px 20px;background:var(--card);border-bottom:1px solid var(--line)}
header div{flex:1;min-width:0}header b{font-size:18px}header small{display:block;color:var(--mute)}
#log{flex:1;overflow:auto;padding:20px;display:flex;flex-direction:column;gap:6px}#log.drag{outline:3px dashed var(--go);outline-offset:-10px}
.m{max-width:min(68%,520px);background:var(--card);padding:8px 12px;border-radius:14px 14px 14px 3px;align-self:flex-start;overflow-wrap:anywhere;white-space:pre-wrap}
.m.mine{align-self:flex-end;background:var(--mine);border-radius:14px 14px 3px 14px}.m small{color:var(--mute);margin-left:10px;font-size:11px}.note,.empty{align-self:center;color:var(--mute);text-align:center}.empty{margin:auto;max-width:340px}
progress{width:220px;max-width:100%;accent-color:var(--go);display:block}
#bar{display:flex;gap:8px;padding:12px 20px;background:var(--card)}#text{flex:1;min-width:0}
dialog{border:0;border-radius:16px;padding:24px;max-width:420px;background:var(--card);color:var(--ink)}dialog::backdrop{background:#0009}
.blocks{display:grid;grid-template-columns:repeat(8,1fr);gap:4px;margin:12px 0}.blocks i{height:26px;border-radius:5px}
code{word-break:break-all;font-size:12px}.row{display:flex;gap:8px;justify-content:flex-end;margin-top:18px}
#err{position:fixed;right:16px;top:16px;max-width:360px;background:#a8322a;color:#fff;padding:12px 16px;border-radius:10px;z-index:2}
@media(max-width:640px){body{grid-template-columns:1fr;grid-template-rows:38vh 1fr}main{height:62vh}}
</style></head><body>
<aside><button class="peer" id="me"></button><div id="peers"></div>
<form id="add"><input id="addr" placeholder="IP:port" aria-label="Their IP address and port"><button>Connect</button></form></aside>
<main><header><div><b id="who">p2pssh</b><small id="sub"></small></div><button id="conn" hidden>Connect</button></header>
<div id="log"></div>
<form id="bar"><button type="button" id="attach">Send file</button><input type="file" id="pick" hidden><input id="text" placeholder="Write a message" autocomplete="off" aria-label="Message"><button class="go">Send</button></form></main>
<dialog id="ask"></dialog><dialog id="nm"></dialog><div id="err" hidden></div>
<script>
const $=i=>document.getElementById(i),token=new URLSearchParams(location.search).get("t");
let S={peers:[],items:[],asks:[],me:{}},cur=null,asked=null,last="",named=false;const busy=new Set();
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e};
function fail(m){$("err").textContent=m;$("err").hidden=false;clearTimeout(fail.t);fail.t=setTimeout(()=>$("err").hidden=true,6000)}
async function post(path,body,q=""){try{const r=await fetch(path+"?t="+token+q,{method:"POST",body});const d=await r.json();if(!r.ok)throw Error(d.error);return d}catch(e){fail(e.message)}}
function blocks(fp){const d=el("div","blocks"),s=fp.replace("SHA256:","");for(let i=0;i<16;i++){const b=el("i"),n=s.charCodeAt(i*2)*31+s.charCodeAt(i*2+1);b.style.background=`hsl(${n*47%360} 60% ${38+n%3*12}%)`;d.append(b)}return d}
function card(title,fp){const d=$("ask");d.replaceChildren(el("h3","",title),blocks(fp),el("code","",fp));return d}
function buttons(d,list){const r=el("div","row");for(const[label,cls,fn]of list){const b=el("button",cls,label);b.onclick=fn;r.append(b)}d.append(r);d.showModal()}
function prompts(){const a=S.asks[0],d=$("ask");if(!a){if(asked){d.close();asked=null}return}if(asked===a.key)return;d.close();asked=a.key;
const reply=yes=>post("/answer",JSON.stringify({key:a.key,yes}));
if(a.type==="trust"){card("Do you trust "+a.name+"?",a.fp).append(el("p","","Call or meet them and check that these colours and this code match the ones on their screen."));buttons(d,[["Don't trust","",()=>reply(false)],["They match, trust","go",()=>reply(true)]])}
else{d.replaceChildren(el("h3","",a.name+" wants to send you a file"),el("p","",a.file+"  ("+(a.size/1048576).toFixed(2)+" MB)"));buttons(d,[["Decline","",()=>reply(false)],["Accept","go",()=>reply(true)]])}}
function nameDialog(first){const d=$("nm"),i=el("input");i.value=S.me.name;i.maxLength=32;i.style.cssText="width:100%;margin-top:10px";i.setAttribute("aria-label","Your name");
const save=async()=>{if(await post("/rename",JSON.stringify({name:i.value})))d.close()};i.onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();save()}};
d.replaceChildren(el("h3","",first?"Welcome! What should we call you?":"Change your name"),el("p","",first?"People on your network will see this name. You can change it later by clicking your name at the top left.":"This is how others on your network see you."),i);
buttons(d,first?[["Continue","go",save]]:[["Cancel","",()=>d.close()],["Save","go",save]]);i.select()}
function draw(){const me=S.me;if(me.first&&!named){named=true;nameDialog(true)}$("me").replaceChildren(el("b","",me.name),el("small","","Port "+me.port+". Change name, safety code"));
$("peers").replaceChildren(...S.peers.map(p=>{const b=el("button","peer"+(p.id===cur?" on":""));b.append(el("span","dot"+(p.online?" up":"")),p.name,el("small","",(p.trusted?"Trusted":"Not verified yet")+(p.connected?", chatting":"")));b.onclick=()=>{cur=p.id;draw();if(p.addr&&!p.connected&&!busy.has(p.id)){busy.add(p.id);connect(p.addr,p.name).finally(()=>busy.delete(p.id))}};return b}));
if(!S.peers.length)$("peers").append(el("small","","Looking for people nearby. Open p2pssh on the other device, on the same Wi-Fi. You can also connect by IP:port below."));
const p=S.peers.find(x=>x.id===cur);$("who").textContent=p?p.name:"p2pssh";$("sub").textContent=p?(p.trusted?"Encrypted, key trusted":"Key not verified yet"):"";
$("conn").hidden=!p||p.connected||!p.addr;$("text").disabled=!p||!p.connected;$("attach").disabled=!p;
const items=S.items.filter(i=>i.peer===cur),key=cur+JSON.stringify(items)+!!p;if(key!==last){last=key;
$("log").replaceChildren(...items.map(i=>{if(i.kind==="note")return el("div","note",i.text);const m=el("div","m"+(i.kind.endsWith("out")?" mine":""),i.text);
if(i.kind.startsWith("file")){const g=el("progress");g.max=100;g.value=i.pct;m.append(g,el("div","",i.status))}m.append(el("small","",i.time));return m}));
if(!items.length)$("log").append(el("div","empty",p?"Press Connect to chat, or drop a file here to send it.":"Choose someone on the left to start."));$("log").scrollTop=1e9}prompts()}
async function connect(addr,name){const r=await post("/connect",JSON.stringify({addr,name}));if(r){cur=r.id;draw()}}
function upload(f){const p=S.peers.find(x=>x.id===cur);if(f&&p)post("/file",f,`&peer=${encodeURIComponent(cur)}&name=${encodeURIComponent(f.name)}&addr=${encodeURIComponent(p.addr)}`)}
$("add").onsubmit=e=>{e.preventDefault();connect($("addr").value.trim())};
$("conn").onclick=()=>{const p=S.peers.find(x=>x.id===cur);connect(p.addr,p.name)};
$("bar").onsubmit=async e=>{e.preventDefault();const t=$("text").value;if(t&&await post("/say",JSON.stringify({peer:cur,text:t})))$("text").value=""};
$("attach").onclick=()=>$("pick").click();$("pick").onchange=e=>{upload(e.target.files[0]);e.target.value=""};
$("log").ondragover=e=>{e.preventDefault();$("log").classList.add("drag")};$("log").ondragleave=()=>$("log").classList.remove("drag");
$("log").ondrop=e=>{e.preventDefault();$("log").classList.remove("drag");upload(e.dataTransfer.files[0])};
$("me").onclick=()=>{const d=card("Your safety code",S.me.fp);d.append(el("p","","Received files are saved in "+S.me.downloads));buttons(d,[["Change name","",()=>{d.close();nameDialog(false)}],["Close","go",()=>d.close()]])};
$("ask").oncancel=e=>e.preventDefault();
new EventSource("/events?t="+token).onmessage=e=>{S=JSON.parse(e.data);draw()};
</script></body></html>"""