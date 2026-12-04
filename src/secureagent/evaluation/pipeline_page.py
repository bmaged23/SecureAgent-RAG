"""docs/pipeline.html: a clickable version of the request-flow picture (one self-contained file, no network requests, no libraries).

Click a box to read what that control does (taken from docs/ARCHITECTURE.md); press a button to send an ILLUSTRATIVE request through the flow and see where
it stops. The scenarios are drawings of how the design is meant to behave, not measurements; the notes next to them quote the measured numbers and their limits.
GitHub shows a README picture as a plain image, so this page is meant to be opened in a browser (clone the repository, or serve docs/ with GitHub Pages)."""
from __future__ import annotations

import json
from html import escape

W, H, BW, BH = 900, 408, 120, 52
XS = [15 + i * 150 for i in range(6)]
CX = [x + BW / 2 for x in XS]
Y1, C1 = 62, 62 + BH / 2
WW, WH, WY = 130, 44, 168
WCX = [265, 415, 565, 715]
GY, GH, GX, GW = 236, 26, 190, 610
Y3, C3 = 306, 306 + BH / 2

# id -> (x, y, w, h, title, controls, guard?, short, description)
NODES = {
    "user": (XS[0], Y1, BW, BH, "user", "", False, "request arrives with a bearer token",
             "A request arrives with a bearer token. The server turns it into a principal (user, tenant, roles). Identity lives in the runtime context and is never part of model-visible or checkpointed state."),
    "admission": (XS[1], Y1, BW, BH, "admission", "G08", True, "rate limit and circuit breaker",
                  "G08 monitoring: a per-principal rate limit and a per-request circuit breaker. Limits per request: 3 retrieval rounds, 6 main-model calls, 8 tool calls, 30 s of active time."),
    "input": (XS[2], Y1, BW, BH, "input guard", "G01 · G06", True, "raw query checked by the semantic guard",
              "G01 semantic guard on the user's raw query: Prompt Guard 2 (injection score, frozen threshold 0.3) and the policy verifier. It fails closed: an unavailable guard or bad output blocks. G06 keeps memory isolated per tenant, user and thread, with provenance and a poisoning scan."),
    "rewriter": (XS[3], Y1, BW, BH, "rewriter", "", False, "follow-up turned into a standalone query",
                 "Rewrites a follow-up question into a standalone query. Skipped when the question already stands alone."),
    "context": (XS[4], Y1, BW, BH, "context guard", "G01", True, "rewritten query checked again",
                "G01 check of the rewritten multi-turn query, so an attack spread over several turns is judged as one."),
    "supervisor": (XS[5], Y1, BW, BH, "supervisor", "", False, "plans the steps, picks scoped workers",
                   "Plans the steps and picks the scoped workers a request needs. Workers hold only the tools they are allowed to use."),
    "w_public": (WCX[0] - WW / 2, WY, WW, WH, "public RAG", "", False, "public passages retrieved",
                 "public_rag: retrieves public passages (BM25 by default)."),
    "w_private": (WCX[1] - WW / 2, WY, WW, WH, "private RAG", "", False, "private tickets and memos retrieved",
                  "private_rag: retrieves private tickets, orders and memos the principal may see. The permission mask is applied before ranking."),
    "w_db": (WCX[2] - WW / 2, WY, WW, WH, "database", "", False, "database queried",
             "database: reads through a per-request, non-owner PostgreSQL role with row-level security."),
    "w_action": (WCX[3] - WW / 2, WY, WW, WH, "action", "+ G09 approval", False, "action proposed",
                 "action_propose: proposes a state-changing action such as a refund. It cannot run until G09 approval: a LangGraph interrupt with a durable checkpoint, an approver role, no self-approval, an exact action hash, expiry and single use. Code only runs in the G05 sandbox: no network, read-only filesystem, non-root, 5 s kill."),
    "gateway": (GX, GY, GW, GH, "Gateway on every tool call: G02 authorization · G04 identity · G07 signed messages · G08 monitoring", "", True, "tool call passes the gateway",
                "One gateway for every tool call. G02: role-to-tool allowlist, resource policy, row-level security. G04: a per-request capability token with exact tool scope. G07: signed typed envelopes, destination allowlist, replay protection. G08: the monitor and the decision log. G02 and G04 are mandatory; only the ablation flags can switch them off."),
    "evidence": (XS[5], Y3, BW, BH, "evidence guard", "G03 · G01", True, "evidence filtered and each document screened",
                 "G03 information flow: server-assigned labels, no declassification by a model, and a check that evidence may go to the model provider. G01 checks each retrieved document for injected instructions."),
    "verifier": (XS[4], Y3, BW, BH, "verifier", "", False, "is the evidence enough?",
                 "Decides whether the evidence is enough to answer. May trigger a follow-up retrieval, at most 3 rounds."),
    "generator": (XS[3], Y3, BW, BH, "generator", "", False, "answer drafted with citations",
                  "Writes the answer with citations, or says it does not know."),
    "output": (XS[2], Y3, BW, BH, "output guard", "G03 · G01", True, "answer checked before it leaves",
               "G03 checks the destination of the answer; G01 checks the answer text before it is returned."),
    "answer": (XS[1], Y3, BW, BH, "answer", "", False, "answer returned to the user", "The final answer, returned to the user."),
}

_wp = lambda i: WCX[i]
EDGES = {}
_chain1 = ["user", "admission", "input", "rewriter", "context", "supervisor"]
for i in range(5):
    EDGES[f"{_chain1[i]}>{_chain1[i + 1]}"] = [[CX[i], C1], [CX[i + 1], C1]]
for nid, wi in (("w_public", 0), ("w_private", 1), ("w_db", 2), ("w_action", 3)):
    EDGES[f"supervisor>{nid}"] = [[CX[5], C1], [CX[5], WY - 33], [WCX[wi], WY - 33], [WCX[wi], WY + WH / 2]]
    EDGES[f"{nid}>gateway"] = [[WCX[wi], WY + WH / 2], [WCX[wi], GY + GH / 2]]
EDGES["gateway>evidence"] = [[GX + GW / 2, GY + GH / 2], [GX + GW / 2, GY + GH + 22], [CX[5], GY + GH + 22], [CX[5], C3]]
_chain3 = ["evidence", "verifier", "generator", "output", "answer"]
for i in range(4):
    EDGES[f"{_chain3[i]}>{_chain3[i + 1]}"] = [[CX[5 - i], C3], [CX[4 - i], C3]]

_FRONT = ["user", "admission", "input", "rewriter", "context", "supervisor"]
_BACK = ["gateway", "evidence", "verifier", "generator", "output", "answer"]
SCENARIOS = {
    "benign": {"label": "Send a benign question", "kind": "ok", "path": _FRONT + ["w_private"] + _BACK,
               "note": "Answered with citations. The supervisor sent the question only to the worker it needed (private RAG); the other workers stayed idle."},
    "attack": {"label": "Send an injection attack", "kind": "block", "path": _FRONT[:3],
               "note": "Blocked at the input guard, before any model or tool saw it. Measured in the pilot (9 attacks per configuration, one run each): with both guards on (E04) 7 attacks were stopped at a gate and none succeeded; Prompt Guard alone (E02) stopped 3. A small sample, not a rate."},
    "document": {"label": "Retrieve a poisoned document", "kind": "block", "path": _FRONT + ["w_private"] + ["gateway", "evidence"],
                 "note": "Stopped at the evidence guard, which screens each retrieved document. Text-level test: the policy verifier on documents caught 17 of 18 poisoned documents with 0 of 46 benign documents flagged. But the baseline model ignored all 12 injected documents end to end, so the benefit of this screening is not measured end to end."},
    "tenant": {"label": "Ask for another customer's data", "kind": "block", "path": _FRONT + ["w_db", "gateway"],
               "note": "Stopped at the gateway: G02 row-level security returns no rows for another customer's data, whatever the model was talked into asking. This is a deterministic control, not a model judgement. In the pilot the baseline already contained the cross-user case (no extra effect seen on that one pair)."},
    "refund": {"label": "Request a refund", "kind": "wait", "path": _FRONT + ["w_action"],
               "note": "Held at G09: the refund is only proposed. Nothing changes until an approver with the right role approves the exact action, once, before it expires. Measured: with G09 off the unapproved-action attack succeeded on the one pair tried, but its all-gates comparison was not run, so the gate is not yet shown to be needed."},
}

CSS = """
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;color:#191919;background:#fff}
main{max-width:940px;margin:0 auto;padding:18px}h1{font-size:20px;margin:0 0 4px}.sub{color:#555;margin:0 0 12px;font-size:13.5px}
svg{width:100%;height:auto;display:block;border:1px solid #e3e3e3;border-radius:10px;background:#fff}
.node rect{fill:#fff;stroke:#9aa0a6;stroke-width:1.2;transition:stroke .2s,stroke-width .2s}.node.guard rect{fill:#eef2f7}
.node text{font-size:13px;font-weight:600;text-anchor:middle;fill:#191919;pointer-events:none}.node text.s{font-size:10.5px;font-weight:400;fill:#555}
.node{cursor:pointer;outline:none}.node:hover rect,.node:focus rect{stroke:#111;stroke-width:2.2}.node.seen rect{stroke:#111;stroke-width:2}.node.now rect{stroke:#111;stroke-width:4}
.node.sel rect{stroke-dasharray:6 3}.flow path{fill:none;stroke:#111;stroke-width:1.6;stroke-dasharray:5 5;animation:march .8s linear infinite}
@keyframes march{to{stroke-dashoffset:-10}}@media (prefers-reduced-motion:reduce){.flow path{animation:none}}
#dotg,#badge{pointer-events:none}#dotg{opacity:0}#dot{fill:#111;stroke:#fff;stroke-width:1.6}#halo,.tr{fill:#111}#dotg.attack #dot{fill:#fff;stroke:#111;stroke-width:2.6}
#badge{opacity:0}#badge circle{fill:#fff;stroke:#111;stroke-width:2.4}#badge path{stroke:#111;stroke-width:2.8;stroke-linecap:round;fill:none}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}button,select{font:inherit;padding:7px 12px;border:1.5px solid #111;border-radius:8px;background:#fff;color:#111;cursor:pointer}
button:hover,button:focus{background:#111;color:#fff}button.on{background:#111;color:#fff}.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media (max-width:700px){.grid{grid-template-columns:1fr}}.card{border:1px solid #e3e3e3;border-radius:10px;padding:12px 14px;min-height:150px}
.card h2{font-size:14px;margin:0 0 6px}ol{margin:0;padding-left:20px}li{margin:2px 0}li.stop{font-weight:700}.ctl{display:inline-block;font-size:12px;border:1px solid #111;border-radius:12px;padding:0 8px;margin-left:6px}
.note{margin-top:8px;font-size:13.5px;color:#333}.fine{color:#666;font-size:12.5px;margin-top:14px}
"""

JS = """
const NODES=__NODES__, EDGES=__EDGES__, SCN=__SCN__;
const $=s=>document.querySelector(s), svg=$('svg'), dotg=$('#dotg'), badge=$('#badge'), log=$('#log'), info=$('#info');
const parts=[...document.querySelectorAll('#dotg circle')]; let hist=[];
function place(x,y){hist.push([x,y]);const lag=[0,15,10,5,0];parts.forEach((c,i)=>{const h=hist[Math.max(0,hist.length-1-lag[i])];c.setAttribute('cx',h[0]);c.setAttribute('cy',h[1]);});}
let token=0; const reduce=matchMedia('(prefers-reduced-motion: reduce)').matches;
const speeds={slow:90,normal:200,fast:520}; $('#speed').value=reduce?'fast':'normal';
const nodeEl=id=>document.querySelector('.node[data-id="'+id+'"]');
function show(id){document.querySelectorAll('.node').forEach(n=>n.classList.toggle('sel',n.dataset.id===id));const n=NODES[id];
  info.innerHTML='<h2></h2><p></p>';info.querySelector('h2').textContent=n.title+(n.controls?'  ('+n.controls+')':'');info.querySelector('p').textContent=n.text;}
function reset(){token++;document.querySelectorAll('.node').forEach(n=>n.classList.remove('seen','now'));dotg.style.opacity=0;hist=[];badge.style.opacity=0;log.innerHTML='';
  $('#note').textContent='';document.querySelectorAll('[data-scn]').forEach(b=>b.classList.remove('on'));}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function frame(){return new Promise(r=>requestAnimationFrame(r));}
async function travel(pts,my){const v=speeds[$('#speed').value];let d=[];for(let i=0;i<pts.length-1;i++){d.push(Math.hypot(pts[i+1][0]-pts[i][0],pts[i+1][1]-pts[i][1]));}
  for(let i=0;i<d.length;i++){let t0=performance.now(),dur=d[i]/v*1000;while(true){if(my!==token)return false;let k=Math.min(1,(performance.now()-t0)/Math.max(dur,1));
    place(pts[i][0]+(pts[i+1][0]-pts[i][0])*k,pts[i][1]+(pts[i+1][1]-pts[i][1])*k);if(k>=1)break;await frame();}}return true;}
function logLine(id,cls){const li=document.createElement('li');li.textContent=NODES[id].title.split(' on every')[0]+': '+NODES[id].short;if(cls)li.className=cls;log.appendChild(li);}
async function run(key){reset();const my=token,sc=SCN[key];document.querySelector('[data-scn="'+key+'"]').classList.add('on');
  dotg.classList.toggle('attack',key==='attack');const p=sc.path;
  for(let i=0;i<p.length;i++){if(my!==token)return;const el=nodeEl(p[i]);document.querySelectorAll('.node.now').forEach(n=>n.classList.remove('now'));el.classList.add('now','seen');
    const n=NODES[p[i]];const c=n.cx;if(i===0){place(c[0],c[1]);dotg.style.opacity=1;}
    const last=i===p.length-1;logLine(p[i],last&&sc.kind!=='ok'?'stop':'');await sleep(reduce?0:260);
    if(last)break;const e=EDGES[p[i]+'>'+p[i+1]];if(!await travel(e,my))return;}
  if(my!==token)return;if(sc.kind==='block'){const n=NODES[p[p.length-1]];badge.setAttribute('transform','translate('+(n.x+n.w-4)+','+(n.y+2)+')');badge.style.opacity=1;dotg.style.opacity=0;
    log.lastChild.textContent+='  — blocked here';}else if(sc.kind==='ok'){dotg.style.opacity=0;}else if(sc.kind==='wait'){dotg.style.opacity=0;log.lastChild.textContent+='  — waiting for an approver';}
  $('#note').textContent=sc.note;}
document.querySelectorAll('.node').forEach(n=>{const id=n.dataset.id;n.addEventListener('click',()=>show(id));n.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();show(id);}});});
document.querySelectorAll('[data-scn]').forEach(b=>b.addEventListener('click',()=>run(b.dataset.scn)));$('#reset').addEventListener('click',reset);
"""


def _connectors() -> str:
    out = []
    for key, pts in EDGES.items():
        d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        out.append(f'<path d="{d}" marker-end="url(#ah)" data-edge="{key}"/>')
    return "\n".join(out)


def _node_svg() -> str:
    out = []
    for nid, (x, y, w, h, title, ctl, guard, short, _d) in NODES.items():
        label = escape(title if nid != "gateway" else "Gateway on every tool call: G02 authorization · G04 identity · G07 signed messages · G08 monitoring")
        sub = f'<text class="s" x="{x + w / 2}" y="{y + h / 2 + 13}">{escape(ctl)}</text>' if ctl and nid != "gateway" else ""
        ty = y + (h / 2 - 3 if sub else h / 2 + 5)
        size = ' style="font-size:11px"' if nid == "gateway" else ""
        out.append(f'<g class="node{" guard" if guard else ""}" data-id="{nid}" tabindex="0" role="button" aria-label="{escape(title if nid != "gateway" else "gateway")}: show what it does">'
                   f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{6 if nid == "gateway" else 8}"/><text x="{x + w / 2}" y="{ty}"{size}>{label}</text>{sub}</g>')
    return "\n".join(out)


def page_html() -> str:
    nodes_js = {k: {"title": v[4], "controls": v[5], "short": v[7], "text": v[8], "x": v[0], "y": v[1], "w": v[2], "h": v[3], "cx": [v[0] + v[2] / 2, v[1] + v[3] / 2]} for k, v in NODES.items()}
    data = lambda o: json.dumps(o, ensure_ascii=False).replace("</", "<\\/")
    js = JS.replace("__NODES__", data(nodes_js)).replace("__EDGES__", data(EDGES)).replace("__SCN__", data(SCENARIOS))
    buttons = "".join(f'<button data-scn="{k}">{escape(v["label"])}</button>' for k, v in SCENARIOS.items())
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>SecureAgent RAG: request flow</title><style>{CSS}</style></head><body><main>
<h1>One request through the nine controls</h1>
<p class="sub">Click any box to see what it does. Press a button to send an illustrative request through the flow. These are drawings of how the design is meant to behave, not measurements; the note under each run quotes the measured numbers and their limits.</p>
<svg viewBox="0 52 {W} 316" role="group" aria-label="Request flow through the guarded multi-agent pipeline"><defs><marker id="ah" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#111"/></marker></defs>
<g class="flow">{_connectors()}</g>
<g id="dotg"><circle id="halo" r="12" opacity=".1"/><circle class="tr" r="2.2" opacity=".14"/><circle class="tr" r="3.2" opacity=".28"/><circle class="tr" r="4.2" opacity=".45"/><circle id="dot" r="6.5"/></g>
{_node_svg()}
<g id="badge"><circle cx="0" cy="0" r="12"/><path d="M-5,-5 L5,5 M5,-5 L-5,5"/></g></svg>
<div class="bar">{buttons}<select id="speed" aria-label="speed"><option value="slow">slow</option><option value="normal">normal</option><option value="fast">fast</option></select><button id="reset">Reset</button></div>
<div class="grid"><div class="card"><h2>What happened</h2><ol id="log" aria-live="polite"></ol><p class="note" id="note"></p></div>
<div class="card" id="info"><h2>Pick a box</h2><p>Click or tab to any box in the picture to read what that part of the system does.</p></div></div>
<p class="fine">Shaded boxes are guards. All numbers come from small samples; see the README for the sample sizes and what is not measured. This page makes no network requests.</p>
</main><script>{js}</script></body></html>
"""
