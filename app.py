.note{text-align:center;color:var(--mut);font-size:12.5px;margin-top:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:24px;margin-top:22px}
.grid{display:grid;grid-template-columns:300px 1fr;gap:22px}.grid.two{grid-template-columns:1fr 1fr}@media(max-width:820px){.grid,.grid.two{grid-template-columns:1fr}.bar{flex-direction:column}}
.gauge{text-align:center}.gauge svg{width:190px;height:190px}.gauge .pct{font-size:30px;font-weight:800;fill:var(--text)}.gauge .lbl{font-size:11px;fill:var(--mut);letter-spacing:1.5px;text-transform:uppercase}
.badge{display:inline-block;padding:7px 18px;border-radius:99px;font-weight:800;font-size:13px;letter-spacing:.6px;text-transform:uppercase;margin-top:4px}
.b-high{background:rgba(255,51,71,.15);color:var(--red2);border:1px solid var(--red)}.b-review{background:rgba(245,158,11,.13);color:var(--warn);border:1px solid var(--warn)}.b-low{background:rgba(34,197,94,.12);color:var(--ok);border:1px solid var(--ok)}
.urlbox{font-family:Consolas,monospace;font-size:13px;color:var(--mut);background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:10px 13px;word-break:break-all;margin:10px 0 14px}
h3{margin:0 0 12px;font-size:13px;letter-spacing:1.4px;text-transform:uppercase;color:var(--mut)}
.ev{display:flex;gap:12px;align-items:flex-start;padding:11px 0;border-top:1px solid var(--line)}.ev:first-of-type{border-top:0}
.tag{flex:none;font-size:10.5px;font-weight:800;letter-spacing:.8px;text-transform:uppercase;border-radius:6px;padding:3px 8px;margin-top:2px;min-width:62px;text-align:center}
.t-high{background:rgba(255,51,71,.15);color:var(--red2)}.t-medium{background:rgba(245,158,11,.14);color:var(--warn)}.t-low{background:rgba(154,154,166,.14);color:var(--mut)}.t-good{background:rgba(34,197,94,.13);color:var(--ok)}
.vote{display:grid;grid-template-columns:150px 1fr 48px;gap:10px;align-items:center;font-size:13px;margin:7px 0;color:var(--mut)}
.track{height:8px;border-radius:9px;background:#1d1d22;overflow:hidden}.fill{height:100%;border-radius:9px;background:linear-gradient(90deg,#7a0c17,var(--red2));transition:width .9s cubic-bezier(.2,.8,.2,1)}
details{margin-top:18px;border:1px solid var(--line);border-radius:12px;background:var(--panel2)}summary{cursor:pointer;padding:13px 16px;font-weight:700;list-style:none}summary::-webkit-details-marker{display:none}summary:after{content:"+";float:right;color:var(--red2);font-size:18px}details[open] summary:after{content:"–"}
details>div{padding:0 16px 16px}textarea{width:100%;min-height:120px;background:var(--bg);border:1px solid var(--line);border-radius:10px;color:var(--text);padding:12px;font:12.5px Consolas,monospace;outline:0;resize:vertical}textarea:focus{border-color:var(--red)}
.fg{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px}.fg div{display:flex;justify-content:space-between;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 11px;font-size:12.5px}.fg span{color:var(--mut)}.fg b{font-family:Consolas,monospace}
.loader{text-align:center;padding:50px 0;color:var(--mut)}.scan{width:240px;height:4px;margin:0 auto 16px;border-radius:9px;background:#1d1d22;position:relative;overflow:hidden}.scan:after{content:"";position:absolute;inset:0;width:45%;background:linear-gradient(90deg,transparent,var(--red2),transparent);animation:sl 1s infinite}@keyframes sl{from{left:-45%}to{left:100%}}
.err{border-color:var(--red);color:var(--red2)}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin-top:26px}.step{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;transition:.25s}.step:hover{border-color:var(--red);transform:translateY(-3px);box-shadow:0 14px 40px rgba(225,29,46,.15)}
.num{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,var(--red2),#8f0f1b);display:grid;place-items:center;font-weight:800;margin-bottom:12px}.step h4{margin:0 0 6px;font-size:17px}.step p{margin:0;color:var(--mut);font-size:14px}
h2{font-size:30px;margin:0 0 8px;letter-spacing:-.5px}.lead{color:var(--mut);margin:0 0 6px;max-width:720px}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{padding:11px 10px;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--mut);font-size:11.5px;letter-spacing:1px;text-transform:uppercase}tr.best td{background:rgba(225,29,46,.08)}tr.best td:first-child{border-left:3px solid var(--red2)}.scroll{overflow-x:auto}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.kv div{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:13px}.kv small{display:block;color:var(--mut);font-size:11px;letter-spacing:1px;text-transform:uppercase}.kv b{font-size:20px}
.hrow{display:flex;justify-content:space-between;gap:14px;align-items:center;padding:12px 0;border-top:1px solid var(--line);cursor:pointer}.hrow:first-child{border-top:0}.hrow:hover .hu{color:var(--red2)}.hu{font-family:Consolas,monospace;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
footer{border-top:1px solid var(--line);padding:26px 0;color:var(--mut);font-size:13px;text-align:center}
</style></head><body>
<header><div class="wrap nav">
<a class="brand" href="#scan"><svg width="30" height="30" viewBox="0 0 24 24"><path fill="#e11d2e" d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="m8.5 12 2.5 2.5 4.5-5"/></svg><span>Phish<b>Guard</b></span></a>
<nav><a href="#scan" data-t="scan">Scanner</a><a href="#how" data-t="how">How it works</a><a href="#models" data-t="models">Models</a><a href="#history" data-t="history">History</a></nav>
</div></header>
<main class="wrap">
<section id="scan" class="tab">
<div class="hero"><span class="pill">AI-powered link analysis</span>
<h1>Know a link is safe <span>before you click it.</span></h1>
<p class="sub">Paste any web address. PhishGuard scores it with machine-learning models and explains exactly which traits raised or lowered the risk.</p>
<form class="bar" id="f"><input id="u" placeholder="https://example.com/login" autocomplete="off" spellcheck="false" aria-label="Web address"><button type="submit">Analyse link</button></form>
<div class="chips"><span>Try:</span><span class="chip" data-u="https://github.com/pallets/flask">https://github.com/pallets/flask</span><span class="chip" data-u="http://paypa1-secure-login.verify-account.xyz/signin.php?id=88213">http://paypa1-secure-login.verify-account.xyz/…</span><span class="chip" data-u="http://192.168.4.17:8080/hdfc/netbanking/login.php">http://192.168.4.17:8080/hdfc/netbanking/…</span></div>
<p class="note">Links are analysed as text only — they are never opened or visited.</p></div>
<div id="out"></div>
</section>
<section id="how" class="tab">
<h2>How PhishGuard decides</h2><p class="lead">A staged pipeline: cheap URL screening first, deeper page inspection only when you provide the page source.</p>
<div class="cols">
<div class="step"><div class="num">1</div><h4>Extract</h4><p>Each address is converted into <span id="nf">30</span> measurable features: length, subdomain depth, IP hosts, entropy, brand look-alikes, risky tokens and more.</p></div>
<div class="step"><div class="num">2</div><h4>Score</h4><p>Four classifiers are trained and compared. The best on validation data produces a phishing probability between 0 and 100%.</p></div>
<div class="step"><div class="num">3</div><h4>Categorise</h4><p>Two thresholds create three outcomes — Low risk, Needs review and High risk — instead of a blunt yes/no.</p></div>
<div class="step"><div class="num">4</div><h4>Explain</h4><p>Every result lists the observed evidence in plain language, so the score can be checked rather than trusted blindly.</p></div></div>
<div class="card"><h3>Feature families</h3><div class="scroll"><table><tr><th>Family</th><th>Examples</th><th>Used</th></tr>
<tr><td>URL / lexical</td><td>Length, dots, hyphens, digit ratio, entropy, risky words</td><td>Always</td></tr>
<tr><td>Brand impersonation</td><td>Brand in domain or path, look-alike characters, punycode</td><td>Always</td></tr>
<tr><td>Host structure</td><td>IP host, ports, '@' trick, shorteners, abused TLDs</td><td>Always</td></tr>
<tr><td>Page content</td><td>Password fields, external form targets, iframes, obfuscated scripts</td><td>When page source is pasted</td></tr></table></div>
<p class="note" style="text-align:left">A risk score is an estimate, not a verdict. HTTPS only means the connection is encrypted, and a high score is a reason to verify, not proof of intent.</p></div>
</section>
<section id="models" class="tab"><h2>Model performance</h2><p class="lead">All four candidates are evaluated on a held-out test set whose domains never appear in training.</p><div id="mout" class="loader">Loading…</div></section>
<section id="history" class="tab"><h2>Scan history</h2><p class="lead">Stored only in this browser.</p><div class="card" id="hout"></div></section>
</main>
<footer><div class="wrap">© 2026 PhishGuard · Risk scores are estimates and do not replace your own judgement.</div></footer>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const COL={low:'#22c55e',review:'#f59e0b',high:'#ff3347'},NAME={low:'Low risk',review:'Needs review',high:'High risk'};
const MSG={low:'No strong phishing indicators were found in this address.',review:'Mixed signals. Verify the sender and the destination before entering any information.',high:'Several traits commonly seen on phishing pages were observed. Avoid entering credentials or payment details.'};
let cur=null;
function tab(){const t=(location.hash||'#scan').slice(1);document.querySelectorAll('.tab').forEach(e=>e.classList.toggle('on',e.id===t));document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('on',a.dataset.t===t));if(t==='history')hist();if(t==='models')models();}
addEventListener('hashchange',tab);tab();
function store(){try{return JSON.parse(localStorage.getItem('pg_hist')||'[]')}catch(e){return[]}}
function save(d){try{const h=store().filter(x=>x.url!==d.url);h.unshift({url:d.url,p:d.probability,c:d.category,t:Date.now()});localStorage.setItem('pg_hist',JSON.stringify(h.slice(0,20)))}catch(e){}}
function hist(){const h=store(),b=$('#hout');b.innerHTML=h.length?h.map((x,i)=>`<div class="hrow" data-i="${i}"><span class="hu">${esc(x.url)}</span><span class="badge b-${x.c}" style="margin:0">${Math.round(x.p*100)}% · ${NAME[x.c]}</span></div>`).join('')+'<p style="margin:14px 0 0"><button class="ghost" id="clr">Clear history</button></p>':'<p style="color:var(--mut);margin:0">No scans yet.</p>';
b.querySelectorAll('.hrow').forEach(r=>r.onclick=()=>{$('#u').value=h[r.dataset.i].url;location.hash='#scan';run()});const c=$('#clr');if(c)c.onclick=()=>{localStorage.removeItem('pg_hist');hist()}}
async function run(html){const url=$('#u').value.trim();if(!url)return;$('#out').innerHTML='<div class="loader"><div class="scan"></div>Analysing link…</div>';
try{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,html:html||''})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Request failed');cur=d;render(d);save(d)}catch(e){$('#out').innerHTML=`<div class="card err">${esc(e.message)}</div>`}}
function render(d){const C=2*Math.PI*54,col=COL[d.category],p=d.probability,pg=d.page;
const ev=d.evidence.map(e=>`<div class="ev"><span class="tag t-${e.severity}">${e.severity==='good'?'Positive':e.severity}</span><span>${esc(e.text)}</span></div>`).join('');
const votes=Object.entries(d.votes).map(([n,v])=>`<div class="vote"><span>${esc(n)}${n===d.model?' ★':''}</span><div class="track"><div class="fill" style="width:0" data-w="${(v*100).toFixed(0)}"></div></div><b>${(v*100).toFixed(0)}%</b></div>`).join('');
const fe=Object.entries(d.features).map(([k,v])=>`<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
const pf=pg?`<div class="ev" style="border:0"><span class="tag t-${pg.score>=.4?'high':pg.score>=.15?'medium':'good'}">Page ${(pg.score*100).toFixed(0)}</span><span>Heuristic page score (rule-weighted, not a trained model). URL model alone: <b>${(d.url_probability*100).toFixed(0)}%</b>; combined 75/25 with page score.</span></div>`+(pg.findings.length?pg.findings.map(e=>`<div class="ev"><span class="tag t-${e.severity}">${e.severity}</span><span>${esc(e.text)}</span></div>`).join(''):'<div class="ev"><span class="tag t-good">Clear</span><span>No suspicious page traits were found in the supplied source.</span></div>'):'';
$('#out').innerHTML=`<div class="card grid"><div class="gauge"><svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="54" fill="none" stroke="#1d1d22" stroke-width="12"/><circle id="arc" cx="70" cy="70" r="54" fill="none" stroke="${col}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C}" transform="rotate(-90 70 70)" style="transition:stroke-dashoffset 1.1s cubic-bezier(.2,.8,.2,1);filter:drop-shadow(0 0 8px ${col})"/><text x="70" y="74" text-anchor="middle" class="pct">${Math.round(p*100)}%</text><text x="70" y="94" text-anchor="middle" class="lbl">phishing risk</text></svg><span class="badge b-${d.category}">${NAME[d.category]}</span><p style="color:var(--mut);font-size:13px;margin:12px 0 0">${MSG[d.category]}</p></div>
<div><h3>Analysed address</h3><div class="urlbox">${esc(d.url)}</div><h3>Evidence observed</h3>${ev}</div></div>
<div class="card"><h3>Model comparison for this link</h3>${votes}<p class="note" style="text-align:left;margin:10px 0 0">★ Selected model. Review band: ${(d.tau[0]*100).toFixed(0)}%–${(d.tau[1]*100).toFixed(0)}% · analysed in ${d.ms} ms</p></div>
<details ${pg?'open':''}><summary>Stage 2 · Page source inspection (optional)</summary><div>${pf}<p style="color:var(--mut);font-size:13px">Paste the HTML source of the page (from a safe environment) to add content evidence. It is analysed as text and never executed.</p><textarea id="html" placeholder="<html>…</html>"></textarea><p style="margin:12px 0 0"><button id="pgb">Add page inspection</button></p></div></details>
<details><summary>Extracted feature vector (${Object.keys(d.features).length} features)</summary><div class="fg">${fe}</div></details>`;
requestAnimationFrame(()=>setTimeout(()=>{$('#arc').style.strokeDashoffset=C*(1-p);document.querySelectorAll('.fill').forEach(f=>f.style.width=f.dataset.w+'%')},40));
$('#pgb').onclick=()=>{const h=$('#html').value;if(h.trim())run(h)}}
async function models(){const b=$('#mout');if(b.dataset.ok)return;try{const d=await (await fetch('/api/models')).json();const m=d.metrics,c=d.corpus,pc=x=>(x*100).toFixed(1)+'%';
const rows=Object.entries(m).map(([n,v])=>`<tr class="${n===d.best?'best':''}"><td><b>${esc(n)}</b>${n===d.best?' ★':''}</td><td>${pc(v.precision)}</td><td>${pc(v.recall)}</td><td>${pc(v.f1)}</td><td>${pc(v.fpr)}</td><td>${v.pr_auc.toFixed(4)}</td><td>${v.roc_auc.toFixed(4)}</td><td>${pc(v.low_prev_precision)}</td></tr>`).join('');
const mx=Math.max(...d.importance.map(x=>x[1]));
const cm=m[d.best].cm;
b.className='';b.dataset.ok=1;b.innerHTML=`<div class="card"><h3>Evaluation corpus</h3><div class="kv"><div><small>Records</small><b>${c.total.toLocaleString()}</b></div><div><small>Phishing</small><b>${c.phishing.toLocaleString()}</b></div><div><small>Legitimate</small><b>${c.legitimate.toLocaleString()}</b></div><div><small>Train / Val / Test</small><b>${c.train} / ${c.validation} / ${c.test}</b></div><div><small>Features</small><b>${c.features}</b></div></div><p class="note" style="text-align:left">Source: ${esc(c.source)} · Split: ${esc(c.split)}. Figures describe this corpus only and should not be read as accuracy on live web traffic.</p></div>
<div class="card"><h3>Held-out test results (threshold 0.5)</h3><div class="scroll"><table><tr><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th><th>False-positive rate</th><th>PR-AUC</th><th>ROC-AUC</th><th>Precision @ 5% prevalence</th></tr>${rows}</table></div><p class="note" style="text-align:left">★ Selected on validation PR-AUC. Precision @ 5% prevalence re-weights results to a setting where only 1 in 20 links is phishing.</p></div>
<div class="grid two"><div class="card"><h3>Confusion matrix · ${esc(d.best)}</h3><div class="kv"><div><small>True negative</small><b>${cm[0]}</b></div><div><small>False positive</small><b>${cm[1]}</b></div><div><small>False negative</small><b>${cm[2]}</b></div><div><small>True positive</small><b>${cm[3]}</b></div></div><p class="note" style="text-align:left">Decision thresholds: Low risk below ${(d.tau[0]*100).toFixed(0)}%, High risk from ${(d.tau[1]*100).toFixed(0)}%, review in between.</p></div>
<div class="card"><h3>Top features (Random Forest importance)</h3>${d.importance.slice(0,8).map(([k,v])=>`<div class="vote" style="grid-template-columns:130px 1fr 40px"><span>${esc(k)}</span><div class="track"><div class="fill" style="width:${v/mx*100}%"></div></div><b>${(v*100).toFixed(0)}%</b></div>`).join('')}</div></div>`}catch(e){b.textContent='Could not load model results.'}}
$('#f').addEventListener('submit',e=>{e.preventDefault();run()});
document.querySelectorAll('.chip').forEach(c=>c.onclick=()=>{$('#u').value=c.dataset.u;run()});
fetch('/api/models').then(r=>r.json()).then(d=>$('#nf').textContent=d.corpus.features).catch(()=>{});
</script></body></html>"""


if __name__ == "__main__":
    # Local development uses port 5000. Render supplies its own PORT value.
    port = int(os.environ.get("PORT", "5000"))
    print(f"PhishGuard is running on http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
