(function(){
"use strict";
var $=function(i){return document.getElementById(i)};
function el(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n}
var COL={LOW:"#22C55E",MODERATE:"#EAB308",HIGH:"#F59E0B",CRITICAL:"#EF4444",INCONCLUSIVE:"#64748b",ELEVATED:"#F59E0B","NO DATA":"#64748b"};
var USER=null;
function pill(l){var p=el("span","pill",l);p.style.background=COL[l]||COL.INCONCLUSIVE;return p}

var views=["home","scanner","dashboard","history","account","admin","about"];
function route(){var h=(location.hash||"#home").slice(1);if(views.indexOf(h)<0)h="home";
views.forEach(function(v){$("v-"+v).classList.toggle("on",v===h)});
document.querySelectorAll("nav a.l").forEach(function(a){a.classList.toggle("on",a.getAttribute("href")==="#"+h)});
if(h==="dashboard")loadDash();if(h==="history")loadHist();if(h==="account")renderAcct();if(h==="admin")loadAdmin();window.scrollTo(0,0)}
window.addEventListener("hashchange",route);

var RINGS=[58,100,143,186],ANG=[-65,15,100,195],NAMES=["URL features","Threat intel","Random Forest","SHAP"];
function radar(){
var s='<svg class="radar" viewBox="0 0 400 400" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#16D9F5" stop-opacity="0"/><stop offset="1" stop-color="#16D9F5" stop-opacity=".45"/></linearGradient></defs>';
RINGS.forEach(function(r){s+='<circle class="ring" cx="200" cy="200" r="'+r+'"/>'});
s+='<line class="ax" x1="200" y1="8" x2="200" y2="392"/><line class="ax" x1="8" y1="200" x2="392" y2="200"/>';
s+='<g class="sw"><path d="M200 200 L200 14 A186 186 0 0 1 332 68 Z" fill="url(#g)"/></g>';
RINGS.forEach(function(r,i){var a=ANG[i]*Math.PI/180,x=200+r*Math.cos(a),y=200+r*Math.sin(a);
s+='<circle class="b" data-i="'+i+'" cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="7" fill="#0B1120" stroke="#64748b" stroke-width="2"/>'});
s+='<circle cx="200" cy="200" r="3" fill="#16D9F5"/></svg>';return s}
$("radar-home").innerHTML=radar();$("radar-sc").innerHTML=radar();
function paint(rep){
var svg=$("radar-sc").firstChild,L=rep.layers,c=[],rf=L.random_forest;
c[0]=L.url_features.status==="ok"?(L.url_features.suspicious?COL.HIGH:"#16D9F5"):null;
c[1]=L.threat_intel.status==="ok"?(L.threat_intel.malicious?COL.CRITICAL:COL.LOW):null;
c[2]=rf.status==="ok"?(rf.probability>=rf.thresholds.high?COL.CRITICAL:COL.LOW):null;
c[3]=L.shap.status==="ok"?"#16D9F5":null;
svg.querySelectorAll(".bt").forEach(function(t){t.remove()});
svg.querySelectorAll(".b").forEach(function(b){var i=+b.dataset.i;
if(c[i]){b.setAttribute("fill",c[i]);b.setAttribute("stroke",c[i])}else{b.setAttribute("fill","#0B1120");b.setAttribute("stroke","#64748b")}
var x=+b.getAttribute("cx"),y=+b.getAttribute("cy"),t=document.createElementNS("http://www.w3.org/2000/svg","text");
t.setAttribute("class","bl bt");t.setAttribute("x",x+(x>200?-12:12));t.setAttribute("y",y-11);t.setAttribute("text-anchor",x>200?"end":"start");
t.textContent=NAMES[i]+(c[i]?"":" (unavailable)");svg.appendChild(t)})}
function reset(){var svg=$("radar-sc").firstChild;svg.querySelectorAll(".bt").forEach(function(t){t.remove()});
svg.querySelectorAll(".b").forEach(function(b){b.setAttribute("fill","#0B1120");b.setAttribute("stroke","#64748b")})}

var STRICT4=/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
var NUMERIC=/^(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+))*$/i;
function ipv4Private(h){var m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);if(!m)return false;var a=+m[1],b=+m[2],c=+m[3];
return a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&b===0&&(c===0||c===2))||(a===192&&b===168)||(a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113)}
function normalize(raw){
raw=(raw||"").trim();
if(!raw)throw new Error("Enter a link to check.");
if(raw.length>2048)throw new Error("That link is longer than 2048 characters.");
if(/[\x00-\x20\x7f\\]/.test(raw))throw new Error("The link must not contain spaces, backslashes or control characters.");
if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)){if(/^(javascript|data|file|mailto):/i.test(raw)||raw.indexOf("://")>-1)throw new Error("Only http and https links can be checked.");raw="http://"+raw}
var hm=/^[a-z][a-z0-9+.-]*:\/\/(?:[^\/?#@]*@)?(\[[^\]]*\]|[^\/?#:]*)/i.exec(raw),ht=hm?hm[1].replace(/\.$/,""):"";
if(ht.charAt(0)!=="["&&NUMERIC.test(ht)&&!STRICT4.test(ht))throw new Error("Numeric host names are not accepted.");
var u;try{u=new URL(raw)}catch(e){throw new Error("That does not look like a valid link.")}
if(u.protocol!=="http:"&&u.protocol!=="https:")throw new Error("Only http and https links can be checked.");
var h=u.hostname;
if(h.length>1&&h.charAt(h.length-1)==="."){u.hostname=h.slice(0,-1);h=u.hostname}
if(ipv4Private(h)||/^\[(::1?|f[cd]|fe[89ab])/i.test(h))throw new Error("Private and local addresses cannot be checked.");
if(h.indexOf(".")<0&&h.charAt(0)!=="[")throw new Error("The link needs a full domain name, like example.com.");
if(h.charAt(0)!=="["&&(/\.\./.test(h)||h.charAt(0)==="."))throw new Error("The domain name is not valid.");
u.hash="";if(!u.search)u.search="";
return {href:u.href,raw:raw}}

var SH=["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","shorturl.at","tiny.cc"],
KW=["login","signin","verify","secure","account","update","bank","confirm","password","paypal","wallet","billing","support","webscr","authenticate","suspend"],
RT=["xyz","top","tk","ml","ga","cf","gq","click","work","zip","country","loan","icu","buzz"],
MS=["co.uk","com.au","co.in","com.br","co.jp","org.uk","gov.uk","ac.uk","com.cn","co.za","com.mx","co.nz","gov.in","nic.in","org.in","ac.in","net.in"];
function feats(n){var u=new URL(n.href),h=u.hostname.toLowerCase().replace(/^\[|\]$/g,""),low=n.href.toLowerCase(),ip=/^\d+\.\d+\.\d+\.\d+$/.test(h)||h.indexOf(":")>-1,
lab=h.split("."),base=MS.indexOf(lab.slice(-2).join("."))>-1?3:2,tld=ip?"":lab[lab.length-1],
cnt=function(s,c){return s.split(c).length-1},sp=0,i,d=0;
for(i=0;i<n.href.length;i++)if("@?&=_~%".indexOf(n.href[i])>-1)sp++;
for(i=0;i<h.length;i++)if(h[i]>="0"&&h[i]<="9")d++;
return {url_length:n.href.length,domain_length:h.length,num_subdomains:ip?0:Math.max(lab.length-base,0),num_dots:cnt(n.href,"."),num_hyphens:cnt(n.href,"-"),has_ip:+ip,num_special_chars:sp,
num_pct_encoded:(n.href.match(/%[0-9a-f]{2}/gi)||[]).length,keyword_count:KW.filter(function(k){return low.indexOf(k)>-1}).length,is_shortener:+(SH.indexOf(h)>-1),is_https:+(u.protocol==="https:"),
has_punycode:+(h.indexOf("xn--")>-1),has_at_symbol:+(n.href.indexOf("@")>-1||!!u.username),path_depth:u.pathname.split("/").filter(Boolean).length,
query_length:Math.max(u.search.length-1,0),digit_ratio:h.length?+(d/h.length).toFixed(4):0,risky_tld:+(RT.indexOf(tld)>-1),nonstandard_port:+(u.port!==""),host_hyphens:cnt(h,"-"),brand_impersonation:+(brandMatch(h)!==null)}}
function inds(f,hit){var o=[];function a(c,m,s){if(c)o.push({message:m,severity:s})}
if(f.brand_impersonation)a(1,hit?brandMessage(hit):"Imitates a well-known brand","high");
a(f.has_ip,"Host is an IP address instead of a domain name","high");a(f.has_at_symbol,"Link contains an @ symbol, which can hide the real destination","high");
a(f.is_shortener,"A link shortener hides the final destination","medium");a(f.has_punycode,"Internationalized (xn--) domain, possible look-alike","medium");
a(f.keyword_count>=2,"Several sensitive keywords (login, verify, account...)","medium");
a(f.num_subdomains>=3,"Many subdomains","medium");a(f.host_hyphens>=2,"Several hyphens in the domain","low");a(f.risky_tld,"Top-level domain often abused (heuristic)","low");
a(f.url_length>75,"Unusually long link","low");a(f.num_pct_encoded>=3,"Heavy percent-encoding","low");a(f.nonstandard_port,"Non-standard port","low");
a(!f.is_https,"No HTTPS. HTTPS alone never proves a site is safe","low");return o}
var BRANDS={paypal:["paypal.com","paypal.me"],google:["google.com","google.co.in","googleapis.com","gstatic.com","googleusercontent.com"],gmail:["gmail.com"],youtube:["youtube.com","youtu.be"],
microsoft:["microsoft.com","live.com","office.com","outlook.com","microsoftonline.com","microsoftstore.com"],outlook:["outlook.com","office.com","live.com"],apple:["apple.com","icloud.com"],icloud:["icloud.com","apple.com"],
amazon:["amazon.com","amazon.in","amazon.co.uk","amazonaws.com"],facebook:["facebook.com","fb.com"],instagram:["instagram.com"],whatsapp:["whatsapp.com","whatsapp.net"],netflix:["netflix.com"],
linkedin:["linkedin.com"],twitter:["twitter.com","x.com"],github:["github.com","github.io"],dropbox:["dropbox.com"],adobe:["adobe.com"],spotify:["spotify.com"],telegram:["telegram.org","t.me"],
docusign:["docusign.com","docusign.net"],coinbase:["coinbase.com"],binance:["binance.com"],metamask:["metamask.io"],walmart:["walmart.com"],ebay:["ebay.com"],fedex:["fedex.com"],
paytm:["paytm.com"],phonepe:["phonepe.com"],flipkart:["flipkart.com"],irctc:["irctc.co.in"],hdfcbank:["hdfcbank.com"],icicibank:["icicibank.com"],axisbank:["axisbank.com"],kotak:["kotak.com"],
incometax:["incometax.gov.in"],uidai:["uidai.gov.in"],chase:["chase.com"],citibank:["citibank.com"],wellsfargo:["wellsfargo.com"],bankofamerica:["bankofamerica.com"],
barclays:["barclays.co.uk","barclays.com"],santander:["santander.com","santander.co.uk"],revolut:["revolut.com"]};
var HOMO={"0":"o","1":"l","3":"e","5":"s"};
function lev(a,b){var prev=[],i,j;for(j=0;j<=b.length;j++)prev.push(j);
for(i=1;i<=a.length;i++){var cur=[i];for(j=1;j<=b.length;j++)cur.push(Math.min(prev[j]+1,cur[j-1]+1,prev[j-1]+(a[i-1]!==b[j-1]?1:0)));prev=cur}return prev[b.length]}
function isOfficial(h){for(var k in BRANDS){var ds=BRANDS[k];for(var i=0;i<ds.length;i++){if(h===ds[i]||h.slice(-(ds[i].length+1))==="."+ds[i])return true}}return false}
function brandMatch(h){
if(!h||/^\d+\.\d+\.\d+\.\d+$/.test(h)||h.indexOf(":")>-1||isOfficial(h))return null;
var tokens=h.split(/[^a-z0-9]+/).filter(Boolean),k,i,t,norm;
for(k in BRANDS)if(tokens.indexOf(k)>-1)return ["impersonation",k];
for(k in BRANDS)if(k.length>=6&&tokens.some(function(x){return x!==k&&x.indexOf(k)>-1}))return ["embedded",k];
for(i=0;i<tokens.length;i++){t=tokens[i];if(t.length<5)continue;
norm=t.replace(/rn/g,"m").replace(/vv/g,"w").replace(/[0135]/g,function(c){return HOMO[c]});
for(k in BRANDS){if(t===k)continue;if(norm===k||(k.length>=6&&Math.abs(t.length-k.length)<=1&&lev(t,k)===1))return ["lookalike",k]}}
return null}
function brandMessage(hit){var o=BRANDS[hit[1]][0];return hit[0]==="lookalike"?"The domain looks like a misspelling of '"+hit[1]+"' ("+o+")":"Uses the name '"+hit[1]+"' but is not an official "+hit[1]+" address ("+o+")"}

var URL_RE=/(?:https?:\/\/|www\.)[^\s<>"'()\[\]{}]+|(?:[a-z0-9-]+\.)+(?:com|net|org|in|io|co|xyz|top|info|biz|online|site|click|link|live|app|me|us|uk|ly|gl)\b(?:\/[^\s<>"'()\[\]{}]*)?/gi;
function extractUrls(text,limit){var seen={},out=[],m;URL_RE.lastIndex=0;
while((m=URL_RE.exec(text))!==null){var low=m[0].toLowerCase();
if(m.index>0&&!(low.indexOf("http")===0||low.indexOf("www.")===0)&&/[A-Za-z0-9@_.\/-]/.test(text.charAt(m.index-1)))continue;
var link=m[0].replace(/[.,;:!?]+$/,"");if(link&&!seen[link.toLowerCase()]){seen[link.toLowerCase()]=1;out.push(link)}}
return {urls:out.slice(0,limit),truncated:out.length>limit}}
var FLAGS={urgency:["urgent","immediately","within 24 hours","act now","last chance","expires today","final notice","right away"],
credentials:["password","otp","one time password","cvv","card number","pin number","verify your account","confirm your identity","update your details","kyc"],
threat:["account will be suspended","account has been suspended","account is blocked","account has been blocked","legal action","unusual activity","unauthorized login","security alert"],
reward:["you have won","you've won","congratulations","lottery","gift card","claim your","claim now","cashback","refund"]};
function textFlags(text){var low=text.toLowerCase().replace(/\u2019/g,"'"),matches=[],cats=[];
for(var c in FLAGS){FLAGS[c].forEach(function(p){var rx=new RegExp("(?<![a-z0-9])"+p.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")+"(?![a-z0-9])");
if(rx.test(low)){matches.push({category:c,phrase:p});if(cats.indexOf(c)<0)cats.push(c)}})}
return {categories:cats,matches:matches}}
var LEVEL_ORDER=["LOW","INCONCLUSIVE","MODERATE","HIGH","CRITICAL"];
function localMessage(text){var ex=extractUrls(text,10),flags=textFlags(text),links=[],levels=[];
ex.urls.forEach(function(raw){try{var rep=localScan(normalize(raw));links.push({input:raw,report:rep});levels.push(rep.assessment.risk_level)}catch(e){links.push({input:raw,error:e.message})}});
var cats=flags.categories,worst=levels.length?levels.reduce(function(a,b){return LEVEL_ORDER.indexOf(b)>LEVEL_ORDER.indexOf(a)?b:a}):null,level,why;
if(worst===null){level=cats.length>=2?"MODERATE":"INCONCLUSIVE";why="No scannable link was found in the message."}
else{level=worst;why=levels.length+" link(s) checked; the highest level was "+worst+"."}
if(cats.length)why+=" The wording matches "+cats.join(", ")+" patterns common in scams.";
if(cats.length>=2&&LEVEL_ORDER.indexOf(level)<LEVEL_ORDER.indexOf("MODERATE")){level="MODERATE";why+=" Because several scam-style patterns appear together, the overall level is raised to MODERATE."}
if(worst===null&&level==="INCONCLUSIVE")why+=" There is not enough evidence either way. Do not treat the message as safe.";
return {overall:{risk_level:level,explanation:why},text_flags:flags,links:links,truncated:ex.truncated,offline:true}}

function NA(n,r){return {name:n,status:"unavailable",reason:r}}
function localScan(n){
var f=feats(n),hit=brandMatch(new URL(n.href).hostname.toLowerCase().replace(/^\[|\]$/g,"")),ind=inds(f,hit),sus=ind.length>=2,lvl=sus?"MODERATE":"INCONCLUSIVE";
return {url:n.href,id:Date.now(),offline:true,layers:{
url_features:{name:"URL Feature Analysis",status:"ok",features:f,indicators:ind,suspicious:sus,summary:ind.length+" suspicious indicator(s). A verdict needs several independent indicators."},
threat_intel:NA("Threat Intelligence","Needs the PHISHING backend and a Safe Browsing API key."),
random_forest:NA("Random Forest","Needs the PHISHING backend and a trained model."),
shap:NA("SHAP Explanation","Needs the trained model.")},
assessment:{risk_level:lvl,risk_score:null,
explanation:(sus?"Several suspicious link patterns were found, but no model or threat database was available to confirm them.":"Not enough evidence: the services that could confirm or clear this link are unavailable.")+" Unavailable: Threat Intelligence, Random Forest.",
recommendations:sus?["Be careful with this link.","Do not enter passwords or payment details until you verify the site another way."]:["Do not treat this link as safe.","Avoid entering credentials on sites you do not trust."]}}}

var KEY="phishing_scans",mem=[];
function lget(){try{return JSON.parse(localStorage.getItem(KEY)||"[]")}catch(e){return mem}}
function lset(a){mem=a.slice(0,200);try{localStorage.setItem(KEY,JSON.stringify(mem))}catch(e){}}
function lsave(rep){var a=lget();a.unshift({id:rep.id,url:rep.url,created_at:new Date().toISOString(),risk_level:rep.assessment.risk_level,risk_score:rep.assessment.risk_score,report:rep});lset(a)}

function OFF(){var e=new Error("offline");e.off=true;return e}
async function api(path,opt){opt=opt||{};opt.headers=Object.assign({"X-Requested-With":"PHISHING"},opt.headers||{});
var r;try{r=await fetch(path,opt)}catch(x){throw OFF()}
if(r.status===204)return null;var d=null;try{d=await r.json()}catch(x){}
if(!r.ok){if(d&&d.error){var e=new Error(d.error.message);e.status=r.status;throw e}throw OFF()}
if(d===null)throw OFF();return d}
function needLogin(id){USER=null;setNav();var b=$(id);b.textContent="Log in to see your saved scans. ";var a=el("a","","Go to Account");a.href="#account";b.appendChild(a)}
var OFFMSG="Backend not connected. Analysis runs in your browser and checks link patterns only. The threat database, model and SHAP layers need the PHISHING backend. Results are saved on this device.";
function banner(id,off){var b=$(id);b.innerHTML="";if(off)b.appendChild(el("div","banner",OFFMSG))}

function defang(u){return u.replace(/^http/i,"hxxp").replace(/\./g,"[.]")}
function row(title,tag){var r=el("div","row"),a=el("div");a.appendChild(el("h3","",title));if(tag)a.appendChild(el("div","tag",tag));var b=el("div");r.appendChild(a);r.appendChild(b);return {r:r,b:b}}
function report(rep){
var A=rep.assessment,R=$("report");R.innerHTML="";R.style.display="block";
var v=el("div","verdict");v.style.borderColor=COL[A.risk_level];
var l=el("div","lvl",A.risk_level==="INCONCLUSIVE"?"INCONCLUSIVE":A.risk_level+" RISK");l.style.color=COL[A.risk_level];v.appendChild(l);
v.appendChild(el("div","mute",A.risk_score===null?"No score: not enough evidence.":"Risk score "+A.risk_score+" of 100"));
var u=el("p","mono",rep.url);u.style.cssText="word-break:break-all;margin:10px 0 6px;font-size:14px";v.appendChild(u);
v.appendChild(el("p","max",A.explanation));
var cp=el("button","btn sm","Copy safe (defanged) link");cp.type="button";cp.title="Writes the link as hxxp://example[.]com so it cannot be clicked by accident";
cp.onclick=function(){var s=defang(rep.url);if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(s).then(function(){cp.textContent="Copied: "+s},function(){cp.textContent="Copy failed"})}else cp.textContent="Copy is not available here"};
v.appendChild(cp);R.appendChild(v);
var L=rep.layers,x;
x=row("Threat intelligence","External evidence");
x.b.appendChild(el("p",L.threat_intel.status==="ok"?"":"mute",L.threat_intel.status==="ok"?L.threat_intel.summary:L.threat_intel.reason));R.appendChild(x.r);
x=row("Random Forest","Model prediction");
if(L.random_forest.status==="ok"){var p=L.random_forest;x.b.appendChild(el("p","","Phishing probability "+(p.probability*100).toFixed(1)+"%. Prediction: "+p.prediction+"."))}else x.b.appendChild(el("p","mute",L.random_forest.reason));R.appendChild(x.r);
x=row("URL features","Analysis of the link text");var f=L.url_features;
x.b.appendChild(el("p","",f.summary));
if(f.indicators.length){var ul=el("ul","p");f.indicators.forEach(function(i){ul.appendChild(el("li","",i.message))});x.b.appendChild(ul)}
var d=el("details");d.appendChild(el("summary","","All extracted features"));var kv=el("div","kv mono");Object.keys(f.features).forEach(function(k){kv.appendChild(el("div","",k+": "+f.features[k]))});d.appendChild(kv);x.b.appendChild(d);R.appendChild(x.r);
x=row("SHAP explanation","Why the model said so");var S=L.shap;
if(S.status==="ok"){x.b.appendChild(el("p","mute",S.note));var mx=Math.max.apply(null,S.contributions.map(function(c){return Math.abs(c.shap)}).concat([1e-9]));
var g=el("div","shap");S.contributions.forEach(function(c){g.appendChild(el("span","",c.label+" = "+c.value));var t=el("div","tr"),i=el("i"),w=Math.abs(c.shap)/mx*50;
i.style.width=w+"%";i.style.left=(c.shap>0?50:50-w)+"%";i.style.background=c.shap>0?COL.CRITICAL:COL.LOW;t.appendChild(i);g.appendChild(t);g.appendChild(el("span","mono",(c.shap>0?"+":"")+c.shap))});
x.b.appendChild(g);x.b.appendChild(el("p","note","Red pushes toward phishing, green toward legitimate. Additivity check "+(S.additivity_ok?"passed":"failed")+"."))}
else x.b.appendChild(el("p","mute",S.reason));R.appendChild(x.r);
x=row("What to do");var ul2=el("ul","p");A.recommendations.forEach(function(t){ul2.appendChild(el("li","",t))});x.b.appendChild(ul2);R.appendChild(x.r);
paint(rep);$("status").textContent="Scan finished. Each ring shows one layer: coloured means it ran, grey means unavailable."}

document.querySelectorAll("form[data-f]").forEach(function(f){f.addEventListener("submit",async function(e){
e.preventDefault();var w=f.dataset.f,inp=f.querySelector("input"),er=$(w==="home"?"he":"se");er.textContent="";
var n;try{n=normalize(inp.value)}catch(x){er.textContent=x.message;return}
if(w==="home"){$("su").value=inp.value;location.hash="#scanner";route()}
var rd=$("radar-sc").firstChild,btn=$("sb"),se=$("se");se.textContent="";btn.disabled=true;reset();rd.classList.add("scanning");$("status").textContent="Scanning...";$("report").style.display="none";$("mreport").innerHTML="";
var t0=Date.now(),rep,off=false;
try{rep=await api("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:n.href})})}
catch(x){if(!x.off){se.textContent=x.message;rd.classList.remove("scanning");btn.disabled=false;$("status").textContent="The scan did not run.";return}
off=true;rep=localScan(n);lsave(rep)}
await new Promise(function(r){setTimeout(r,Math.max(0,1100-(Date.now()-t0)))});
rd.classList.remove("scanning");btn.disabled=false;banner("mode",off);report(rep);if(!off&&rep.saved===false)$("status").textContent+=" Log in to save this scan to your history."})});

function stats(items){var d={LOW:0,MODERATE:0,HIGH:0,CRITICAL:0,INCONCLUSIVE:0};items.forEach(function(s){d[s.risk_level]++});
return {total_scanned:items.length,phishing_detected:d.CRITICAL,suspicious:d.MODERATE+d.HIGH,legitimate:d.LOW,inconclusive:d.INCONCLUSIVE,risk_distribution:d,recent:items.slice(0,5)}}
async function loadDash(){$("d-err").textContent="";var d,off=false;
try{d=await api("/api/dashboard")}catch(x){if(x.status===401){$("d-nums").innerHTML="";$("d-dist").innerHTML="";$("d-recent").innerHTML="";needLogin("d-err");return}if(!x.off){$("d-err").textContent=x.message;return}off=true;d=stats(lget());d.layers={url_features:"ok",threat_intel:"unavailable",random_forest:"unavailable",shap:"unavailable"}}
banner("d-mode",off);var n=$("d-nums");n.innerHTML="";
[["Scanned",d.total_scanned],["Phishing detected",d.phishing_detected],["Low risk",d.legitimate],["Suspicious",d.suspicious],["Inconclusive",d.inconclusive]].forEach(function(p){var c=el("div");c.appendChild(el("b","",String(p[1])));c.appendChild(el("span","",p[0]));n.appendChild(c)});
var di=$("d-dist");di.innerHTML="";if(!d.total_scanned)di.appendChild(el("div","empty","No scans yet. Run one on the Scanner page and the chart appears here."));
else Object.keys(d.risk_distribution).forEach(function(k){var c=d.risk_distribution[k],r=el("div","bar"),lb=el("span","",k);lb.style.width="110px";var b=el("i");b.style.cssText="width:"+Math.round(c/d.total_scanned*100)+"%;min-width:"+(c?4:0)+"px;background:"+COL[k];r.appendChild(lb);r.appendChild(b);r.appendChild(el("span","",String(c)));di.appendChild(r)});
var rc=$("d-recent");rc.innerHTML="";if(!d.recent.length)rc.appendChild(el("div","empty","Nothing scanned yet."));
d.recent.forEach(function(s){var r=el("div","h");r.appendChild(pill(s.risk_level));var u=el("span","mono",s.url);u.style.cssText="word-break:break-all;font-size:13px";r.appendChild(u);rc.appendChild(r)});
var ch=$("d-layers");ch.innerHTML="";var nm={url_features:"URL features",threat_intel:"Threat intelligence",random_forest:"Random Forest",shap:"SHAP"};
Object.keys(d.layers).forEach(function(k){ch.appendChild(el("span","chip"+(d.layers[k]==="ok"?" ok":""),nm[k]+": "+(d.layers[k]==="ok"?"running":"unavailable")))})}

async function loadHist(){var er=$("h-err"),box=$("h-list");er.textContent="";var q=$("h-q").value.trim(),r=$("h-r").value,items,off=false;
try{items=(await api("/api/scan/history?q="+encodeURIComponent(q)+(r?"&risk="+r:""))).items}
catch(x){if(x.status===401){box.innerHTML="";needLogin("h-err");return}if(!x.off){er.textContent=x.message;return}off=true;items=lget().filter(function(s){return(!q||s.url.toLowerCase().indexOf(q.toLowerCase())>-1)&&(!r||s.risk_level===r)})}
banner("h-mode",off);box.innerHTML="";
if(!items.length){box.appendChild(el("div","empty",(q||r)?"No scans match that search.":"No scans saved yet. Scan a link and it will be listed here."));return}
items.forEach(function(s){var w=el("div","h");w.appendChild(pill(s.risk_level));var u=el("span","mono",s.url);u.style.cssText="flex:1;min-width:180px;word-break:break-all;font-size:13px";w.appendChild(u);
w.appendChild(el("span","note",new Date(s.created_at).toLocaleString()));
var v=el("button","btn sm","View report");v.onclick=async function(){try{var rep=off?s.report:(await api("/api/scan/"+s.id)).report;location.hash="#scanner";route();report(rep);banner("mode",!!rep.offline)}catch(x){er.textContent=x.message}};
var d=el("button","btn sm del","Delete");d.onclick=async function(){if(off){lset(lget().filter(function(z){return z.id!==s.id}))}else{try{await api("/api/scan/"+s.id,{method:"DELETE"})}catch(x){er.textContent=x.message;return}}loadHist()};
w.appendChild(v);w.appendChild(d);box.appendChild(w)})}
$("h-form").addEventListener("submit",function(e){e.preventDefault()});
function tab(which){var msg=which==="msg";$("f-link").hidden=msg;$("f-msg").hidden=!msg;$("mnote").hidden=!msg;
$("tab-link").classList.toggle("on",!msg);$("tab-msg").classList.toggle("on",msg);$("se").textContent=""}
$("tab-link").addEventListener("click",function(){tab("link")});
$("tab-msg").addEventListener("click",function(){tab("msg")});
function showMessage(res){var R=$("mreport");R.innerHTML="";var O=res.overall;
var v=el("div","verdict");v.style.borderColor=COL[O.risk_level];
var l=el("div","lvl",O.risk_level==="INCONCLUSIVE"?"INCONCLUSIVE":O.risk_level+" RISK");l.style.color=COL[O.risk_level];v.appendChild(l);
v.appendChild(el("p","max",O.explanation));R.appendChild(v);
if(res.text_flags.matches.length){var fl=el("div","flags");fl.appendChild(el("h3","","Scam-style wording found"));
res.text_flags.categories.forEach(function(c){var ph=res.text_flags.matches.filter(function(m){return m.category===c}).map(function(m){return m.phrase});
var p=el("p","mute");p.appendChild(el("b","",c+": "));p.appendChild(document.createTextNode(ph.join(", ")));fl.appendChild(p)});R.appendChild(fl)}
R.appendChild(el("h3","",res.links.length?"Links found ("+res.links.length+")":"Links found"));
if(!res.links.length)R.appendChild(el("p","mute","This message contains no links that can be checked."));
res.links.forEach(function(it){var w=el("div","h");
if(it.error){w.appendChild(pill("INCONCLUSIVE"));var u0=el("span","mono grow",it.input);u0.style.fontSize="13px";w.appendChild(u0);w.appendChild(el("span","note","Skipped: "+it.error));R.appendChild(w);return}
var rep=it.report;w.appendChild(pill(rep.assessment.risk_level));var u=el("span","mono grow",rep.url);u.style.fontSize="13px";w.appendChild(u);
var b=el("button","btn sm","Full report");b.type="button";b.onclick=function(){report(rep);$("report").scrollIntoView()};w.appendChild(b);R.appendChild(w)});
if(res.truncated)R.appendChild(el("p","note","Only the first 10 links were checked."))}
$("f-msg").addEventListener("submit",async function(e){e.preventDefault();var text=$("mt").value,se=$("se");se.textContent="";
if(!text.trim()){se.textContent="Paste a message first.";return}
if(text.length>5000){se.textContent="The message is longer than 5000 characters.";return}
var rd=$("radar-sc").firstChild,btn=$("mb");btn.disabled=true;reset();rd.classList.add("scanning");$("status").textContent="Scanning the message...";
$("report").style.display="none";$("mreport").innerHTML="";
var t0=Date.now(),res,off=false;
try{res=await api("/api/scan/message",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text:text})})}
catch(x){if(!x.off){se.textContent=x.message;rd.classList.remove("scanning");btn.disabled=false;$("status").textContent="The scan did not run.";return}
off=true;res=localMessage(text);res.links.forEach(function(it){if(it.report)lsave(it.report)})}
await new Promise(function(r){setTimeout(r,Math.max(0,1100-(Date.now()-t0)))});
rd.classList.remove("scanning");btn.disabled=false;banner("mode",off);showMessage(res);
$("status").textContent="Message checked. Open a link's full report to see each detection layer."});

function isAdmin(){return !!USER&&USER.role==="admin"}
function setNav(){$("nav-admin").hidden=!isAdmin()}
function fmtDate(s){return s?new Date(s).toLocaleString():"never"}
function bars(box,dist,total){box.innerHTML="";if(!total){box.appendChild(el("div","empty","No saved scans yet."));return}
Object.keys(dist).forEach(function(k){var c=dist[k],r=el("div","bar"),lb=el("span","",k);lb.style.width="110px";var b=el("i");
b.style.cssText="width:"+Math.round(c/total*100)+"%;min-width:"+(c?4:0)+"px;background:"+COL[k];r.appendChild(lb);r.appendChild(b);r.appendChild(el("span","",String(c)));box.appendChild(r)})}
function renderOverview(o){var box=$("a-over");box.innerHTML="";var n=el("div","nums");
[["Users",o.users_total],["Active",o.users_active],["Disabled",o.users_disabled],["New in 7 days",o.new_users_7d],["Saved scans",o.scans_total],["Scans in 24 hours",o.scans_24h]].forEach(function(p){var c=el("div");c.appendChild(el("b","",String(p[1])));c.appendChild(el("span","",p[0]));n.appendChild(c)});
box.appendChild(n);
var cols=el("div","cols mt30"),l=el("div"),r=el("div");l.appendChild(el("h3","","Risk of all saved scans"));var d=el("div");l.appendChild(d);bars(d,o.risk_distribution,o.scans_total);
r.appendChild(el("h3","","System"));var ch=el("div","chips"),nm={url_features:"URL features",threat_intel:"Threat intelligence",random_forest:"Random Forest",shap:"SHAP"};
Object.keys(o.system.layers).forEach(function(k){var ok=o.system.layers[k]==="ok";ch.appendChild(el("span","chip"+(ok?" ok":""),nm[k]+": "+(ok?"running":"unavailable")))});r.appendChild(ch);
var mdl=o.system.model;r.appendChild(el("p","mute",mdl?"Model trained on "+mdl.rows_used+" rows (source: "+mdl.source+"). Test F1: "+(mdl.test_metrics&&mdl.test_metrics.f1!==undefined?mdl.test_metrics.f1:"n/a")+".":"No trained model is loaded yet."));
r.appendChild(el("p","mute","Safe Browsing key: "+(o.system.safe_browsing_configured?"configured":"not configured")+". Administrators: "+o.admins+"."));
cols.appendChild(l);cols.appendChild(r);box.appendChild(cols);
var td=el("div");td.appendChild(el("h3","mt30","Most flagged domains, last 30 days"));
var tops=o.top_domains||[];if(!tops.length)td.appendChild(el("div","empty","No flagged domains yet."));
tops.forEach(function(x){var w=el("div","h");w.appendChild(el("span","mono grow",x.host));w.appendChild(el("span","note",x.scans+" scan(s) by "+x.users+" user(s)"));td.appendChild(w)});box.appendChild(td)}
async function adminAct(method,path,question){if(question&&!window.confirm(question))return;
try{await api(path,{method:method});$("a-detail").innerHTML="";await refreshAdmin()}catch(x){$("a-err").textContent=x.message}}
async function showUser(id){var box=$("a-detail");box.innerHTML="";
try{var d=await api("/api/admin/users/"+id);var P=el("div","panel");P.appendChild(el("h3","",d.user.email));
var line=el("p","mute");line.appendChild(pill(d.risk_level));line.appendChild(document.createTextNode(" "+d.risk_reason));P.appendChild(line);
P.appendChild(el("p","note","Account created "+fmtDate(d.user.created_at)+". Last login "+fmtDate(d.user.last_login_at)+". Opening this panel was recorded in the audit log."));
var dist=el("div");P.appendChild(el("h3","","Scans, last 30 days"));P.appendChild(dist);bars(dist,d.distribution_30d,Object.keys(d.distribution_30d).reduce(function(a,k){return a+d.distribution_30d[k]},0));
P.appendChild(el("h3","","Recent flagged links"));
if(!d.flagged.length)P.appendChild(el("p","mute","No moderate, high or critical links saved."));
d.flagged.forEach(function(f){var w=el("div","h");w.appendChild(pill(f.risk_level));w.appendChild(el("span","mono grow",f.url));w.appendChild(el("span","note",fmtDate(f.created_at)));P.appendChild(w)});
var close=el("button","btn sm","Close");close.type="button";close.onclick=function(){box.innerHTML=""};P.appendChild(close);box.appendChild(P);await loadAudit();P.scrollIntoView()}
catch(x){$("a-err").textContent=x.message}}
async function loadAdminUsers(){var q=$("a-q").value.trim(),box=$("a-users");
var d=await api("/api/admin/users?q="+encodeURIComponent(q));box.innerHTML="";
if(!d.items.length){box.appendChild(el("div","empty",q?"No users match that search.":"No users yet."));return}
d.items.forEach(function(u){var w=el("div","h");w.appendChild(pill(u.risk_level)).title=u.risk_reason;
w.appendChild(el("span","mono grow",u.email));if(u.role==="admin")w.appendChild(el("span","chip adm","admin"));
if(!u.is_active)w.appendChild(el("span","chip bad","disabled"));
w.appendChild(el("span","note",u.scans_30d+" scan(s) in 30 days. Last login: "+fmtDate(u.last_login_at)));
var b=el("button","btn sm","Details");b.type="button";b.onclick=function(){showUser(u.id)};w.appendChild(b);
if(u.role!=="admin"){var t=el("button","btn sm del",u.is_active?"Disable":"Enable");t.type="button";
t.onclick=function(){adminAct("POST","/api/admin/users/"+u.id+(u.is_active?"/disable":"/enable"),u.is_active?"Disable "+u.email+"? They will be logged out and cannot log in.":"")};w.appendChild(t);
var x=el("button","btn sm del","Delete");x.type="button";x.onclick=function(){adminAct("DELETE","/api/admin/users/"+u.id,"Delete "+u.email+" and all of their saved scans? This cannot be undone.")};w.appendChild(x)}
box.appendChild(w)})}
async function loadAudit(){var d=await api("/api/admin/audit"),box=$("a-audit");box.innerHTML="";
if(!d.items.length){box.appendChild(el("div","empty","Nothing recorded yet."));return}
var names={view_user:"opened details of",disable_user:"disabled",enable_user:"enabled",delete_user:"deleted"};
d.items.forEach(function(a){var w=el("div","h");w.appendChild(el("span","note",fmtDate(a.created_at)));w.appendChild(el("span","grow",(a.admin_email||"an admin")+" "+(names[a.action]||a.action)+" "+(a.detail||"")));box.appendChild(w)})}
async function refreshAdmin(){var o=await api("/api/admin/overview");renderOverview(o);await loadAdminUsers();await loadAudit()}
async function loadAdmin(){var er=$("a-err");er.textContent="";
if(!isAdmin()){$("a-over").innerHTML="";$("a-users").innerHTML="";$("a-audit").innerHTML="";$("a-detail").innerHTML="";
er.textContent=USER?"Administrator access is required for this page.":"Log in with an administrator account to use this page.";return}
try{await refreshAdmin()}catch(x){er.textContent=x.off?"The backend is not connected.":x.message}}
var adminTimer;$("a-form").addEventListener("submit",function(e){e.preventDefault()});
$("a-q").addEventListener("input",function(){clearTimeout(adminTimer);adminTimer=setTimeout(function(){loadAdminUsers().catch(function(x){$("a-err").textContent=x.message})},300)});
async function initAuth(){try{var d=await api("/api/auth/me");USER=d.user;$("nav-acct").hidden=false;setNav()}catch(x){$("nav-acct").hidden=true}}
function renderAcct(){var b=$("acct");b.innerHTML="";
if($("nav-acct").hidden){b.appendChild(el("div","banner","Accounts need the PHISHING backend, which is not connected. Scans are saved on this device only."));return}
if(USER){b.appendChild(el("p","","Logged in as "+USER.email+(isAdmin()?" (administrator).":".")));var o=el("button","btn sm","Log out");
o.onclick=async function(){try{await api("/api/auth/logout",{method:"POST"})}catch(x){}USER=null;setNav();renderAcct()};b.appendChild(o);return}
var f=el("form","scan");f.style.cssText="max-width:460px;flex-direction:column";
var em=el("input");em.type="email";em.placeholder="Email";em.autocomplete="email";em.required=true;em.setAttribute("aria-label","Email");
var pw=el("input");pw.type="password";pw.placeholder="Password, at least 10 characters";pw.autocomplete="current-password";pw.required=true;pw.minLength=10;pw.maxLength=128;pw.setAttribute("aria-label","Password");
var msg=el("div","err");msg.setAttribute("role","alert");
var bl=el("button","btn","Log in"),br=el("button","btn","Create account");br.type="button";br.style.cssText="background:none;border:1px solid var(--cyan);color:var(--cyan)";
async function go(path){msg.textContent="";try{var d=await api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:em.value,password:pw.value})});USER=d.user;pw.value="";setNav();renderAcct()}catch(x){msg.textContent=x.off?"Could not reach the server.":x.message}}
f.addEventListener("submit",function(e){e.preventDefault();go("/api/auth/login")});
br.onclick=function(){if(f.reportValidity())go("/api/auth/register")};
[em,pw,msg,bl,br].forEach(function(n){f.appendChild(n)});b.appendChild(f)}
var histTimer;$("h-q").addEventListener("input",function(){clearTimeout(histTimer);histTimer=setTimeout(loadHist,300)});$("h-r").addEventListener("change",loadHist);
var li=$("logo-img");
function logoMissing(){li.hidden=true;$("logo-ph").hidden=false}
li.addEventListener("error",logoMissing);
if(li.complete&&li.naturalWidth===0)logoMissing();
initAuth().then(route);
})();
