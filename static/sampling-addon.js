(function(){
const S=[1,2,3,4],st={},BR=1.3525;
function g(i){
if(!st[i])st[i]={x:50,y:50,d:0,sx:0,sy:0,px:50,py:50,u:""};
return st[i];}
function ap(m,s){
m.style.setProperty("object-fit","cover","important");
m.style.setProperty("object-position",s.x.toFixed(1)+"% "+s.y.toFixed(1)+"%","important");
m.style.setProperty("aspect-ratio",String(BR),"important");
m.style.setProperty("height","auto","important");
m.style.setProperty("touch-action","none","important");
m.style.userSelect="none";m.draggable=false;}
function rc(i){
const m=document.getElementById("spPrev"+i),s=g(i);
s.x=50;s.y=50;if(m)ap(m,s);
const b=document.getElementById("spC"+i);
if(b){b.textContent="Tengah OK";
setTimeout(function(){b.textContent="Auto Tengah";},700);}}
function bd(i){
const m=document.getElementById("spPrev"+i);
if(!m)return;const s=g(i);
if(m.src&&m.src!==s.u){s.u=m.src;s.x=50;s.y=50;}
ap(m,s);const card=m.parentElement;
if(card&&!document.getElementById("spC"+i)){
const bar=document.createElement("div");
"justify-content:space-between;gap:4px;margin-top:6px;";
const tip=document.createElement("span");
tip.textContent="Geser 1 jari";
tip.style.cssText="font-size:9.5px;color:#94a3b8;";
const b=document.createElement("button");
b.type="button";b.id="spC"+i;b.textContent="Auto Tengah";
"border-radius:6px;cursor:pointer;";
b.onclick=function(e){e.preventDefault();e.stopPropagation();rc(i);};
bar.appendChild(tip);bar.appendChild(b);card.appendChild(bar);}
if(m.dataset.ok)return;m.dataset.ok="1";
function stD(cx,cy){s.d=1;s.sx=cx;s.sy=cy;s.px=s.x;s.py=s.y;ap(m,s);}
function mvD(cx,cy){if(!s.d)return;
const r=m.getBoundingClientRect();
const w=Math.max(r.width,30),h=Math.max(r.height,30);
s.x=Math.max(0,Math.min(100,s.px-((cx-s.sx)/w)*100));
s.y=Math.max(0,Math.min(100,s.py-((cy-s.sy)/h)*100));
ap(m,s);}
function edD(){if(s.d){s.d=0;ap(m,s);}}
m.addEventListener("touchstart",function(e){
if(e.touches.length===1){e.preventDefault();
stD(e.touches[0].clientX,e.touches[0].clientY);}},{passive:false});
m.addEventListener("touchmove",function(e){
if(s.d&&e.touches.length===1){e.preventDefault();
mvD(e.touches[0].clientX,e.touches[0].clientY);}},{passive:false});
m.addEventListener("touchend",edD);
m.addEventListener("touchcancel",edD);
m.addEventListener("mousedown",function(e){stD(e.clientX,e.clientY);});
window.addEventListener("mousemove",function(e){if(s.d)mv0(e.clientX,e.clientY);});
window.addEventListener("mouseup",edD);
async function cb(i){
const m=document.getElementById("spPrev"+i);
if(!m||m.style.display==="none"||!m.src)return null;
await new Promise(function(r){
if(m.complete&&m.naturalWidth>0)return r();
m.onload=r;m.onerror=r;});
const nw=m.naturalWidth,nh=m.naturalHeight;
if(!nw||!nh)return null;
const ir=nw/nh;let sx=0,sy=0,sw=nw,sh=nh,s=g(i);
if(ir>BR){sw=nh*BR;sx=(nw-sw)*(s.x/100);}
else{sh=nw/BR;sy=(nh-sh)*(s.y/100);}
const th=Math.max(1,Math.round(tw/BR));
const cv=document.createElement("canvas");
cv.width=tw;cv.height=th;
cv.getContext("2d").drawImage(m,sx,sy,sw,sh,0,0,tw,th);
return await new Promise(function(r){
cv.toBlob(r,"image/jpeg",0.92);});}
async function ex(){
const st=document.getElementById("sampStatus");
if(st)st.innerText="Membuat Form Word (.docx)...";
try{const fd=new FormData();
const t=window.sampDocxFileObj;
if(t)fd.append("template",t,t.name);
let n=0;for(const i of S){const b=await cb(i);
if(b){fd.append("photo"+i,b,"slot"+i+".jpg");n++;}}
if(!n){if(st)st.innerText="Ambil Foto 1 dahulu!";return;}
const hk=localStorage.getItem("gx_key")||"";
const rp=await fetch("/api/sampling-docx",
{method:"POST",body:fd,headers:{"x-access-key":hk}});
const bl=await rp.blob(),u=URL.createObjectURL(bl);
const a=document.createElement("a");a.href=u;
a.download="FORM_SAMPLING_"+Date.now()+".docx";
document.body.appendChild(a);a.click();
setTimeout(function(){URL.revokeObjectURL(u);a.remove();},2000);
if(st)st.innerText="Form Word (.docx) berhasil diunduh!";}
catch(e){if(st)st.innerText="Error: "+e.message;}}
function bt(){S.forEach(bd);window.exportSamplingDocx=ex;}
setInterval(bt,700);bt();})();
