'use strict';
// ── State ──────────────────────────────────────────────────────────
const S={rps:[],blocked:[],cpu:[],mem:[],threats:[],ips:[],attacks:0,mitigated:0,total:0,falsePos:0};
let rafRunning=false;
function startMapLoop(){if(rafRunning)return;rafRunning=true;(function loop(){drawThreatMap('threatMap');drawThreatMap('threatMapFull');requestAnimationFrame(loop);})();}

const TYPES=['SYN Flood','UDP Flood','HTTP Flood','Slowloris','ICMP Flood','DNS Amp','NTP Amp'];
const COUNTRIES=['China','Russia','Brazil','United States','Germany','Ukraine','Iran','North Korea','Romania','India'];
const CODES=['CN','RU','BR','US','DE','UA','IR','KP','RO','IN'];
const ACTIONS=['Blackholed','JS Challenge','Rate Limited','SYN Cookie','Traffic Scrub','BGP Null'];
const SEV=['critical','high','medium','low'];
let incidents=[],alerts=[],notifs=[],particles=[];

// ── Helpers ────────────────────────────────────────────────────────
const $=id=>document.getElementById(id);
const rand=(a,b)=>Math.random()*(b-a)+a;
const randInt=(a,b)=>Math.floor(rand(a,b));
const fmt=n=>n>=1e6?(n/1e6).toFixed(1)+'M':n>=1e3?(n/1e3).toFixed(0)+'K':n;
function showToast(msg,dur=2800){const t=$('toast');t.textContent=msg;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),dur);}

// ── Particles ──────────────────────────────────────────────────────
(function initParticles(){const c=$('particles'),ctx=c.getContext('2d');
  c.width=window.innerWidth;c.height=window.innerHeight;
  for(let i=0;i<60;i++)particles.push({x:rand(0,c.width),y:rand(0,c.height),r:rand(.5,1.5),dx:rand(-.2,.2),dy:rand(-.3,-.05),a:rand(.1,.4)});
  function draw(){ctx.clearRect(0,0,c.width,c.height);
    particles.forEach(p=>{ctx.beginPath();ctx.arc(p.x,p.y,p.r,0,Math.PI*2);ctx.fillStyle=`rgba(59,130,246,${p.a})`;ctx.fill();
      p.x+=p.dx;p.y+=p.dy;if(p.y<0)p.y=c.height;if(p.x<0||p.x>c.width)p.dx*=-1;})
    requestAnimationFrame(draw);}draw();})();

// ── Clock ──────────────────────────────────────────────────────────
function updateClock(){const n=new Date();$('topbarTime').textContent=n.toLocaleTimeString('en-GB',{hour12:false});}
setInterval(updateClock,1000);updateClock();

// ── Navigation ────────────────────────────────────────────────────
document.querySelectorAll('.nav-item').forEach(el=>{
  el.addEventListener('click',()=>{
    document.querySelectorAll('.nav-item').forEach(x=>x.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(x=>x.classList.remove('active'));
    el.classList.add('active');
    const p=$('panel-'+el.dataset.panel);
    if(p){p.classList.add('active');if(el.dataset.panel==='analytics')renderAnalytics();}
  });
});
$('menuBtn').addEventListener('click',()=>document.querySelector('.sidebar').classList.toggle('collapsed'));

// ── Sparkline ─────────────────────────────────────────────────────
function drawSparkline(canvasId,data,color){
  const c=$(canvasId);if(!c)return;const ctx=c.getContext('2d');
  const w=c.width,h=c.height,d=data.slice(-20);if(d.length<2)return;
  const mn=Math.min(...d),mx=Math.max(...d),rng=mx-mn||1;
  ctx.clearRect(0,0,w,h);
  ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=1.5;
  d.forEach((v,i)=>{const x=i/(d.length-1)*w,y=h-(v-mn)/rng*h;i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});
  ctx.stroke();}

// ── Line Chart ────────────────────────────────────────────────────
function drawLine(canvasId,data,colors,labels){
  const c=$(canvasId);if(!c)return;const ctx=c.getContext('2d');
  const w=c.width,h=c.height,pad=8;ctx.clearRect(0,0,w,h);
  const sets=Array.isArray(data[0])?data:[data];
  sets.forEach((d,si)=>{
    const mn=0,mx=Math.max(...d.flat(),...sets.flat())||1,rng=mx-mn;
    const pts=d.slice(-60);if(pts.length<2)return;
    const grad=ctx.createLinearGradient(0,0,0,h);
    grad.addColorStop(0,colors[si]+'44');grad.addColorStop(1,colors[si]+'00');
    ctx.beginPath();
    pts.forEach((v,i)=>{const x=pad+i/(pts.length-1)*(w-pad*2),y=h-pad-(v-mn)/rng*(h-pad*2);i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});
    ctx.strokeStyle=colors[si];ctx.lineWidth=2;ctx.stroke();
    ctx.lineTo(w-pad,h-pad);ctx.lineTo(pad,h-pad);ctx.closePath();ctx.fillStyle=grad;ctx.fill();
  });}

// ── Donut Chart ───────────────────────────────────────────────────
function drawDonut(canvasId,vals,colors){
  const c=$(canvasId);if(!c)return;const ctx=c.getContext('2d');
  const w=c.width,h=c.height,cx=w/2,cy=h/2,r=Math.min(w,h)/2-16,ir=r*.6;
  ctx.clearRect(0,0,w,h);
  const total=vals.reduce((a,b)=>a+b,0)||1;let angle=-Math.PI/2;
  vals.forEach((v,i)=>{
    const slice=v/total*Math.PI*2;
    ctx.beginPath();ctx.moveTo(cx,cy);ctx.arc(cx,cy,r,angle,angle+slice);
    ctx.arc(cx,cy,ir,angle+slice,angle,true);ctx.closePath();
    ctx.fillStyle=colors[i];ctx.fill();angle+=slice;});
  ctx.beginPath();ctx.arc(cx,cy,ir,0,Math.PI*2);ctx.fillStyle='rgba(10,14,26,.85)';ctx.fill();}

// ── Threat Map (Redesigned) ───────────────────────────────────────
// Simplified continent polygons [lon, lat] pairs
const CONTINENTS=[
  // North America
  [[-168,72],[-141,60],[-52,47],[-53,60],[-64,47],[-75,44],[-77,34],[-80,25],[-87,15],[-77,8],[-79,9],[-92,15],[-87,20],[-90,21],[-86,16],[-83,10],[-75,10],[-77,25],[-81,30],[-75,36],[-70,41],[-74,44],[-60,45],[-56,52],[-64,60],[-68,63],[-54,68],[-22,72],[-45,60],[-51,65],[-68,65],[-77,72],[-95,72],[-120,72],[-135,68],[-141,60],[-130,55],[-124,48],[-123,38],[-117,32],[-105,22],[-92,15],[-168,72]],
  // South America
  [[-77,8],[-72,12],[-61,10],[-50,5],[-34,-6],[-35,-10],[-38,-18],[-40,-22],[-45,-24],[-48,-28],[-52,-33],[-58,-38],[-65,-45],[-66,-52],[-70,-55],[-75,-50],[-73,-42],[-70,-35],[-72,-30],[-70,-25],[-75,-20],[-80,-8],[-77,0],[-77,8]],
  // Europe
  [[-9,36],[28,36],[30,45],[28,55],[20,60],[15,60],[10,58],[5,58],[-2,54],[-5,48],[-9,44],[-9,36]],
  // Africa
  [[-18,16],[50,12],[44,12],[42,10],[51,12],[43,12],[51,11],[50,8],[44,11],[51,11],[51,8],[51,11],[30,28],[32,30],[35,22],[40,12],[44,11],[42,8],[40,3],[38,-5],[40,-12],[35,-18],[33,-26],[28,-34],[18,-35],[16,-30],[14,-22],[11,-18],[9,-4],[10,5],[0,5],[-5,5],[-15,10],[-18,16]],
  // Asia
  [[28,36],[30,45],[40,38],[50,28],[60,22],[70,22],[80,28],[100,5],[104,1],[110,4],[120,4],[126,3],[128,3],[130,30],[140,36],[142,46],[134,54],[130,60],[90,75],[75,73],[60,68],[50,68],[40,68],[30,70],[28,55],[28,36]],
  // Australia
  [[114,-22],[118,-20],[125,-14],[136,-12],[140,-18],[148,-20],[154,-26],[152,-32],[148,-38],[144,-38],[140,-36],[136,-34],[132,-32],[128,-34],[122,-34],[114,-34],[114,-22]]
];

const FLAGS={'CN':'🇨🇳','RU':'🇷🇺','BR':'🇧🇷','US':'🇺🇸','DE':'🇩🇪','UA':'🇺🇦','IR':'🇮🇷','KP':'🇰🇵','RO':'🇷🇴','IN':'🇮🇳'};
const tmCounts={syn:0,udp:0,http:0,dns:0,mit:0};
let tmChips=[];

function ll2xy(lon,lat,w,h){return{x:(lon+180)/360*w,y:(90-lat)/180*h};}

function drawThreatMap(canvasId){
  const c=$(canvasId);if(!c)return;
  const ctx=c.getContext('2d');
  const W=c.width,H=c.height;
  ctx.clearRect(0,0,W,H);

  // Ocean background
  const oceanGrad=ctx.createRadialGradient(W*.5,H*.5,0,W*.5,H*.5,W*.6);
  oceanGrad.addColorStop(0,'#0d1b2e');oceanGrad.addColorStop(.6,'#091524');oceanGrad.addColorStop(1,'#060e1a');
  ctx.fillStyle=oceanGrad;ctx.fillRect(0,0,W,H);

  // Latitude/Longitude grid
  ctx.strokeStyle='rgba(59,130,246,.07)';ctx.lineWidth=.5;
  for(let lat=-60;lat<=60;lat+=30){const {y}=ll2xy(0,lat,W,H);ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke();}
  for(let lon=-180;lon<=180;lon+=30){const {x}=ll2xy(lon,0,W,H);ctx.beginPath();ctx.moveTo(x,0);ctx.lineTo(x,H);ctx.stroke();}

  // Continent fills
  CONTINENTS.forEach(pts=>{
    ctx.beginPath();
    pts.forEach(([lon,lat],i)=>{const {x,y}=ll2xy(lon,lat,W,H);i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});
    ctx.closePath();
    ctx.fillStyle='rgba(59,130,246,.09)';ctx.fill();
    ctx.strokeStyle='rgba(59,130,246,.22)';ctx.lineWidth=.8;ctx.stroke();
  });

  // Server location (Dhaka ~23°N, 90°E)
  const sv=ll2xy(90,23,W,H);

  // Radar rings from server
  const t=Date.now();
  [1,2,3].forEach(i=>{
    const phase=((t/2000+i/3)%1);
    const maxR=Math.min(W,H)*.45;
    ctx.beginPath();ctx.arc(sv.x,sv.y,phase*maxR,0,Math.PI*2);
    ctx.strokeStyle=`rgba(59,130,246,${.25*(1-phase)})`;ctx.lineWidth=1.5;ctx.stroke();
  });

  // Draw arcs
  attackArcs.forEach(arc=>{
    if(!arc.active)return;
    const {x:sx,y:sy}=ll2xy(arc.src.lon,arc.src.lat,W,H);
    const cpX=(sx+sv.x)/2,cpY=Math.min(sy,sv.y)-H*.25;
    const prog=arc.progress;

    // Draw trail
    const steps=40;
    for(let i=0;i<steps;i++){
      const t0=Math.max(0,prog-i/steps*.8);
      const t1=Math.max(0,prog-(i+1)/steps*.8);
      const bx1=(1-t0)*(1-t0)*sx+2*(1-t0)*t0*cpX+t0*t0*sv.x;
      const by1=(1-t0)*(1-t0)*sy+2*(1-t0)*t0*cpY+t0*t0*sv.y;
      const bx2=(1-t1)*(1-t1)*sx+2*(1-t1)*t1*cpX+t1*t1*sv.x;
      const by2=(1-t1)*(1-t1)*sy+2*(1-t1)*t1*cpY+t1*t1*sv.y;
      const alpha=(1-i/steps)*.8;
      ctx.beginPath();ctx.moveTo(bx1,by1);ctx.lineTo(bx2,by2);
      ctx.strokeStyle=arc.color.replace(')',`,${alpha})`).replace('rgb','rgba');
      ctx.lineWidth=i<5?2:1;ctx.stroke();
    }

    // Head glow
    const hx=(1-prog)*(1-prog)*sx+2*(1-prog)*prog*cpX+prog*prog*sv.x;
    const hy=(1-prog)*(1-prog)*sy+2*(1-prog)*prog*cpY+prog*prog*sv.y;
    const hg=ctx.createRadialGradient(hx,hy,0,hx,hy,8);
    hg.addColorStop(0,arc.color);hg.addColorStop(1,'transparent');
    ctx.beginPath();ctx.arc(hx,hy,8,0,Math.PI*2);ctx.fillStyle=hg;ctx.fill();

    // Source dot with ripple
    const age=prog;
    [12,8,4].forEach((r,ri)=>{
      ctx.beginPath();ctx.arc(sx,sy,r,0,Math.PI*2);
      ctx.fillStyle=arc.color.replace('rgb','rgba').replace(')',`,${.07*(ri+1)})`);
      ctx.fill();
    });
    ctx.beginPath();ctx.arc(sx,sy,4,0,Math.PI*2);ctx.fillStyle=arc.color;ctx.fill();

    // Country label
    ctx.font='bold 10px Inter';ctx.fillStyle='rgba(255,255,255,.7)';
    ctx.textAlign='center';
    ctx.fillText(arc.src.country,sx,sy-16);
  });

  // Server node
  const sp=((t%1500)/1500);
  const sg=ctx.createRadialGradient(sv.x,sv.y,0,sv.x,sv.y,20+sp*16);
  sg.addColorStop(0,'rgba(245,158,11,.9)');sg.addColorStop(.4,'rgba(245,158,11,.3)');sg.addColorStop(1,'transparent');
  ctx.beginPath();ctx.arc(sv.x,sv.y,20+sp*16,0,Math.PI*2);ctx.fillStyle=sg;ctx.fill();
  ctx.beginPath();ctx.arc(sv.x,sv.y,7,0,Math.PI*2);
  ctx.fillStyle='#f59e0b';ctx.fill();
  ctx.beginPath();ctx.arc(sv.x,sv.y,3,0,Math.PI*2);ctx.fillStyle='#fff';ctx.fill();
  ctx.font='bold 11px Inter';ctx.fillStyle='#f59e0b';ctx.textAlign='center';
  ctx.fillText('YOUR SERVER',sv.x,sv.y+28);

  // Oceans labels
  ctx.font='10px Inter';ctx.fillStyle='rgba(59,130,246,.3)';ctx.textAlign='center';
  [['PACIFIC OCEAN',-150,5],['ATLANTIC OCEAN',-30,10],['INDIAN OCEAN',75,-10]].forEach(([l,lon,lat])=>{
    const {x,y}=ll2xy(lon,lat,W,H);ctx.fillText(l,x,y);
  });}

// ── Threat Map Bottom Chips ───────────────────────────────────────
function updateTMPanel(){
  const ids={syn:'tm-syn-val',udp:'tm-udp-val',http:'tm-http-val',dns:'tm-dns-val',mit:'tm-mit-val'};
  Object.entries(ids).forEach(([k,id])=>{const el=$(id);if(el)el.textContent=tmCounts[k]||0;});
  const bar=$('tmBottomBar');if(!bar)return;
  bar.innerHTML=tmChips.slice(0,12).map(ch=>`
    <div class="tm-attack-chip">
      <span class="chip-flag">${FLAGS[ch.src]||'🌐'}</span>
      <span class="chip-type">${ch.type}</span>
      <span class="chip-vol">${fmt(ch.vol)} ${ch.unit}</span>
      <span style="color:var(--muted);font-size:10px">${ch.ago}</span>
    </div>`).join('');}

// ── Attack Arcs ──────────────────────────────────────────────────
const attackArcs=[];
const HOTSPOTS=[
  {lat:35,lon:105,country:'China',code:'CN'},{lat:55,lon:37,country:'Russia',code:'RU'},
  {lat:35,lon:139,country:'Japan',code:'JP'},{lat:52,lon:13,country:'Germany',code:'DE'},
  {lat:38,lon:-97,country:'USA',code:'US'},{lat:50,lon:30,country:'Ukraine',code:'UA'},
  {lat:32,lon:53,country:'Iran',code:'IR'},{lat:-15,lon:-50,country:'Brazil',code:'BR'},
  {lat:28,lon:77,country:'India',code:'IN'},{lat:1,lon:104,country:'Singapore',code:'SG'},
  {lat:37,lon:127,country:'South Korea',code:'KR'},{lat:40,lon:-3,country:'Spain',code:'ES'}];
const ARC_COLORS=['rgb(239,68,68)','rgb(249,115,22)','rgb(234,179,8)','rgb(168,85,247)','rgb(239,68,68)'];
function spawnArc(){
  const src=HOTSPOTS[randInt(0,HOTSPOTS.length)];
  attackArcs.push({src,progress:0,speed:rand(.003,.009),active:true,color:ARC_COLORS[randInt(0,ARC_COLORS.length)]});}

// ── Generate Data ─────────────────────────────────────────────────
function genData(){
  const rps=randInt(120000,180000),blk=randInt(30000,50000);
  S.rps.push(rps);S.blocked.push(blk);
  S.cpu.push(randInt(25,65));S.mem.push(randInt(50,75));
  S.threats.push(randInt(4,12));S.ips.push(randInt(2000,3000));
  S.total+=rps;S.attacks+=randInt(0,3);S.mitigated+=randInt(0,3);
  [S.rps,S.blocked,S.cpu,S.mem,S.threats,S.ips].forEach(a=>{if(a.length>120)a.shift();});
  $('kv-rps').textContent=fmt(rps);$('kv-blocked').textContent=fmt(blk);
  $('kv-threats').textContent=S.threats[S.threats.length-1];
  $('kv-latency').textContent=rand(.8,2.2).toFixed(1)+'ms';
  $('kv-ips').textContent=fmt(S.ips[S.ips.length-1]);
  drawSparkline('spark-rps',S.rps,'#3b82f6');drawSparkline('spark-blocked',S.blocked,'#ef4444');
  drawSparkline('spark-threats',S.threats,'#f97316');drawSparkline('spark-latency',S.cpu,'#a855f7');
  drawSparkline('spark-uptime',new Array(20).fill(99.98),'#10b981');drawSparkline('spark-ips',S.ips,'#3b82f6');
  const pBlk=Math.round(blk/(rps||1)*100),pAlw=100-pBlk;
  $('pct-allowed').textContent=pAlw+'%';$('pct-blocked').textContent=pBlk+'%';
  const cpu=S.cpu[S.cpu.length-1],mem=S.mem[S.mem.length-1];
  $('pct-cpu').textContent=cpu+'%';$('pct-mem').textContent=mem+'%';
  drawLine('chartRPS',[S.rps.slice(-60),S.blocked.slice(-60)],['#3b82f6','#ef4444']);
  drawDonut('chartTraffic',[pAlw,pBlk],['#10b981','#ef4444']);
  drawLine('chartCPU',[S.cpu.slice(-60),S.mem.slice(-60)],['#3b82f6','#a855f7']);}


// ── Alert Feed ────────────────────────────────────────────────────
const alertColors={critical:'#ef4444',high:'#f97316',medium:'#eab308',low:'#10b981'};
function addAlert(data){
  alerts.unshift(data);if(alerts.length>30)alerts.pop();
  notifs.unshift(data);const nc=Math.min(notifs.length,9);
  $('notifCount').textContent=nc>0?nc:'';
  renderAlerts();}
function renderAlerts(){
  const f=$('alertFeed');if(!f)return;
  f.innerHTML=alerts.slice(0,15).map(a=>`
    <div class="alert-item ${a.sev}">
      <div class="alert-type" style="color:${alertColors[a.sev]}">${a.type}</div>
      <div class="alert-meta">${a.src} · ${fmt(a.vol)} ${a.unit} · ${a.ago}</div>
      <div class="alert-actions">
        <button class="alert-btn" onclick="showToast('Blocking ${a.src}...')">Block IP</button>
        <button class="alert-btn" onclick="showToast('Investigating...')">Investigate</button>
      </div>
    </div>`).join('');}

function genAlert(){
  const t=TYPES[randInt(0,TYPES.length)],sev=SEV[randInt(0,SEV.length)];
  const ci=randInt(0,COUNTRIES.length),code=CODES[ci];
  const vol=randInt(10000,200000),unit=t.includes('HTTP')||t==='Slowloris'?'rps':'pps';
  const ago=randInt(1,60)+'s ago';
  return{type:t,sev,src:code,country:COUNTRIES[ci],vol,unit,ago,id:Date.now()+Math.random()};}

// ── Incident Table ─────────────────────────────────────────────────
function addIncident(){
  const a=genAlert(),action=ACTIONS[randInt(0,ACTIONS.length)];
  const status=Math.random()>.3?'mitigated':'monitoring';
  const conf=randInt(87,99)+'%';
  const now=new Date();const t=now.getHours().toString().padStart(2,'0')+':'+now.getMinutes().toString().padStart(2,'0');
  incidents.unshift({...a,action,status,conf,time:t});if(incidents.length>50)incidents.pop();
  renderIncidents();}
function renderIncidents(){
  const tbody=$('incidentBody');if(!tbody)return;
  tbody.innerHTML=incidents.slice(0,12).map(i=>`
    <tr>
      <td>${i.time}</td><td>${i.type}</td><td>${i.src}</td>
      <td>${fmt(i.vol)} ${i.unit}</td><td>${i.conf}</td>
      <td>${i.action}</td>
      <td><span class="status-badge ${i.status}">${i.status}</span></td>
    </tr>`).join('');
  const tbody2=$('incidentBodyFull');if(!tbody2)return;
  const ft=$('filterType')?.value||'',fs=$('filterSeverity')?.value||'';
  const filtered=incidents.filter(i=>(ft===''||i.type===ft)&&(fs===''||i.sev===fs));
  tbody2.innerHTML=filtered.slice(0,30).map(i=>`
    <tr>
      <td>${i.time}</td><td>${i.type}</td><td>${i.src} / ${i.country}</td>
      <td>${fmt(i.vol)} ${i.unit}</td>
      <td><span class="sev-badge ${i.sev}">${i.sev}</span></td>
      <td>${i.conf}</td><td>${randInt(1,60)}s</td>
      <td>${i.action}</td>
      <td><span class="status-badge ${i.status}">${i.status}</span></td>
    </tr>`).join('');}

// ── Notification Panel ────────────────────────────────────────────
$('notifBtn').addEventListener('click',()=>{
  const p=$('notifPanel');p.style.display=p.style.display==='none'?'block':'none';
  if(p.style.display==='block')renderNotifs();});
function renderNotifs(){
  $('notifList').innerHTML=notifs.slice(0,8).map(n=>`
    <div class="notif-item">
      <div class="notif-dot" style="background:${alertColors[n.sev]}"></div>
      <div><div class="notif-text"><b>${n.type}</b> from ${n.country}</div>
      <div class="notif-time">${n.ago}</div></div>
    </div>`).join('')||'<div style="padding:16px;color:var(--muted);font-size:13px">No alerts</div>';}

// ── Analytics Panel ───────────────────────────────────────────────
function renderAnalytics(){
  $('an-total').textContent=fmt(S.total);$('an-attacks').textContent=S.attacks;
  $('an-mitigated').textContent=S.mitigated;$('an-false').textContent=S.falsePos;
  drawDonut('chartAttackType',[35,25,20,12,8],['#ef4444','#f97316','#eab308','#3b82f6','#10b981']);
  const sl=$('sourceList');if(sl){
    sl.innerHTML=COUNTRIES.slice(0,7).map((c,i)=>{
      const pct=Math.round(rand(5,45));
      return`<div class="source-row"><span class="source-country">${CODES[i]} — ${c}</span>
        <div class="source-bar-wrap"><div class="source-bar" style="width:${pct}%;background:linear-gradient(90deg,#3b82f6,#f59e0b)"></div></div>
        <span class="source-pct">${pct}%</span></div>`;}).join('');}
  const tl=$('chartTimeline');if(tl){
    const d=Array.from({length:60},()=>randInt(80000,200000));
    drawLine('chartTimeline',d,['#3b82f6']);}}

// ── Settings ──────────────────────────────────────────────────────
const sliders=[
  {id:'sl-rps',val:'sv-rps',fmt:v=>`${Math.round(v/1000)}K rps`},
  {id:'sl-syn',val:'sv-syn',fmt:v=>`${Math.round(v/1000)}K pps`},
  {id:'sl-ml',val:'sv-ml',fmt:v=>(v/100).toFixed(2)},
  {id:'sl-geo',val:'sv-geo',fmt:v=>(v/100).toFixed(2)},
  {id:'sl-delay',val:'sv-delay',fmt:v=>`${v}s`}];
sliders.forEach(s=>{const el=$(s.id);if(el)el.addEventListener('input',()=>$(s.val).textContent=s.fmt(+el.value));});

// IP List
const ipData=[{type:'allow',addr:'10.0.0.0/8',note:'Internal infrastructure'},{type:'allow',addr:'192.168.0.0/16',note:'LAN range'},{type:'block',addr:'185.220.0.0/16',note:'TOR Exit Nodes'},{type:'block',addr:'193.32.127.0/24',note:'Known botnet C2'}];
function renderIPs(){
  const el=$('ipList');if(!el)return;
  el.innerHTML=ipData.map((ip,i)=>`
    <div class="ip-item">
      <span class="${ip.type==='allow'?'ip-allow':'ip-block'}">${ip.type==='allow'?'✅':'🚫'}</span>
      <span class="ip-addr">${ip.addr}</span><span style="color:var(--muted);font-size:11px;flex:1">${ip.note}</span>
      <button class="del-btn" onclick="ipData.splice(${i},1);renderIPs()">✕</button>
    </div>`).join('');}
$('addIpBtn').addEventListener('click',()=>{
  const addr=prompt('Enter IP/CIDR:');if(!addr)return;
  ipData.push({type:'block',addr,note:'Manual entry'});renderIPs();showToast('IP added to blocklist');});
renderIPs();

// Rules
const rulesData=[{text:'IF src_country IN [CN,RU,KP] AND pps > 50000 → BLACKHOLE',active:true},{text:'IF http_error_rate > 0.8 AND rps > 10000 → JS_CHALLENGE',active:true},{text:'IF src_ip_count < 5 AND pps > 100000 → SYN_COOKIE',active:false}];
function renderRules(){
  const el=$('rulesList');if(!el)return;
  el.innerHTML=rulesData.map((r,i)=>`
    <div class="rule-item">
      <div class="rule-active" style="background:${r.active?'var(--green)':'var(--muted)'}"></div>
      <span class="rule-text">${r.text}</span>
      <button class="del-btn" onclick="rulesData.splice(${i},1);renderRules()">✕</button>
    </div>`).join('');}
$('addRuleBtn').addEventListener('click',()=>{
  const t=prompt('Enter rule condition:');if(!t)return;
  rulesData.push({text:t,active:true});renderRules();showToast('Rule added');});
renderRules();

// Alert Channels
const channels=[{icon:'📧',name:'Email',val:'admin@securewave.io',on:true},{icon:'💬',name:'Slack',val:'#security-alerts',on:true},{icon:'📟',name:'PagerDuty',val:'API Key ••••••••',on:false}];
function renderChannels(){
  const el=$('alertChannels');if(!el)return;
  el.innerHTML=channels.map((ch,i)=>`
    <div class="channel-row">
      <span class="channel-icon">${ch.icon}</span>
      <span class="channel-name">${ch.name}</span>
      <input class="channel-input" value="${ch.val}">
      <button class="test-btn" onclick="showToast('Test sent to ${ch.name}!')">Test</button>
      <label class="toggle-switch"><input type="checkbox" ${ch.on?'checked':''} onchange="channels[${i}].on=this.checked"><span class="toggle-slider"></span></label>
    </div>`).join('');}
renderChannels();

// Buttons
$('saveBtn').addEventListener('click',()=>showToast('✓ Settings saved successfully'));
$('clearAlerts').addEventListener('click',()=>{alerts=[];renderAlerts();});
$('retrainBtn').addEventListener('click',()=>showToast('⟳ Model retraining initiated...'));
$('exportBtn').addEventListener('click',()=>showToast('⬇ Exporting incident log...'));
$('mitigateBtn').addEventListener('click',()=>{showToast('⚡ All active threats mitigated!');incidents=incidents.map(i=>({...i,status:'mitigated'}));renderIncidents();});
['filterType','filterSeverity'].forEach(id=>{const el=$(id);if(el)el.addEventListener('change',renderIncidents);});

// ── Main Loop ─────────────────────────────────────────────────────
function mainLoop(){
  genData();
  drawThreatMap('threatMap');drawThreatMap('threatMapFull');
  if(Math.random()>.6)spawnArc();
  attackArcs.forEach(a=>{if(!a.active&&Math.random()>.9)a.active=false;});
  const alive=attackArcs.filter(a=>a.active);
  attackArcs.length=0;attackArcs.push(...alive.slice(-20));}
setInterval(mainLoop,1000);

function alertLoop(){
  if(Math.random()>.5){
    const a=genAlert();
    addAlert(a);
    // Update TM counts
    if(a.type.includes('SYN'))tmCounts.syn++;
    else if(a.type.includes('UDP'))tmCounts.udp++;
    else if(a.type.includes('HTTP')||a.type==='Slowloris')tmCounts.http++;
    else tmCounts.dns++;
    tmChips.unshift({src:a.src,type:a.type,vol:a.vol,unit:a.unit,ago:a.ago});
    if(tmChips.length>20)tmChips.pop();
    updateTMPanel();
  }
  if(Math.random()>.7){addIncident();tmCounts.mit++;updateTMPanel();}}

setInterval(alertLoop,2500);

// Init
for(let i=0;i<30;i++){S.rps.push(randInt(100000,180000));S.blocked.push(randInt(25000,55000));S.cpu.push(randInt(25,65));S.mem.push(randInt(50,75));}
for(let i=0;i<5;i++){spawnArc();addAlert(genAlert());addIncident();}
mainLoop();renderAnalytics();startMapLoop();

