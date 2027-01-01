'use strict';
// Run from the repository root with Node 22+ and Chrome. No remote fixtures.
// Default: upgrade, functional and offline suite. --regress: clock, network, password and large text.
const http=require('node:http'), fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let v22=true,raw,site,chrome,ws,calls=[],errors=[];
const secrets=[crypto.randomUUID(),crypto.randomUUID()],salts=[crypto.randomBytes(16),crypto.randomBytes(16),crypto.randomBytes(16)];
const at=i=>i===90?"2027-06-15T11:22:33":'2027-01-'+String(i).padStart(2,'0')+'T11:22:33';
const b64=x=>x.toString('base64');
const fixtures=new Map(),derived=new Map();
function make(y,i,p=0,k=p,invalid=false){
 const key=[y,i,p,k,invalid].join();
 if(fixtures.has(key))return fixtures.get(key);
 const salt=salts[k],iv=crypto.randomBytes(16),iterations=600000;
 const pair=p+'-'+k; if(!derived.has(pair))derived.set(pair,crypto.pbkdf2Sync(secrets[p],salt,iterations,64,'sha256'));
 const keys=derived.get(pair);
 const row=fn=>Array.from({length:12},(_,i)=>fn(i));
 const n=y===2028?366:365;
 const data={year:y,publishedAt:invalid?'2027-02-31T12:23:34':at(i),firstDate:y+'-01-01',dayCount:n,schema:2,
 colleagues:row(j=>({id:j+1,name:'TEST '+y+' '+(j+1),leaveBalance:{regular:-2,short:0}})),balances:{provisional:y===2028,fromYear:y-1},
 leave:row(()=>Array(n).fill('Κ')),shifts:row(()=>Array(n).fill('Ν')),owed:row(()=>row(()=>({filled:true,total:-3,new:1}))),
 nights:row(()=>({months:row(()=>7),colors:row(()=>'#FFB347')})),pent:row(()=>({months:row(()=>6),colors:row(()=>'#63BE7B')}))};
 const cipher=crypto.createCipheriv('aes-256-cbc',keys.subarray(0,32),iv);
 if(process.argv.includes('--regress')){
   data.shifts=row(()=>Array(n).fill(''));data.leave=row(()=>Array.from({length:n},(_,i)=>i<31?'Κ':''));
 }
 let plain=JSON.stringify(data);
 if(process.argv.includes('--regress'))plain+=' '.repeat(Math.max(0,37575-Buffer.byteLength(plain)));
 const ct=Buffer.concat([cipher.update(plain),cipher.final()]);
 const tag=crypto.createHmac('sha256',keys.subarray(32)).update('odigoi-enc-1:'+iterations+':').update(salt).update(iv).update(ct).digest();
 const env={format:'odigoi-enc-1',kdf:{iterations,salt:b64(salt)},mac:'HMAC-SHA256',cipher:'AES-256-CBC',iv:b64(iv),tag:b64(tag),ct:b64(ct)};
 fixtures.set(key,env);return env;
}
function set(i,years=[2027],p=0,k=p){const x={'years.json':{format:'odigoi-years-1',years,updated:at(i)}};for(const y of years)x['odigoi-'+y+'.json']=make(y,i,p,k);return x}
const old={};for(const file of ['app.js','index.html','sw.js','version.json','style.css'])old[file]=cp.execFileSync('git',['show','21b6e01:'+file]);
const types={'.js':'text/javascript','.css':'text/css','.json':'application/json','.webmanifest':'application/manifest+json','.png':'image/png','.html':'text/html'};
function serve(which){return http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost'),name=url.pathname.slice(1)||'index.html';
 res.setHeader('Date','Sun, 31 Jan 2027 12:00:00 GMT');res.setHeader('Access-Control-Expose-Headers','Date');
 res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Cache-Control','no-store');
 res.setHeader('Content-Type',types[path.extname(name)]||'text/plain');
 if(name.startsWith('data/')){
  const src=which==='raw'?raw:site, f=name.slice(5);
  calls.push(which+' '+f);
  if(src?.speed)await sleep(275); // 2 requests, 550 ms total latency
  if(src?.wait) await sleep(src.wait);
  if(src?.hang)return;
  if(!src || !src[f]){res.writeHead(src?404:503);res.end();return}
  if(src.stallBody && f!=='years.json'){res.flushHeaders();res.write('{');return}
  if(src.speed && f!=='years.json'){
   // Δύο ισότιμες ροές στο ίδιο συνολικό εύρος ζώνης. Πραγματικά συμπιεσμένα bytes.
   const bytes=require('node:zlib').gzipSync(JSON.stringify(src[f]));
   res.setHeader('Content-Encoding','gzip');res.setHeader('Content-Length',bytes.length);
   res.flushHeaders();
   if(which==='raw')console.log('compressed bytes',bytes.length);
   const started=Date.now();
   for(let p=0;p<bytes.length;p+=500){
     const end=Math.min(p+500,bytes.length);
     await sleep(Math.max(0,started+end*16/src.speed-Date.now()));
     if(res.destroyed)return;
     res.write(bytes.subarray(p,end));
   }
   res.end();return;
  }
  res.end(JSON.stringify(src[f]));return;
 }
 if(which==='raw'||(!Object.hasOwn(old,name) && !/^icons\/[\w-]+\.png$/.test(name) && name!=='manifest.webmanifest')){res.writeHead(404);res.end();return}
 let buf=(v22&&old[name])||fs.readFileSync(name);
 if(name==='app.js'&&!v22)buf=buf.toString().replace('https://raw.githubusercontent.com/georgesklap/ODIGOI/main/',rawBase);
 res.end(buf)
})}
const pages=serve('pages'),cdn=serve('raw');
async function listen(s){await new Promise(r=>s.listen(0,'127.0.0.1',r));return 'http://127.0.0.1:'+s.address().port+'/'}
let rawBase,base,seq=0;const inflight=new Map();
function send(method,params={}){return new Promise((resolve,reject)=>{const id=++seq;inflight.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}))})}
async function js(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);return r.result.value}
async function wait(expr,t=4000){const end=Date.now()+t;while(Date.now()<end){try{if(await js(expr))return}catch{}await sleep(40)}throw Error('timeout '+expr)}
async function check(label,expr){const ok=await js(expr);if(!ok)throw Error(label);console.log('PASS',label)}
async function enter(i){await wait("!!document.querySelector('#pw')");await js("$('#pw').value="+JSON.stringify(secrets[i])+";$('#go').click();true")}
async function launch(){
 rawBase=await listen(cdn);base=await listen(pages);
 const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'odq-'));
 chrome=cp.spawn(process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',['--headless','--no-first-run','--disable-sync','--disable-background-networking','--remote-debugging-port=0','--user-data-dir='+dir,'about:blank'],{windowsHide:true,stdio:'ignore'});
 chrome.once('exit',()=>{
   // Only the private profile returned by mkdtemp in this run.
   const target=path.resolve(dir);
   if(path.dirname(target)===path.resolve(require('node:os').tmpdir()) && /^odq-[a-zA-Z0-9]{6}$/.test(path.basename(target))){
     try {fs.rmSync(target,{recursive:true,maxRetries:3})} catch {console.warn('Chrome profile still locked')}
   }
 });
 const f=path.join(dir,'DevToolsActivePort');for(let i=0;i<100&&!fs.existsSync(f);i++)await sleep(100);
 const port=Number(fs.readFileSync(f,'utf8').split('\n')[0]);
 const tabs=await (await fetch('http://127.0.0.1:'+port+'/json')).json();
 ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);
 await new Promise(r=>ws.onopen=r);
 ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);if(!m.id)return;let p=inflight.get(m.id);if(!p)return;inflight.delete(m.id);if(m.error)p.reject(Error(m.error.message));else p.resolve(m.result)};
 await send('Runtime.enable');await send('Network.enable');await send('Page.enable');
 await send('Network.setBlockedURLs',{urls:['https://raw.githubusercontent.com/*','https://georgesklap.github.io/*']});
 // Keep year and month deterministic across future runs. Only the test page clock changes.
 await send('Page.addScriptToEvaluateOnNewDocument',{source:`{
   const Clock=Date; window.Date=class extends Clock {
     constructor(...a){super(...(a.length?a:[Date.now()]))}
     static now(){return Clock.parse('2027-01-09T12:00:00Z')}
   };
 }`});
}
const yr='odigoi-2027.json';
async function refresh(){await js('start(2027)')}
const date=i=>'S.data?.publishedAt==="'+at(i)+'"';
async function run(){
 await launch();site=set(1);raw=set(2,[2027,2028]);
 await send('Page.navigate',{url:base});await enter(0);await wait('S.year===2027 && navigator.serviceWorker.controller && S.data && loadKeys().then(Boolean)');await sleep(250);
 await check('2.2.0 login',"APP_VERSION==='2.2.0' && !!(awaited=>awaited)(S.data)");
 v22=false;await js('checkVersion()');await wait("!!document.querySelector('#updNow')");console.log('PASS update notice');
 await js("$('#updNow').click();true");await sleep(400);await wait("APP_VERSION==='2.3.1' && S.data?.year===2027 && S.years.length===2",6000);
 await check('upgrade, raw newer / stuck Pages',date(2)+" && !$('#pw')");await sleep(250);
 await check('prefetch offline 2028',"cached(yearUrl(2028)).then(Boolean)");
 site=set(3,[2027,2028]);raw=set(2);await refresh();await check('Pages newer',date(3));
 site=null;raw=set(4);await refresh();await check('Pages down',date(4));
 site=set(5);raw=null;await refresh();await check('Raw down',date(5));
 site=null;await refresh();await check('both down',date(5)+' && S.offline');
 site=set(2);raw=set(4);await refresh();await check('anti rollback',date(5));
 raw=set(6);site=set(7);site[yr]={...site[yr],ct:'bad'};await refresh();await check('damaged',date(6));
 site=set(8);site[yr]=make(2028,8);raw=set(7);await refresh();await check('wrong year',date(7));
 site=set(9);site[yr]=make(2027,9,0,0,true);raw=set(8);await refresh();await check('invalid date',date(8));
 site=set(10,[2027,2028]);raw=set(9);calls=[];await refresh();await sleep(200);await js('start(2028)');
 await check('2028 Pages only',"S.year===2028 && S.data.year===2028 && isProvisional()");assert(!calls.includes('raw odigoi-2028.json'));
 raw=set(11,[2027,2028]);site=set(9);await refresh();await js('start(2028)');await check('2028 Raw only',date(11));
 for(const tab of ['leave','shifts','nights','owed']){
   await js("document.querySelector('[data-tab="+tab+"]').click()");
   for(const y of [2027,2028]){
    await js('start('+y+')');assert(await js("S.tab==='"+tab+"' && S.data.year==="+y+" && +$('#ySel').value==="+y+" && $('#main').innerText.includes('TEST "+y+"')"));
   }
 }
 console.log('PASS every tab, both years');
 await js("document.querySelector('[data-tab=leave]').click()");
 await refresh();raw=set(12,[2027,2028]);raw.wait=240;site=null;
 await js("$('#ySel').value='2028';$('#ySel').dispatchEvent(new Event('change'));true");await sleep(70);raw=set(13,[2027,2028]);await js("$('#ySel').value='2027';$('#ySel').dispatchEvent(new Event('change'));true");await sleep(550);
 await check('rapid selection',date(13)+" && S.year===2027 && +$('#ySel').value===2027");
 site=set(14,[2027,2028]);site.wait=350;raw=set(15,[2027,2028]);await refresh();await check('slow older',date(15));
 site=set(15,[2027,2028]);raw=set(15,[2027,2028]);raw['years.json'].updated='2027-01-15T10:10:10';calls=[];await refresh();await sleep(300);
 assert.equal(calls.length,new Set(calls).size);console.log('PASS request counts',calls.length);
 site=set(15,[2027]);raw=set(15,[2027,2028]);site[yr]={...site[yr],tag:crypto.randomBytes(32).toString('base64')};await refresh();await check('bad MAC with valid peer',date(15));
 site={hang:true};raw=set(16,[2027,2028]);let t=Date.now();await js('window.waiting=start(2027);true');await wait(date(16),1500);console.log('first valid ms',Date.now()-t);await js('waiting');console.log('timeout ms',Date.now()-t);assert(Date.now()-t>=7800 && Date.now()-t<9300);
 site=set(16,[2027,2028]);raw=set(16,[2027,2028]);await refresh();
 await check('leave balances',"$('.balances').innerText.includes('-2') && $('.cnt').textContent==='12'");
 await js("document.querySelector('[data-tab=shifts]').click()");await check('shift',"$('.srow') && $('#main').innerText.includes('TEST')");
 await js("document.querySelector('[data-tab=nights]').click()");await check('night', "$('.num-badge').textContent==='7' && $('.num-badge').style.backgroundColor==='rgb(255, 179, 71)'");
 await js("$('#nP').click()");await check('pent',"$('.num-badge').textContent==='6' && $('.num-badge').style.backgroundColor==='rgb(99, 190, 123)'");
 await js("document.querySelector('[data-tab=owed]').click()");await check('owed',"$('.owed').innerText.includes('-3')");
 await js("document.querySelector('[data-tab=leave]').click()");
 await js("$('.cd.has').click()");await check('day dialog',"$('.modal').innerText.includes('TEST')");await js("$('.mx').click()");
 let layoutFails=0; for (let font of [18,27,36]){
 await js("document.documentElement.style.fontSize='"+font+"px'");
 for(let width of [240,280,320,360,375,390,412,480,720]){
 await send('Emulation.setDeviceMetricsOverride',{width,height:800,deviceScaleFactor:2,mobile:true});
 const z=await js(`(()=>{
 for(let m=0;m<12;m++){
   S.month=m;render();const cells=[...document.querySelectorAll('.cal .cd')];
   if(cells.length%7!==0 || cells.some(c=>c.getBoundingClientRect().right>innerWidth || c.scrollWidth>c.clientWidth+1)) throw Error('layout month '+m)
 }
 const cal=$('.cal'), cells=[...cal.querySelectorAll('.cd')], edges=el=>el.getBoundingClientRect();
 const inside=el=>edges(el).right<=edges(cal).right+0.5 && edges(el).left>=edges(cal).left-0.5;
 const bad=cells.filter(c=>!inside(c)|| c.scrollWidth>c.clientWidth+1 || c.querySelector('.cnt') && edges(c.querySelector('.cnt')).top<edges(c.querySelector('.dn')).bottom);
 return [document.documentElement.scrollWidth,cal.clientWidth,cal.scrollWidth,edges($('.ch div:last-child')).right,bad.length, getComputedStyle($('.cnt')).fontSize,edges($('.cnt')).height, [...cal.querySelectorAll('.ch div')].every(inside)]})()`);
 if(z[0]>width+1 || z[1]<z[2]-1 || z[3]>width || z[4] || !z[7]){layoutFails++;console.log('layout error',width,font,z)}else if(width===320)console.log('layout',width,font,z)
 }}
 console.log('layout failures',layoutFails); await js("document.documentElement.style.fontSize=''");await send('Emulation.clearDeviceMetricsOverride');
 await sleep(200);
 await send('Network.emulateNetworkConditions',{offline:true,latency:0,downloadThroughput:0,uploadThroughput:0});
 await send('Page.reload');await sleep(600);await wait('typeof S!=="undefined"&&S.data?.year===2027 && S.offline');
 await js('start(2028)');await check('offline reload + year', 'S.data.year===2028 && S.offline');
 site=set(17,[2027,2028]);raw=set(17,[2027,2028]);
 await send('Network.emulateNetworkConditions',{offline:false,latency:0,downloadThroughput:-1,uploadThroughput:-1});await wait(date(17));
 await check('reconnect',date(17)+' && !S.offline');
 site=set(18);raw=set(13,[2027],1);await refresh();await check('stale different salt',date(18)+" && !$('#pw')");
 site=set(18);raw=set(19,[2027],1);await refresh();await check('rotation raw first',"!S.data && !!$('#pw')");
 await enter(0);await wait("!!$('#lerr')?.textContent");await check('reject old password',"!S.data && !!$('#pw')");
 await enter(1);await wait(date(19));await sleep(200);
 await refresh();await check('do not prompt twice',date(19)+" && !$('#pw')");
 raw=null;site=set(18);await send('Page.reload');await sleep(450);await wait(date(19));await check('reboot stale peer only',date(19)+" && !$('#pw')");
 await js("window.confirm=()=>true;$('#btnLock').click();true");await enter(0);await wait("!!$('#lerr')?.textContent");await check('no old password after lock',"!S.data && !!$('#pw')");await enter(1);await wait(date(19));
 site=set(20,[2027],0);raw=set(20,[2027],0);await refresh();await check('both salts rotated',"!S.data && !!$('#pw')");
 await enter(0);await wait(date(20));await sleep(200);
 site={'odigoi.json':make(2027,21)};raw=null;await refresh();await check('legacy',date(21));
 site=set(23);raw=set(22);site.wait=420;await js('window.pending=start(2027);true');await wait(date(22));site=set(24);raw=set(25);await refresh();await sleep(550);
 await check('late same-year',date(25));
 raw=set(26,[2027],0,2);site=set(25);await refresh();await enter(0);await wait(date(26));await sleep(200);await refresh();
 await check('same password new salt',date(26)+" && !$('#pw')");
 site=set(28,[2027],0,2);raw=set(27,[2027],0,2);site['years.json'].updated='invalid';await refresh();await check('invalid index',date(27));
 site=set(29,[2027],0,2);raw=set(28,[2027],0,2);site[yr]=make(2027,29,0,2,true);await refresh();await check('malformed latest',date(28));
 raw={hang:true};site=set(29,[2027],0,2);t=Date.now();await js('window.slow=start(2027);true');await wait(date(29),1500);console.log('Pages first ms',Date.now()-t);
 await js('slow');assert(Date.now()-t>=7800 && Date.now()-t<9300);console.log('Raw timeout ms',Date.now()-t);
 await check('shell excludes data',"(async()=>{const c=await caches.open(SHELLNAME);const entries=await c.keys();return entries.length>0 && entries.every(r=>!r.url.includes('/data/'))})()".replace('SHELLNAME',"'odigoi-shell-2.3.1'"));
 site=set(30,[2027],0,2);raw=set(30,[2027],0,2);
 await js("cancelLoad();S.data=null;S.keys=null;S.year=null;S.years=[];true");await js("forgetKeys()");await js("caches.delete('odigoi-data')");await send('Page.reload');await sleep(500);
 await enter(0);await wait(date(30));await check('clean 2.3 login',date(30));await sleep(250);
 raw=set(31,[2027],1);site=set(30,[2027],0,2);await refresh();await enter(1);await wait(date(31));await sleep(200);
 raw=null;site=set(30,[2027],0,2);await refresh();await check('credential rollback blocked',date(31));
 await check('cache watermark',"(async()=>{const r=await (await caches.open('odigoi-data')).match(yearUrl(2027));return r.headers.get('X-Published-At')===S.data.publishedAt})()");
 raw={hang:true};site={hang:true};t=Date.now();await send('Page.reload');await sleep(300);
 await wait(date(31),2000);console.log('PASS restored during double timeout, ms incl 300ms test delay',Date.now()-t);
 console.log('browser errors',errors);assert(!errors.length);assert.equal(layoutFails,0)
}
async function regress(){
 await launch();v22=false;
 let failures=0;
 const record=(name,got,ok)=>{console.log(ok?'PASS':'FAIL',name,got);if(!ok)failures++};
 const boot=async()=>{await send('Page.navigate',{url:base});await wait("!!document.querySelector('#pw')");await enter(0);await wait('!!S.data');await sleep(300)};
 const reset=async()=>{
   await js("cancelLoad();S.keys=null;S.data=null;S.year=null;S.years=[];S.env=null;true");
   await js('forgetKeys()');await js('caches.delete("odigoi-data")');await js('localStorage.clear()');
 };
 const day=async()=>await js("S.data?.publishedAt || $('#lerr')?.textContent || 'locked'");
 const confirmDay=async(label,i)=>{const actual=await day();record(label,actual,actual===at(i))};
 const login=async(i)=>{await enter(i);await wait("!!S.data || !!$('#lerr')?.textContent",12000);await sleep(180)};
 site=set(5);raw={hang:true};
 await send('Page.navigate',{url:base});await wait("!!document.querySelector('#pw')");
 let t=Date.now();await login(0);record('first login with stalled peer (ms)',Date.now()-t,Date.now()-t<3000);
 for(const width of [280,300,320]){
   await send('Emulation.setDeviceMetricsOverride',{width,height:700,deviceScaleFactor:2,mobile:true});
   const bad=await js(`(()=>{
     for(const el of document.querySelectorAll('.cal .dn,.cal .cnt,.cal .ch div')) el.style.fontSize=2*parseFloat(getComputedStyle(el).fontSize)+'px';
     window.dispatchEvent(new Event('resize'));
     return new Promise(resolve=>setTimeout(()=>{
      const broken=[...document.querySelectorAll('.cal .dn,.cal .cnt,.cal .ch div')].filter(el=>{
       const range=document.createRange();range.selectNodeContents(el);
       const rect=range.getBoundingClientRect(), box=(el.closest('.cd')||el).getBoundingClientRect();
       return rect.width<=0||rect.left<box.left-.6||rect.right>box.right+.6||rect.top<box.top-.6||rect.bottom>box.bottom+.6;
      });
      resolve(broken.length);
     },160))
   })()`);
   record('calendar 200% px '+width,bad,bad===0);await js('render()');
 }
 await send('Emulation.clearDeviceMetricsOverride');
 await reset();site=raw=set(90); await boot();await confirmDay('seed bad clock',90);
 site=raw=set(9);await refresh();await confirmDay('future corrected',9);
 await send('Page.reload');await sleep(700);await confirmDay('future reboot',9);
 site=raw=null;await refresh();await confirmDay('future offline',9);
 await reset();site=raw=set(9);await boot();
 await js('Date.now=()=>Date.parse("2026-03-01T00:00:00Z")');
 site=raw=set(7);await refresh();await confirmDay('phone behind, no rollback',9);
 await js('Date.now=()=>Date.parse("2030-01-01T00:00:00Z")');
 await check('phone ahead, default year', 'defaultYear([2027,2028])===2027');
 await reset();site=raw=set(90);await boot();await confirmDay('wrong clock seed before correction',90);
 await js('Date.now=()=>Date.parse("2030-01-01T00:00:00Z")');site=raw=set(10);await refresh();await confirmDay('phone ahead, future corrected',10);
 await reset();site=raw=set(10);await boot();
 const old=set(10),rotated=set(11,[2027],1);site=rotated;raw={...old,'years.json':set(12,[2027],1)['years.json']};
 await refresh();record('mixed salt triggers automatic prompt',await day(),await js("!!$('#pw')"));if(!await js("!!$('#pw')"))await js("window.confirm=()=>true;$('#btnLock').click();true");
 await login(0);record('mixed salt vs wrong password message',await day(),await js("!S.data && $('#lerr').textContent.includes('πηγές')"));
 await login(1);await confirmDay('correct password vs stale file/newer index',11);
 await refresh();await confirmDay('no repeat after mixture',11);
 await reset();site=raw=set(10);await boot();site=null;raw={...rotated,'years.json':old['years.json']};await refresh();
 record('lone changed salt, stale index',await day(),await js("!!$('#pw')"));if(await js("!!$('#pw')"))await login(1);await confirmDay('single changed login',11);
 await reset();site=raw=set(10);await boot();
 for(const [i,speed] of [[11,90],[12,80],[13,60]]){
   site=raw={...set(i),speed};t=Date.now();await refresh();
   const got=await day();record('kbps '+speed,[got,Date.now()-t],got===at(i));
 }
 // 24 hours is inclusive. Use the fixed HTTP date and a monotonic test clock.
 const threshold=await js(`(()=>{
   const keep=serverClock;
   try {
     serverClock={utc:Date.parse('2027-01-09T12:00:00Z'),seen:performance.now()};
     const last=rank('2027-01-09T14:00:00');
     return rank('2027-01-10T14:00:00')>last && rank('2027-01-10T14:00:01')<last;
   } finally {serverClock=keep}
 })()`);
 record('24h / 24h + 1s',threshold,threshold);
 await reset();site=raw=set(90);await boot();
 site=set(9);raw=set(90);await refresh();await confirmDay('stale future on other source',9);
 record('corrected cached index',await js('cached(INDEX_URL).then(i=>i.updated)'),await js('cached(INDEX_URL).then(i=>i.updated)')===at(9));
 site=raw=set(8);await refresh();await confirmDay('normal rollback still blocked',9);
 await reset();site=raw=set(10);await boot();await js("forgetKeys()");
 site={...set(11,[2027],1),wait:400};raw={hang:true};
 await send('Page.reload');await sleep(120);t=Date.now();await login(1);
 record('new key vs old cache and stalled peer',Date.now()-t,Date.now()-t<4500 && await day()===at(11));
 site=set(11,[2027],1);raw={...set(10),'years.json':set(12)['years.json']};
 await send('Page.reload');await sleep(900);await confirmDay('different salt after reload',11);
 site=null;await refresh();await confirmDay('retired salt alone',11);
 site=raw=set(11,[2027],1);await js("window.confirm=()=>true;$('#btnLock').click();true");
 await login(0);record('wrong password, consistent sources',await day(),await day()==='Λάθος κωδικός.');
 await login(1);await confirmDay('retry correct password',11);
 site={...set(12,[2027],1),stallBody:true};raw=set(13,[2027],1);
 t=Date.now();await js("window.deadline=start(2027);true");await wait(date(13),2000);
 record('fast peer vs stalled body ms',Date.now()-t,Date.now()-t<2000);
 await js('deadline');const elapsed=Date.now()-t;
 record('total deadline ms',elapsed,elapsed>=29500 && elapsed<32500);
 console.log('failures',failures,'exceptions',errors);if(failures||errors.length)process.exitCode=1;
}

async function calendar(){
 await launch();v22=false;site=raw=set(1,[2027,2028]);
 await send('Page.navigate',{url:base});await enter(0);await wait('!!S.data');
 await require('./calendar.cjs')({send,js});
 assert.deepEqual(errors,[]);
}
(process.argv.includes('--calendar')?calendar():process.argv.includes('--regress')?regress():run()).catch(async e=>{console.error(e.message,e.stack.split('\n')[1]);try{console.log(await js("[typeof APP_VERSION==='undefined'?'none':APP_VERSION, typeof S==='undefined'?'none':S.data?.publishedAt,document.body.innerText.slice(0,140)]"))}catch{}process.exitCode=1}).finally(async()=>{if(ws?.readyState===1)ws.send(JSON.stringify({id:++seq,method:'Browser.close'}));pages.close();cdn.close();pages.closeAllConnections();cdn.closeAllConnections();setTimeout(()=>process.exit(process.exitCode||0),450)})