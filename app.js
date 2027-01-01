/* ΟΔΗΓΟΙ — εφαρμογή μόνο προβολής (ανεξάρτητη από την εφαρμογή ΑΞΥΠ) — έκδοση 2.3.1.
 * Πολυετής: data/years.json = λίστα ετών, data/odigoi-<έτος>.json = κρυπτογραφημένα δεδομένα κάθε έτους.
 * Αν δεν υπάρχει ακόμη λίστα ετών, διαβάζει το παλιό ενιαίο data/odigoi.json (ασφαλής μετάβαση).
 * Δεν κάνει κανέναν υπολογισμό ρεπό, νυχτερινών ή πενθημέρων: εμφανίζει τις τιμές του Excel.
 * Κρυπτογράφηση: PBKDF2-SHA256 -> AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC). */
'use strict';
const APP_VERSION = '2.3.1';      /* ίδια τιμή στα version.json, sw.js και index.html (?v=) */
const LEGACY_URL = 'data/odigoi.json';
const INDEX_URL = 'data/years.json';
const INDEX_FMT = 'odigoi-years-1';
const yearUrl = y => 'data/odigoi-' + y + '.json';
const FMT = 'odigoi-enc-1';            // διαφορετική μορφή από το ΑΞΥΠ: τα δεδομένα των δύο εφαρμογών δεν μπερδεύονται
const SCHEMAS = [1, 2];
const MONTHS = ['Ιανουάριος','Φεβρουάριος','Μάρτιος','Απρίλιος','Μάιος','Ιούνιος','Ιούλιος','Αύγουστος','Σεπτέμβριος','Οκτώβριος','Νοέμβριος','Δεκέμβριος'];
const MONTHS_GEN = ['Ιανουαρίου','Φεβρουαρίου','Μαρτίου','Απριλίου','Μαΐου','Ιουνίου','Ιουλίου','Αυγούστου','Σεπτεμβρίου','Οκτωβρίου','Νοεμβρίου','Δεκεμβρίου'];
const MON_SHORT = ['Ιαν','Φεβ','Μαρ','Απρ','Μάι','Ιουν','Ιουλ','Αυγ','Σεπ','Οκτ','Νοε','Δεκ'];
const WD = ['Δευ','Τρί','Τετ','Πέμ','Παρ','Σάβ','Κυρ'];
const WD_LONG = ['Δευτέρα','Τρίτη','Τετάρτη','Πέμπτη','Παρασκευή','Σάββατο','Κυριακή'];
const CODE_DESC = { 'Κ':'Κανονική άδεια', 'Β':'Βραχεία άδεια', 'ΑΝ':'Αναρρωτική άδεια', 'ΑΙΜ':'Αιμοδοτική άδεια', 'ΕΙΔ':'Ειδική άδεια', 'ΓΟΝ':'Γονική άδεια', 'ΣΑ':'Συνδικαλιστική άδεια',
  'Π':'Πρωί', 'Α':'Απόγευμα', 'Ν':'Νύχτα', 'Ρ':'Ρεπό', 'ΧΡ':'Χρωστούμενο ρεπό', 'Α/Α':'Αδιάθετο', 'Α/Δ':'Αδιάθετο' };
const LEAVE_CODES = ['Κ','Β','ΑΝ','ΑΙΜ','ΕΙΔ','ΓΟΝ','ΣΑ'];

const S = { env:null, data:null, keys:null, offline:false, years:[], year:null, url:null, tab:'leave', month:0, selDay:null, weekStart:0, nyx:'nights' };
const $ = sel => document.querySelector(sel);
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const norm = c => String(c || '').trim().toLocaleUpperCase('el-GR');

/* ---------------- κρυπτογραφία ---------------- */
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
function concat(...arrs) { const n = arrs.reduce((a, x) => a + x.length, 0), out = new Uint8Array(n); let o = 0; for (const x of arrs) { out.set(x, o); o += x.length; } return out; }
async function deriveKeys(password, saltB64, iterations) {
  const pw = new TextEncoder().encode(password.normalize('NFC'));
  const base = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name:'PBKDF2', salt:b64(saltB64), iterations, hash:'SHA-256' }, base, 512));
  const enc = await crypto.subtle.importKey('raw', bits.slice(0, 32), { name:'AES-CBC' }, false, ['decrypt']);
  const mac = await crypto.subtle.importKey('raw', bits.slice(32, 64), { name:'HMAC', hash:'SHA-256' }, false, ['verify']);
  bits.fill(0);
  return { enc, mac, salt:saltB64, iterations };
}
async function decryptEnvelope(env, keys) {
  if (!env || env.format !== FMT || env.cipher !== 'AES-256-CBC' || env.mac !== 'HMAC-SHA256') throw new Error('format');
  const iv = b64(env.iv), ct = b64(env.ct), tag = b64(env.tag);
  const macInput = concat(new TextEncoder().encode(FMT + ':' + env.kdf.iterations + ':'), b64(env.kdf.salt), iv, ct);
  const ok = await crypto.subtle.verify('HMAC', keys.mac, tag, macInput);
  if (!ok) throw new Error('badkey');
  const plain = await crypto.subtle.decrypt({ name:'AES-CBC', iv }, keys.enc, ct);
  return JSON.parse(new TextDecoder().decode(plain));
}

/* ---------------- αποθήκευση κλειδιού στη συσκευή (μη εξαγώγιμο κλειδί, όχι ο κωδικός) ---------------- */
function idb() { return new Promise((res, rej) => { const r = indexedDB.open('odigoi', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
async function idbOp(mode, fn) { const db = await idb(); return new Promise((res, rej) => { const tx = db.transaction('k', mode); const st = tx.objectStore('k'); const r = fn(st); tx.oncomplete = () => res(r && r.result); tx.onerror = () => rej(tx.error); }); }
const saveKeys = k => idbOp('readwrite', st => st.put(k, 'keys'));
const loadKeys = () => idbOp('readonly', st => st.get('keys')).catch(() => null);
const forgetKeys = () => idbOp('readwrite', st => st.delete('keys')).catch(() => null);

/* ---------------- φόρτωση δεδομένων ---------------- */
/* Κάθε πηγή χρησιμοποιεί το δικό της ευρετήριο και δικό της χρονικό όριο.
 * Η κοινή cache περιέχει μόνο επαληθευμένες δημοσιεύσεις, με τα ίδια URL όπως στη 2.2. */
const RAW_BASE = 'https://raw.githubusercontent.com/georgesklap/ODIGOI/main/';
const SOURCES = ['', RAW_BASE];
const HEADER_TIMEOUT = 8000, SOURCE_TIMEOUT = 30000;
let sequence = 0, activeLoad;
let writes = Promise.resolve();

function timestamp(s) {
  // Το Excel γράφει τοπική ώρα χωρίς ζώνη. Σύγκριση ανεξάρτητη από τη ζώνη του κινητού.
  if (typeof s !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(s)) return NaN;
  const t = Date.parse(s + 'Z');
  return Number.isFinite(t) && new Date(t).toISOString().slice(0,19) === s ? t : NaN;
}
// Το Excel γράφει ώρα Ελλάδας. Χρησιμοποιούμε το Date της απόκρισης
// όπου είναι ορατό (στο Raw μπορεί να μη διατίθεται μέσω CORS).
let serverClock;
function observeClock(response) {
  const utc=Date.parse(response.headers.get('Date'));
  if (Number.isFinite(utc)) serverClock={utc,seen:performance.now()};
}
const athens=new Intl.DateTimeFormat('en-GB',{
  timeZone:'Europe/Athens',year:'numeric',month:'2-digit',day:'2-digit',
  hourCycle:'h23',hour:'2-digit',minute:'2-digit',second:'2-digit'
});
function athensTime() {
  const utc=serverClock ? serverClock.utc+performance.now()-serverClock.seen : Date.now();
  const part=Object.fromEntries(athens.formatToParts(utc).map(p=>[p.type,p.value]));
  return Date.UTC(+part.year,part.month-1,+part.day,+part.hour,+part.minute,+part.second);
}
function rank(stamp) {
  const t=timestamp(stamp);
  if (!Number.isFinite(t)) return -Infinity;
  const now=athensTime();
  // Όταν και οι δύο ώρες είναι ύποπτες διατηρούμε τη μεταξύ τους σειρά.
  return t>now+86400000 ? t-1e15 : t;
}
function indexOfYears(obj) {
  if (obj?.format !== INDEX_FMT || !Number.isFinite(timestamp(obj.updated)) ||
      !Array.isArray(obj.years) || !obj.years.length ||
      !obj.years.every(y => Number.isInteger(y) && y>=1900 && y<=9999)) return null;
  return {format:INDEX_FMT, updated:obj.updated, years:[...new Set(obj.years)].sort((a,b)=>a-b)};
}
function defaultYear(years) {
  const current=new Date(athensTime()).getUTCFullYear();
  const prev = years.filter(y => y <= current);
  return prev.length ? prev[prev.length-1] : years[0];
}
function envelope(e) {
  try {
    return e?.format===FMT && e.cipher==='AES-256-CBC' && e.mac==='HMAC-SHA256' &&
      Number.isInteger(e.kdf.iterations) && e.kdf.iterations>0 && e.kdf.iterations<=5000000 &&
      atob(e.kdf.salt).length>=16 && atob(e.iv).length===16 &&
      atob(e.tag).length===32 && !!e.ct && atob(e.ct).length%16===0;
  } catch (_) { return false; }
}
async function fetchJson(url, controller) {
  const wait=setTimeout(()=>controller.abort(),HEADER_TIMEOUT);
  let r;
  try {
    r=await fetch(url+'?t='+Date.now(),{signal:controller.signal,cache:'no-store',credentials:'omit'});
  } finally { clearTimeout(wait); }
  observeClock(r);
  if (r.status===404) return null;
  if (!r.ok) throw Error('HTTP '+r.status);
  return r.json();
}
async function cached(url,meta) {
  try {
    const r=await (await caches.open('odigoi-data')).match(url);
    if (r && meta) {
      meta.publishedAt=r.headers.get('X-Published-At');
      meta.previousSalt=r.headers.get('X-Previous-Salt');
    }
    return r && await r.json();
  } catch (_) { return null; }
}
function remember(url, obj, stamp, id) {
  async function write() {
    if (id!==sequence) return;
    const cache=await caches.open('odigoi-data');
    const old=await cache.match(url);
    const isIndex=url===INDEX_URL;
    const headers={'Content-Type':'application/json'};
    if (!isIndex) headers['X-Published-At']=stamp;
    if (old) {
      const priorObj=await old.json().catch(()=>null);
      const prior=isIndex ? indexOfYears(priorObj)?.updated : old.headers.get('X-Published-At');
      if (rank(prior)>rank(stamp) || (isIndex && prior===stamp)) return;
      if (!isIndex && envelope(priorObj)) {
        if (prior===stamp && priorObj.tag===obj.tag) return;
        const previous=priorObj.kdf.salt===obj.kdf.salt
          ? old.headers.get('X-Previous-Salt') : priorObj.kdf.salt;
        if (previous) headers['X-Previous-Salt']=previous;
      }
    }
    if (id===sequence) await cache.put(url,new Response(JSON.stringify(obj),{headers}));
  }
  writes=writes.then(()=>navigator.locks ? navigator.locks.request('odigoi-data',write) : write()).catch(()=>{});
  return writes;
}
async function timed(load, task) {
  if (load.id!==sequence) return null;
  const controller=new AbortController();
  load.controllers.add(controller);
  const timer=setTimeout(()=>controller.abort(),SOURCE_TIMEOUT);
  try { return await task(controller); }
  catch (_) { return null; }
  finally { clearTimeout(timer); load.controllers.delete(controller); }
}
function source(base,load) {
  const requests=new Map();
  return {
    index:null,
    read(year,controller) {
      if (this.index && !this.index.years.includes(year)) return null;
      const url=this.index ? yearUrl(year) : LEGACY_URL;
      if (!requests.has(url)) {
        const get=async controller=>{
          const obj=await fetchJson(base+url,controller);
          return envelope(obj) ? {obj,year,index:this.index,url,cached:false} : null;
        };
        requests.set(url,controller ? get(controller).catch(()=>null) : timed(load,get));
      }
      return requests.get(url);
    },
    run(requested) {
      return timed(load,async controller=>{
        const index=await fetchJson(base+INDEX_URL,controller);
        this.index=indexOfYears(index);
        if (index!==null && !this.index) return null;
        if (controller.signal.aborted) return null;
        const year=requested || (this.index && defaultYear(this.index.years));
        return this.read(year,controller);
      });
    }
  };
}
async function localCandidate(year,index) {
  const url=yearUrl(year);
  const meta={};
  const obj=year && await cached(url,meta);
  if (envelope(obj)) return {obj,year,index,url,cached:true,stamp:meta.publishedAt,previousSalt:meta.previousSalt};
  const legacy=await cached(LEGACY_URL);
  if (envelope(legacy)) return {obj:legacy,year,index:null,url:LEGACY_URL,cached:true};
  return null;
}

/* σημείωση στην κορυφή: χωρίς σύνδεση ή αποτυχημένη ανανέωση (εμφανίζονται αποθηκευμένα δεδομένα) */
function staleNote() {
  if (!S.offline) return '';
  const online = typeof navigator === 'undefined' || navigator.onLine !== false;
  return online
    ? '<div class="offline">Η ανανέωση απέτυχε — εμφανίζεται η τελευταία αποθηκευμένη δημοσίευση. Πατήστε ⟳ για νέα προσπάθεια.</div>'
    : '<div class="offline">Χωρίς σύνδεση — εμφανίζεται η τελευταία αποθηκευμένη δημοσίευση.</div>';
}
function validData(d,year=null) {
  if (!d || !SCHEMAS.includes(d.schema) || !Array.isArray(d.colleagues) || !d.colleagues.length) return false;
  const n = d.colleagues.length;
  const days=(Date.UTC(d.year+1,0,1)-Date.UTC(d.year,0,1))/86400000;
  if (d.year<1900 || d.year>9999 || (d.firstDate && d.firstDate!==d.year+'-01-01')) return false;
  return ['leave','shifts','nights','pent','owed'].every(k => Array.isArray(d[k]) && d[k].length === n) &&
    (!year || d.year === year) && Number.isInteger(d.year) && Number.isFinite(timestamp(d.publishedAt)) &&
    [days,days+3].includes(d.dayCount) && d.colleagues.every(c=>c && typeof c.name==='string') &&
    ['nights','pent'].every(k=>d[k].every(r=>r &&
      Array.isArray(r.months) && r.months.length===12 &&
      Array.isArray(r.colors) && r.colors.length===12 &&
      r.colors.every(c=>!c || /^#[0-9a-f]{6}$/i.test(c)))) &&
    ['leave','shifts'].every(k=>d[k].every(a=>Array.isArray(a) && a.length===d.dayCount &&
      a.every(v=>v==null || typeof v==='string'))) &&
    d.owed.every(a=>Array.isArray(a) && a.length===12 && a.every(o=>o && typeof o==='object'));
}
function sameKey(a,b) { return a.salt===b.salt && a.iterations===b.iterations; }
async function verify(f,keys) {
  if (!f || !keys || !sameKey(f.obj.kdf,keys)) return null;
  try {
    const data=await decryptEnvelope(f.obj,keys);
    if (validData(data,f.year)) return {...f,data,keys};
  } catch (_) {}
  return null;
}
function latest(rows,stamp) {
  return rows.reduce((a,b)=>!a || rank(stamp(b))>rank(stamp(a)) ? b : a,null);
}
function choose(rows,requested) {
  const valid=rows.filter(Boolean);
  if (!valid.length) return null;
  const indexed=valid.filter(r=>r.index);
  const primary=latest(indexed,r=>r.index.updated);
  const year=requested || primary?.data.year || latest(valid,r=>r.data.publishedAt).data.year;
  const matches=valid.filter(r=>r.data.year===year);
  const best=latest(matches,r=>r.data.publishedAt);
  if (!best) return null;
  const ix=latest(matches.filter(r=>r.index?.years.includes(year)),r=>r.index.updated);
  return {...best,index:ix?.index,offline:!matches.some(r=>!r.cached && r.data.publishedAt===best.data.publishedAt)};
}
// Το updated αφορά ολόκληρο το ευρετήριο και ενδέχεται να προηγείται
// του αντίστοιχου αρχείου. Μόνο η αποκρυπτογράφηση πιστοποιεί publishedAt.
function needsKey(files,best) {
  if (!best) return false;
  const local=files.find(f=>f.cached && f.year===best.data.year);
  const oldStamp=rank(local?.stamp || local?.index?.updated);
  const accepted=rank(best.data.publishedAt);
  const changed=local && !sameKey(local.obj.kdf,best.keys);
  if (changed && oldStamp>accepted) return true;
  const online=files.filter(f=>!f.cached && f.year===best.data.year && f.index);
  const other=online.filter(f=>!sameKey(f.obj.kdf,best.keys));
  if (!other.length) return false;

  // Προηγούμενο salt μόνο για το ίδιο έτος. Επιτρέπεται η επαναχρησιμοποίηση
  // όταν συμφωνούν και οι δύο πηγές και η δημοσίευση είναι μεταγενέστερη.
  const previous=changed ? local.obj.kdf.salt : local?.previousSalt;
  const agree=other.length===SOURCES.length &&
    sameKey(other[0].obj.kdf,other[1].obj.kdf);
  return other.some(f=>{
    const updated=rank(f.index.updated);
    if (f.obj.kdf.salt===previous) return !changed && agree && updated>accepted;
    return updated>accepted || (updated===accepted && (agree || online.length===1));
  });
}
function requestKey(load) {
  S.keys=null; S.data=null; S.env=null;
  document.querySelectorAll('.modal').forEach(m=>m.remove());
  lockScreen('Επιβεβαιώστε τον κωδικό για τη νέα δημοσίευση.',load);
}
async function rememberYear(best,id) {
  if (best.cached) return;
  await remember(yearUrl(best.data.year),best.obj,best.data.publishedAt,id);
  if (best.url===LEGACY_URL) await remember(LEGACY_URL,best.obj,best.data.publishedAt,id);
}
async function prefetchYears(load,best) {
  for (const year of best.index?.years || []) {
    if (load.id!==sequence) return;
    if (year===best.data.year) continue;
    const sources=load.sources.filter(s=>s.index?.years.includes(year));
    if (!sources.length) continue;
    const files=await Promise.all([localCandidate(year,best.index),...sources.map(s=>s.read(year))]);
    const rows=await Promise.all(files.map(f=>verify(f,best.keys)));
    const winner=choose(rows,year);
    if (winner && !needsKey(files.filter(Boolean),winner)) await rememberYear(winner,load.id);
  }
}
function present(best) {
  const d=best.data;
  const first=!S.data || S.year!==d.year;
  if (!first && rank(S.data.publishedAt)>rank(d.publishedAt)) return;
  const years=best.index?.years || [d.year];
  const changed=first || S.data.publishedAt!==d.publishedAt || S.offline!==best.offline ||
    S.years.join()!==years.join() || S.env.tag!==best.obj.tag;
  Object.assign(S,{data:d,year:d.year,years,url:best.url,env:best.obj,keys:best.keys,offline:best.offline});
  if (!changed && !$('#main > .msg.err')) { if ($('#ySel option:disabled')) yearPicker(d.year); return; }
  document.querySelectorAll('.modal').forEach(m=>m.remove());
  const dt = d.publishedAt.replace('T', ' ').split(/[- :]/);
  $('#pub').innerHTML = 'Τελευταία δημοσίευση:<br><b>' + dt[2] + '/' + dt[1] + '/' + dt[0] + ' ' + dt[3] + ':' + dt[4] + '</b>';
  $('#tabs').hidden = false;
  yearPicker(d.year);
  if (first) initPositions();
  render();
}
async function finish(load,best) {
  if (load.id!==sequence) return;
  present(best);
  if (!load.saved.has(best.obj)) await rememberYear(best,load.id);
  if (best.index && load.sources.some(s=>s.index===best.index))
    await remember(INDEX_URL,best.index,best.index.updated,load.id);
  if (load.id===sequence) prefetchYears(load,best).catch(()=>{});
}
function cancelLoad() {
  ++sequence;
  activeLoad?.controllers.forEach(c=>c.abort());
}
async function start(requested = S.year) {
  cancelLoad();
  const load=activeLoad={id:sequence,controllers:new Set(),files:[],saved:new Set(),requested};
  load.sources=SOURCES.map(base=>source(base,load));
  if (!S.data) show('<div class="msg">Φόρτωση…</div>');
  const network=load.sources.map(s=>s.run(requested));
  const [keys,index]=await Promise.all([S.keys || loadKeys(),cached(INDEX_URL).then(indexOfYears)]);
  if (load.id!==sequence) return;
  const year=requested || (index && defaultYear(index.years));
  const rows=[];
  const local=await localCandidate(year,index);
  if (load.id!==sequence) return;
  if (S.data && S.year===year) {
    rows.push({data:S.data,keys:S.keys,obj:S.env,year,url:S.url,index,cached:true});
  }
  async function accept(file) {
    if (!file || load.id!==sequence) return;
    load.files.push(file);
    if (!keys) {
      if (load.files.length===1) lockScreen('',load);
      return;
    }
    const row=await verify(file,keys);
    if (!row || load.id!==sequence) return;
    rows.push(row);
    const best=choose(rows,requested);
    if (best && !needsKey(load.files,best)) {
      // Όσο εκκρεμεί απάντηση, η προσωρινή προβολή της cache δεν σημαίνει αποτυχία.
      if (!best.offline || S.year!==best.data.year || !S.data) {
        present({...best,offline:best.offline && navigator.onLine===false});
      }
      if (!best.cached && !load.saved.has(best.obj)) {
        load.saved.add(best.obj);
        await rememberYear(best,load.id);
      }
    }
  }
  await accept(local);
  load.pending=new Set();
  for (const request of network) {
    const task=request.then(accept).finally(()=>load.pending.delete(task));
    load.pending.add(task);
  }
  await Promise.all(load.pending);
  if (load.id!==sequence) return;
  // Στην αυτόματη εκκίνηση επιτρέπεται άλλο διαθέσιμο έτος με τη δική του επικεφαλίδα.
  if (!requested && !rows.length && index && (!load.files.length ||
      (keys && load.files.every(f=>f.cached && sameKey(f.obj.kdf,keys))))) {
    for (const y of index.years) {
      if (y!==year) await accept(await localCandidate(y,index));
      if (rows.length || (!keys && load.files.length)) break;
    }
  }
  if (load.id!==sequence || (!keys && load.files.length)) return;
  const best=choose(rows,requested);
  if (best && !needsKey(load.files,best)) return finish(load,best);
  if (load.files.length && (needsKey(load.files,best) ||
      (!best && load.files.some(f=>!sameKey(f.obj.kdf,keys))))) {
    return requestKey(load);
  }
  if (S.data) { yearPicker(S.year); render(); }
  else { show(''); $('#tabs').hidden=true; $('#pub').textContent=''; }
  $('#main').insertAdjacentHTML('afterbegin','<div class="msg err">Μη διαθέσιμα δεδομένα '+(requested || '')+'. Δοκιμάστε ξανά.</div>');
}
async function unlock(load,password,remember) {
  const derived=new Map(), rows=[];
  // Δοκιμή σε όσα αρχεία έχουν ήδη φτάσει. Αν κανένα δεν ανοίξει,
  // περιμένουμε τυχόν δεύτερη πηγή πριν εμφανίσουμε λάθος κωδικό.
  async function attempt() {
    const files=load.files.slice(rows.length);
    rows.push(...await Promise.all(files.map(async f=>{
      const {salt,iterations}=f.obj.kdf;
      const id=salt+':'+iterations;
      if (!derived.has(id)) derived.set(id,deriveKeys(password,salt,iterations));
      return verify(f,await derived.get(id));
    })));
    return choose(rows,load.requested);
  }
  let best=await attempt();
  while (load.id===sequence && (load.files.length>rows.length || (!best && load.pending.size))) {
    if (load.files.length===rows.length) await Promise.race(load.pending);
    best=await attempt();
  }
  if (load.id!==sequence) return;
  const mixed=new Set(load.files.map(f=>f.obj.kdf.salt)).size>1;
  if (!best) throw Error(mixed ? 'mixed' : 'badkey');
  if (needsKey(load.files,best)) throw Error('mixed');
  if (remember) await saveKeys(best.keys).catch(()=>{});
  else await forgetKeys();
  await finish(load,best);

  // Δεν διατηρούμε το συνθηματικό εν αναμονή αργού δικτύου.
  followLogin(load,best,rows.length).catch(()=>{});
}
async function followLogin(load,best,count) {
  while (load.id===sequence && (load.pending.size || count<load.files.length)) {
    if (count===load.files.length) await Promise.race(load.pending);
    if (load.id!==sequence || count===load.files.length) continue;
    const arrived=load.files.slice(count);
    count+=arrived.length;
    const late=await Promise.all(arrived.map(f=>verify(f,best.keys)));
    if (load.id!==sequence) return;
    best=choose([best,...late],load.requested);
    if (needsKey(load.files,best)) return requestKey(load);
    await finish(load,best);
  }
}

/* επιλογή έτους (αυτόματη λίστα από το data/years.json) */
function yearPicker(cur) {
  const box = $('#yearBox'); if (!box) return;
  if (S.years.length < 2) { box.innerHTML = ''; box.hidden = true; return; }
  box.hidden = false;
  box.innerHTML = '<select id="ySel" aria-label="Έτος">' + S.years.map(y => `<option value="${y}"${y === cur ? ' selected' : ''}>${y}</option>`).join('') + '</select>';
  $('#ySel').onchange = e => { const select=e.target, y=+select.value;
    select.querySelector('[disabled]')?.remove();
    const current=new Option(String(S.year),'',false,true);
    current.disabled=true;
    select.add(current);
    start(y); };
}
function lockScreen(note,f) {
  $('#tabs').hidden = true; $('#pub').textContent = '';
  const yb = $('#yearBox'); if (yb) { yb.hidden = true; yb.innerHTML = ''; }
  show(`<div class="lock"><img src="icons/icon-192.png" alt="ΟΔΗΓΟΙ"><h2>Κωδικός πρόσβασης</h2>
    <p class="note">Πληκτρολογήστε τον κοινό κωδικό της εφαρμογής ΟΔΗΓΟΙ.</p>
    ${note ? '<p class="msg err" style="padding:6px">' + esc(note) + '</p>' : ''}
    <form id="lf"><input type="password" id="pw" autocomplete="current-password" required>
    <label><input type="checkbox" id="rem" checked> Να θυμάται αυτή η συσκευή</label>
    <button class="primary" id="go">Είσοδος</button></form><p class="msg err" id="lerr" style="padding:8px"></p></div>`+versionLine());
  $('#lf').onsubmit = async ev => {
    ev.preventDefault();
    const btn = $('#go'); btn.disabled = true; btn.textContent = 'Έλεγχος…'; $('#lerr').textContent = '';
    const remember = $('#rem').checked;            // διαβάζεται πριν αλλάξει η οθόνη
    try {
      await unlock(f,$('#pw').value,remember);
    } catch (e) {
      if (f.id!==sequence) return;
      S.keys = null; btn.disabled = false; btn.textContent = 'Είσοδος';
      $('#lerr').textContent = e.message==='mixed'
        ? 'Οι πηγές διαφέρουν. Ελέγξτε τον νέο κωδικό ή πατήστε ⟳ για ανανέωση.'
        : e.message === 'badkey' ? 'Λάθος κωδικός.' : 'Τα δεδομένα δεν μπορούν να διαβαστούν.';
    }
  };
}
function show(html) { $('#main').innerHTML = html; }

/* ---------------- ημερομηνίες (UTC, χωρίς θέματα θερινής ώρας) ---------------- */
const DAY = 86400000;
const d0 = () => Date.UTC(S.data.year, 0, 1);
const dateOf = i => new Date(d0() + i * DAY);
const idxOf = dt => Math.round((dt - d0()) / DAY);
const wdOf = i => (dateOf(i).getUTCDay() + 6) % 7;            // 0 = Δευτέρα
function todayIdx() { const t = new Date(); return idxOf(Date.UTC(t.getFullYear(), t.getMonth(), t.getDate())); }
function initPositions() {
  const t = todayIdx(), n = S.data.dayCount;
  const i = (t >= 0 && t < n) ? t : 0;
  S.month = dateOf(i).getUTCMonth(); S.selDay = i; S.weekStart = i - wdOf(i);
}
function textOn(hex) {
  const h = (hex || '#ffffff').replace('#', ''); const r = parseInt(h.substr(0, 2), 16), g = parseInt(h.substr(2, 2), 16), b = parseInt(h.substr(4, 2), 16);
  return (0.299 * r + 0.587 * g + 0.114 * b) > 150 ? '#111' : '#fff';
}
const dot = c => `<span class="dot" style="background:${esc(c)}"></span>`;
/* ονόματα: αλλαγή γραμμής μόνο στα κενά, ποτέ μέσα σε λέξη (π.χ. «Υ/Β.ΕΠΩΝΥΜΟ») */
const nm = n => String(n).split(' ').map(t => `<span class="nw">${esc(t)}</span>`).join(' ');
const longDate = i => { const d = dateOf(i); return WD_LONG[wdOf(i)] + ' ' + d.getUTCDate() + ' ' + MONTHS_GEN[d.getUTCMonth()] + ' ' + S.data.year; };
function monthSelect(id) { return `<select class="big" id="${id}">` + MONTHS.map((m, i) => `<option value="${i}"${i === S.month ? ' selected' : ''}>${m} ${S.data.year}</option>`).join('') + '</select>'; }

/* ---------------- καρτέλες ---------------- */
/* τα υπόλοιπα του έτους είναι προσωρινά μέχρι την ΕΝΗΜΕΡΩΣΗ ΥΠΟΛΟΙΠΩΝ και την επόμενη δημοσίευση */
const isProvisional = () => !!(S.data && S.data.balances && S.data.balances.provisional);
function provisionalNote() {
  if (!isProvisional()) return '';
  const fy = S.data.balances.fromYear;
  return `<div class="prov">Προσωρινά υπόλοιπα — μεταφέρθηκαν${fy ? ' από το ' + esc(fy) : ''} πριν από το κλείσιμο του έτους και θα οριστικοποιηθούν με την επόμενη ΕΝΗΜΕΡΩΣΗ ΥΠΟΛΟΙΠΩΝ.</div>`;
}
function render() {
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === S.tab));
  const off = updateNote() + staleNote() + provisionalNote();
  show(off + ({ leave:viewLeave, shifts:viewShifts, nights:viewNights, owed:viewOwed })[S.tab]() + versionLine());
  bind();
  if (S.tab === 'leave') fitTeam();
}
/* Άδειες: ημερολόγιο με ΑΡΙΘΜΟ απόντων ανά ημέρα· πάτημα → λίστα ονομάτων (ΟΔΗΓΟΙ) */
const WD2 = ['Δε','Τρ','Τε','Πε','Πα','Σα','Κυ'];
function absentOn(i) {
  const d = S.data, out = [];
  d.colleagues.forEach((c, p) => { const code = (d.leave[p][i] || '').trim(); if (code) out.push({ c, code }); });
  return out;
}
function viewLeave() {
  const d = S.data, y = d.year, m = S.month;
  const first = idxOf(Date.UTC(y, m, 1)), days = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  let cells = '';
  const lead = wdOf(first), total = Math.ceil((lead + days) / 7) * 7;
  for (let k = 0; k < total; k++) {
    const dd = k - lead;
    if (dd < 0 || dd >= days) { cells += '<div class="cd blank"></div>'; continue; }
    const i = first + dd, n = absentOn(i).length;
    cells += n
      ? `<button class="cd has" data-lday="${i}" aria-label="${dd + 1} ${MONTHS_GEN[m]}: ${n} ${n === 1 ? 'απών' : 'απόντες'}"><span class="dn">${dd + 1}</span><span class="cnt">${n}</span></button>`
      : `<div class="cd"><span class="dn">${dd + 1}</span></div>`;
  }
  return `<h2 class="ptitle">Άδειες</h2>
    <div class="mnav"><button class="arrow" id="mPrev" ${m === 0 ? 'disabled' : ''} aria-label="Προηγούμενος μήνας">‹</button>${monthSelect('mSel')}<button class="arrow" id="mNext" ${m === 11 ? 'disabled' : ''} aria-label="Επόμενος μήνας">›</button></div>
    <div class="cal"><div class="ch">${WD2.map(w => `<div>${w}</div>`).join('')}</div><div class="cg">${cells}</div></div>
    <div class="lgd"><span class="sw"></span>Αριθμός συναδέλφων σε άδεια</div>
    ${leaveTeam(d.colleagues)}`;
}
function leaveTeam(people) {
  const n = people.length, half = Math.ceil(n / 2);
  // Διατηρούμε τη λίστα και για παλαιότερες αποθηκευμένες δημοσιεύσεις.
  if (!people.some(c => c.leaveBalance)) {
    const col = (a, b) => '<ul class="cl">' + people.slice(a, b).map((c, k) => `<li><span class="no">${a + k + 1}.</span>${nm(c.name)}</li>`).join('') + '</ul>';
    return `<div class="card team"><b>Συνάδελφοι (${n})</b><div class="cols">${col(0, half)}${col(half, n)}</div></div>`;
  }
  const value = v => Number.isFinite(v) ? String(v).replace('.', ',') : '—';
  const rows = people.map((c, i) => `<tr><th scope="row">${i + 1}. ${esc(c.name)}</th>
    <td>${value(c.leaveBalance?.regular)}</td><td>${value(c.leaveBalance?.short)}</td></tr>`).join('');
  return `<div class="card"><table class="balances">
    <caption>${isProvisional() ? 'Προσωρινά υπόλοιπα αδειών' : 'Πραγματικά υπόλοιπα αδειών'}</caption>
    <thead><tr><th scope="col">Οδηγοί (${n})</th><th scope="col">Κ.Α.</th><th scope="col">Β.Α.</th></tr></thead>
    <tbody>${rows}</tbody></table>
    <div class="note">Κ.Α. Κανονική άδεια · Β.Α. Βραχεία άδεια<br>Υπόλοιπα σε ημέρες</div></div>`;
}
// Η κινητή μεγέθυνση μπορεί να εφαρμόζεται και στις τιμές px που γράφουμε.
// Η δεύτερη μέτρηση ξεκινά από την τιμή CSS που ορίσαμε, όχι από τη μεγεθυμένη.
function fitCalendar() {
  const cal=$('.cal');
  if (!cal) return;
  for (const el of cal.querySelectorAll('[data-fit]')) {
    el.style.removeProperty('font-size');
    delete el.dataset.fit;
  }
  const range=document.createRange();
  let groups=['.ch div','.dn','.cnt'].map(selector=>({cells:cal.querySelectorAll(selector)}));
  for (let pass=0; pass<2; pass++) {
    const changes=[];
    for (const {cells,size} of groups) {
      let scale=1;
      for (const el of cells) {
        range.selectNodeContents(el);
        const width=range.getBoundingClientRect().width;
        const available=el.getBoundingClientRect().width-2;
        if (available>0 && width>available) scale=Math.min(scale,available/width);
      }
      if (scale<1) {
        const base=size ?? parseFloat(getComputedStyle(cells[0]).fontSize);
        changes.push({cells,size:Math.floor(base*scale*10)/10});
      }
    }
    if (!changes.length) break;
    for (const {cells,size} of changes) for (const el of cells) {
      el.dataset.fit='1';
      el.style.fontSize=size+'px';
    }
    groups=changes;
  }
}
/* μακριά ονόματα: μικραίνει λίγο τη γραμματοσειρά αντί να κοπούν */
function fitTeam() {
  fitCalendar();
  const uls = document.querySelectorAll('.team ul'); if (!uls.length) return;
  const over = () => [...document.querySelectorAll('.team li')].some(l => l.scrollWidth > l.clientWidth + 1);
  let fs = parseFloat(getComputedStyle(uls[0]).fontSize);
  while (over() && fs > 11) { fs -= 0.5; uls.forEach(u => u.style.fontSize = fs + 'px'); }
}
if (typeof window !== 'undefined') window.addEventListener('resize', () => { if (S.data && S.tab === 'leave') { document.querySelectorAll('.team ul').forEach(u => u.style.fontSize = ''); fitTeam(); } });
function openDay(i) {
  const list = absentOn(i), n = list.length;
  const d = dateOf(i), when = d.getUTCDate() + ' ' + MONTHS_GEN[d.getUTCMonth()] + ' ' + S.data.year;
  const rows = list.map(w => `<li><span>${nm(w.c.name)}</span><span class="badge" title="${esc(CODE_DESC[norm(w.code)] || w.code)}">${esc(w.code)}</span></li>`).join('');
  const box = document.createElement('div');
  box.className = 'modal'; box.setAttribute('role', 'dialog'); box.setAttribute('aria-modal', 'true');
  box.innerHTML = `<div class="mbox"><button class="mx" aria-label="Κλείσιμο">✕</button>
    <div class="mt">${when} — ${n} ${n === 1 ? 'απών' : 'απόντες'}</div><div class="mwd">${WD_LONG[wdOf(i)]}</div>
    ${n ? '<ul class="list">' + rows + '</ul>' : '<div class="note">Καμία άδεια.</div>'}
    <div class="mleg">${[...new Set(list.map(w => norm(w.code)))].map(c => `<span><b>${esc(c)}</b> ${esc(CODE_DESC[c] || '')}</span>`).join('')}</div>
    <button class="primary mclose">Κλείσιμο</button></div>`;
  const close = () => { box.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = e => { if (e.key === 'Escape') close(); };
  box.onclick = e => { if (e.target === box || e.target.closest('.mx') || e.target.closest('.mclose')) close(); };
  document.addEventListener('keydown', onKey);
  document.body.appendChild(box);
  box.querySelector('.mclose').focus();
}
function groupOf(code) {
  const c = norm(code);
  if (!c) return 'none';
  if (c === 'Π') return 'P'; if (c === 'Α') return 'A'; if (c === 'Ν') return 'N';
  if (c === 'Ρ' || c === 'ΧΡ') return 'R';
  if (LEAVE_CODES.includes(c)) return 'L';
  if (c === 'Α/Α' || c === 'Α/Δ') return 'AD';
  return 'X';
}
/* Εμφάνιση καρτέλας «Βάρδιες»: 'compact' = νέα (τίτλος αριστερά | ονόματα δεξιά), 'classic' = προηγούμενη. */
const SHIFTS_LAYOUT = 'compact';
function viewShifts() {
  const d = S.data, n = d.dayCount;
  const ws = S.weekStart, we = ws + 6;
  const a = dateOf(Math.max(ws, -400)), b = dateOf(we);
  const title = `${a.getUTCDate()} ${MON_SHORT[a.getUTCMonth()]} – ${b.getUTCDate()} ${MON_SHORT[b.getUTCMonth()]} ${S.data.year}`;
  let days = '';
  for (let k = 0; k < 7; k++) { const i = ws + k, ok = i >= 0 && i < n; days += `<button data-sday="${i}" class="${i === S.selDay ? 'sel' : ''}" ${ok ? '' : 'disabled'}>${WD[k]}<b>${dateOf(i).getUTCDate()}</b></button>`; }
  const i = S.selDay, G = { P:[], A:[], N:[], R:[], L:[], AD:[], X:[], none:[] };
  d.colleagues.forEach((c, p) => { const code = (d.shifts[p][i] || '').trim(); G[groupOf(code)].push({ c, code }); });
  const item = (x, badge) => `<li><span>${nm(x.c.name)}</span>${badge ? `<span class="badge">${esc(x.code)}</span>` : ''}</li>`;
  const grp = SHIFTS_LAYOUT === 'compact'
    ? (title, arr, badgeFn, always) => (!arr.length && !always) ? '' :
      `<div class="srow"><div class="st">${title}</div><div class="sn">${arr.length ? arr.map(x => { const b = badgeFn(x); return `<div class="sl"><span>${nm(x.c.name)}</span>${b ? `<span class="badge">${esc(x.code)}</span>` : ''}</div>`; }).join('') : '<div class="sl none">—</div>'}</div></div>`
    : (title, arr, badgeFn, always) => (!arr.length && !always) ? '' :
      `<div class="card grp"><h3>${title}</h3>${arr.length ? '<ul class="list">' + arr.map(x => item(x, badgeFn(x))).join('') + '</ul>' : '<div class="none">—</div>'}</div>`;
  const wrap = h => SHIFTS_LAYOUT === 'compact' ? `<div class="sgrid">${h}</div>` : h;
  return `<div class="nav"><button class="arrow" id="wPrev" ${ws <= 0 ? 'disabled' : ''} aria-label="Προηγούμενη εβδομάδα">‹</button><div class="title" style="font-size:17px">${title}</div><button class="arrow" id="wNext" ${we >= n - 1 ? 'disabled' : ''} aria-label="Επόμενη εβδομάδα">›</button></div>
    <div class="days7">${days}</div><div class="note" style="margin:0 0 4px"><b>${longDate(i)}</b></div>
    ${wrap(grp('Πρωί', G.P, () => false, true) + grp('Απόγευμα', G.A, () => false, true) + grp('Νύχτα', G.N, () => false, true) +
    grp('Αδιάθετο (Α/Α)', G.AD, () => false, true) + grp('Ρεπό', G.R, x => norm(x.code) === 'ΧΡ', true) + grp('Άδεια', G.L, () => true, true) +
    grp('Άλλος κωδικός', G.X, () => true, false) + grp('Χωρίς καταχώριση', G.none, () => false, false))}`;
}
function viewNights() {
  const d = S.data, m = S.month, src = S.nyx === 'nights' ? d.nights : d.pent;
  const rows = d.colleagues.map((c, p) => {
    const v = src[p].months[m], col = src[p].colors[m];
    const st = col ? `background:${esc(col)};color:${textOn(col)}` : '';
    return `<li><span>${nm(c.name)}</span><span class="num-badge" style="${st}">${esc(v)}</span></li>`;
  }).join('');
  return `${monthSelect('mSel')}<div class="seg2"><button id="nN" class="${S.nyx === 'nights' ? 'on' : ''}">Νυχτερινά</button><button id="nP" class="${S.nyx === 'pent' ? 'on' : ''}">Πενθήμερα</button></div>
    <div class="card"><b>${S.nyx === 'nights' ? 'Νυχτερινά' : 'Πενθήμερα'} — ${MONTHS[m]} ${d.year}</b><ul class="list">${rows}</ul></div>
    <div class="note">Οι αριθμοί και τα χρώματα είναι ακριβώς αυτά της καρτέλας ΝΥΧΤΕΡΙΝΑ του Excel.</div>`;
}
function viewOwed() {
  const d = S.data, m = S.month;
  const fmt = v => v > 0 ? '+' + v : String(v);
  const rows = d.colleagues.map((c, p) => {
    const o = d.owed[p][m];
    if (!o.filled) return `<tr><td><span class="who"><span>${nm(c.name)}</span></span></td><td class="n">—</td><td class="n">—</td></tr>`;
    const cls = o.total > 0 ? 'pos' : (o.total < 0 ? 'neg' : '');
    return `<tr><td><span class="who"><span>${nm(c.name)}</span></span></td><td class="n"><span>${esc(o.new)}</span></td><td class="n"><span class="${cls}">${esc(fmt(o.total))}${o.flag ? ' *' : ''}</span></td></tr>`;
  }).join('');
  return `${monthSelect('mSel')}<div class="card" style="padding:6px 8px"><table class="owed"><thead><tr><th>Συνάδελφος</th><th class="n">Μήνας</th><th class="n">Σύνολο</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="note"><b>Μήνας</b>: νέα οφειλόμενα ρεπό που δημιουργήθηκαν μέσα στον μήνα.<br><b>Σύνολο</b>: όσα οφείλονται στο τέλος του μήνα, αφού αφαιρεθούν τα ΧΡ (+ οφείλει η Υπηρεσία, − δόθηκαν ΧΡ προκαταβολικά).<br>* περίπτωση προς έλεγχο στο Excel · — ο μήνας δεν έχει καταχωρίσεις.</div>`;
}
/* ---------------- ενημέρωση εφαρμογής ---------------- */
const versionLine = () => `<div class="ver">έκδοση εφαρμογής ${APP_VERSION}</div>`;
function updateNote() {
  if (!S.newVersion) return '';
  const t = S.newVersion === 'νέα' ? 'Η εφαρμογή ενημερώθηκε στο παρασκήνιο.' : `Υπάρχει νέα έκδοση της εφαρμογής (${esc(S.newVersion)}).`;
  return `<div class="upd">${t} <button id="updNow">Ανανέωση</button></div>`;
}
function cmpVer(a,b) { const x=String(a).split('.').map(Number), y=String(b).split('.').map(Number); for (let i=0;i<3;i++) { if ((x[i]||0)!==(y[i]||0)) return (x[i]||0)-(y[i]||0); } return 0; }
let swReg = null;
async function checkVersion() {
  try {
    if (swReg) swReg.update().catch(()=>{});
    const r = await fetch('version.json?t=' + Date.now(), {cache:'no-store'});
    if (!r.ok) return;
    observeClock(r);
    const v = (await r.json()).version;
    if (typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v) && cmpVer(v, APP_VERSION) > 0 && S.newVersion !== v) { S.newVersion = v; if (S.data) render(); }
  } catch (_) {}
}
async function applyUpdate() {
  const b = document.getElementById('updNow'); if (b) { b.disabled = true; b.textContent = 'Ενημέρωση…'; }
  try { if (swReg) await swReg.update(); } catch (_) {}
  try { for (const k of await caches.keys()) if (k.startsWith('odigoi-shell-')) await caches.delete(k); } catch (_) {}   /* τα δεδομένα (odigoi-data) και το κλειδί μένουν */
  location.reload();
}
function bind() {
  const u = document.getElementById('updNow'); if (u) u.onclick = applyUpdate;
  const on = (id, f) => { const e = document.getElementById(id); if (e) e.onclick = f; };
  on('mPrev', () => { S.month = Math.max(0, S.month - 1); render(); });
  on('mNext', () => { S.month = Math.min(11, S.month + 1); render(); });
  const ms = document.getElementById('mSel'); if (ms) ms.onchange = () => { S.month = +ms.value; render(); };
  document.querySelectorAll('[data-day]').forEach(b => b.onclick = () => { S.selDay = +b.dataset.day; render(); });
  document.querySelectorAll('[data-lday]').forEach(b => b.onclick = () => { S.selDay = +b.dataset.lday; openDay(+b.dataset.lday); });
  document.querySelectorAll('[data-sday]').forEach(b => b.onclick = () => { S.selDay = +b.dataset.sday; render(); });
  on('wPrev', () => { S.weekStart -= 7; S.selDay = Math.max(0, S.weekStart); render(); });
  on('wNext', () => { S.weekStart += 7; S.selDay = Math.min(S.data.dayCount - 1, Math.max(0, S.weekStart)); render(); });
  on('nN', () => { S.nyx = 'nights'; render(); });
  on('nP', () => { S.nyx = 'pent'; render(); });
}
function wire() {
  document.querySelectorAll('#tabs button').forEach(b => b.onclick = () => {
    S.tab = b.dataset.tab;
    if (S.tab === 'shifts' && S.selDay != null) S.weekStart = S.selDay - wdOf(S.selDay);
    document.querySelectorAll('.modal').forEach(x => x.remove()); render(); window.scrollTo(0, 0);
  });
  $('#btnRefresh').onclick = () => { checkVersion(); start(); };
  $('#btnLock').onclick = async () => {
    if (!confirm('Να ξεχάσει αυτή η συσκευή τον κωδικό; Θα χρειαστεί να τον πληκτρολογήσετε ξανά.')) return;
    cancelLoad(); S.keys=null; S.data=null; S.env=null; document.querySelectorAll('.modal').forEach(m=>m.remove()); $('#yearBox').hidden=true; $('#tabs').hidden=true; show(''); await forgetKeys(); start();
  };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') { checkVersion(); if (S.data) start(); } });
  window.addEventListener('online', () => { checkVersion(); if (S.data || !$('#lf')) start(); });
  if ('serviceWorker' in navigator) {
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.register('sw.js?v=' + APP_VERSION, {updateViaCache:'none'}).then(r => { swReg = r; }).catch(() => {});
    navigator.serviceWorker.addEventListener('controllerchange', () => {   /* νέα έκδοση εγκαταστάθηκε στο παρασκήνιο */
      if (hadController && !S.newVersion) { S.newVersion = 'νέα'; if (S.data) render(); }
    });
  }
  start();
  checkVersion();
}
if (typeof document !== 'undefined') wire();
if (typeof module !== 'undefined') module.exports = { deriveKeys, decryptEnvelope, validData, defaultYear, cmpVer, FMT, APP_VERSION, S };   /* για δοκιμές σε Node */
