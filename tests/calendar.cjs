'use strict';
// node tests/dual-source.cjs --calendar
// Optional CALENDAR_SHOTS points to an empty directory for local Chrome captures.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// Runs inside Chrome. Measure text and actual glyph heights separately
// rather than relying on scrollWidth (which misses some clipped numbers).
function checkYear(year, percent, mode) {
  const scale = document.getElementById('calendar-scale') ||
    document.head.appendChild(Object.assign(document.createElement('style'), {id:'calendar-scale'}));
  document.documentElement.style.fontSize = mode==='root' ? 18*percent/100+'px' : '';
  scale.textContent = mode==='mobile' ? '.cal { -webkit-text-size-adjust:'+percent+'%; text-size-adjust:'+percent+'%; }' : '';
  const count = i => [0,1,2,12,10,0,9,11,0,3,12][i%11];
  S.data.leave.forEach((row,p) => row.forEach((_,i) => row[i]=p<count(i)?'Κ':''));
  const errors = {};
  const range = document.createRange();
  const canvas = document.createElement('canvas').getContext('2d');
  const metrics = new Map();
  let days = 0, failures = 0, first;
  for (let m=0;m<12;m++) {
    S.month=m;
    render();
    let bad=false;
    function fail(reason, el) {
      bad=true;
      errors[reason]=(errors[reason]||0)+1;
      first ||= [year,m+1,reason,el?.textContent?.slice(0,8)];
    }
    const cal=document.querySelector('.cal'), bounds=cal.getBoundingClientRect();
    const headers=[...cal.querySelectorAll('.ch div')];
    const cells=[...cal.querySelectorAll('.cd')];
    const n=new Date(Date.UTC(year,m+1,0)).getUTCDate();
    const lead=(new Date(Date.UTC(year,m,1)).getUTCDay()+6)%7;
    if (S.data.year!==year || cells.length!==Math.ceil((lead+n)/7)*7 ||
        cal.querySelectorAll('.dn').length!==n || headers.length!==7 || headers[6].textContent!=='Κυ') fail('grid');
    if (bounds.left<0 || bounds.right>document.documentElement.clientWidth+.1 || cal.scrollWidth>cal.clientWidth+1 ||
        (document.documentElement.clientWidth>=280 &&
         document.documentElement.scrollWidth>document.documentElement.clientWidth+1)) fail('scroll');
    function text(el,box) {
      range.selectNodeContents(el);
      const r=range.getBoundingClientRect();
      // Range includes the font's unused space above and below digits.
      // Compare visible glyphs for vertical overlap, full advance for width.
      const css=getComputedStyle(el);
      const font=css.fontWeight+' '+css.fontSize+' '+css.fontFamily;
      const key=font+'|'+el.textContent;
      if (!metrics.has(key)) {
        canvas.font=font;
        metrics.set(key,canvas.measureText(el.textContent));
      }
      const m=metrics.get(key), baseline=r.top+m.fontBoundingBoxAscent;
      const top=baseline-m.actualBoundingBoxAscent, bottom=baseline+m.actualBoundingBoxDescent;
      if (!Number.isFinite(top+bottom) || bottom<=top || r.width<=0 || r.height<=0 || r.left<box.left-.1 || r.right>box.right+.1 ||
          top<box.top-.1 || bottom>box.bottom+.1) fail('outside '+el.className,el);
      return {top,bottom};
    }
    const columns=headers.map(el=>{
      const b=el.getBoundingClientRect();
      text(el,b);
      if (b.left<bounds.left || b.right>bounds.right || b.width<1) fail('header');
      return b;
    });
    cells.forEach((cell,j)=>{
      const b=cell.getBoundingClientRect(), col=columns[j%7];
      if (Math.abs(b.left-col.left)>.1 || Math.abs(b.right-col.right)>.1 ||
          b.bottom>bounds.bottom || b.width<=0) fail('column',cell);
      const date=cell.querySelector('.dn'), number=cell.querySelector('.cnt');
      const d=j-lead+1;
      if (d<1 || d>n) { if(date || number) fail('blank'); return; }
      const i=(Date.UTC(year,m,d)-Date.UTC(year,0,1))/86400000;
      if (+date.textContent!==d || +(number?.textContent||0)!==count(i)) fail('values',cell);
      const dayRect=text(date,b);
      if (number) {
        const countRect=text(number,b);
        if (dayRect.bottom>countRect.top+.1 ||
            date.getBoundingClientRect().bottom>number.getBoundingClientRect().top+.1) fail('overlap',cell);
        if (+cell.dataset.lday!==i || !cell.getAttribute('aria-label') ||
            getComputedStyle(cell).backgroundColor!=='rgb(220, 233, 250)') fail('day button',cell);
      }
    });
    days+=n;
    if (bad) failures++;
  }
  return {days,failures,first,errors};
}

module.exports=async function calendar({send,js}) {
  // Below the requested 280 CSS px, measure the calendar itself separately:
  // the existing top bar has a minimum intrinsic width of about 258 px.
  const widths=[280,300,320,340,343,344,360,375,390,412,430,480,720,1024];
  const shots=process.env.CALENDAR_SHOTS;
  if (shots) fs.mkdirSync(shots,{recursive:true});
  let months=0,days=0,failed=0;
  const errors={};
  for (const year of [2027,2028]) {
    await js('start('+year+')');
    for (const mode of ['mobile','root']) {
      const badWidths=new Set();
      for (const w of widths) {
        // With larger display settings, the same physical screen fits fewer CSS pixels.
        for (const display of [1,1.25]) {
          const width=Math.floor(w/display);
          await send('Emulation.setDeviceMetricsOverride',{width,height:1300,deviceScaleFactor:2*display,mobile:true});
          for (const percent of [100,130,150,175,200]) {
            const r=await js('('+checkYear+')('+[year,percent,JSON.stringify(mode)].join(',')+')');
            assert.equal(r.days,year===2028?366:365);
            days+=r.days;
            months+=12;
            failed+=r.failures;
            if (r.failures) {
              if (!badWidths.size) console.log('first failure',mode,width,percent,r.first);
              badWidths.add(width);
              for (const [k,v] of Object.entries(r.errors)) errors[k]=(errors[k]||0)+v;
            }
            if (shots && mode==='mobile' && display===1 &&
                ((percent===200 && ((year===2027 && w===280) || (year===2028 && w===320))) ||
                 (percent===100 && year===2027))) {
              const clip=await js(`(()=>{
                S.month=${year===2028?1:0};render();
                const b=document.querySelector('.cal').getBoundingClientRect();
                return {x:b.left+scrollX,y:b.top+scrollY,width:b.width,height:b.height,scale:1};
              })()`);
              const {data}=await send('Page.captureScreenshot',{format:'png',clip,captureBeyondViewport:true});
              const file=path.join(shots,[year,w,percent].join('-')+'.png');
              fs.writeFileSync(file,Buffer.from(data,'base64'),{flag:'wx'});
            }
          }
        }
      }
      console.log(year,mode,'widths with errors',Array.from(badWidths));
    }
  }
  console.log({months,days,failed,errors});
  assert.equal(failed,0);
};
