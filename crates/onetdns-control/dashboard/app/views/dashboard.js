class DashboardView extends View {
  icon='dashboard';
  refreshMs=10000;
  _flip = {};
  _refCbs = {};
  _flipReady = false;
  title(){ return this.t('대시보드'); }
  subtitle(){ return this.t('DNS 상태'); }
  help(){ return this.t('처리량, 차단 현황, 응답 상태'); }
  initial(){ return {qpsRange:60,topRules:null}; }
  loadOpen(){ return this.loadTopRules(); }
  refresh(){ this.loadTopRules(true); }
  updated(){ this._runFlip();this._scrollChart();this._flipReady=true; }
  tick(){
    // Nothing follows the chart while another view is open, so its scale starts over on return.
    if(this.state.view!=='dashboard'){this._snapY=true;return;}
    // 세로 배율은 목표로 부드럽게 다가간다. 그런데 지수 감쇠는 목표에 정확히 닿지 않아서,
    // 남은 차이가 눈금으로 보이지 않을 만큼 작아진 뒤에도 곡선의 모든 점이 매 초 조금씩
    // 움직인다 — 통계가 그대로인데 그래프만 계속 흔들리는 것으로 보인다. 눈에 보이지 않을
    // 만큼 가까워지면 붙여 버려 멈추게 한다.
    if(this._yMaxTarget!=null&&this._yMax!=null){
      const gap=this._yMaxTarget-this._yMax;
      this._yMax=Math.abs(gap)<Math.max(0.5,this._yMaxTarget*0.005)?this._yMaxTarget:this._yMax+gap*0.16;
    }
    if(typeof document==='undefined'||document.visibilityState!=='hidden')this.app.forceUpdate();
  }
  // A part whose request fails keeps its last value.
  async loadTopRules(background){
    const r=await this.apiGet('/v1/filter/top-rules',background);
    if(r.ok&&r.body)this.setState({topRules:r.body});
  }
  // 눈금선은 축을 똑같은 간격으로 나눈다. 그래서 축의 최대값이 그 칸 수로 나누어떨어지지
  // 않으면, 같은 간격의 선에 4·3·1·0 처럼 폭이 들쭉날쭉한 숫자가 붙는다. 최대값을 1·2·
  // 2.5·5·10 배수의 칸 크기로 올려 잡아, 칸마다 같은 크기의 정수가 오게 한다. 값이 칸
  // 크기 안에서 오르내리는 동안에는 축이 아예 움직이지 않아 눈금이 덜 흔들리기도 한다.
  niceAxisMax(value,steps){
    const raw=Math.max(value,steps)/steps;
    const magnitude=Math.pow(10,Math.floor(Math.log10(raw)));
    const normalized=raw/magnitude;
    const size=(normalized<=1?1:normalized<=2?2:normalized<=2.5?2.5:normalized<=5?5:10)*magnitude;
    // 질의 수는 정수로 세므로 칸이 1보다 작으면 같은 숫자가 여러 눈금에 붙는다.
    return Math.max(1,Math.ceil(size))*steps;
  }
  // 부드럽게 잇는 곡선은 봉우리와 골에서 데이터 밖으로 부푼다(Catmull-Rom 특성). 삼차
  // 베지에는 제어점 네 개의 볼록껍질 안에 들어가므로, 제어점의 세로만 그릴 수 있는 띠로
  // 자르면 곡선 전체가 그 안에 머문다. 자르지 않으면 봉우리가 위아래에서 잘려 평평해진다.
  smoothPath(pts,lo,hi){
    if(pts.length<2) return pts.length?('M'+pts[0][0].toFixed(2)+' '+pts[0][1].toFixed(2)):'';
    const clampY=(v)=>lo==null?v:Math.min(hi,Math.max(lo,v));
    let d='M'+pts[0][0].toFixed(2)+' '+pts[0][1].toFixed(2);
    for(let i=0;i<pts.length-1;i++){
      const p0=pts[i-1]||pts[i], p1=pts[i], p2=pts[i+1], p3=pts[i+2]||p2;
      const c1x=p1[0]+(p2[0]-p0[0])/6, c1y=clampY(p1[1]+(p2[1]-p0[1])/6);
      const c2x=p2[0]-(p3[0]-p1[0])/6, c2y=clampY(p2[1]-(p3[1]-p1[1])/6);
      d+=' C'+c1x.toFixed(2)+' '+c1y.toFixed(2)+' '+c2x.toFixed(2)+' '+c2y.toFixed(2)+' '+p2[0].toFixed(2)+' '+p2[1].toFixed(2);
    }
    return d;
  }
  topListEl(listId, rows, color, mono, empty='아직 집계된 질의가 없습니다.'){
    const R=React.createElement;
    // 갓 설치한 서버는 이 목록이 비어 있다. 제목만 남기면 고장인지 빈 것인지 알 수 없다.
    if(!rows.length) return R('div',{style:{padding:'12px 0',fontSize:'12.5px',color:'var(--muted)'}},this.t(empty));
    return rows.map(r=>{
      const fk=listId+'|'+r.name;
      const cb=this._refCbs[fk]||(this._refCbs[fk]=(el)=>{ if(el){ const e=(this._flip[fk]=this._flip[fk]||{}); e.node=el; if(e.pos==null && !this._flipReady){ e.pos={t:el.offsetTop,l:el.offsetLeft}; } } else { delete this._flip[fk]; } });
      return R('div',{ key:fk, ref:cb, style:{position:'relative',display:'flex',justifyContent:'space-between',gap:'8px',padding:'7px 0',borderBottom:'1px solid var(--border)',fontSize:'12.5px',willChange:'transform'} },
        R('span',{style:{position:'absolute',left:0,bottom:0,height:'2px',background:color,opacity:0.4,width:r.pct+'%',transition:'width .55s cubic-bezier(.4,0,.2,1)'}}),
        R('span',{style:{fontFamily:(mono?'var(--font-mono)':'inherit'),color:'var(--fg2)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}},r.name),
        R('span',{style:{fontFamily:'var(--font-mono)',color:(color==='var(--block)'?'var(--block)':'var(--muted)'),fontVariantNumeric:'tabular-nums'}},r.count)
      );
    });
  }
  _runFlip(){
    const m=this._flip, keys=Object.keys(m);
    for(const k of keys){ const e=m[k]; if(e&&e.node){ e.node.style.transition=''; e.node.style.transform=''; } }
    let any=null;
    for(const k of keys){ const e=m[k]; if(!e||!e.node) continue;
      const nt=e.node.offsetTop, nl=e.node.offsetLeft; let dx=0,dy=0;
      if(e.pos){ dx=e.pos.l-nl; dy=e.pos.t-nt; } else { dy=10; }
      e.pos={t:nt,l:nl};
      if(Math.abs(dx)>0.5||Math.abs(dy)>0.5){ e.node.style.transition='none'; e.node.style.transform='translate('+dx+'px,'+dy+'px)'; e._a=true; any=e.node; }
    }
    if(any){ any.getBoundingClientRect();
      for(const k of keys){ const e=m[k]; if(e&&e.node&&e._a){ e.node.style.transition='transform .5s cubic-bezier(.4,0,.2,1)'; e.node.style.transform=''; e._a=false; } }
    }
  }
  _scrollChart(){
    const g=this._scrollG&&this._scrollG.current; if(!g) return;
    if(this._colKey==null){ g.style.transition='none'; g.style.transform='none'; this._lastColKey=this._colKey; return; }
    if(this._colKey===this._lastColKey) return;
    this._lastColKey=this._colKey;
    // 미끄러지는 시간은 다음 구간이 올 때까지의 시간과 같아야 이어져 보인다. 짧게 잡으면
    // 움직이다 멈추고 다시 튀는 것으로 보인다 — 0.72로는 매 주기의 28%를 서 있었다.
    // 조금 짧게 두는 것은 타이머가 흔들려 애니메이션이 중간에 끊기면 뒤로 튀기 때문이다.
    const step=this._chartStep, dur=(this._chartBs||1)*0.95;
    g.style.transition='none'; g.style.transform='translateX('+step+'px)';
    g.getBoundingClientRect();
    g.style.transition='transform '+dur+'s linear'; g.style.transform='translateX(0px)';
  }
  fmtClockHM(ms){ const d=new Date(ms),p=n=>String(n).padStart(2,'0'); return p(d.getHours())+':'+p(d.getMinutes()); }
  fmtDayMD(ms){ const d=new Date(ms); return (d.getMonth()+1)+'/'+d.getDate(); }
  fmtAxisTime(ms,range){ if(range===60||range===300) return this.app.language.fmtClock(ms); if(range===604800) return this.fmtDayMD(ms); return this.fmtClockHM(ms); }
  onChartHover=(e)=>{
    const cols=this._chartCols; if(!cols||!cols.length) return;
    const r=e.currentTarget.getBoundingClientRect(); let f=(e.clientX-r.left)/r.width; f=Math.max(0,Math.min(1,f));
    const j=Math.round(f*(cols.length-1)), c=cols[j];
    const g=this._guideRef&&this._guideRef.current, d=this._dotRef&&this._dotRef.current, t=this._tipRef&&this._tipRef.current;
    if(g){ g.style.opacity='1'; g.style.left=c.xPct+'%'; }
    if(d){ d.style.opacity='1'; d.style.left=c.xPct+'%'; d.style.top=c.qyPct+'%'; }
    if(t){ t.style.opacity='1'; t.textContent=this.tr('{time} · 질의 {qps} · 차단 {blocked}',{time:c.label,qps:c.qv,blocked:c.bv}); t.style.left=c.xPct+'%'; t.style.transform=c.xPct>62?'translateX(-100%)':(c.xPct<8?'translateX(0)':'translateX(-50%)'); }
  };
  onChartLeave=()=>{ [this._guideRef,this._dotRef,this._tipRef].forEach(R=>{ if(R&&R.current) R.current.style.opacity='0'; }); };
  onChartKeyDown=(e)=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key)||!this._chartCols||!this._chartCols.length)return;e.preventDefault();const max=this._chartCols.length-1;let i=Number.isInteger(this._chartKeyboardIndex)?this._chartKeyboardIndex:max;if(e.key==='ArrowLeft')i=Math.max(0,i-1);else if(e.key==='ArrowRight')i=Math.min(max,i+1);else if(e.key==='Home')i=0;else i=max;this._chartKeyboardIndex=i;const c=this._chartCols[i],t=this._tipRef&&this._tipRef.current,g=this._guideRef&&this._guideRef.current,d=this._dotRef&&this._dotRef.current;if(g){g.style.opacity='1';g.style.left=c.xPct+'%';}if(d){d.style.opacity='1';d.style.left=c.xPct+'%';d.style.top=c.qyPct+'%';}if(t){t.style.opacity='1';t.textContent=this.tr('{time} · 질의 {qps} · 차단 {blocked}',{time:c.label,qps:c.qv,blocked:c.bv});t.style.left=c.xPct+'%';}};
  sic(name){
    const P={
      total:'M3 13h7V3H3v10Zm11 8h7V11h-7v10Z',
      block:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM5.6 5.6l12.8 12.8',
      pct:'M19 5 5 19M7.5 8a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Zm12 8a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Z',
      latency:'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
      cache:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6',
      clients:'M16 11a4 4 0 1 0-8 0M4 21v-1a6 6 0 0 1 12 0v1'
    };
    return React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:P[name]}));
  }
  setQpsRange=(r)=>()=>{ this._snapY=true; this.setState({qpsRange:r},()=>this.app.stream.sendSocket({type:'history',range:r})); };
  vals(){
    const s=this.state,m=s.m;
    const mobile = this.mobile;
    const VIS=58,W=600,H=100,tickSec=1;
    const rangeSec=s.qpsRange;
    const liveSec={60:48,300:300,3600:3600,86400:86400,604800:604800}[rangeSec]||60;
    const useHistory=rangeSec>300;
    const nowMs=Date.now();
    const step=W/(VIS-1);
    let cols=[],bs=1,lastB=0;
    if(useHistory){
      const history=(s.historyByRange||{})[rangeSec];
      const source=(history?history.points:[]).slice(-VIS-1);
      bs=(history&&history.bucketSecs)||Math.max(1,Math.round(rangeSec/VIS));
      // The server's bins sit on the clock and its first point is a whole bin, so that point
      // changes exactly when the series moves by one bin.
      lastB=source.length?source[0].ts_ms:null;
      const widthMs=bs*1000;
      while(source.length<VIS+1)source.unshift({ts_ms:nowMs-widthMs*(source.length+1),queries:0,blocked:0});
      cols=source.map((point,index)=>({q:Number(point.queries)||0,b:Number(point.blocked)||0,t:Number(point.ts_ms)||nowMs-widthMs*(VIS-index)}));
    }else{
      bs=Math.max(1,Math.round((liveSec/tickSec)/VIS));
      // 구간의 경계는 시각에 건다. 표본 배열은 상한에 닿으면 앞에서 하나씩 빠지는 링 버퍼라,
      // 배열 인덱스에 걸면 같은 구간이 매초 다른 범위를 평균하게 된다. 통계가 그대로인데도
      // 곡선이 계속 흔들리고, 구간 번호가 변하지 않아 미끄러지는 움직임도 걸리지 않는다.
      lastB=Math.floor(nowMs/(bs*1000));
      const {qps,qpsT,qpsBlocked}=this.app.stream,acc=new Map();
      for(let g=0;g<qps.length;g++){
        const ts=qpsT[g]; if(ts==null) continue;
        const b=Math.floor(ts/(bs*1000)); if(b>lastB||b<lastB-VIS) continue;
        let e=acc.get(b); if(!e){e={sq:0,sb:0};acc.set(b,e);}
        e.sq+=qps[g];e.sb+=qpsBlocked[g];
      }
      for(let i=0;i<=VIS;i++){
        const b=lastB-(VIS-i),e=acc.get(b);
        cols.push({q:e?e.sq:0,b:e?e.sb:0,t:b*bs*1000});
      }
    }
    this._colKey=lastB;
    this._chartBs=bs;
    this._chartStep=step;
    const dataMax=Math.max(4,...cols.map(c=>c.q));
    if(this._yMax==null||this._snapY){this._yMax=dataMax;this._snapY=false;}
    this._yMaxTarget=dataMax;
    const yFracs=[1,0.75,0.5,0.25,0];
    const yMax=this.niceAxisMax(Math.max(this._yMax,dataMax),yFracs.length-1);
    const cyAt=(v)=>H-(v/yMax)*(H-3)-1.5;
    const xAtK=(k)=>(k-1)*step;
    const qpts=cols.map((c,k)=>[xAtK(k),cyAt(c.q)]),bpts=cols.map((c,k)=>[xAtK(k),cyAt(c.b)]);
    // cyAt이 값을 [1.5, H-1.5]로 옮기므로 곡선도 그 띠 안에 있어야 한다.
    const cyLo=cyAt(yMax),cyHi=cyAt(0);
    const qpsPath=this.smoothPath(qpts,cyLo,cyHi),qpsBlockedPath=this.smoothPath(bpts,cyLo,cyHi);
    const rx=qpts[qpts.length-1][0].toFixed(1),lx=qpts[0][0].toFixed(1);
    const qpsArea=qpsPath+` L ${rx} ${H} L ${lx} ${H} Z`;
    const qpsBlockedArea=qpsBlockedPath+` L ${rx} ${H} L ${lx} ${H} Z`;
    const yTicks=yFracs.map(f=>this.app.language.fmt(yMax*f));
    const gridYs=yFracs.map(f=>cyAt(yMax*f).toFixed(1));
    const visCols=cols.slice(1);
    const xTicks=[];
    for(let t=0;t<5;t++){const idx=Math.round(t/4*(visCols.length-1));xTicks.push(this.fmtAxisTime(visCols[idx].t,rangeSec));}
    this._chartCols=visCols.map((c,vi)=>({qv:Math.round(c.q),bv:Math.round(c.b),xPct:(vi/(visCols.length-1))*100,qyPct:cyAt(c.q),label:this.fmtAxisTime(c.t,rangeSec)}));
    this._guideRef=this._guideRef||React.createRef();
    this._dotRef=this._dotRef||React.createRef();
    this._tipRef=this._tipRef||React.createRef();
    this._scrollG=this._scrollG||React.createRef();
    const qpsNow=visCols.length?(visCols[visCols.length-1].q||0):0;
    const qpsRanges=[[60,'1분'],[300,'5분'],[3600,'1시간'],[86400,'1일'],[604800,'1주']].map(([r,label])=>({r,label:this.t(label),on:rangeSec===r,onClick:this.setQpsRange(r),
      style:`padding:4px 10px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:11.5px;font-weight:${rangeSec===r?'700':'500'};background:${rangeSec===r?'var(--surface)':'transparent'};color:${rangeSec===r?'var(--accent)':'var(--muted)'};box-shadow:${rangeSec===r?'var(--shadow)':'none'}`}));
    const bucketLabel=bs<60?this.tr('{n}초',{n:bs}):bs<3600?this.tr('{n}분',{n:Math.round(bs/60)}):bs%3600?this.tr('{h}시간 {m}분',{h:Math.floor(bs/3600),m:Math.round(bs%3600/60)}):this.tr('{n}시간',{n:bs/3600});
    const qpsRangeLabel=this.tr('{range} · {bucket}당 질의 수',{range:this.t({60:'최근 1분',300:'최근 5분',3600:'최근 1시간',86400:'최근 24시간',604800:'최근 7일'}[rangeSec]),bucket:bucketLabel});
    const blockedPct = m.total?(m.blocked/m.total*100):0;
    const statsRaw=[
      {label:this.t('총 질의'),value:this.app.language.fmt(m.total),unit:'',icon:this.sic('total'),color:'var(--accent)',delta:this.t('프로세스 누적'),deltaColor:'var(--muted)'},
      {label:this.t('차단됨'),value:this.app.language.fmt(m.blocked),unit:'',icon:this.sic('block'),color:'var(--block)',delta:this.tr('전체의 {percent}%',{percent:blockedPct.toFixed(1)}),deltaColor:'var(--block)'},
      {label:this.t('평균 지연'),value:m.avgLatency.toFixed(0),unit:'ms',icon:this.sic('latency'),color:'var(--warn)',delta:this.t('누적 평균'),deltaColor:'var(--muted)'},
      {label:this.t('캐시 적중'),value:m.cacheHit.toFixed(0),unit:'%',icon:this.sic('cache'),color:'var(--ok)',delta:this.t('누적 적중률'),deltaColor:'var(--ok)'}
    ];
    const stats=statsRaw.map((x,i)=>({...x, cellStyle: mobile ? 'padding:4px 0' : (i<statsRaw.length-1 ? 'padding:2px 22px 2px 0;margin-right:22px;border-right:1px solid var(--border)' : 'padding:2px 0')}));
    const order=['resolved','blocked','rewritten','denied','servfail','throttled','refused'];
    const actionRows=order.filter(k=>m[k]>0).map(k=>{
      const pct=m.total?(m[k]/m.total*100):0;
      return {key:k,label:this.t(ACT[k].label),color:ACT[k].c,valueFmt:this.app.language.fmt(m[k]),pct:pct.toFixed(1),
        barStyle:`width:${pct}%;background:${ACT[k].c};height:100%`};
    });
    const acx=50,acy=50,aMinR=14,aMaxR=44,aGap=0.045;
    const aMax=Math.max(1,...actionRows.map(a=>m[a.key]||0));
    const aTotal=Math.max(1,actionRows.reduce((t,a)=>t+(m[a.key]||0),0));
    let aCur=-Math.PI/2;
    const actionPetals=actionRows.map((a)=>{
      const c=m[a.key]||0; const span=(c/aTotal)*2*Math.PI; const r=aMinR+(c/aMax)*(aMaxR-aMinR);
      const a0=aCur+aGap/2, a1=aCur+span-aGap/2; aCur+=span;
      const x0=acx+r*Math.cos(a0), y0=acy+r*Math.sin(a0), x1=acx+r*Math.cos(a1), y1=acy+r*Math.sin(a1);
      const large=(a1-a0)>Math.PI?1:0;
      const lx=acx+(aMaxR+6)*Math.cos((a0+a1)/2), ly=acy+(aMaxR+6)*Math.sin((a0+a1)/2);
      return {d:`M${acx} ${acy} L${x0.toFixed(2)} ${y0.toFixed(2)} A${r.toFixed(2)} ${r.toFixed(2)} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)} Z`,
        color:a.color, label:a.label, lx:lx.toFixed(1), ly:ly.toFixed(1)};
    });
    // Transports with no listener and no traffic are left out.
    const lproto=new Set((this.state.listeners||[]).map(l=>l.proto)),tproto={'do53-udp':'Do53','do53-tcp':'Do53',doh:'DoH',doh3:'DoH3',dot:'DoT',doq:'DoQ',dnscrypt:'DNSCrypt'};
    const torder=Object.keys(TRANSPORT).filter(t=>!lproto.size||lproto.has(tproto[t])||(m.byTransport[t]||0)>0);
    const tmax=Math.max(1,...torder.map(t=>m.byTransport[t]||0));
    const transportRows=torder.map(t=>{ const c=m.byTransport[t]||0,T=TRANSPORT[t]; return {key:t,label:T.label,desc:this.t(T.desc),valueFmt:this.app.language.fmt(c),color:T.color,
      pct:m.total?((c/m.total)*100).toFixed(0):'0',
      barStyle:`display:block;height:100%;border-radius:4px;background:${T.color};width:${(c/tmax*100).toFixed(1)}%;transition:width .55s cubic-bezier(.4,0,.2,1)`}; });
    const topOf=(obj,color)=>{ const arr=Object.entries(obj).sort((a,b)=>b[1]-a[1]).slice(0,7); const mx=arr.length?arr[0][1]:1;
      return arr.map(([name,count])=>({name,count:this.app.language.fmt(count),pct:(count/mx*100).toFixed(0)})); };
    const topDomains=topOf(this.app.stream.tally.domains);
    const topBlocked=topOf(this.app.stream.tally.blocked);
    const topClients=topOf(this.app.stream.tally.clients);
    const topDomainsEl=this.topListEl('dom', topDomains, 'var(--accent)', true);
    const topBlockedEl=this.topListEl('blk', topBlocked, 'var(--block)', true);
    const topClientsEl=this.topListEl('cli', topClients, 'var(--ok)', false);
    const ruleTop=this.state.topRules,showTopRules=!!ruleTop&&ruleTop.enabled===true;
    const ruleArr=showTopRules&&Array.isArray(ruleTop.top)?ruleTop.top.slice(0,7):[],ruleMax=ruleArr.length?Number(ruleArr[0].hits)||1:1;
    const topRulesEl=this.topListEl('rul', ruleArr.map(r=>({name:String(r.rule||''),count:this.app.language.fmt(Number(r.hits)||0),pct:((Number(r.hits)||0)/ruleMax*100).toFixed(0)})), 'var(--violet)', true, '집계된 규칙 적중 기록이 없습니다.');
    return {
      isDashboard:true,
      statGap: mobile?'16px 16px':'0',
      chartHeadWrap: mobile?'wrap':'nowrap', chartTitleBasis: mobile?'100%':'auto',
      g4: mobile?'1fr 1fr':'repeat(4,1fr)',
      stats, qpsPath, qpsArea, qpsRanges, qpsRangeLabel,
      qpsBlockedPath, qpsBlockedArea, yTicks, gridYs, xTicks,
      onChartHover:this.onChartHover, onChartLeave:this.onChartLeave, onChartKeyDown:this.onChartKeyDown, chartSummary:this.tr('실시간 처리량 차트. 마지막 {bucket} 동안 질의 {qps}, 차단 {blocked}. 방향키로 시점을 탐색할 수 있습니다.',{bucket:bucketLabel,qps:this.app.language.fmt(qpsNow),blocked:this.app.language.fmt(visCols.length?(visCols[visCols.length-1].b||0):0)}),
      guideRef:this._guideRef, dotRef:this._dotRef, tipRef:this._tipRef, scrollG:this._scrollG,
      actionRows, actionPetals, transportRows, topDomainsEl, topBlockedEl, topClientsEl, topRulesEl, showTopRules, topListCols:mobile?'1fr':showTopRules?'repeat(2,minmax(0,1fr))':'repeat(3,minmax(0,1fr))'
    };
  }
}
