// The overview: counters, the throughput graph, and the most frequent domains, clients and rules.

// The ranges the server has graphs of: seconds, the button, and the period in words.
const GRAPH_RANGES = [[60,'1분','최근 1분'],[300,'5분','최근 5분'],[3600,'1시간','최근 1시간'],[86400,'1일','최근 24시간'],[604800,'1주','최근 7일']];
// The viewBox of the graph.
const GRAPH_WIDTH = 600, GRAPH_HEIGHT = 100;
const STAT_ICONS = {
  total:'M3 13h7V3H3v10Zm11 8h7V11h-7v10Z',
  block:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM5.6 5.6l12.8 12.8',
  latency:'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
  cache:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6'
};
// The kinds of rules in /v1/filter/top-rules.
const RULE_KINDS = {block:'차단',allow:'허용',rewrite:'재작성',rpz:'RPZ',local_zone:'로컬 DNS 영역'};

class DashboardView extends View {
  icon='dashboard';
  refreshMs=10000;
  // The rank of each row of the rankings and how far down its list it was, by list and entry.
  _places = new Map();
  title(){ return this.t('대시보드'); }
  subtitle(){ return this.t('DNS 상태'); }
  help(){ return this.t('처리량, 차단 현황, 응답 상태'); }
  initial(){ return {qpsRange:60,graphPick:null,topRules:null}; }
  loadOpen(){ this.unpick();this.loadTopRules(); }
  refresh(){ this.loadTopRules(true); }
  updated(){ this.slideRows();this.slideCurves(); }
  async loadTopRules(background){
    const run=this._rulesRun=(this._rulesRun||0)+1,r=await this.apiGet('/v1/filter/top-rules',background);
    if(run===this._rulesRun&&r.ok&&r.body)this.setState({topRules:r.body});
  }
  statCells(metrics){
    const language=this.app.language,{total,blocked,avg_latency_ms:latency,cache_hit_pct:hits}=metrics||{};
    const count=n=>n==null?'—':language.fmt(n),[time,unit='']=language.fmtLatency(latency==null?null:latency*1000).split(' ');
    return [
      {label:this.t('총 질의'),value:count(total),unit:'',icon:this.statIcon('total'),color:'var(--accent)',note:this.t('누적'),noteColor:'var(--muted)'},
      {label:this.t('차단됨'),value:count(blocked),unit:'',icon:this.statIcon('block'),color:'var(--block)',note:total?this.tr('전체의 {percent}%',{percent:(blocked/total*100).toFixed(1)}):'—',noteColor:'var(--block)'},
      {label:this.t('평균 지연'),value:time,unit,icon:this.statIcon('latency'),color:'var(--warn)',note:this.t('누적 평균'),noteColor:'var(--muted)'},
      {label:this.t('캐시 적중'),value:count(hits),unit:hits==null?'':'%',icon:this.statIcon('cache'),color:'var(--ok)',note:this.t('누적 적중률'),noteColor:'var(--ok)'}
    ];
  }
  statIcon(name){ return React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:1.7,strokeLinecap:'round',strokeLinejoin:'round'},React.createElement('path',{d:STAT_ICONS[name]})); }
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
  smoothPath(pts,lo,hi,above){
    const text=values=>values.map(v=>v.toFixed(2)).join(' ');
    return 'M'+text(pts[0])+this.curve(pts,lo,hi,above).map(stretch=>' C'+text(stretch)).join('');
  }
  /** Each stretch of the curve: its two control points and its end. With `above`, none of them is higher than that curve's. */
  curve(pts,lo,hi,above){
    const roof=above&&this.curve(above,lo,hi);
    return pts.slice(1).map((end,i)=>{
      const start=pts[i],before=pts[i-1]||start,after=pts[i+2]||end;
      const within=(y,k)=>Math.min(hi,Math.max(roof?roof[i][k]:lo,y));
      return [start[0]+(end[0]-before[0])/6,within(start[1]+(end[1]-before[1])/6,1),
        end[0]-(after[0]-start[0])/6,within(end[1]-(after[1]-start[1])/6,3),...end];
    });
  }
  rangeButtons(){
    return GRAPH_RANGES.map(([range,label])=>{
      const on=this.state.qpsRange===range;
      return {label:this.t(label),on,onClick:()=>this.setState({qpsRange:range,graphPick:null}),
        style:`padding:4px 10px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:11.5px;font-weight:${on?'700':'500'};background:${on?'var(--surface)':'transparent'};color:${on?'var(--accent)':'var(--muted)'};box-shadow:${on?'var(--shadow)':'none'}`};
    });
  }
  /** The graph of `history`, which is still the one of the range before until the server sends the next. */
  graph(history,pick){
    const {range_secs:range,bucket_secs:binSecs,points}=history,step=GRAPH_WIDTH/(points.length-2);
    const yFracs=[1,0.75,0.5,0.25,0];
    const most=this.niceAxisMax(Math.max(4,...points.map(point=>point.queries)),yFracs.length-1);
    const y=count=>GRAPH_HEIGHT-count/most*(GRAPH_HEIGHT-3)-1.5,top=y(most),bottom=y(0);
    // The first point is one step left of the edge, where the next bin moves the second one.
    const at=key=>points.map((point,i)=>[(i-1)*step,y(point[key])]);
    const queries=at('queries'),queriesPath=this.smoothPath(queries,top,bottom),blockedPath=this.smoothPath(at('blocked'),top,bottom,queries);
    const area=path=>`${path} L ${GRAPH_WIDTH} ${GRAPH_HEIGHT} L ${-step} ${GRAPH_HEIGHT} Z`;
    const bins=points.slice(1),last=bins.length-1,picked=this.pickedIndex(bins),x=picked/last*100,pickedY=picked<0?0:y(bins[picked].queries);
    const period=GRAPH_RANGES.find(([secs])=>secs===range)[2];
    const label=this.tr('{range} · {bucket}당 질의 수',{range:this.t(period),bucket:this.app.language.duration(binSecs)});
    const ticks=yFracs.map((_,i)=>bins[Math.round(i*last/4)].ts_ms);
    // Across a change of the clock's offset, the times alone would read out of order.
    const shifted=new Set(ticks.map(ms=>new Date(ms).getTimezoneOffset())).size>1;
    // Ends a day apart would read the same.
    const dated=new Date(ticks[0]).toDateString()!==new Date(ticks[4]).toDateString();
    return {
      shown:true,empty:'',label,queriesPath,blockedPath,queriesArea:area(queriesPath),blockedArea:area(blockedPath),
      gridYs:yFracs.map(part=>y(most*part).toFixed(1)),yTicks:yFracs.map(part=>this.app.language.fmt(most*part)),
      xTicks:ticks.map((ms,i)=>this.axisTime(ms,range,dated&&i%4===0)+(shifted?' '+this.app.language.utcOffset(ms):'')),
      now:label+'. '+this.binText(history,bins[last]),picked:picked<0?'':pick.text,
      // The tip goes to the half of the graph the point is not in.
      mark:picked<0?null:{left:x+'%',top:pickedY+'%',shift:`translateX(-${x}%)`,place:pickedY<GRAPH_HEIGHT/2?'bottom:4px':'top:4px',text:this.binText(history,bins[picked])}
    };
  }
  axisTime(ms,range,dated){
    const clock=this.app.language.fmtClock(ms),day=new Date(ms),time=range<3600?clock:clock.slice(0,5);
    return dated||range>=604800?`${day.getMonth()+1}/${day.getDate()} ${time}`:time;
  }
  /** When a bin was and what it counted. The newest one may still be filling. */
  binText({range_secs:range,bucket_secs:binSecs,now_ms:now},bin){
    const language=this.app.language,end=bin.ts_ms+binSecs*1000;
    const parts=binSecs<60?{second:'2-digit'}:range>3600?{month:'numeric',day:'numeric'}:{};
    const time=language.fmtSpan(bin.ts_ms,Math.min(end,now),parts)+(end>now?` (${this.t('진행 중')})`:'');
    return this.tr('{time} · 질의 {qps} · 차단 {blocked}',{time,qps:language.fmt(bin.queries),blocked:language.fmt(bin.blocked)});
  }
  /** The bins on the screen. */
  bins(){ const {history}=this.state; return history?history.points.slice(1):[]; }
  /** Where the picked bin is among `bins`, or -1 once it has moved off the graph. */
  pickedIndex(bins){ const pick=this.state.graphPick; return pick?bins.findIndex(bin=>bin.ts_ms===pick.at):-1; }
  pick(index){
    const bin=this.bins()[index],{history,graphPick}=this.state;
    if(!graphPick||graphPick.at!==bin.ts_ms)this.setState({graphPick:{at:bin.ts_ms,text:this.binText(history,bin)}});
  }
  unpick=()=>{ if(this.state.graphPick)this.setState({graphPick:null}); };
  onGraphMove=(e)=>{
    const box=e.currentTarget.getBoundingClientRect(),part=(e.clientX-box.left)/box.width;
    this.pick(Math.round(Math.max(0,Math.min(1,part))*(this.bins().length-1)));
  };
  /** The first arrow key picks the newest bin. */
  onGraphKey=(e)=>{
    if(e.key==='Escape')return this.unpick();
    const bins=this.bins(),last=bins.length-1,found=this.pickedIndex(bins),at=found<0?bins.length:found;
    const next={ArrowLeft:Math.max(0,at-1),ArrowRight:Math.min(last,at+1),Home:0,End:last}[e.key];
    if(next===undefined)return;
    e.preventDefault();this.pick(next);
  };
  /**
   * When the graph moved on by one bin, the curves come in from where they were until the next
   * history is due. They stay still under a picked bin, whose mark does not move with them.
   */
  slideCurves(){
    const {history}=this.state,curves=document.getElementById('graph-curves'),before=this._drawn;
    this._drawn=history;
    if(!curves)return;
    const held=this.pickedIndex(this.bins())>=0,bin=history.bucket_secs*1000,moved=before&&before.range_secs===history.range_secs?(history.points[0].ts_ms-before.points[0].ts_ms)/bin:NaN;
    if(moved===0&&!held)return;
    curves.style.transition='none';curves.style.transform='none';
    if(moved!==1||held)return;
    curves.style.transform=`translateX(${GRAPH_WIDTH/(history.points.length-2)}px)`;
    curves.getBoundingClientRect();
    curves.style.transition=`transform ${Math.min(history.bucket_secs,5)*0.95}s linear`;curves.style.transform='none';
  }
  answerRows(metrics){
    return ['resolved','blocked','rewritten','denied','servfail','throttled','refused'].filter(kind=>metrics&&metrics[kind]).map(kind=>{
      const count=metrics[kind];
      return {kind,count,label:this.t(ACT[kind].label),color:ACT[kind].c,countText:this.app.language.fmt(count),percent:(count/metrics.total*100).toFixed(1)};
    });
  }
  /** The slice of each kind of answer: the angle is its share, the radius grows with its count. */
  answerSlices(rows){
    const sum=rows.reduce((n,row)=>n+row.count,0),most=Math.max(...rows.map(row=>row.count));
    let turn=-Math.PI/2;
    return rows.map(row=>{
      const angle=row.count/sum*2*Math.PI,gap=Math.min(0.045,angle/2),from=turn+gap/2,to=turn+angle-gap/2,middle=turn+angle/2;
      turn+=angle;
      return {...row,from,to,middle,radius:14+30*row.count/most};
    });
  }
  /** The names there is room for around the chart, larger slices first. The legend has them all. */
  answerNames(slices){
    const names=[];
    for(const {kind,label,middle} of [...slices].sort((a,b)=>b.count-a.count)){
      // A Latin letter is about 0.6 of the font size wide, a CJK one all of it.
      const width=[...label].reduce((sum,letter)=>sum+(letter>'⺀'?6:3.6),0);
      const name={kind,label,width,x:50+50*Math.cos(middle),y:50+50*Math.sin(middle)};
      if(names.every(other=>Math.abs(other.x-name.x)>=(other.width+width)/2+4||Math.abs(other.y-name.y)>=7))names.push(name);
    }
    return names;
  }
  answersEl(rows){
    const R=React.createElement,slices=this.answerSlices(rows);
    const point=(angle,radius)=>`${(50+radius*Math.cos(angle)).toFixed(2)} ${(50+radius*Math.sin(angle)).toFixed(2)}`;
    return R('svg',{'aria-hidden':true,viewBox:'-10 -10 120 120',style:{width:150,height:150,flex:'0 0 150px',overflow:'visible'}},
      R('circle',{cx:50,cy:50,r:44,fill:'none',stroke:'var(--border)',strokeWidth:0.6}),
      slices.map(({kind,color,from,to,radius})=>R('path',{key:kind,fill:color,fillOpacity:0.88,stroke:'var(--surface)',strokeWidth:0.9,style:{transition:'d .6s ease'},
        d:`M50 50 L${point(from,radius)} A${radius.toFixed(2)} ${radius.toFixed(2)} 0 ${to-from>Math.PI?1:0} 1 ${point(to,radius)} Z`})),
      this.answerNames(slices).map(({kind,label,x,y})=>R('text',{key:kind,x:x.toFixed(1),y:y.toFixed(1),fontSize:6,fontWeight:600,fill:'var(--muted)',textAnchor:'middle',dominantBaseline:'middle'},label)));
  }
  transportRows(metrics){
    const counted=metrics?metrics.by_transport:{};
    // Transports with no listener and no traffic are left out.
    const listening=new Set(this.state.listeners.map(l=>l.proto)),proto={'do53-udp':'Do53','do53-tcp':'Do53',doh:'DoH',doh3:'DoH3',dot:'DoT',doq:'DoQ',dnscrypt:'DNSCrypt'};
    const shown=Object.keys(TRANSPORT).filter(t=>!listening.size||listening.has(proto[t])||counted[t]),most=Math.max(1,...shown.map(t=>counted[t]||0));
    return shown.map(t=>{
      const {label,desc,color}=TRANSPORT[t],count=counted[t]||0;
      return {label,desc:this.t(desc),count:metrics?this.app.language.fmt(count):'—',barStyle:`display:block;height:100%;border-radius:4px;background:${color};width:${(count/most*100).toFixed(1)}%;transition:width .55s cubic-bezier(.4,0,.2,1)`};
    });
  }
  /** The first rows of a ranking. `entries` are `{key,name,note,count}`, the most frequent first. */
  rankingEl(id,entries,color,mono,empty){
    const R=React.createElement,rows=entries.slice(0,7);
    if(!rows.length)return R('div',{style:{padding:'12px 0',fontSize:'12.5px',color:'var(--muted)'}},empty);
    return R('ol',{'data-ranking':id,style:{listStyle:'none',margin:0,padding:0}},rows.map(({key,name,note,count})=>
      R('li',{key,'data-entry':key,style:{position:'relative',display:'flex',justifyContent:'space-between',gap:'8px',padding:'7px 0',borderBottom:'1px solid var(--border)',fontSize:'12.5px'}},
        R('span',{style:{position:'absolute',left:0,bottom:0,height:'2px',background:color,opacity:0.4,width:(count/rows[0].count*100).toFixed(0)+'%',transition:'width .55s cubic-bezier(.4,0,.2,1)'}}),
        R('span',{style:{minWidth:0,overflowWrap:'anywhere',fontFamily:mono?'var(--font-mono)':'inherit',color:'var(--fg2)'}},name,
          note&&R('span',{style:{display:'block',marginTop:'2px',fontFamily:'var(--font-sans)',fontSize:'11.5px',color:'var(--muted)'}},note)),
        R('span',{style:{flex:'0 0 auto',fontFamily:'var(--font-mono)',color:color==='var(--block)'?color:'var(--muted)',fontVariantNumeric:'tabular-nums'}},this.app.language.fmt(count)))));
  }
  rankings(top,topRules){
    const named=list=>(top?top[list]:[]).map(([name,count])=>({key:name,name:this.app.language.stripDot(name),count}));
    const empty=this.t(top?'아직 집계된 질의가 없습니다.':'아직 읽지 못했습니다');
    const rules=topRules&&topRules.enabled?topRules.top:[];
    return {
      // Four lists in pairs, three side by side, each under the other on a narrow page.
      columns:`repeat(auto-fit,minmax(min(100%,${topRules&&topRules.enabled?440:300}px),1fr))`,
      domains:this.rankingEl('domains',named('domains'),'var(--accent)',true,empty),
      blocked:this.rankingEl('blocked',named('blocked'),'var(--block)',true,empty),
      clients:this.rankingEl('clients',named('clients'),'var(--ok)',false,empty),
      // With masked addresses an entry is a network, which holds many clients.
      clientsNote:top&&top.clients.some(([name])=>name.includes('/'))?this.t('대역별 합계'):'',
      showRules:!!topRules&&topRules.enabled,
      rules:this.rankingEl('rules',rules.map(({rule,kind,client,hits})=>({key:kind+' '+(client||'')+' '+rule,name:rule,count:hits,
        note:this.t(RULE_KINDS[kind])+(client?' · '+this.tr('클라이언트 {name}',{name:client}):'')})),'var(--violet)',true,this.t('집계된 규칙 적중 기록이 없습니다.'))
    };
  }
  /** Rows whose rank changed move there from where they were, new ones from just below. */
  slideRows(){
    const before=this._places,places=new Map(),moved=[];
    document.querySelectorAll('[data-ranking]').forEach(list=>[...list.children].forEach((row,rank)=>{
      const key=list.dataset.ranking+' '+row.dataset.entry,top=row.offsetTop-list.offsetTop,was=before.get(key);
      places.set(key,{rank,top});
      if(before.size&&(!was||was.rank!==rank))moved.push([row,was?was.top-top:10]);
    }));
    this._places=places;
    if(!moved.length)return;
    for(const [row,by] of moved){row.style.transition='none';row.style.transform=`translateY(${by}px)`;}
    moved[0][0].getBoundingClientRect();
    for(const [row] of moved){row.style.transition='transform .5s cubic-bezier(.4,0,.2,1)';row.style.transform='none';}
  }
  vals(){
    const {metrics,top,history,topRules,graphPick}=this.state,answerRows=this.answerRows(metrics);
    return {
      isDashboard:true,
      stats:this.statCells(metrics),
      graphRanges:this.rangeButtons(),
      graph:history?this.graph(history,graphPick):{shown:false,empty:this.t('아직 읽지 못했습니다'),label:''},
      onGraphMove:this.onGraphMove,onGraphLeave:this.unpick,onGraphKey:this.onGraphKey,
      answerRows,answersEl:this.answersEl(answerRows),transportRows:this.transportRows(metrics),
      answersEmpty:!metrics?this.t('아직 읽지 못했습니다'):answerRows.length?'':this.t('아직 집계된 질의가 없습니다.'),
      rankings:this.rankings(top,topRules)
    };
  }
}
