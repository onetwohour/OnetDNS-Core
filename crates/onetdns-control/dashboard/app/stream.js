// The live stream: query log entries, counters and job states.

// Query log entries kept in the browser.
const LOG_CAP = 5000;

class Stream extends Part {
  seq = 1;
  qps = [];
  qpsBlocked = [];
  qpsT = [];
  tally = { domains:{}, blocked:{}, clients:{} };
  initial(){
    return {
      connectionState:'connecting',restOnline:false,streamOnline:false,historyByRange:{},log:[],
      m:{ total:0, resolved:0, blocked:0, rewritten:0, denied:0, throttled:0, servfail:0, refused:0, byTransport:{}, avgLatency:0, cacheHit:0, clients:0, droppedLog:0, droppedStream:0, droppedStore:0, persistFailures:0 },
      jobs:[]
    };
  }
  start(){
    this._qWin=0;
    this._bWin=0;
    this._lastTick=Date.now();
    const t0=Date.now();
    for(let i=0;i<300;i++){
      this.qps.push(0);
      this.qpsBlocked.push(0);
      this.qpsT.push(t0-(300-i)*1000);
    }
    this.app.every(1000,()=>this.tick());
    this.app.every(10000,()=>{
      if(!this.state.loggedIn||this.state.streamOnline)return;
      // REST가 다시 답하는데 실시간 연결만 죽어 있으면 늘어난 재연결 간격을 되돌리고 곧장 붙는다.
      // 이것이 없으면 오래 끊긴 뒤 서버가 살아나도 최대 30초를 더 기다린다.
      this.loadDashboardFallback().then(alive=>{
        if(!alive||this._ws||this._socketClosed||!this.state.loggedIn)return;
        this._socketRetryMs=1000;
        this.openSocket();
      });
    });
  }
  stop(){
    clearTimeout(this._socketRetry);
    clearTimeout(this._resyncT);
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
  }
  reset(){
    clearTimeout(this._socketRetry);clearTimeout(this._resyncT);
    clearTimeout(this._flushT);this._flushT=null;this._pendingEvents=[];
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;try{this._ws.close();}catch(e){}this._ws=null;}
    this._lastSeq=0;this._resyncPending=false;
    this.tally={domains:{},blocked:{},clients:{}};
    this.qps.fill(0);this.qpsBlocked.fill(0);this._qWin=0;this._bWin=0;
  }
  sendSocket(message){
    if(this._ws&&this._ws.readyState===WebSocket.OPEN) this._ws.send(JSON.stringify(message));
  }
  applyMetrics(x){
    if(!x) return;
    this.setState(s=>{
      const m={...s.m,total:x.total||0,resolved:x.resolved||0,blocked:x.blocked||0,denied:x.denied||0,
        throttled:x.throttled||0,servfail:x.servfail||0,rewritten:x.rewritten||0,refused:x.refused||0,byTransport:x.by_transport||{},
        droppedLog:x.dropped_log_events||0,droppedStat:x.dropped_stat_events||0,droppedStream:x.dropped_stream_events||0,droppedStore:x.dropped_store_events||0,persistFailures:x.persist_failures||0};
      if(x.cache_hit_pct!=null){const value=Number(x.cache_hit_pct);m.cacheHit=Number.isFinite(value)?Math.max(0,Math.min(100,value)):0;}
      if(x.avg_latency_ms!=null){const value=Number(x.avg_latency_ms);m.avgLatency=Number.isFinite(value)?Math.max(0,value):0;}
      return {m};
    });
  }
  applyTop(b){
    if(!b) return;
    const mk=(arr)=>{const out={};(arr||[]).forEach(pair=>{out[this.app.language.stripDot(pair[0])]=pair[1];});return out;};
    this.tally.domains=mk(b.domains);this.tally.blocked=mk(b.blocked);this.tally.clients=mk(b.clients);
    this.setState(s=>({m:{...s.m,clients:Object.keys(this.tally.clients).length}}));
  }
  applyJobs(items){
    if(!Array.isArray(items)) return;
    this.setState({jobs:items.map(j=>({id:j.id,kind:j.kind||'',status:j.status||'unknown',created:Number(j.created)||0,result:j.result||''}))});
  }
  handleSocketMessage(message){
    if(!message||typeof message!=='object') return;
    if(message.type==='hello'){
      // 다시 붙은 서버의 버전이 다르면 인계나 재시작으로 바뀐 것이므로 새 버전의 화면을 받는다.
      if(typeof message.version==='string'){
        if(this._serverVersion&&this._serverVersion!==message.version)return this.app.session.reloadAfterHandoff(message.version);
        this._serverVersion=message.version;
      }
      if(message.replay_gap){
        this._lastSeq=0;
        // 서버 재시작이나 보존 한도 초과로 연속 재생이 불가능해도 화면을 비우지
        // 않는다. REST의 최신 스냅샷을 합쳐 운영자가 직전 문맥을 계속 볼 수 있게 한다.
        this.resyncRecent();
      }
      return;
    }
    if(message.type==='snapshot'){
      this.applyMetrics(message.data&&message.data.metrics);
      return;
    }
    if(message.type==='top'){this.applyTop(message.data);return;}
    if(message.type==='jobs'){this.applyJobs(message.data);return;}
    if(message.type==='history'&&message.data&&Array.isArray(message.data.points)){
      const range=Number(message.data.range_secs)||this.state.qpsRange;
      const points=message.data.points.map(p=>({ts_ms:Number(p.ts_ms)||0,queries:Number(p.queries)||0,blocked:Number(p.blocked)||0,avg_latency_ms:Number(p.avg_latency_ms)||0,cache_hit_pct:Number(p.cache_hit_pct)||0}));
      const bucketSecs=Number(message.data.bucket_secs)||0;
      this.setState(s=>({historyByRange:{...s.historyByRange,[range]:{points,bucketSecs}}}));
      return;
    }
    if(message.type==='query'&&message.event){
      if(this.detectGap(message.event.id)) this.ingest(this.transform(message.event),!message.replay);
    }
  }
  openSocket(){
    clearTimeout(this._socketRetry);
    if(this._socketClosed||!this.state.loggedIn) return;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
    const generation=this.app.api._sessionGeneration;
    const protocols=['onetdns.v1'];
    const resume=Number(this._lastSeq)||0;if(resume>0)protocols.push('resume.'+resume);
    const scheme=location.protocol==='https:'?'wss:':'ws:';
    const socket=new WebSocket(scheme+'//'+location.host+'/v1/dashboard/ws',protocols);
    this._ws=socket;this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'connecting'});
    socket.onopen=()=>{
      if(this._ws!==socket||generation!==this.app.api._sessionGeneration)return;
      this._socketRetryMs=1000;this._restartUntil=0;
      this.setState({streamOnline:true,connectionState:'online'});
      this.sendSocket({type:'history',range:this.state.qpsRange});
    };
    socket.onmessage=(event)=>{if(this._ws!==socket||generation!==this.app.api._sessionGeneration)return;try{this.handleSocketMessage(JSON.parse(event.data));}catch(e){}};
    socket.onerror=()=>{if(this._ws===socket)socket.close();};
    socket.onclose=(event)=>{
      if(this._ws!==socket||this._socketClosed||generation!==this.app.api._sessionGeneration)return;
      this._ws=null;if(event.code===1008){this.app.session.authExpired();return;}
      this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'offline'});
      this.scheduleReconnect(generation);
    };
  }
  /**
   * 끊긴 사이의 화면을 REST로 먼저 맞추고, 그 응답을 보고 다시 붙을 시점을 정한다.
   * 서버가 답하고 있으면 물러설 이유가 없다 -- 설정을 바꿔 다시 뜨는 동안 간격을
   * 늘리면 서버가 살아난 뒤에도 수십 초를 더 기다리게 된다.
   */
  scheduleReconnect(generation){
    clearTimeout(this._socketRetry);
    const probe=this._dashboardFallbackLoading
      ? Promise.resolve(!!this.state.restOnline)
      : this.loadDashboardFallback();
    probe.catch(()=>false).then(alive=>{
      if(this._socketClosed||this._ws||generation!==this.app.api._sessionGeneration)return;
      const expecting=this._restartUntil&&Date.now()<this._restartUntil;
      let delay;
      if(expecting){delay=500;this._socketRetryMs=1000;}
      else if(alive){delay=1000;this._socketRetryMs=1000;}
      else{delay=this._socketRetryMs||1000;this._socketRetryMs=Math.min(15000,Math.round(delay*1.8));}
      this._socketRetry=setTimeout(()=>this.openSocket(),delay);
    });
  }
  expectRestart(){ this._restartUntil=Date.now()+15000; this._socketRetryMs=1000; }
  transform(ev){ const tr=ev.transport||'do53-udp', act=ev.action||'resolved';
    const T=TRANSPORT[tr]||{label:tr}, A=ACT[act]||{label:act||this.t('알 수 없음'),c:'var(--muted)',bg:'var(--surface2)'};
    const serverId=Number(ev.id); const hasServerId=Number.isSafeInteger(serverId)&&serverId>0;
    return { id:hasServerId?('s'+serverId):('c'+this.seq++), serverId:hasServerId?serverId:null,
      tsMs:ev.ts_ms||Date.now(), ts:this.app.language.fmtClock(ev.ts_ms||Date.now()),
      name:this.app.language.stripDot(ev.name), cat:'', client:ev.client||'', ip:ev.client||'', qtype:ev.qtype||'A',
      transport:tr, transportLabel:T.label, action:act, actLabel:this.t(A.label), actColor:A.c, actBg:A.bg,
      latencyUs:Number(ev.latency_us)||0, latency:this.app.language.fmtLatency(ev.latency_us), latColor:this.app.language.latColorFor(ev.latency_us),
      // Keep the resolver's execution-time diagnostics intact. Dropping these
      // fields made a failed query look like a fresh /v1/explain dry-run and
      // incorrectly displayed "해석 / NOERROR" in the query-log drawer.
      rcode:String(ev.rcode||''), reason:String(ev.reason||''),
      stage:String(ev.stage||''), detail:String(ev.detail||''),
      answers:String(ev.answers||''), upstream:String(ev.upstream||''), rule:String(ev.rule||''), list:String(ev.list||''),
      flags:Array.isArray(ev.flags)?ev.flags.map(String):[], clientId:String(ev.client_id||''), profile:String(ev.profile||''), profileBy:String(ev.profile_by||''), responseSize:Number(ev.response_size)||0 }; }
  mergeLog(items){
    const seen=new Set(), out=[];
    for(const item of items){
      if(item.serverId!=null){ if(seen.has(item.serverId)) continue; seen.add(item.serverId); }
      out.push(item);
    }
    out.sort((a,b)=>(b.tsMs-a.tsMs)||((b.serverId||0)-(a.serverId||0)));
    return out.slice(0,LOG_CAP);
  }
  detectGap(id){
    const value=Number(id);
    if(!Number.isSafeInteger(value)||value<=0) return true;
    if(this._lastSeq&&value>this._lastSeq+1){
      // 빠진 구간이 있어도 연결은 그대로 둔다. 끊고 다시 붙으면 그 사이가 또 비고
      // 재연결 대기까지 얹히지만, 빠진 것은 REST로 그대로 메울 수 있다.
      this._lastSeq=value;
      this.scheduleResync();
      return true;
    }
    this._lastSeq=Math.max(this._lastSeq||0,value);
    return true;
  }
  /** 빠진 구간 메우기를 모아 한 번만 한다. 번호가 연달아 튀면 요청이 그만큼 늘어난다. */
  scheduleResync(){
    if(this._resyncPending) return;
    this._resyncPending=true;
    const generation=this.app.api._sessionGeneration;
    this._resyncT=setTimeout(()=>{
      this._resyncPending=false;
      if(this._socketClosed||generation!==this.app.api._sessionGeneration) return;
      this.resyncRecent().catch(()=>{});
    },400);
  }
  // Events are applied in batches: a render per query freezes the page under load.
  ingest(e,countRate=true){
    if(countRate){
      this._qWin=(this._qWin||0)+1;
      if(e.action==='blocked') this._bWin=(this._bWin||0)+1;
    }
    const pending=this._pendingEvents||(this._pendingEvents=[]);
    pending.push(e);
    if(pending.length>LOG_CAP)pending.splice(0,pending.length-LOG_CAP);
    if(!this._flushT) this._flushT=setTimeout(this.flushEvents,250);
  }
  flushEvents=()=>{
    this._flushT=null;
    const batch=(this._pendingEvents||[]).reverse();
    this._pendingEvents=[];
    if(batch.length) this.setState(s=>({log:this.prependLog(batch,s.log)}));
  };
  // `batch` is newest first. When it already sorts above the whole log, as live stream events
  // do, it goes on top without re-sorting the log; anything else takes the full merge.
  prependLog(batch,log){
    const after=(a,b)=>a.serverId!=null&&b.serverId!=null&&a.serverId>b.serverId&&a.tsMs>=b.tsMs;
    const ordered=batch.every((e,i)=>i===0||after(batch[i-1],e));
    if(batch.length&&ordered&&(!log.length||after(batch[batch.length-1],log[0]))) return batch.concat(log).slice(0,LOG_CAP);
    return this.mergeLog([...batch,...log]);
  }
  applyRecentEvents(items){
    if(!Array.isArray(items))return false;
    const events=items.map(event=>this.transform(event));
    const newest=events.reduce((max,event)=>Math.max(max,Number(event.serverId)||0),0);
    this._lastSeq=Math.max(Number(this._lastSeq)||0,newest);
    this.setState(state=>({log:this.mergeLog([...events,...state.log])}));
    return true;
  }
  async resyncRecent(){
    const response=await this.apiGet('/v1/queries',true);
    return !!(response.ok&&response.body&&this.applyRecentEvents(response.body.recent));
  }
  async loadDashboardFallback(){
    if(this._dashboardFallbackLoading||!this.state.loggedIn)return false;
    this._dashboardFallbackLoading=true;
    try{
      const range=Number(this.state.qpsRange)||60;
      const [stats,top,history]=await Promise.all([
        this.apiGet('/v1/stats',true),this.apiGet('/v1/top',true),this.apiGet('/v1/stats/history/'+range,true)
      ]);
      if(stats.ok&&stats.body){this.applyMetrics(stats.body.metrics);this.applyRecentEvents(stats.body.recent);}
      if(top.ok&&top.body)this.applyTop(top.body);
      if(history.ok&&history.body&&Array.isArray(history.body.points))this.handleSocketMessage({type:'history',data:history.body});
      return !!(stats.ok||top.ok||history.ok);
    }finally{this._dashboardFallbackLoading=false;}
  }
  tick(){
    const now=Date.now();
    const dt=Math.max(1,now-(this._lastTick||now-1000));
    this._lastTick=now;
    const n=(this._qWin||0)*1000/dt,nb=(this._bWin||0)*1000/dt;
    this._qWin=0;this._bWin=0;
    this.qps.push(n);this.qpsBlocked.push(nb);this.qpsT.push(now);
    while(this.qps.length>1300)this.qps.shift();
    while(this.qpsBlocked.length>1300)this.qpsBlocked.shift();
    while(this.qpsT.length>1300)this.qpsT.shift();
    this.app.views.dashboard.tick();
  }
}
