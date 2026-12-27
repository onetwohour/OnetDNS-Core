// The live stream: query log entries, counters and job states.

// Query log entries kept in the browser.
const LOG_CAP = 5000;

class Stream extends Part {
  // The last query the socket brought. It goes on from there after a break.
  _lastSeq = 0;
  // Queries numbered below this were deleted on the server.
  _deletedBelow = 0;
  // How many messages of each type the socket brought.
  _heard = {};
  _pendingEvents = [];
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
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
  }
  reset(){
    clearTimeout(this._socketRetry);
    clearTimeout(this._flushT);this._flushT=null;this._pendingEvents=[];
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;try{this._ws.close();}catch(e){}this._ws=null;}
    this._lastSeq=0;this._deletedBelow=0;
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
      // A server that started over numbers its queries from one.
      if(message.replay_gap){this._lastSeq=0;this._deletedBelow=0;}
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
      const query=this.transform(message.event);
      this._lastSeq=Math.max(this._lastSeq,query.seq);
      this.ingest(query,!message.replay);
    }
  }
  openSocket(){
    clearTimeout(this._socketRetry);
    if(this._socketClosed||!this.state.loggedIn) return;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
    const generation=this.app.api._sessionGeneration;
    const protocols=['onetdns.v1'];
    if(this._lastSeq>0)protocols.push('resume.'+this._lastSeq);
    const scheme=location.protocol==='https:'?'wss:':'ws:';
    const socket=new WebSocket(scheme+'//'+location.host+'/v1/dashboard/ws',protocols);
    this._ws=socket;this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'connecting'});
    socket.onopen=()=>{
      if(this._ws!==socket||generation!==this.app.api._sessionGeneration)return;
      this._socketRetryMs=1000;this._restartUntil=0;
      this.setState({streamOnline:true,connectionState:'online'});
      this.sendSocket({type:'history',range:this.state.qpsRange});
    };
    socket.onmessage=(event)=>{if(this._ws!==socket||generation!==this.app.api._sessionGeneration)return;try{const message=JSON.parse(event.data);this._heard[message.type]=(this._heard[message.type]||0)+1;this.handleSocketMessage(message);}catch(e){}};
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
  /**
   * A logged query as the server gave it. Its texts and colours are made when it is shown: they
   * follow the language and the rules. Numbers repeat once a server without a store starts over, so
   * `id` has the time too.
   */
  transform(ev){
    const text=key=>String(ev[key]||''),number=key=>Number(ev[key])||0;
    return {id:number('id')+'-'+number('ts_ms'),seq:number('id'),tsMs:number('ts_ms'),
      name:this.app.language.stripDot(ev.name),client:text('client'),qtype:text('qtype'),transport:text('transport'),action:text('action'),
      rcode:text('rcode'),reason:text('reason'),stage:text('stage'),detail:text('detail'),answers:text('answers'),
      upstream:text('upstream'),rule:text('rule'),list:text('list'),flags:Array.isArray(ev.flags)?ev.flags.map(String):[],
      clientId:text('client_id'),profile:text('profile'),profileBy:text('profile_by'),latencyUs:number('latency_us'),responseSize:number('response_size')};
  }
  mergeLog(items){
    const byId=new Map(items.map(query=>[query.id,query]));
    return [...byId.values()].sort((a,b)=>b.tsMs-a.tsMs||b.seq-a.seq).slice(0,LOG_CAP);
  }
  // Events are applied in batches: a render per query freezes the page under load.
  ingest(e,countRate=true){
    if(countRate){
      this._qWin=(this._qWin||0)+1;
      if(e.action==='blocked') this._bWin=(this._bWin||0)+1;
    }
    if(e.seq<this._deletedBelow)return;
    const pending=this._pendingEvents;
    pending.push(e);
    if(pending.length>LOG_CAP)pending.splice(0,pending.length-LOG_CAP);
    if(!this._flushT) this._flushT=setTimeout(this.flushEvents,250);
  }
  flushEvents=()=>{
    this._flushT=null;
    const batch=this._pendingEvents.reverse();
    this._pendingEvents=[];
    if(batch.length) this.setState(s=>({log:this.prependLog(batch,s.log)}));
  };
  // `batch` is newest first. When it already sorts above the whole log, as live stream events
  // do, it goes on top without re-sorting the log; anything else takes the full merge.
  prependLog(batch,log){
    const after=(a,b)=>a.seq>b.seq&&a.tsMs>=b.tsMs;
    const ordered=batch.every((e,i)=>i===0||after(batch[i-1],e));
    if(batch.length&&ordered&&(!log.length||after(batch[batch.length-1],log[0]))) return batch.concat(log).slice(0,LOG_CAP);
    return this.mergeLog([...batch,...log]);
  }
  // Only the newest of what came in during a break, so the socket still goes on from its own last query.
  applyRecentEvents(items){
    const queries=(Array.isArray(items)?items:[]).map(ev=>this.transform(ev)).filter(query=>query.seq>=this._deletedBelow);
    if(queries.length)this.setState(state=>({log:this.mergeLog([...queries,...state.log])}));
  }
  /** The queries the page has. Taken before the server is asked to delete its log, for `forget`. */
  heldQueries(){ return new Set([...this.state.log,...this._pendingEvents]); }
  /** Drops `held` after the server deleted its log, and what came since of the queries numbered below `before`. */
  forget(held,before){
    const kept=query=>query.seq>=before&&!held.has(query);
    this._deletedBelow=before;this._lastSeq=Math.max(this._lastSeq,before-1);
    this._pendingEvents=this._pendingEvents.filter(kept);
    this.setState(state=>({log:state.log.filter(kept)}));
  }
  /** Taken before a request: whether the socket brought no newer message of a type since. */
  quietSocket(){ const heard={...this._heard}; return type=>heard[type]===this._heard[type]; }
  /** Reads what the socket brings while it is down. */
  async loadDashboardFallback(){
    if(this._dashboardFallbackLoading||!this.state.loggedIn)return false;
    this._dashboardFallbackLoading=true;
    const quiet=this.quietSocket();
    try{
      const range=Number(this.state.qpsRange)||60;
      const [stats,top,history,jobs]=await Promise.all([
        this.apiGet('/v1/stats',true),this.apiGet('/v1/top',true),this.apiGet('/v1/stats/history/'+range,true),this.apiGet('/v1/jobs',true)
      ]);
      if(stats.ok&&stats.body){
        this.applyRecentEvents(stats.body.recent);
        if(quiet('snapshot'))this.applyMetrics(stats.body.metrics);
      }
      if(top.ok&&quiet('top'))this.applyTop(top.body);
      if(jobs.ok&&quiet('jobs'))this.applyJobs(jobs.body);
      if(history.ok&&quiet('history'))this.handleSocketMessage({type:'history',data:history.body});
      return !!(stats.ok||top.ok||history.ok||jobs.ok);
    }finally{this._dashboardFallbackLoading=false;}
  }
  async loadJobs(){
    if(this.state.streamOnline)return;
    const quiet=this.quietSocket(),r=await this.apiGet('/v1/jobs');
    if(r.ok&&quiet('jobs'))this.applyJobs(r.body);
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
