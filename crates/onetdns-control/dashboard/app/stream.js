// The live stream: query log entries, counters and job states.

// Query log entries kept in the browser.
const LOG_CAP = 5000;

class Stream extends Part {
  // The number and time of the last query the socket brought, or null. It goes on from there after a break.
  _last = null;
  // Queries numbered below this were deleted on the server.
  _deletedBelow = 0;
  // How many messages of each type the socket brought.
  _heard = {};
  _pendingEvents = [];
  /** `metrics`, `top` and `history` are as the server last gave them, null before it did. */
  initial(){ return {connectionState:'connecting',restOnline:false,streamOnline:false,metrics:null,top:null,history:null,jobs:[],log:[]}; }
  start(){
    this.app.every(10000,()=>{
      if(!this.state.loggedIn||this.state.streamOnline)return;
      // REST가 다시 답하는데 실시간 연결만 죽어 있으면 늘어난 재연결 간격을 되돌리고 곧장 붙는다.
      // 이것이 없으면 오래 끊긴 뒤 서버가 살아나도 최대 30초를 더 기다린다.
      const loaded=this.loadDashboardFallback();
      loaded.then(alive=>{
        if(!alive||this._ws||this._socketClosed||!this.state.loggedIn)return;
        this._socketRetryMs=1000;
        this.openSocket(loaded);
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
    this._last=null;this._deletedBelow=0;
  }
  /** The range of the graph on the screen, if it has one. */
  graphRange(state){ return state.view==='dashboard'?state.qpsRange:null; }
  /** Called after each render. The server sends the history of one graph, until it is asked for another or none. */
  updated(prevState){
    const range=this.graphRange(this.state);
    if(!prevState||range===this.graphRange(prevState))return;
    this.sendSocket({type:'history',range});
    if(range&&this.state.loggedIn&&!this.state.streamOnline)this.loadHistory();
  }
  sendSocket(message){
    if(this._ws&&this._ws.readyState===WebSocket.OPEN) this._ws.send(JSON.stringify(message));
  }
  // The range may have changed since this history was asked for.
  applyHistory(history){ if(history.range_secs===this.graphRange(this.state))this.setState({history}); }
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
      if(message.replay_gap){this._last=null;this._deletedBelow=0;}
      return;
    }
    if(message.type==='snapshot')return this.setState({metrics:message.data.metrics});
    if(message.type==='top')return this.setState({top:message.data});
    if(message.type==='history')return this.applyHistory(message.data);
    if(message.type==='jobs')return this.applyJobs(message.data);
    if(message.type==='query'){
      const query=this.transform(message.event);
      if(!this._last||query.seq>this._last.seq)this._last={seq:query.seq,tsMs:query.tsMs};
      this.ingest(query);
    }
  }
  /** `loaded` is a REST load made just before: should the socket fail before it opens, the retry goes by it rather than load again. */
  openSocket(loaded){
    clearTimeout(this._socketRetry);
    if(this._socketClosed||!this.state.loggedIn) return;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
    this._loaded=loaded||null;
    const generation=this.app.api._sessionGeneration;
    const protocols=['onetdns.v1'];
    if(this._last)protocols.push('resume.'+this._last.seq+'.'+this._last.tsMs);
    const scheme=location.protocol==='https:'?'wss:':'ws:';
    const socket=new WebSocket(scheme+'//'+location.host+'/v1/dashboard/ws',protocols);
    this._ws=socket;this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'connecting'});
    socket.onopen=()=>{
      if(this._ws!==socket||generation!==this.app.api._sessionGeneration)return;
      this._socketRetryMs=1000;this._restartUntil=0;this._loaded=null;
      this.setState({streamOnline:true,connectionState:'online'});
      this.sendSocket({type:'history',range:this.graphRange(this.state)});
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
    const probe=this._loaded||this.loadDashboardFallback();
    this._loaded=null;
    probe.then(alive=>{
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
  ingest(e){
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
    // The server has no query below `before` to go on from.
    this._deletedBelow=before;if(this._last&&this._last.seq<before)this._last=null;
    this._pendingEvents=this._pendingEvents.filter(kept);
    this.setState(state=>({log:state.log.filter(kept)}));
  }
  /** Taken before a request: whether the socket brought no newer message of a type since. */
  quietSocket(){ const heard={...this._heard}; return type=>heard[type]===this._heard[type]; }
  /** Reads what the socket brings while it is down. Resolves to whether the server answered; a call while one runs gets that one. */
  loadDashboardFallback(){
    if(!this.state.loggedIn)return Promise.resolve(false);
    return this._fallback||(this._fallback=Promise.all([this.loadStats(),this.loadTop(),this.loadHistory(),this.loadJobs(true)])
      .then(answered=>answered.includes(true),()=>false)
      .finally(()=>{this._fallback=null;}));
  }
  async loadStats(){
    const quiet=this.quietSocket(),r=await this.apiGet('/v1/stats',true);
    if(!r.ok)return false;
    this.applyRecentEvents(r.body.recent);
    if(quiet('snapshot'))this.setState({metrics:r.body.metrics});
    return true;
  }
  async loadTop(){
    const quiet=this.quietSocket(),r=await this.apiGet('/v1/top',true);
    if(r.ok&&quiet('top'))this.setState({top:r.body});
    return r.ok;
  }
  async loadHistory(){
    const range=this.graphRange(this.state);
    if(!range)return false;
    const quiet=this.quietSocket(),r=await this.apiGet('/v1/stats/history/'+range,true);
    if(r.ok&&quiet('history'))this.applyHistory(r.body);
    return r.ok;
  }
  async loadJobs(background){
    if(this.state.streamOnline)return false;
    const quiet=this.quietSocket(),r=await this.apiGet('/v1/jobs',background);
    if(r.ok&&quiet('jobs'))this.applyJobs(r.body);
    return r.ok;
  }
}
