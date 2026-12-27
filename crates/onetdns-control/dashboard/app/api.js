// Requests to the management API, and the writes that show before the server answers.

class Api extends Part {
  _sessionGeneration = 0;
  _requestControllers = new Set();
  initial(){ return {pendingItems:{},filterApplying:false,mutationPending:{}}; }
  stop(){ this.abortRequests(); }
  reset(){
    this._sessionGeneration+=1;
    this.abortRequests();
    this._mutationRequests={};this._writes={};this._filterWatch=false;this._filterItems=[];this._filterFailure=null;this.releaseFilterWaiters();
  }
  /** Says later whether the session of now is still open. */
  sameSession(){ const generation=this._sessionGeneration; return ()=>generation===this._sessionGeneration; }
  // Runs `load` and returns what it could not read, by the view that shows it. A role without
  // access (403) or a feature this build lacks (404) is expected and stays quiet, and an
  // unreachable server already shows in the connection state.
  async failuresOf(load){
    const failed=this._loadFailures=new Map();
    await load();
    if(this._loadFailures===failed)this._loadFailures=null;
    return failed;
  }
  // 제어 토큰은 API 전용이다. 브라우저는 HttpOnly 세션 쿠키만 쓰므로 여기서 토큰을
  // 보관하거나 담아 보내지 않는다. 저장소에 남은 이전 값은 시작할 때 지운다.
  apiHdr(extra){
    const h=Object.assign({'X-OnetDNS-CSRF':'1'},extra||{});
    return h;
  }
  errorText(r){
    if(!r) return this.t('알 수 없는 오류');
    if(r.status===0) return this.t('서버에 연결할 수 없습니다');
    let raw='';
    if(r.body&&typeof r.body==='object'&&r.body.error) raw=String(r.body.error);
    else if(typeof r.body==='string'&&r.body.trim()) raw=r.body.trim();
    if(raw){
      const translated=this.t(raw);
      if(this.state.lang==='en'||translated!==raw)return this.withRetry(translated,r);
      // 2xx는 요청 자체가 성공한 것이다. 본문이 실패를 알릴 뿐이므로, 요청이 실패했다고
      // 말하는 상태 문구를 앞에 붙이면 거짓이 된다.
      if(r.status>=200&&r.status<300)return raw;
    }
    const statusMessage={
      400:'입력값을 확인하세요',401:'로그인이 필요합니다',403:'요청을 처리할 권한이 없습니다',
      404:'요청한 항목을 찾을 수 없습니다',409:'다른 변경과 충돌했습니다',
      429:'요청이 너무 많습니다. 잠시 후 다시 시도하세요'
    }[r.status]||(r.status>=500?'서버에서 요청을 처리하지 못했습니다':'요청을 처리하지 못했습니다');
    const generic=this.t(statusMessage)+' (HTTP '+r.status+')';
    // 번역이 없는 서버 설명이라도 버리지 않는다. 일반 문구만 남기면 무엇이 잘못됐는지
    // 알 수 없다 -- 어느 항목이 어떤 형식이어야 하는지는 서버만 안다.
    return raw?generic+' — '+raw:generic;
  }
  // 다시 시도할 수 있는 때를 서버가 알려 주면 함께 보여 준다.
  withRetry(message,r){
    const secs=r.body&&typeof r.body==='object'?Number(r.body.retry_after):0;
    if(!(secs>0))return message;
    const minutes=Math.ceil(secs/60);
    const wait=secs<60?this.tr('{n}초',{n:secs}):minutes<60?this.tr('{n}분',{n:minutes}):this.tr('{n}시간',{n:Math.ceil(minutes/60)});
    return this.tr('{message}. {wait} 후에 다시 시도하세요',{message,wait});
  }
  abortRequests(){
    for(const controller of this._requestControllers){try{controller.abort();}catch(e){}}
    this._requestControllers.clear();
  }
  async request(path,opts){
    const generation=this._sessionGeneration;
    const controller=new AbortController();
    this._requestControllers.add(controller);
    const options=Object.assign({credentials:'same-origin'},opts||{});
    const externalSignal=options.signal;
    if(externalSignal){if(externalSignal.aborted)controller.abort();else externalSignal.addEventListener('abort',()=>controller.abort(),{once:true});}
    options.signal=controller.signal;
    const method=String(options.method||'GET').toUpperCase();
    const timeout=setTimeout(()=>controller.abort(),method==='GET'?12000:30000);
    try{
      const r=await fetch(path,options);
      let body;
      // A binary body read as text loses every byte that is not valid UTF-8.
      if(options.binary&&r.ok)body=new Uint8Array(await r.arrayBuffer());
      else{const t=await r.text();try{body=t?JSON.parse(t):null;}catch(e){body=t;}}
      if(generation!==this._sessionGeneration)return {ok:false,status:499,body:null,stale:true};
      if(r.status===401&&path!=='/v1/auth'&&path!=='/v1/login'){this.app.session.authExpired();return {ok:false,status:401,body,stale:true};}
      if(r.ok){const streamOnline=!!(this.app.stream._ws&&this.app.stream._ws.readyState===WebSocket.OPEN);this.setState({restOnline:true,streamOnline,connectionState:streamOnline||!this.state.loggedIn?'online':'degraded'});}
      else if(r.status>=500)this.setState({restOnline:true,connectionState:'degraded'});
      if(!r.ok)this.noteLoadFailure(method,path,{ok:false,status:r.status,body});
      return {ok:r.ok,status:r.status,etag:r.headers.get('ETag'),body};
    }catch(e){
      if(generation!==this._sessionGeneration)return {ok:false,status:499,body:null,stale:true};
      const aborted=controller.signal.aborted;
      const streamOnline=!!(this.app.stream._ws&&this.app.stream._ws.readyState===WebSocket.OPEN);
      this.setState({restOnline:false,streamOnline,connectionState:streamOnline?'degraded':'offline'});
      return {ok:false,status:aborted?408:0,body:aborted?'요청 시간이 초과되었습니다':String(e&&e.message||e),aborted};
    }finally{clearTimeout(timeout);this._requestControllers.delete(controller);}
  }
  // 화면이 스스로 다시 읽는 요청은 background 로 보낸다. 서버는 이 요청으로 세션의 비활성 시간을 늘리지 않는다.
  apiGet(path,background){ return this.request(path,{headers:this.apiHdr(background?{'X-OnetDNS-Background':'1'}:null)}); }
  noteLoadFailure(method,path,response){
    const failed=this._loadFailures;
    if(!failed||method!=='GET'||response.status===403||response.status===404)return;
    const view=Object.values(this.app.views).find(v=>v.reads.some(read=>path===read||path.startsWith(read+'/')));
    if(view&&!failed.has(view))failed.set(view,response);
  }
  apiSend(path,method,body,options){
    const readonlySafe=method==='POST'&&(path==='/v1/explain'||path==='/v1/resolve'||path==='/v1/policies/simulate'||path==='/v1/password');
    if(this.state.authRole==='readonly'&&path!=='/v1/logout'&&!readonlySafe){
      const r={ok:false,status:403,body:{error:'읽기 전용 계정에는 변경 권한이 없습니다'}};
      this.toastMsg(this.errorText(r),true);
      return Promise.resolve(r);
    }
    const isStr=typeof body==='string';
    // dedup 키에 본문을 포함한다. 같은 경로라도 본문이 다르면(예: 서로 다른 설정 patch)
    // 별개 요청으로 전송되어야 하며, 본문이 동일한 중복만 합쳐진다.
    const bodyKey=body==null?'':(isStr?body:JSON.stringify(body));
    const key=method+' '+path+'\n'+bodyKey;
    this._mutationRequests=this._mutationRequests||{};
    if(this._mutationRequests[key])return this._mutationRequests[key];
    this.setState(st=>({mutationPending:{...st.mutationPending,[key]:true}}));
    const generation=this._sessionGeneration;
    const headers={...(body==null?{}:{'Content-Type':isStr?'text/plain':'application/json'}),...(options&&options.background?{Prefer:'respond-async'}:{}),...(options&&options.ifMatch?{'If-Match':options.ifMatch}:{}),...(options&&options.onlyNew?{'If-None-Match':'*'}:{})};
    const promise=this.request(path,{method,headers:this.apiHdr(headers),body:body==null?undefined:(isStr?body:JSON.stringify(body)),binary:!!(options&&options.binary)}).finally(()=>{
      delete this._mutationRequests[key];
      if(generation===this._sessionGeneration)this.setState(st=>{const next={...st.mutationPending};delete next[key];return {mutationPending:next};});
    });
    this._mutationRequests[key]=promise;
    return promise;
  }
  // Writes to one resource go out in the order they were made, so the last action wins.
  writeQueue(resource){this._writes=this._writes||{};return this._writes[resource]||(this._writes[resource]={tail:Promise.resolve(),count:0,epoch:0,reads:0,shown:0});}
  // Taken before a read, asked when its answer is about to reach the screen. An answer that
  // overlapped a write to its resource, or that a later read overtook, is out of date.
  writeGuard(resource){
    const q=this.writeQueue(resource),epoch=q.epoch,read=++q.reads;
    return ()=>{
      if(q.epoch!==epoch||q.count>0||read<q.shown)return false;
      q.shown=read;
      return true;
    };
  }
  serialWrite(resource,send){
    const q=this.writeQueue(resource);q.epoch++;q.count++;
    const run=q.tail.then(send);
    q.tail=run.catch(()=>{});
    return run.finally(()=>{q.count--;q.epoch++;});
  }
  listInsert(list,index,item){const next=list.slice();next.splice(index<0?next.length:index,0,item);return next;}
  clearPendingItems(keys){
    if(!keys.length)return;
    this.setState(state=>{const next={...state.pendingItems};for(const key of keys){if(next[key]>1)next[key]-=1;else delete next[key];}return {pendingItems:next};});
  }
  // Changes the screen first, then sends. A rejected write is undone and its reason shown.
  async optimistic(resource,{item,background,apply,revert,send,reload,failure}){
    const key=item==null?null:resource+':'+item,live=this.sameSession();
    this.setState(state=>{const patch=apply?apply(state):null;return key==null?patch:{...patch,pendingItems:{...state.pendingItems,[key]:(state.pendingItems[key]||0)+1}};});
    const r=await this.serialWrite(resource,send);
    if(r.stale||!live())return false;
    if(!r.ok){if(revert)this.setState(revert);this.toastMsg(failure+this.errorText(r),true);}
    if(r.ok&&r.body&&r.body.mode==='service_restart')this.app.stream.expectRestart();
    if(r.ok&&background){if(key!=null)(this._filterItems=this._filterItems||[]).push(key);this.watchFilterApply();}
    else if(key!=null)this.clearPendingItems([key]);
    if(reload&&this.writeQueue(resource).count===0)reload();
    return r.ok;
  }
  // Follows a saved change until the running filter has it. One poller serves every change.
  watchFilterApply(){
    this._filterWatchDirty=true;
    if(this._filterWatch)return;
    this._filterWatch=true;
    const live=this.sameSession();
    (async()=>{
      let status=null,failures=0;
      while(live()){
        this._filterWatchDirty=false;
        const r=await this.apiGet('/v1/filter/apply',true);
        if(!live())return;
        if(r.ok&&r.body){
          failures=0;
          if(!r.body.pending&&!this._filterWatchDirty){status=r.body;break;}
          if(r.body.pending)this.setState(state=>state.filterApplying?null:{filterApplying:true});
        }else if(++failures>=10)break;
        await new Promise(resolve=>setTimeout(resolve,700));
        if(!live())return;
      }
      if(!live())return;
      this._filterWatch=false;
      const items=this._filterItems||[];this._filterItems=[];
      this.clearPendingItems(items);
      this.setState({filterApplying:false});
      this.releaseFilterWaiters();
      // A failed build may end before the first look at it, and stays in the status until another
      // one succeeds. Each is reported once.
      if(status&&status.error&&status.failed_ms!==this._filterFailure){
        this._filterFailure=status.failed_ms;
        this.toastMsg(this.t('필터를 적용하지 못했습니다')+': '+this.t(String(status.error)),true);
      }
      this.app.rules.filterBuilt();
    })();
  }
  filterSettled(){return this._filterWatch?new Promise(resolve=>{(this._filterWaiters=this._filterWaiters||[]).push(resolve);}):Promise.resolve();}
  releaseFilterWaiters(){const waiters=this._filterWaiters||[];this._filterWaiters=[];waiters.forEach(resolve=>resolve());}
  /**
   * How job `id` ended: `done`, the text of its `failure`, or `unknown` when the server no longer
   * lists it. `abandoned` when the session ended first. `away` runs while the server is silent.
   */
  async waitForJob(id,away){
    const live=this.sameSession();
    for(;;){
      await new Promise(resolve=>setTimeout(resolve,1500));
      if(!live())return {abandoned:true};
      const r=await this.apiGet('/v1/jobs/'+encodeURIComponent(String(id)),true);
      if(!live()||r.stale)return {abandoned:true};
      const job=r.ok&&r.body&&typeof r.body==='object'?r.body:null;
      const silent=!job&&(r.status===0||r.status===408||r.status>=500);
      if(silent&&away)away();
      if(silent||job&&job.status==='running')continue;
      if(r.status===404)return {unknown:true};
      if(job&&job.status==='done')return {done:true};
      return {failure:job?this.t(String(job.result||'알 수 없는 오류')):this.errorText(r)};
    }
  }
}
