// Query log filters. A range is milliseconds back from now.
const QL_RANGES = [['1h','최근 1시간',3600e3],['24h','최근 24시간',86400e3],['7d','최근 7일',7*86400e3]];
const QL_RCODES = ['NOERROR','NXDOMAIN','SERVFAIL','REFUSED','FORMERR','NOTIMP','DROPPED'];
const QL_QTYPES = ['A','AAAA','HTTPS','SVCB','CNAME','MX','TXT','PTR','SRV','NS','SOA','CAA','DS','DNSKEY','NAPTR','ANY'];
// A narrower window lists cards instead of a table.
const QL_TABLE_WIDTH = 700;
const QL_COLUMNS = '84px minmax(0,1fr) 150px 64px 70px 64px 86px 44px';

class QueryLogView extends View {
  icon='log';
  title(){ return this.t('질의 로그'); }
  subtitle(){ return this.t(this.state.qlSearch?'질의 검색 결과':'실시간 DNS 질의'); }
  help(){ return this.t('질의 검색과 상세 정보'); }
  initial(){
    return {
      qlSearch:null,qlWindow:100,
      forms:{qlText:'',qlAction:'all',qlTransport:'all',qlRcode:'all',qlQtype:'all',qlFlag:'all',qlRange:'all',qlSince:'',qlUntil:'',qlClientId:'',qlProfile:''}
    };
  }
  reset(){ clearTimeout(this._qlTimer);this._qlRun=(this._qlRun||0)+1;this._qlAsked='';this._qlLast=null; }
  loadOpen(){ this.scheduleQlSearch(0); }
  updated(){
    // The same filters select other times once the time zone changes.
    if(this.state.loggedIn&&this.qlSearchKey(this.state.forms)!==(this._qlAsked||''))this.scheduleQlSearch(300);
    this.focusAdded();
  }
  qlDropdowns(){ const f=this.state.forms,pick=k=>v=>this.app.setForm(k,v); return [
    this.picker('qlTransport',this.t('전송'),f.qlTransport,[['all','모든 전송'],...Object.entries(TRANSPORT).map(([key,T])=>[key,T.label])],pick('qlTransport')),
    this.picker('qlRcode',this.t('응답 코드'),f.qlRcode,[['all','모든 응답 코드'],...QL_RCODES.map(c=>[c,c])],pick('qlRcode')),
    this.picker('qlQtype',this.t('유형'),f.qlQtype,[['all','모든 유형'],...QL_QTYPES.map(t=>[t,t])],pick('qlQtype')),
    this.picker('qlFlag',this.t('DNS 플래그'),f.qlFlag,[['all','모든 플래그'],['cache_hit','캐시 적중'],['!cache_hit','캐시 미적중'],...DNS_FLAGS,['authenticated','인증된 클라이언트']],pick('qlFlag')),
    this.picker('qlRange',this.t('기간'),f.qlRange,[['all','모든 기간'],...QL_RANGES,['custom','직접 지정']],pick('qlRange'))
  ]; }
  setQlAction=(a)=>()=>this.setState(s=>({forms:{...s.forms,qlAction:a}}));
  /** The search parameters of the filters that are set. */
  qlFilter(f){
    const p={},text=(k,v)=>{if(v)p[k]=v;},pick=(k,v)=>{if(v!=='all')p[k]=v;};
    const time=(k,v)=>{const ms=Date.parse(v);if(Number.isFinite(ms))p[k]=String(Math.max(0,ms));};
    text('q',f.qlText.trim());text('client_id',f.qlClientId.trim());
    // A client policy keeps the spaces around its name.
    text('profile',f.qlProfile);
    pick('action',f.qlAction);pick('transport',f.qlTransport);pick('rcode',f.qlRcode);pick('qtype',f.qlQtype);
    if(f.qlFlag.startsWith('!'))p.not_flags=f.qlFlag.slice(1);else pick('flags',f.qlFlag);
    if(f.qlRange==='custom'){time('since',f.qlSince);time('until',f.qlUntil);}else pick('range',f.qlRange);
    return p;
  }
  // A recent range stays a name until a search starts, so the search key does not move with the clock.
  qlPinned({range,...p},at){ const r=QL_RANGES.find(x=>x[0]===range); if(r)p.since=String(at-r[2]); return p; }
  qlSearchKey(f){ return new URLSearchParams(this.qlFilter(f)).toString(); }
  // Matches a row the way the server matches these search parameters.
  qlRowFilter(p){
    const since=Number(p.since||0),until=p.until==null?Infinity:Number(p.until),fold=s=>s.toLowerCase(),q=fold(p.q||''),has=s=>fold(s).includes(q);
    return r=>(!p.action||r.action===p.action)&&(!p.transport||r.transport===p.transport)
      &&(!p.rcode||r.rcode===p.rcode)&&(!p.qtype||r.qtype===p.qtype)&&(!p.client_id||fold(r.clientId)===fold(p.client_id))&&(!p.profile||r.profile===p.profile)
      &&(!p.flags||r.flags.includes(p.flags))&&!(p.not_flags&&r.flags.includes(p.not_flags))
      &&r.tsMs>=since&&r.tsMs<until&&(!q||has(r.name)||has(r.client)||has(r.profile)||has(r.answers)||has(r.rule));
  }
  /**
   * Looks for what the filters select in everything the server keeps, after `wait` milliseconds.
   * Until the answer comes, the list has what matches of the queries the page received.
   */
  scheduleQlSearch(wait){
    const key=this._qlAsked=this.qlSearchKey(this.state.forms);
    clearTimeout(this._qlTimer);this._qlRun=(this._qlRun||0)+1;
    if(!key){if(this.state.qlSearch)this.setState({qlSearch:null});return;}
    const at=Date.now(),fresh={key,at,filter:this.qlPinned(this.qlFilter(this.state.forms),at),rows:null,next:null,unreadable:0};
    // The same search again leaves its results up until the new ones come.
    this.setState(s=>({qlSearch:{...(s.qlSearch&&s.qlSearch.key===key?s.qlSearch:fresh),status:'searching'}}));
    this._qlTimer=setTimeout(()=>this.readQlPage(fresh),wait);
  }
  /** Reads the page that follows what `search` has. */
  async readQlPage(search){
    const run=this._qlRun=(this._qlRun||0)+1,later=search.next!=null;
    const params=new URLSearchParams({limit:'100',...search.filter,...(later?{before:String(search.next)}:{})});
    const r=await this.apiGet('/v1/querylog/search?'+params);
    if(run!==this._qlRun)return;
    if(!r.ok||!r.body){
      const error=this.errorText(r);
      if(later)this.toastMsg('검색 실패: '+error,true);
      this.setState(s=>({qlSearch:{...s.qlSearch,status:later?'done':'failed',error}}));
      return;
    }
    const rows=[...(search.rows||[]),...(r.body.queries||[]).map(ev=>this.app.stream.transform(ev))];
    this.setState({qlSearch:{...search,rows,next:r.body.next_before??null,unreadable:search.unreadable+(Number(r.body.unreadable_blocks)||0),status:'done'}});
  }
  showMore=()=>{
    const search=this.state.qlSearch,rows=this.qlShown().rows;
    if(search&&(search.status!=='done'||search.next==null))return;
    this._qlLast=rows.length?rows[rows.length-1].id:null;
    if(!search)return this.setState(st=>({qlWindow:(st.qlWindow||100)+200}));
    this.setState({qlSearch:{...search,status:'more'}});
    return this.readQlPage(search);
  };
  /** The last page takes the button for more away. The focus it had goes to the first row added. */
  focusAdded(){
    const {qlSearch}=this.state,last=this._qlLast;
    if(last==null||qlSearch&&qlSearch.status==='more')return;
    this._qlLast=null;
    if(document.getElementById('ql-more')||document.activeElement!==document.body)return;
    const rows=this.qlShown().rows,at=rows.findIndex(r=>r.id===last),next=rows[at+1]||rows[at];
    const button=next&&document.querySelector(`[data-log-id="${next.id}"]`);
    if(button)button.focus();
  }
  clearLog=async()=>{
    if(!await this.askConfirm('저장된 질의 로그를 모두 삭제하시겠습니까?'))return;
    const held=this.app.stream.heldQueries(),r=await this.apiSend('/v1/querylog/clear','POST');
    if(!r.ok||!r.body)return this.toastMsg('로그 삭제 실패: '+this.errorText(r),true);
    this.app.stream.forget(held,Number(r.body.before)||0);
    this.setState({qlSearch:null});
    this.scheduleQlSearch(0);
    this.toastMsg('질의 로그를 모두 삭제했습니다');
  };
  /** The rows to list, and how many more the page has. `null` is for a search that has more on the server. */
  qlShown(){
    const {qlSearch,log,qlWindow}=this.state;
    if(qlSearch&&qlSearch.rows)return {rows:qlSearch.rows,more:qlSearch.next==null?0:null};
    if(qlSearch)return {rows:log.filter(this.qlRowFilter(qlSearch.filter)).slice(0,qlWindow),more:0};
    return {rows:log.slice(0,qlWindow),more:Math.max(0,log.length-qlWindow)};
  }
  /** Why the list is empty. */
  qlEmptyText(){
    const search=this.state.qlSearch;
    if(!search)return this.t(this.state.security.querylog?'아직 기록된 질의가 없습니다.':'질의 로그가 꺼져 있습니다.');
    if(!search.rows)return this.t('받은 질의에는 일치하는 질의가 없습니다.');
    return this.t(search.next!=null||search.unreadable?'읽은 기록에는 일치하는 질의가 없습니다.':'필터와 일치하는 질의가 없습니다.');
  }
  /** What the status line says of the list. It holds still while queries come in: a screen reader reads each change. */
  qlStatusText(){
    const {qlSearch:search,log,qlWindow}=this.state,fmt=n=>this.app.language.fmt(n);
    if(!search)return qlWindow<=100?'':log.length>qlWindow?this.tr('최근 질의 {count}개 표시',{count:fmt(qlWindow)}):this.t('받은 질의를 모두 표시함');
    const parts=[];
    if(search.status==='searching')parts.push(this.t('검색 중…'));
    if(search.status==='failed')parts.push(this.t('검색 실패: ')+search.error);
    if(search.rows)parts.push(this.tr('{count}개 일치',{count:fmt(search.rows.length)+(search.next!=null?'+':'')}));
    else if(this.qlShown().rows.length)parts.push(this.t('받은 질의에서 찾은 결과'));
    if(search.unreadable)parts.push(this.tr('읽지 못한 로그 블록 {count}개',{count:fmt(search.unreadable)}));
    return parts.join(' · ');
  }
  /** The time a search covered, as the clock of this browser shows it. */
  qlPeriodText(){
    const search=this.state.qlSearch;
    if(!search||!search.rows)return '';
    const moment=ms=>this.app.language.fmtMoment(ms),{since,until}=search.filter,end=until==null?search.at:Math.min(search.at,Number(until));
    if(since!=null&&Number(since)>end)return this.tr('{time}부터: 아직 시작되지 않은 기간',{time:moment(Number(since))});
    return since==null?this.tr('{time}까지',{time:moment(end)}):moment(Number(since))+' ~ '+moment(end);
  }
  qlLostText(){
    const {metrics,qlSearch}=this.state,fmt=n=>this.app.language.fmt(n),parts=[];
    if(!metrics)return '';
    if(metrics.dropped_log_events)parts.push(this.tr('서버가 기록하지 못한 질의 {count}개',{count:fmt(metrics.dropped_log_events)}));
    if(qlSearch&&metrics.dropped_store_events)parts.push(this.tr('디스크에 저장하지 못한 질의 {count}개',{count:fmt(metrics.dropped_store_events)}));
    return parts.join(' · ');
  }
  qlRowsEl(rows,cards){
    const R=React.createElement,out=[];
    if(!rows.length)return R('div',{style:{padding:'34px 18px',textAlign:'center',color:'var(--muted)',fontSize:12.5}},this.qlEmptyText());
    // The list gives the time of day, so each other day, or other offset from UTC, has its date above.
    const language=this.app.language,here=new Date().getTimezoneOffset(),clock=ms=>{const at=new Date(ms);return at.toDateString()+' '+at.getTimezoneOffset();};
    let day=clock(Date.now());
    for(const r of rows){
      const own=clock(r.tsMs),shifted=new Date(r.tsMs).getTimezoneOffset()!==here;
      if(own!==day)out.push(R('div',{key:'day-'+r.id,role:'heading','aria-level':2,style:{padding:'8px 18px',fontSize:11.5,fontWeight:600,color:'var(--muted)',background:'var(--surface2)',borderBottom:'1px solid var(--border)'}},language.fmtDay(r.tsMs)+(shifted?' '+language.utcOffset(r.tsMs):'')));
      day=own;
      out.push(this.qlRowEl(r,cards));
    }
    return out;
  }
  qlRowEl(r,cards){
    const R=React.createElement,language=this.app.language,act=ACT[r.action]||{label:r.action,c:'var(--muted)',bg:'var(--surface2)'};
    const mono=(text,style)=>R('span',{style:{fontFamily:'var(--font-mono)',fontSize:11,color:'var(--muted)',...style}},text);
    const name=R('button',{type:'button','data-readonly-safe':'','data-log-id':r.id,'aria-haspopup':'dialog',style:{flex:1,minWidth:0,maxWidth:'100%',padding:0,border:0,background:'none',fontFamily:'var(--font-mono)',fontSize:12.5,fontWeight:cards?600:400,color:'var(--fg)',textAlign:'left',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',cursor:'pointer'}},r.name||this.t('이름 없음'));
    const who=r.profile?r.profile+' · '+r.client:r.client;
    const type=r.qtype||'—',transport=(TRANSPORT[r.transport]||{label:r.transport}).label;
    const latency=language.fmtLatency(r.latencyUs||null),latencyColor=language.latColorFor(r.latencyUs);
    const result=R('span',{style:{flex:'0 0 auto',fontSize:11,fontWeight:700,color:act.c,background:act.bg,padding:'2px 8px',borderRadius:3}},this.t(act.label));
    const toggle=this.qlRuleButtonEl(r,cards?28:26);
    const open=event=>{event.currentTarget.querySelector('[data-log-id]').focus({preventScroll:true});this.app.detail.openExplainFor(r);};
    const row=style=>({key:r.id,onClick:open,style:{borderBottom:'1px solid var(--border)',cursor:'pointer',animation:'odRowGrow .42s cubic-bezier(.4,0,.2,1)',...style}});
    if(cards)return R('div',row({padding:'12px 14px'}),
      R('div',{style:{display:'flex',alignItems:'center',gap:8}},name,result,toggle),
      R('div',{style:{display:'flex',gap:8,marginTop:7,fontSize:11,color:'var(--muted)',flexWrap:'wrap'}},R('span',null,language.fmtClock(r.tsMs)),R('span',{style:{minWidth:0,overflowWrap:'anywhere'}},who),mono(type),mono(transport),mono(latency,{color:latencyColor})));
    return R('div',row({display:'grid',gridTemplateColumns:QL_COLUMNS,alignItems:'center',padding:'9px 18px'}),
      mono(language.fmtClock(r.tsMs),{color:'var(--faint)',fontVariantNumeric:'tabular-nums'}),
      R('span',{style:{display:'flex',minWidth:0,paddingRight:14}},name),
      R('span',{style:{fontSize:12,color:'var(--fg2)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',paddingRight:10}},who),
      mono(type,{overflow:'hidden',textOverflow:'ellipsis'}),mono(transport),
      mono(latency,{color:latencyColor,textAlign:'right',fontVariantNumeric:'tabular-nums',paddingRight:12}),
      R('span',{style:{textAlign:'right'}},result),
      R('span',{style:{display:'flex',justifyContent:'flex-end'}},toggle));
  }
  /** Blocks the name of a row or lifts that. A query without a name, or for the root, has none to block. */
  qlRuleButtonEl(r,size){
    if(!r.name||r.name==='.')return null;
    const R=React.createElement,action=this.app.rules.domainAction(r.name,r.action);
    return R('button',{type:'button',title:action.title,'aria-label':action.title,onClick:event=>{event.stopPropagation();action.run();},
      style:{flex:`0 0 ${size}px`,height:size,padding:0,borderRadius:3,border:'1px solid var(--border)',background:'var(--surface)',cursor:'pointer',display:'flex',alignItems:'center',justifyContent:'center',color:action.lift?'var(--ok)':'var(--block)'}},
      R('svg',{width:13,height:13,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:2.2,strokeLinecap:'round',strokeLinejoin:'round'},R('path',{d:action.lift?'M20 6 9 17l-5-5':'M4.9 4.9 19 19M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z'})));
  }
  qlMoreEl(more){
    if(more===0)return null;
    const label=this.t('더 보기')+(more===null?'':` (+${this.app.language.fmt(Math.min(200,more))})`);
    return React.createElement('button',{id:'ql-more',type:'button',onClick:this.showMore,'data-readonly-safe':'','aria-disabled':more===null&&this.state.qlSearch.status!=='done'||undefined,className:'od-btn',style:{margin:'8px auto',display:'block',color:'var(--accent)'}},label);
  }
  vals(){
    const s=this.state,f=s.forms,cards=s.vw<QL_TABLE_WIDTH,{rows,more}=this.qlShown();
    const status=this.qlStatusText(),lost=this.qlLostText(),period=this.qlPeriodText();
    const actionFilters=[['all','전체'],['resolved','해석'],['blocked','차단'],['rewritten','재작성'],['denied','거부'],['throttled','속도 제한'],['servfail','실패'],['refused','거절']].map(([k,label])=>{
      const on=f.qlAction===k;
      return {key:k,label:this.t(label),onClick:this.setQlAction(k),pressed:on,
        style:`flex:1 0 auto;white-space:nowrap;padding:6px 12px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:12px;font-weight:${on?'700':'500'};background:${on?'var(--surface)':'transparent'};color:${on?'var(--accent)':'var(--muted)'};box-shadow:${on?'var(--shadow)':'none'}`};
    });
    return {
      isQuerylog:true,
      qlTable:!cards, qlColumns:QL_COLUMNS, qlInnerStyle:`min-width:${cards?0:724}px`, qlScrollClass:cards?'':'od-qlscroll',
      qlRows:this.qlRowsEl(rows,cards), qlMoreBtn:this.qlMoreEl(more), actionFilters,
      qlDropdowns:this.qlDropdowns(), qlCustomRange:f.qlRange==='custom',
      qlStatus:status, qlLost:lost, qlPeriod:period, qlSearching:!!s.qlSearch, refreshQl:()=>this.scheduleQlSearch(0),
      qlFootStyle:status||lost||s.qlSearch?'display:flex;flex-wrap:wrap;align-items:center;gap:6px 14px;padding:10px 20px;border-top:1px solid var(--border);font-size:12px;color:var(--muted)':'',
      clearLog:this.clearLog
    };
  }
}
