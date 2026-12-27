// Query log filters. A range is milliseconds back from now.
const QL_RANGES = [['1h','최근 1시간',3600e3],['24h','최근 24시간',86400e3],['7d','최근 7일',7*86400e3]];
const QL_RCODES = ['NOERROR','NXDOMAIN','SERVFAIL','REFUSED','FORMERR','NOTIMP','DROPPED'];
const QL_QTYPES = ['A','AAAA','HTTPS','SVCB','CNAME','MX','TXT','PTR','SRV','NS','SOA','CAA','DS','DNSKEY','NAPTR','ANY'];

class QueryLogView extends View {
  icon='log';
  title(){ return this.t('질의 로그'); }
  subtitle(){ return this.t('실시간 DNS 질의'); }
  help(){ return this.t('질의 검색과 상세 정보'); }
  initial(){
    return {
      qlSearch:null,qlWindow:100,
      forms:{qlText:'',qlAction:'all',qlTransport:'all',qlRcode:'all',qlQtype:'all',qlFlag:'all',qlRange:'all',qlSince:'',qlUntil:'',qlClientId:'',qlProfile:''}
    };
  }
  updated(prevState){
    if(prevState&&this.state.loggedIn&&(prevState.view!=='querylog'||this.qlSearchKey(prevState.forms)!==this.qlSearchKey(this.state.forms)))this.scheduleQlSearch();
  }
  qlDropdowns(){ const f=this.state.forms,pick=k=>v=>this.app.setForm(k,v); return [
    this.picker('qlTransport',this.t('전송'),f.qlTransport,[['all','모든 전송'],...Object.entries(TRANSPORT).map(([key,T])=>[key,T.label])],pick('qlTransport')),
    this.picker('qlRcode',this.t('응답 코드'),f.qlRcode,[['all','모든 응답 코드'],...QL_RCODES.map(c=>[c,c])],pick('qlRcode')),
    this.picker('qlQtype',this.t('유형'),f.qlQtype,[['all','모든 유형'],...QL_QTYPES.map(t=>[t,t])],pick('qlQtype')),
    this.picker('qlFlag',this.t('DNS 플래그'),f.qlFlag,[['all','모든 플래그'],['cache_hit','캐시 적중'],['!cache_hit','캐시 미적중'],...DNS_FLAGS,['authenticated','인증된 클라이언트']],pick('qlFlag')),
    this.picker('qlRange',this.t('기간'),f.qlRange,[['all','모든 기간'],...QL_RANGES,['custom','직접 지정']],pick('qlRange'))
  ]; }
  setQlAction=(a)=>()=>this.setState(s=>({forms:{...s.forms,qlAction:a}}));
  /**
   * 필터가 있으면 브라우저가 받은 최근 질의가 아니라 서버에 쌓인 기록 전체에서 찾는다.
   * 응답이 오기 전까지는 받은 질의 안에서 거른 결과를 보인다.
   */
  qlFilter(f){
    const p={},put=(k,v)=>{if(v&&v!=='all')p[k]=String(v);};
    put('q',f.qlText.trim());put('action',f.qlAction);put('transport',f.qlTransport);
    put('rcode',f.qlRcode);put('qtype',f.qlQtype);put('client_id',f.qlClientId.trim());put('profile',f.qlProfile.trim());
    if(f.qlFlag.startsWith('!'))put('not_flags',f.qlFlag.slice(1));else put('flags',f.qlFlag);
    if(f.qlRange==='custom'){put('since',Date.parse(f.qlSince));put('until',Date.parse(f.qlUntil));}
    else put('range',f.qlRange);
    return p;
  }
  // A recent range stays a name until a search starts, so the search key does not move with the clock.
  qlPinned({range,...p}){ const r=QL_RANGES.find(x=>x[0]===range); if(r)p.since=String(Date.now()-r[2]); return p; }
  qlSearchKey(f){ return new URLSearchParams(this.qlFilter(f)).toString(); }
  // Matches a row the way the server matches these search parameters.
  qlRowFilter(p){
    const since=Number(p.since||0),until=p.until?Number(p.until):Infinity,q=(p.q||'').toLowerCase(),has=s=>s.toLowerCase().includes(q);
    return r=>(!p.action||r.action===p.action)&&(!p.transport||r.transport===p.transport)
      &&(!p.rcode||r.rcode===p.rcode)&&(!p.qtype||r.qtype===p.qtype)&&(!p.client_id||r.clientId===p.client_id)&&(!p.profile||r.profile===p.profile)
      &&(!p.flags||r.flags.includes(p.flags))&&!(p.not_flags&&r.flags.includes(p.not_flags))
      &&r.tsMs>=since&&r.tsMs<until&&(!q||has(r.name)||has(r.client)||has(r.profile)||has(r.answers)||has(r.rule));
  }
  scheduleQlSearch(){
    clearTimeout(this._qlSearchTimer);
    if(!this.qlSearchKey(this.state.forms)){ this._qlSearchSeq=(this._qlSearchSeq||0)+1; if(this.state.qlSearch)this.setState({qlSearch:null}); return; }
    this._qlSearchTimer=setTimeout(()=>this.runQlSearch(false),300);
  }
  async runQlSearch(more){
    const f=this.state.forms,key=this.qlSearchKey(f),prev=this.state.qlSearch;
    if(more&&!(prev&&prev.key===key&&prev.next!=null))return;
    // Later pages keep the time the first one was pinned to.
    const params=more?prev.params:new URLSearchParams({limit:'100',...this.qlPinned(this.qlFilter(f))}).toString();
    const seq=this._qlSearchSeq=(this._qlSearchSeq||0)+1;
    const r=await this.apiGet('/v1/querylog/search?'+params+(more?'&before='+prev.next:''));
    if(seq!==this._qlSearchSeq)return;
    if(!r.ok||!r.body){this.toastMsg('검색 실패: '+this.errorText(r),true);return;}
    const rows=(r.body.queries||[]).map(ev=>this.app.stream.transform(ev)),next=r.body.next_before==null?null:r.body.next_before;
    this.setState(s=>({qlSearch:{key,params,rows:(more&&s.qlSearch?s.qlSearch.rows:[]).concat(rows),next}}));
  }
  clearLog=async()=>{if(!await this.askConfirm('서버의 최근 질의 로그를 모두 삭제하시겠습니까?'))return;const r=await this.apiSend('/v1/querylog/clear','POST');if(r.ok){this.setState({log:[],qlSearch:null});this.toastMsg('서버의 최근 질의 로그를 비웠습니다');}else this.toastMsg('로그 삭제 실패: '+this.errorText(r),true);};
  /**
   * 질의 로그가 비어 있는 이유는 셋이고 대응이 다르다. 아무 말도 없으면 로그가 꺼진
   * 것과 DNS가 죽은 것을 구분할 수 없다.
   */
  qlEmptyEl(){
    const R=React.createElement,f=this.state.forms;
    const filtering=!!this.qlSearchKey(f);
    const text=!this.state.security.querylog
      ? this.t('질의 로그가 꺼져 있습니다.')
      : filtering?this.t('필터와 일치하는 질의가 없습니다.'):this.t('아직 기록된 질의가 없습니다.');
    return R('div',{style:{padding:'34px 18px',textAlign:'center',color:'var(--muted)',fontSize:12.5}},text);
  }
  qlRowsEl(rows){
    const R=React.createElement;
    if(!rows.length) return this.qlEmptyEl();
    if(this.state.vw<700){
      return rows.map(r=>R('div',{key:r.id,onClick:r.onClick,style:{padding:'12px 14px',borderBottom:'1px solid var(--border)',cursor:'pointer',animation:'odRowGrow .42s cubic-bezier(.4,0,.2,1)'}},
        R('div',{style:{display:'flex',alignItems:'center',gap:8}},
          R('span',{style:{fontFamily:'var(--font-mono)',fontSize:12.5,color:'var(--fg)',fontWeight:600,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',flex:1}},r.name),
          R('span',{style:{fontSize:11,fontWeight:700,color:r.actColor,background:r.actBg,padding:'2px 8px',borderRadius:6,flex:'0 0 auto'}},r.actLabel),
          R('button',{onClick:r.onToggleBlock,title:r.blockTitle,'aria-label':r.blockTitle,style:{width:28,height:28,borderRadius:7,border:'1px solid var(--border)',background:'var(--surface)',cursor:'pointer',display:'flex',alignItems:'center',justifyContent:'center',color:r.domBlocked?'var(--ok)':'var(--block)',flex:'0 0 28px'}},R('svg',{width:13,height:13,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:2.2,strokeLinecap:'round',strokeLinejoin:'round'},R('path',{d:r.domBlocked?'M20 6 9 17l-5-5':'M4.9 4.9 19 19M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z'})))),
        R('div',{style:{display:'flex',gap:8,marginTop:7,fontSize:11,color:'var(--muted)',flexWrap:'wrap'}},R('span',null,r.ts),R('span',null,r.who),R('span',{style:{fontFamily:'var(--font-mono)'}},r.qtype),R('span',{style:{fontFamily:'var(--font-mono)'}},r.transportLabel),R('span',{style:{fontFamily:'var(--font-mono)',color:r.latColor}},r.latency))
      ));
    }
    return rows.map(r=>R('div',{key:r.id,onClick:r.onClick,style:{display:'grid',gridTemplateColumns:'84px 1fr 150px 64px 70px 64px 86px 44px',gap:0,padding:'9px 18px',borderBottom:'1px solid var(--border)',cursor:'pointer',alignItems:'center',overflow:'hidden',animation:'odRowGrow .42s cubic-bezier(.4,0,.2,1)'}},
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--faint)',fontVariantNumeric:'tabular-nums'}},r.ts),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'12.5px',color:'var(--fg)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',paddingRight:'14px'}},r.name),
      R('span',{style:{fontSize:'12px',color:'var(--fg2)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',paddingRight:'10px'}},r.who),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--muted)'}},r.qtype),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--muted)'}},r.transportLabel),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:r.latColor,textAlign:'right',fontVariantNumeric:'tabular-nums',paddingRight:'12px'}},r.latency),
      R('span',{style:{textAlign:'right'}},R('span',{style:{display:'inline-block',fontSize:'11px',fontWeight:700,color:r.actColor,background:r.actBg,padding:'2px 9px',borderRadius:'2px'}},r.actLabel)),
      R('span',{style:{display:'flex',justifyContent:'flex-end'}},R('button',{onClick:r.onToggleBlock,title:r.blockTitle,'aria-label':r.blockTitle,style:{width:'26px',height:'26px',borderRadius:'2px',border:'1px solid var(--border)',background:'var(--surface)',cursor:'pointer',display:'flex',alignItems:'center',justifyContent:'center',color:r.domBlocked?'var(--ok)':'var(--block)',flex:'0 0 26px'}},R('svg',{width:13,height:13,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:2.2,strokeLinecap:'round',strokeLinejoin:'round'},R('path',{d:r.domBlocked?'M20 6 9 17l-5-5':'M4.9 4.9 19 19M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z'}))))
    ));
  }
  vals(){
    const s=this.state;
    const f=s.forms;
    const qlKey=this.qlSearchKey(f),qlSearch=s.qlSearch&&s.qlSearch.key===qlKey?s.qlSearch:null;
    const qlMatched=qlSearch?qlSearch.rows:qlKey?s.log.filter(this.qlRowFilter(this.qlPinned(this.qlFilter(f)))):s.log;
    const QL_WINDOW=this.state.qlWindow||100;
    const filteredLog=(qlSearch?qlMatched:qlMatched.slice(0,QL_WINDOW)).map(r=>{ const da=this.app.rules.domainAction(r.name,r.action),db=da.lift; return {...r, who:r.profile?r.profile+' · '+r.client:r.client, onClick:()=>this.app.detail.openExplainFor(r),
      pillStyle:`display:inline-block;font-size:11px;font-weight:700;color:${r.actColor};background:${r.actBg};padding:2px 9px;border-radius:2px`,
      domBlocked:db, notBlocked:!db, onToggleBlock:(e)=>{ if(e&&e.stopPropagation)e.stopPropagation(); this.app.rules.toggleBlockDomain(r.name,r.action)(); },
      blockBtnStyle:`width:26px;height:26px;border-radius:2px;border:1px solid var(--border);background:var(--surface);cursor:pointer;display:flex;align-items:center;justify-content:center;color:${db?'var(--ok)':'var(--block)'};flex:0 0 26px`,
      blockTitle:da.title }; });
    const qlFiltered=!!qlKey,serverDropped=(s.m&&s.m.droppedLog)||0,diskDropped=(s.m&&s.m.droppedStore)||0;
    const qlCountLabel=[
      qlFiltered?this.tr('{count}개 일치',{count:qlMatched.length.toLocaleString(this.app.language.locale())+(qlSearch&&qlSearch.next!=null?'+':'')}):'',
      serverDropped>0?this.tr('서버가 기록하지 못한 질의 {count}개',{count:serverDropped.toLocaleString(this.app.language.locale())}):'',
      qlSearch&&diskDropped>0?this.tr('디스크에 저장하지 못한 질의 {count}개',{count:diskDropped.toLocaleString(this.app.language.locale())}):''
    ].filter(Boolean).join(' · ');
    const qlHasMore=qlSearch?qlSearch.next!=null:qlMatched.length>QL_WINDOW;
    const qlLoadMore=qlSearch?()=>this.runQlSearch(true):()=>this.setState(st=>({qlWindow:(st.qlWindow||100)+200}));
    const qlMoreLabel=qlSearch?this.t('더 보기'):`${this.t('더 보기')} (+${Math.min(200,qlMatched.length-QL_WINDOW).toLocaleString(this.app.language.locale())})`;
    const actionFilters=[['all','전체'],['resolved','해석'],['blocked','차단'],['rewritten','재작성'],['denied','거부'],['throttled','속도 제한'],['servfail','실패'],['refused','거절']].map(([k,label])=>{
      const on=f.qlAction===k;
      return {key:k,label:this.t(label),onClick:this.setQlAction(k),
        style:`flex:1 0 auto;white-space:nowrap;padding:6px 12px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:12px;font-weight:${on?'700':'500'};background:${on?'var(--surface)':'transparent'};color:${on?'var(--accent)':'var(--muted)'};box-shadow:${on?'var(--shadow)':'none'}`};
    });
    return {
      isQuerylog:true,
      qlRows:this.qlRowsEl(filteredLog), qlCountLabel, actionFilters,
      qlDropdowns:this.qlDropdowns(), qlCustomRange:f.qlRange==='custom',
      qlMoreBtn: qlHasMore?React.createElement('button',{onClick:qlLoadMore,'data-readonly-safe':'',style:{margin:'8px auto',display:'block',padding:'7px 18px',borderRadius:'2px',border:'1px solid var(--border)',background:'var(--surface)',color:'var(--accent)',font:'inherit',fontSize:'12px',fontWeight:600,cursor:'pointer'}},qlMoreLabel):null,
      clearLog:this.clearLog
    };
  }
}
