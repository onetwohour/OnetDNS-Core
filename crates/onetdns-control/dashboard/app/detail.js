// The panel that explains one query.

const REASONS = {
  UPSTREAM_SERVFAIL:'업스트림 DNS 서버 SERVFAIL',RESOLVER_TRANSPORT_EXHAUSTED:'업스트림 DNS 서버 응답 없음',
  RESOLVER_PERMANENT_FAILURE:'해석 실패',EMPTY_NOERROR_RESPONSE:'빈 NOERROR 응답',
  UNSPECIFIED_SERVFAIL:'서버 오류',POLICY_REFUSED:'정책 거부',FILTER_BLOCKED:'필터 차단',
  MAX_INFLIGHT:'처리량 초과',RATE_LIMITED:'속도 제한',UPSTREAM_SOCKET_LIMIT:'업스트림 소켓 한도 도달'
};
const STAGES = {upstream:'업스트림 DNS 서버',resolver:'해석',response_validation:'응답 검증',policy:'정책',filter:'필터'};
const PROFILE_BY = {addr:'주소',mtls:'인증서',token:'경로 토큰',mac:'MAC 주소',dhcp:'DHCP 임대','edns-mac':'중계 서버가 알린 MAC 주소'};
// The response code of a log entry that has none.
const INFERRED_RCODE = {servfail:'SERVFAIL',refused:'REFUSED',denied:'REFUSED',blocked:'NXDOMAIN',throttled:'DROPPED'};

class Detail extends Part {
  initial(){ return {drawer:null}; }
  openExplainFor(query){ this.app.overlays.open('query-drawer',{drawer:query}); }
  closeDrawer=()=>this.app.overlays.close('query-drawer',{drawer:null});
  drawerBodyEl(){
    const q=this.state.drawer;
    return q&&this.panelEl({name:q.name,asked:[q.qtype||'—',q.client],client:q.client,action:q.action,rcode:q.rcode||INFERRED_RCODE[q.action]||'NOERROR',rows:this.loggedRows(q)});
  }
  listName(action,url){ return [this.t(action==='blocked'?'차단한 목록':'규칙이 있는 목록'),this.app.rules.listLabel(url)]; }
  /** Pairs of a name and a value. Only the words of this page are translated: a rule or a list stays as written. */
  loggedRows(q){
    const language=this.app.language,failed=q.action==='servfail',rewritten=q.action==='rewritten';
    const word=(words,code)=>words[code]?this.t(words[code]):code,by=word(PROFILE_BY,q.profileBy);
    const authenticated=q.flags.includes('authenticated'),flags=DNS_FLAGS.filter(([flag])=>q.flags.includes(flag)).map(([,abbr])=>abbr);
    // The server ends a long list of answers with how many more there were.
    const answers=q.answers.replace(/ · \+(\d+) more$/,(_,count)=>' · '+this.tr('외 {count}개',{count}));
    return [
      [this.t('시각'),language.fmtMoment(q.tsMs)],
      [this.t('원인'),word(REASONS,q.reason||(failed?'UNSPECIFIED_SERVFAIL':''))],
      [this.t('구간'),word(STAGES,q.stage)||(failed?this.t('기록 없음'):'')],
      [this.t('매칭 규칙'),q.rule],
      q.list?this.listName(q.action,q.list):['',''],
      [this.t('전송'),(TRANSPORT[q.transport]||{label:q.transport}).label],
      [this.t('응답 서버'),this.t(q.upstream)],
      [this.t('클라이언트 ID'),q.clientId||authenticated?(q.clientId||'—')+(authenticated?` (${this.t('인증됨')})`:''):''],
      [this.t('클라이언트 정책'),q.profile&&q.profile+(by?` (${by})`:'')],
      [this.t('DNS 플래그'),flags.join(' ')],
      [this.t('응답 크기'),q.responseSize&&language.fmt(q.responseSize)+' B'],
      [this.t('처리시간'),q.latencyUs&&language.fmtLatency(q.latencyUs)],
      [this.t('재작성 응답'),rewritten&&q.detail!==q.answers?q.detail:''],
      [this.t('응답'),answers||(rewritten?this.t('없음'):'')]
    ].filter(([,value])=>value);
  }
  /** `asked` goes under the name, `rows` as a list of details, and `extra` below them. */
  panelEl({name,asked,client,action,rcode,rows,extra}){
    const R=React.createElement,mono='var(--font-mono)',act=ACT[action]||{label:action,c:'var(--muted)'},rules=this.app.rules;
    const button=(label,color,onClick)=>R('button',{className:'od-btn',onClick,style:{color}},label);
    const rule=name&&name!=='.'?rules.domainAction(name,action):null,blocked=rules.clientBlocked(client);
    return R('div',{},
      R('h2',{style:{margin:0,fontFamily:mono,fontSize:15,fontWeight:600,color:'var(--fg)',wordBreak:'break-all'}},name||this.t('이름 없음')),
      R('div',{style:{marginTop:4,fontFamily:mono,fontSize:12,color:'var(--muted)',overflowWrap:'anywhere'}},asked.join(' · ')),
      R('div',{style:{display:'flex',flexWrap:'wrap',alignItems:'center',gap:'8px 12px',marginTop:16,padding:'10px 0',borderTop:'1px solid var(--border)',borderBottom:'1px solid var(--border)'}},
        R('div',{'data-mkv':'',style:{display:'flex',alignItems:'baseline',gap:12,flex:'1 1 auto'}},
          R('span',{style:{fontSize:12,fontWeight:600,color:'var(--muted)'}},this.t('상태')),
          R('span',{style:{display:'flex',alignItems:'baseline',gap:12}},
            R('span',{style:{fontSize:15,fontWeight:600,color:act.c}},this.t(act.label)),
            R('span',{style:{fontFamily:mono,fontSize:12.5,color:'var(--fg2)'}},rcode))),
        R('div',{className:'od-actions'},
          rule&&button(rule.label,rule.lift?'var(--ok)':'var(--block)',rule.run),
          // An anonymized address names no client, so a rule on it would block nobody.
          this.state.security.anonymize
            ?R('button',{className:'od-btn',disabled:true,title:this.t('익명화된 주소')},this.t('클라이언트 차단'))
            :button(this.t(blocked?'클라이언트 차단 해제':'클라이언트 차단'),blocked?'var(--ok)':'var(--warn)',rules.toggleBlockClient(client)))),
      this.sectionEl(this.t('상세')),
      ...rows.map(([label,value],i)=>this.rowEl(i,
        R('span',{style:{flex:'1 0 auto',fontSize:13,color:'var(--fg)'}},label),
        R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--fg2)',textAlign:'right',minWidth:0,maxWidth:240,whiteSpace:'pre-wrap',overflowWrap:'anywhere'}},value))),
      extra||null);
  }
  sectionEl(label,...extra){
    const R=React.createElement;
    return R('div',{style:{display:'flex',flexWrap:'wrap',alignItems:'baseline',gap:8,margin:'22px 0 4px',fontSize:12,color:'var(--muted)'}},R('h3',{style:{margin:0,fontSize:12,fontWeight:600}},label),...extra);
  }
  rowEl(key,...cells){ return React.createElement('div',{key,style:{display:'flex',alignItems:'baseline',gap:12,padding:'9px 0',borderBottom:'1px solid var(--border)'}},...cells); }
}
