// The panel that explains one query.

class Detail extends Part {
  initial(){ return {drawer:null}; }
  async explainData(qname,qtype,client){
    const r=await this.apiSend('/v1/explain','POST',{qname,qtype,client:client||'127.0.0.1'});
    if(!r.ok||!r.body||r.body.error){this.toastMsg(this.t('질의 진단 실패: ')+this.errorText(r),true);return null;}
    // 처분 설명만으로는 "그래서 뭘로 풀리나"를 알 수 없다. 실제 응답도 함께 받는다.
    // 실패해도 진단 자체는 보여 준다 — 못 물어본 것과 진단이 안 되는 것은 다르다.
    const rv=await this.apiSend('/v1/resolve','POST',{qname,qtype});
    const resolved=(rv.ok&&rv.body&&!rv.body.error)?rv.body:{error:this.errorText(rv)};
    const x=r.body,decision=String(x.decision||'continue');
    const key=decision.startsWith('rewrite')?'rewritten':decision==='block'?'blocked':decision==='refuse'?'refused':'resolved';
    const a=ACT[key]||ACT.resolved;
    const stages=[
      {label:'정책',val:x.policy||'continue'},
      {label:'필터',val:x.filter_matched||x.filter||'unknown'},
      ...(x.filter_list?[{label:x.filter==='block'?'차단한 목록':'규칙이 있는 목록',val:this.app.rules.listLabel(x.filter_list)}]:[]),
      {label:'Safe Search',val:x.client_safe_search==null?'기본값':String(x.client_safe_search)},
      {label:'처리 경로',val:x.route||'unknown'},
      {label:'DNSSEC',val:x.dnssec?'활성':'비활성'}
    ];
    return {resolved,qname:x.qname||qname,qtype:x.qtype||qtype,client:x.client||client,decision:key,decisionLabel:a.label,decisionColor:a.c,rcode:x.rcode||'UNKNOWN',stages};
  }
  reasonLabel(code){
    const labels={
      UPSTREAM_SERVFAIL:'업스트림 DNS 서버 SERVFAIL',RESOLVER_TRANSPORT_EXHAUSTED:'업스트림 DNS 서버 응답 없음',
      RESOLVER_PERMANENT_FAILURE:'해석 실패',EMPTY_NOERROR_RESPONSE:'빈 NOERROR 응답',
      UNSPECIFIED_SERVFAIL:'서버 오류',POLICY_REFUSED:'정책 거부',FILTER_BLOCKED:'필터 차단',
      MAX_INFLIGHT:'처리량 초과',RATE_LIMITED:'속도 제한',UPSTREAM_SOCKET_LIMIT:'업스트림 소켓 한도 도달'
    };
    return labels[code]||code||'기록 없음';
  }
  stageLabel(stage){
    return {upstream:'업스트림 DNS 서버',resolver:'해석',response_validation:'응답 검증',policy:'정책',filter:'필터'}[stage]||stage||'기록 없음';
  }
  openExplainFor=(ev)=>{
    if(!ev) return;
    const key=ev.action||'resolved',a=ACT[key]||ACT.resolved;
    const failed=key==='servfail',refused=key==='refused'||key==='denied';
    const inferredRcode=failed?'SERVFAIL':refused?'REFUSED':key==='blocked'?'NXDOMAIN':key==='throttled'?'DROPPED':'NOERROR';
    const rcode=ev.rcode||inferredRcode;
    const stages=[];
    if(failed||ev.reason) stages.push({label:'원인',val:this.reasonLabel(ev.reason||(failed?'UNSPECIFIED_SERVFAIL':''))});
    if(failed||ev.stage) stages.push({label:'구간',val:this.stageLabel(ev.stage)});
    if(ev.rule) stages.push({label:'매칭 규칙',val:ev.rule});
    if(ev.list) stages.push({label:key==='blocked'?'차단한 목록':'규칙이 있는 목록',val:this.app.rules.listLabel(ev.list)});
    stages.push({label:'전송',val:ev.transportLabel||ev.transport||'unknown'});
    if(ev.upstream) stages.push({label:'응답 서버',val:this.t(ev.upstream)});
    const flags=ev.flags||[],authenticated=flags.includes('authenticated');
    if(ev.clientId||authenticated) stages.push({label:'클라이언트 ID',val:(ev.clientId||'—')+(authenticated?' ('+this.t('인증됨')+')':'')});
    const by={addr:'주소',mtls:'인증서',token:'경로 토큰',mac:'MAC 주소',dhcp:'DHCP 임대','edns-mac':'중계 서버가 알린 MAC 주소'}[ev.profileBy];
    if(ev.profile) stages.push({label:'클라이언트 정책',val:ev.profile+(by?' ('+this.t(by)+')':'')});
    const shown=DNS_FLAGS.filter(([flag])=>flags.includes(flag)).map(([,abbr])=>abbr);
    if(shown.length) stages.push({label:'DNS 플래그',val:shown.join(' ')});
    if(ev.responseSize>0) stages.push({label:'응답 크기',val:ev.responseSize.toLocaleString(this.app.language.locale())+' B'});
    if(ev.latencyUs>0) stages.push({label:'처리시간',val:ev.latency});
    if(key==='rewritten'&&ev.detail&&ev.detail!==ev.answers) stages.push({label:'재작성 응답',val:ev.detail});
    if(ev.answers||key==='rewritten') stages.push({label:'응답',val:ev.answers||'없음'});
    this.app._lastOverlayTrigger=typeof document!=='undefined'?document.activeElement:null;
    const qname=ev.name,qtype=ev.qtype;
    this.setState({drawer:{qname,qtype,client:ev.ip||ev.client,decision:key,decisionLabel:a.label,decisionColor:a.c,rcode,stages}});
  };
  closeDrawer=()=>this.setState({drawer:null},()=>this.app.restoreOverlayFocus());
  // 규칙을 바꾼 뒤 조회 결과를 다시 받는다. 버튼 이름만 바뀌고 상태·필터 열이 이전 값으로
  // 남으면 차단했는데 "정상 응답"이 그대로 보인다.
  refreshExplainPanel=async()=>{const d=this.state.pageExplain;if(!d)return;const x=await this.explainData(d.qname,d.qtype,d.client);if(x)this.setState({pageExplain:x});};
  runDomainAction=(qname,action)=>async()=>{if(await this.app.rules.domainAction(qname,action).run()){await this.app.api.filterSettled();await this.refreshExplainPanel();}};
  drawerBodyEl(){ return this.explainEl(this.state.drawer); }
  // 진단 값은 고정 문구('활성' 등)와 서버가 만든 문장이 섞여 온다. 서버가 답 목록 끝에
  // 붙이는 "외 N개" 태그는 사전 키로 그대로 잡히지 않으므로 갯수를 떼어 옮긴다.
  explainValue(v){
    const s=String(v==null?'':v),m=s.match(/^(.*)외 (\d+)개$/);
    return m?m[1]+this.tr('외 {count}개',{count:m[2]}):this.t(s);
  }
  explainEl(d){
    if(!d) return null;
    const R=React.createElement;
    const mono='var(--font-mono)';
    const sec=(label,...extra)=>R('div',{style:{display:'flex',alignItems:'baseline',gap:8,margin:'22px 0 4px',fontSize:12,fontWeight:600,color:'var(--muted)'}},label,...extra);
    const row=(key,...cells)=>R('div',{key,style:{display:'flex',alignItems:'baseline',gap:12,padding:'9px 0',borderBottom:'1px solid var(--border)'}},...cells);
    const head=R('div',{},
      R('div',{style:{fontFamily:mono,fontSize:15,fontWeight:600,color:'var(--fg)',wordBreak:'break-all'}},d.qname),
      R('div',{style:{marginTop:4,fontSize:12,color:'var(--muted)'}},R('span',{style:{fontFamily:mono}},d.qtype),' · ',d.client)
    );
    const da=this.app.rules.domainAction(d.qname,d.decision),cBlocked=this.app.rules.clientBlocked(d.client);
    const actBtn=(label,color,onClick)=>R('button',{className:'od-btn',onClick,style:{color}},label);
    const verdict=R('div',{style:{display:'flex',flexWrap:'wrap',alignItems:'center',gap:'8px 12px',marginTop:16,padding:'10px 0',borderTop:'1px solid var(--border)',borderBottom:'1px solid var(--border)'}},
      R('div',{'data-mkv':'',style:{display:'flex',alignItems:'baseline',gap:12,flex:'1 1 auto'}},
        R('span',{style:{fontSize:12,fontWeight:600,color:'var(--muted)'}},this.t('상태')),
        R('span',{style:{display:'flex',alignItems:'baseline',gap:12}},
          R('span',{style:{fontSize:15,fontWeight:600,color:d.decisionColor}},this.t(d.decisionLabel)),
          R('span',{style:{fontFamily:mono,fontSize:12.5,color:'var(--fg2)'}},d.rcode))),
      R('div',{className:'od-actions'},
        actBtn(da.label, da.lift?'var(--ok)':'var(--block)', this.runDomainAction(d.qname, d.decision)),
        // An anonymized address names no client, so a rule on it would block nobody.
        this.state.security.anonymize
          ? R('button',{className:'od-btn',disabled:true,title:this.t('익명화된 주소')},this.t('클라이언트 차단'))
          : actBtn(this.t(cBlocked?'클라이언트 차단 해제':'클라이언트 차단'), cBlocked?'var(--ok)':'var(--warn)', this.app.rules.toggleBlockClient(d.client)))
    );
    const stages=R('div',{},sec(this.t('상세')),
      ...d.stages.map((st,i)=>row(i,
        R('span',{style:{flex:'1 0 auto',fontSize:13,color:'var(--fg)'}},this.t(st.label)),
        R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--fg2)',textAlign:'right',minWidth:0,maxWidth:240,wordBreak:'break-word'}},this.explainValue(st.val))
      ))
    );
    // Only the query diagnostics panel asks for a live answer; a log entry shows what was recorded.
    const rv=d.resolved;
    const rvRows=rv&&Array.isArray(rv.answers)?rv.answers:[];
    const answers=rv&&R('div',{},
      sec(this.t('실제 응답'),
        rv.elapsed_ms!=null?R('span',{style:{fontWeight:400}},rv.elapsed_ms+'ms'):null,
        R('span',{style:{flex:1}}),
        rv.authentic_data?R('span',{style:{color:'var(--ok)'}},'AD'):null,
        rv.rcode?R('span',{style:{fontFamily:mono,fontWeight:400,color:'var(--fg2)'}},rv.rcode):null
      ),
      rv.error?R('div',{style:{fontSize:12.5,color:'var(--block)'}},String(rv.error))
      :rvRows.length===0?R('div',{style:{fontSize:12.5,color:'var(--muted)'}},this.t('응답 레코드가 없습니다'))
      :R('div',{},...rvRows.map((a,i)=>row(i,
          R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--muted)',minWidth:52}},String(a.type||'')),
          R('span',{style:{flex:1,fontFamily:mono,fontSize:12.5,color:'var(--fg)',wordBreak:'break-all'}},String(a.data||'')),
          R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--muted)'}},a.ttl!=null?a.ttl+'s':'')
        )))
    );
    return R('div',{},head,verdict,stages,answers||null);
  }
}
