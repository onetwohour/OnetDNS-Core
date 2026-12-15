class UpstreamsView extends View {
  icon='upstream';
  reads=['/v1/upstreams'];
  // Upstream stats do not come over the stream, so the open view reads them again.
  refreshMs=5000;
  title(){ return this.t('업스트림 DNS 서버'); }
  subtitle(){ return this.t('질의 처리 방식과 서버'); }
  help(){ return this.t('업스트림 DNS 서버와 질의 처리 방식'); }
  initial(){
    return {
      upstreams:[],encryptedAuthorities:[],rootServers:[],strategy:'parallel',backend:'forwarding',dnssec:false,authEnc:false,forms:{upAddr:''}
    };
  }
  load(){ return [this.loadUpstreams()]; }
  opened(){ this.loadUpstreams(); }
  refresh(){ this.loadUpstreams(true); }
  fromConfig(c,s){
    return {strategy:({parallel:'parallel',querystatistics:'fastest',userorder:'sequential',roundrobin:'roundrobin'}[String(c.upstream_strategy||'').replace(/_/g,'').toLowerCase()]||s.strategy),
      backend:({forward:'forwarding',recurse:'recursive',split:'split'}[c.backend]||s.backend),dnssec:settingBool(c.dnssec),authEnc:settingBool(c.recurse_opportunistic_encryption),
      rootServers:this.rootRows(c.root_hints)};
  }
  upstreamRow=(u)=>{
    const addr=u.addr;
    return {id:u.id,addr,proto:/^h3/.test(addr)?'DoH3':/^https/.test(addr)?'DoH':/^tls/.test(addr)?'DoT':/^quic/.test(addr)?'DoQ':'UDP',latency:null,status:'unknown',testError:'',
      queries:Number(u.queries)||0,okCount:Number(u.ok)||0,failCount:Number(u.fail)||0,ewma:u.ewma_ms!=null?Number(u.ewma_ms):null};
  };
  async loadUpstreams(background){
    const fresh=this.app.api.writeGuard('upstreams');
    const [up,enc]=await Promise.all([this.apiGet('/v1/upstreams',background),this.apiGet('/v1/upstreams/authority-encryption',background)]);
    if(enc.ok&&Array.isArray(enc.body))this.setState({encryptedAuthorities:enc.body});
    if(!(up.ok&&Array.isArray(up.body))||!fresh()) return;
    // A reload brings live stats; a test result stays with its address until the next test.
    this.setState(s=>{const tested=new Map(s.upstreams.map(u=>[u.addr,u]));return {upstreams:up.body.map(x=>{const row=this.upstreamRow(x),old=tested.get(row.addr);return old?{...row,status:old.status,latency:old.latency,testError:old.testError}:row;})};});
    return true;
  }
  testUpstreams=async()=>{
    const runId=(this._upstreamProbeRun||0)+1;this._upstreamProbeRun=runId;
    const list=this.state.upstreams.map(u=>({id:u.id,addr:u.addr}));
    for(const u of list){
      const r=await this.apiSend('/v1/upstreams/test','POST',{addr:u.addr});
      if(this._upstreamProbeRun!==runId) return;
      this.setState(s=>({upstreams:s.upstreams.map(x=>{
        if(x.id!==u.id||x.addr!==u.addr)return x;
        if(r.ok&&r.body){const ok=r.body.ok===true;return {...x,status:ok?'ok':'error',latency:ok&&r.body.latency_ms!=null?Number(r.body.latency_ms):null,testError:ok?'':String(r.body.error||'')};}
        return {...x,status:'unavailable',latency:null,testError:''};
      })}));
    }
  };
  rootRows(hints){
    const defaults=[
      ['A','198.41.0.4','Verisign'],['B','199.9.14.201','USC-ISI'],['C','192.33.4.12','Cogent'],
      ['D','199.7.91.13','University of Maryland'],['E','192.203.230.10','NASA Ames'],['F','192.5.5.241','ISC'],
      ['G','192.112.36.4','US DoD (DISA)'],['H','198.97.190.53','US Army (ARL)'],['I','192.36.148.17','Netnod'],
      ['J','192.58.128.30','Verisign'],['K','193.0.14.129','RIPE NCC'],['L','199.7.83.42','ICANN'],['M','202.12.27.33','WIDE']
    ];
    const hintsList=settingList(hints).map(String).filter(Boolean);
    const configured=new Set(hintsList);
    const useDefaults=hintsList.length===0;
    const canonicalIps=new Set(defaults.map(row=>row[1]));
    const rows=defaults.map(([letter,ip,op])=>({id:'root-'+letter,name:letter+'.ROOT-SERVERS.NET',ip,op,enabled:useDefaults||configured.has(ip),canonical:true}));
    hintsList.filter(ip=>!canonicalIps.has(ip)).forEach((ip,index)=>rows.push({id:'custom-'+index+'-'+ip,name:this.t('사용자 지정 루트'),ip,op:this.t('사용자 설정'),enabled:true,canonical:false}));
    return rows;
  }
  // 사용자가 넣은 루트는 목록에서 아예 뺄 수 있어야 한다. 끄기만 되면 다음 조회에서
  // 행이 사라져 지운 것인지 꺼 둔 것인지 알 수 없다.
  removeRoot=(id)=>async()=>{
    const target=this.state.rootServers.find(r=>r.id===id);
    if(!target||target.canonical)return;
    if(!await this.app.confirmDestructive(this.tr('{addr} 주소를 지울까요?',{addr:target.ip})))return;
    this.applyRootRows(this.state.rootServers.filter(r=>r.id!==id));
    this.toastMsg('루트 서버를 지웠습니다. 변경 적용을 눌러야 반영됩니다');
  };
  applyRootRows(next){
    const onRows=next.filter(r=>r.enabled);
    const canonical=next.filter(r=>r.canonical);
    const allCanonicalOn=canonical.length===13&&canonical.every(r=>r.enabled);
    const customOn=next.some(r=>!r.canonical&&r.enabled);
    const hints=allCanonicalOn&&!customOn?[]:onRows.map(r=>r.ip);
    this.setState({rootServers:next});
    this.app.config.stageConfig({root_hints:hints});
    return hints;
  }
  toggleRoot=(id)=>async()=>{ const selected=this.state.rootServers.find(r=>r.id===id); if(!selected)return;
    const next=this.state.rootServers.map(r=>r.id===id?{...r,enabled:!r.enabled}:r);
    const hints=this.applyRootRows(next);
    this.toastMsg(hints.length===0?'기본 루트 서버 변경을 미적용 목록에 추가했습니다':this.tr('루트 서버 {count}개 변경을 미적용 목록에 추가했습니다',{count:next.filter(r=>r.enabled).length.toLocaleString(this.app.language.locale())}));
  };
  setSplitDefault=(v)=>()=>{this.app.config.stageConfig({split_default:v});};
  addUpstream=async()=>{
    const tokens=(this.state.forms.upAddr||'').split(/[\s,;]+/).map(t=>t.trim()).filter(Boolean);
    if(!tokens.length)return this.toastMsg(this.t('업스트림 DNS 서버의 IP 주소 또는 URL을 입력하세요'),true);
    const bad=tokens.filter(t=>!validUpstream(t));
    if(bad.length)return this.toastMsg(this.t('올바르지 않은 업스트림 DNS 서버')+': '+bad.join(', '),true);
    const existing=new Set(this.state.upstreams.map(item=>item.addr));
    const fresh=tokens.filter(value=>!existing.has(value));
    if(!fresh.length)return this.toastMsg(this.t('이미 등록된 업스트림 DNS 서버입니다'),true);
    const dead=[],alive=[];
    for(const value of fresh){
      const probe=await this.apiSend('/v1/upstreams/test','POST',{addr:value});
      if(probe.ok&&probe.body&&probe.body.ok===true)alive.push(value);
      else dead.push(value+' — '+this.errorText(probe));
    }
    if(!alive.length)return this.toastMsg(this.t('응답하지 않는 업스트림 DNS 서버')+': '+dead.join(', '),true);
    const added=[];
    for(const value of alive){
      const result=await this.apiSend('/v1/upstreams','POST',{addr:value});
      if(result.ok)added.push(value);else dead.push(value+' — '+this.errorText(result));
    }
    this._upstreamProbeRun=(this._upstreamProbeRun||0)+1;
    this.setState(s=>({forms:{...s.forms,upAddr:''}}));
    await Promise.all([this.app.config.loadConfigState(),this.loadUpstreams()]);
    this.toastMsg(dead.length?`${this.t('업스트림 DNS 서버를 추가했습니다')} (${added.length}) · ${this.t('응답하지 않는 업스트림 DNS 서버')}: ${dead.join(', ')}`:`${this.t('업스트림 DNS 서버를 추가했습니다')} (${added.length})`,dead.length>0);
  };
  removeUpstream=(id)=>async()=>{
    const u=this.state.upstreams.find(x=>x.id===id);if(!u||!await this.app.confirmDestructive(this.tr('{name} 업스트림 DNS 서버를 삭제하시겠습니까?',{name:u.addr})))return;
    let index=-1;
    const ok=await this.app.api.optimistic('upstreams',{apply:s=>{index=s.upstreams.findIndex(x=>x.addr===u.addr);return {upstreams:s.upstreams.filter(x=>x.addr!==u.addr)};},revert:s=>({upstreams:this.app.api.listInsert(s.upstreams,index,u)}),send:()=>this.apiSend('/v1/upstreams','DELETE',{addr:u.addr}),reload:()=>Promise.all([this.app.config.loadConfigState(),this.loadUpstreams()]),failure:this.t('삭제')+' '+this.t('실패')+': '});
    if(ok){this._upstreamProbeRun=(this._upstreamProbeRun||0)+1;this.toastMsg(this.t('업스트림 DNS 서버를 삭제했습니다'));}
  };
  setStrategy=(v)=>()=>{ this.setState({strategy:v}); this.app.config.cset({upstream_strategy:({parallel:'parallel',fastest:'query_statistics',sequential:'user_order',roundrobin:'round_robin'}[v]||v)}); };
  setBackend=(v)=>()=>{ this.setState({backend:v}); this.app.config.cset({backend:({forwarding:'forward',recursive:'recurse',split:'split'}[v]||v)}); };
  toggleAuthEnc=()=>{ const en=!this.state.authEnc; this.setState({authEnc:en}); this.app.config.cset({recurse_opportunistic_encryption:en}); };
  toggleDnssec=()=>{ const en=!this.state.dnssec; this.setState({dnssec:en}); this.app.config.cset({dnssec:en}); };
  vals(){
    const s=this.state;
    const protoColor={UDP:'var(--muted)',TCP:'var(--muted)',DoH:'var(--accent)',DoH3:'var(--accent)',DoT:'var(--accent)',DoQ:'var(--violet)'};
    const upstreams=s.upstreams.map(u=>{
      // The test latency shows once: in the speed column without live traffic, in the stats line with it.
      const live=u.queries>0&&u.ewma!=null,speed=live?Math.round(u.ewma):u.latency;
      const test=u.status==='error'&&u.testError?this.tr('테스트 실패: {error}',{error:this.t(u.testError)}):u.status==='ok'&&live&&u.latency!=null?this.tr('테스트 {ms}ms',{ms:u.latency}):'';
      return {...u, onRemove:this.removeUpstream(u.id),removeLabel:this.tr('{addr} 업스트림 DNS 서버 삭제',{addr:u.addr}),
      protoColor:protoColor[u.proto]||'var(--muted)',
      latColor:speed==null?'var(--muted)':speed<20?'var(--ok)':speed<40?'var(--warn)':'var(--block)',latencyLabel:speed==null?this.t('미측정'):speed+'ms',statusLabel:this.t(u.status==='ok'?'정상':u.status==='error'?'실패':u.status==='unavailable'?'테스트 미지원':'미측정'),statusColor:u.status==='ok'?'var(--ok)':u.status==='error'?'var(--block)':'var(--muted)',
      statsLabel:[u.queries>0?this.tr('{queries} 질의 · 성공 {success}%',{queries:u.queries.toLocaleString(this.app.language.locale()),success:Math.round(u.okCount/u.queries*100)}):'',test].filter(Boolean).join(' · ')};});
    const strategies=[['parallel','병렬','모든 업스트림 DNS 서버 동시 질의, 최초 응답 채택'],['fastest','가장 빠른 서버','지연 기준 가장 빠른 서버'],['sequential','순차','앞 서버가 실패하면 다음 서버로 전환'],['roundrobin','순환 분배','요청마다 분산']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.strategy===k,onClick:this.setStrategy(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.strategy===k?'var(--accent)':'var(--border)'};background:${s.strategy===k?'var(--accent-bg)':'var(--surface)'}`}));
    const backends=[['forwarding','업스트림 서버로 전달','지정한 업스트림 DNS 서버로 질의 전달'],['recursive','재귀','루트부터 직접 해석'],['split','분할','도메인별로 전달 또는 직접 해석']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.backend===k,onClick:this.setBackend(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.backend===k?'var(--accent)':'var(--border)'};background:${s.backend===k?'var(--accent-bg)':'var(--surface)'}`}));
    const dnssecSw=switchStyle(s.dnssec,SWITCH_LARGE);
    const authEncSw=switchStyle(s.authEnc,SWITCH_LARGE);
    const encByIp=Object.fromEntries(s.encryptedAuthorities.map(x=>[x.addr,x.protocol==='doq'?'DoQ':'DoT']));
    const cfgRaw=s.cfgRaw||{};
    const NL=String.fromCharCode(10);
    const splitDef=String(cfgRaw.split_default||'forward').toLowerCase();
    const sdBtn=(val,label)=>({label,onClick:this.setSplitDefault(val),style:`flex:1;padding:9px 12px;border-radius:3px;cursor:pointer;font:inherit;font-size:12.5px;font-weight:600;border:1px solid ${splitDef===val?'var(--accent)':'var(--border)'};background:${splitDef===val?'var(--accent-bg)':'var(--surface)'};color:${splitDef===val?'var(--accent)':'var(--fg2)'}`});
    const splitDefaultBtns=[sdBtn('forward','업스트림 서버로 전달'),sdBtn('recurse','재귀')];
    const splitRecurseValue=Array.isArray(cfgRaw.split_recurse)?cfgRaw.split_recurse.join(NL):'';
    const splitForwardValue=Array.isArray(cfgRaw.split_forward)?cfgRaw.split_forward.join(NL):'';
    return {
      isUpstreams:true,
      upstreams, strategies, backends, dnssec:s.dnssec, dnssecTrack:dnssecSw.track, dnssecKnob:dnssecSw.knob, toggleDnssec:this.toggleDnssec, authEnc:s.authEnc, authEncTrack:authEncSw.track, authEncKnob:authEncSw.knob, toggleAuthEnc:this.toggleAuthEnc, addUpstream:this.addUpstream, testUpstreams:this.testUpstreams,
      rootServers:s.rootServers.map(r=>({...r,enc:encByIp[r.ip]||'',onToggle:this.toggleRoot(r.id),toggleLabel:this.tr(r.enabled?'{name} 비활성화':'{name} 활성화',{name:r.name}),...switchStyle(r.enabled,SWITCH_SMALL),canRemove:!r.canonical,onRemove:this.removeRoot(r.id),removeLabel:this.tr('{addr} 주소 지우기',{addr:r.ip})})),
      rootActiveLabel:this.tr('{count}개 활성',{count:s.rootServers.filter(r=>r.enabled).length}), isRecursive:s.backend==='recursive'||s.backend==='split', isForwarding:s.backend==='forwarding'||s.backend==='split',
      isSplit:s.backend==='split', splitDefaultBtns, splitRecurseValue, splitForwardValue, onSplitRecurse:this.app.config.schemaSetArr('split_recurse'), onSplitForward:this.app.config.schemaSetArr('split_forward'), onSplitRecurseBlur:this.app.config.schemaCommitArr('split_recurse'), onSplitForwardBlur:this.app.config.schemaCommitArr('split_forward')
    };
  }
}
