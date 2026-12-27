// What each URL scheme the server takes is called on screen. A plain address is asked over UDP.
const UPSTREAM_PROTOCOLS={udp:'UDP',tcp:'TCP',tls:'DoT',https:'DoH',h3:'DoH3',quic:'DoQ',odoh:'ODoH',ohttp:'OHTTP',sdns:'DNSCrypt'};
function upstreamProtocol(addr){const scheme=/^([a-z0-9]+):\/\//i.exec(addr);return scheme?(UPSTREAM_PROTOCOLS[scheme[1].toLowerCase()]||scheme[1].toUpperCase()):'UDP';}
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
      upstreams:[],encryptedAuthorities:[],rootServers:[],strategy:'parallel',backend:'forward',dnssec:false,authEnc:false,forms:{upAddr:''}
    };
  }
  load(){ return [this.loadUpstreams()]; }
  refresh(){ this.loadUpstreams(true); }
  fromConfig(c,s){
    return {strategy:(c.upstream_strategy||s.strategy),
      backend:(c.backend||s.backend),dnssec:settingBool(c.dnssec),authEnc:settingBool(c.recurse_opportunistic_encryption),
      rootServers:this.rootRows(c.root_hints)};
  }
  upstreamRow=(u)=>{
    const addr=u.addr;
    return {id:u.id,addr,proto:upstreamProtocol(addr),latency:null,status:'unknown',testError:'',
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
    const hintsList=[...new Set(settingList(hints).map(String).filter(Boolean))];
    const configured=new Set(hintsList);
    const useDefaults=hintsList.length===0;
    const canonicalIps=new Set(defaults.map(row=>row[1]));
    const rows=defaults.map(([letter,ip,op])=>({id:'root-'+letter,name:letter+'.ROOT-SERVERS.NET',ip,op,enabled:useDefaults||configured.has(ip),canonical:true}));
    hintsList.filter(ip=>!canonicalIps.has(ip)).forEach(ip=>rows.push({id:'custom-'+ip,name:this.t('사용자 지정 루트'),ip,op:this.t('사용자 설정'),enabled:true,canonical:false}));
    return rows;
  }
  // 사용자가 넣은 루트는 설정 목록에만 있어서 꺼 둘 수 없다. 끄면 다음 조회에서 행이 사라지므로
  // 지우기만 둔다.
  removeRoot=(id)=>async()=>{
    const target=this.state.rootServers.find(r=>r.id===id);
    if(!target||target.canonical)return;
    if(!await this.askConfirm(this.tr('{addr} 주소를 지울까요?',{addr:target.ip})))return;
    // The list may have been read again while the question was open.
    const rows=this.state.rootServers;
    if(rows.some(r=>r.id===id)&&this.applyRootRows(rows.filter(r=>r.id!==id)))this.toastMsg('루트 서버를 지웠습니다. 변경 적용을 눌러야 반영됩니다');
  };
  // An empty list means the built-in servers, so the last one on stays on.
  applyRootRows(next){
    const onRows=next.filter(r=>r.enabled);
    if(!onRows.length){this.toastMsg('루트 서버를 모두 끌 수 없습니다',true);return null;}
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
    if(!hints)return;
    this.toastMsg(hints.length===0?'기본 루트 서버 변경을 미적용 목록에 추가했습니다':this.tr('루트 서버 {count}개 변경을 미적용 목록에 추가했습니다',{count:next.filter(r=>r.enabled).length.toLocaleString(this.app.language.locale())}));
  };
  setSplitDefault=(v)=>()=>{this.app.config.stageConfig({split_default:v});};
  addUpstream=async()=>{
    const sent=this.state.forms.upAddr||'',tokens=[...new Set(sent.split(/[\s,;]+/).map(t=>t.trim()).filter(Boolean))];
    if(!tokens.length)return this.toastMsg(this.t('업스트림 DNS 서버의 IP 주소 또는 URL을 입력하세요'),true);
    const bad=tokens.filter(t=>!validUpstream(t));
    if(bad.length)return this.toastMsg(this.t('올바르지 않은 업스트림 DNS 서버')+': '+bad.join(', '),true);
    const existing=new Set(this.state.upstreams.map(item=>item.addr));
    const fresh=[...new Set(tokens.map(upstreamEntry))].filter(value=>!existing.has(value));
    if(!fresh.length)return this.toastMsg(this.t('이미 등록된 업스트림 DNS 서버입니다'),true);
    const dead=[],alive=[];
    for(const value of fresh){
      const probe=await this.apiSend('/v1/upstreams/test','POST',{addr:value});
      if(probe.ok&&probe.body&&probe.body.ok===true)alive.push(value);
      else dead.push(value+' — '+this.errorText(probe));
    }
    if(!alive.length)return this.toastMsg(this.t('응답하지 않는 업스트림 DNS 서버')+': '+dead.join(', '),true);
    const added=[],refused=[];
    for(const value of alive){
      const result=await this.apiSend('/v1/upstreams','POST',{addr:value});
      if(result.ok)added.push(value);else refused.push(value+' — '+this.errorText(result));
    }
    this._upstreamProbeRun=(this._upstreamProbeRun||0)+1;
    this.clearSent({upAddr:sent});
    await Promise.all([this.app.config.loadConfigState(),this.loadUpstreams()]);
    const parts=[`${this.t('업스트림 DNS 서버를 추가했습니다')} (${added.length})`];
    if(dead.length)parts.push(`${this.t('응답하지 않는 업스트림 DNS 서버')}: ${dead.join(', ')}`);
    if(refused.length)parts.push(`${this.t('추가하지 못한 업스트림 DNS 서버')}: ${refused.join(', ')}`);
    this.toastMsg(parts.join(' · '),dead.length+refused.length>0);
  };
  removeUpstream=(id)=>async()=>{
    const u=this.state.upstreams.find(x=>x.id===id);if(!u||!await this.askConfirm(this.tr('{name} 업스트림 DNS 서버를 삭제하시겠습니까?',{name:u.addr})))return;
    let index=-1;
    const ok=await this.app.api.optimistic('upstreams',{apply:s=>{index=s.upstreams.findIndex(x=>x.addr===u.addr);return {upstreams:s.upstreams.filter(x=>x.addr!==u.addr)};},revert:s=>({upstreams:this.app.api.listInsert(s.upstreams,index,u)}),send:()=>this.apiSend('/v1/upstreams','DELETE',{addr:u.addr}),reload:()=>Promise.all([this.app.config.loadConfigState(),this.loadUpstreams()]),failure:this.t('삭제')+' '+this.t('실패')+': '});
    if(ok){this._upstreamProbeRun=(this._upstreamProbeRun||0)+1;this.toastMsg(this.t('업스트림 DNS 서버를 삭제했습니다'));}
  };
  setStrategy=(v)=>()=>{ this.setState({strategy:v}); this.app.config.cset({upstream_strategy:v}); };
  setBackend=(v)=>()=>{ this.setState({backend:v}); this.app.config.cset({backend:v}); };
  toggleAuthEnc=()=>{ const en=!this.state.authEnc; this.setState({authEnc:en}); this.app.config.cset({recurse_opportunistic_encryption:en}); };
  toggleDnssec=()=>{ const en=!this.state.dnssec; this.setState({dnssec:en}); this.app.config.cset({dnssec:en}); };
  vals(){
    const s=this.state;
    const protoColor={UDP:'var(--muted)',TCP:'var(--muted)',DoH:'var(--accent)',DoH3:'var(--accent)',DoT:'var(--accent)',DoQ:'var(--violet)',ODoH:'var(--accent)',OHTTP:'var(--accent)',DNSCrypt:'var(--violet)'};
    const upstreams=s.upstreams.map(u=>{
      // The latency names its source. A test latency shows once: in the latency column without live
      // traffic, in the stats line with it.
      const live=u.queries>0&&u.ewma!=null,speed=live?Math.round(u.ewma):u.latency;
      const test=u.status==='error'?(u.testError?this.tr('테스트 실패: {error}',{error:this.t(u.testError)}):this.t('테스트 실패')):u.status==='unavailable'?this.t('테스트 미지원'):u.status==='ok'&&live&&u.latency!=null?this.tr('테스트 {ms}ms',{ms:u.latency}):'';
      return {...u, onRemove:this.removeUpstream(u.id),removeLabel:this.tr('{addr} 업스트림 DNS 서버 삭제',{addr:u.addr}),
      protoColor:protoColor[u.proto]||'var(--muted)',
      latColor:speed==null?'var(--muted)':speed<20?'var(--ok)':speed<40?'var(--warn)':'var(--block)',latencyLabel:speed==null?this.t('미측정'):this.tr(live?'평균 {ms}ms':'테스트 {ms}ms',{ms:speed}),statusColor:u.status==='ok'?'var(--ok)':u.status==='error'?'var(--block)':'var(--muted)',
      statsLabel:[u.queries>0?this.tr('{queries} 질의 · 성공 {success}%',{queries:u.queries.toLocaleString(this.app.language.locale()),success:Math.round(u.okCount/u.queries*100)}):'',test].filter(Boolean).join(' · ')};});
    const strategies=[['parallel','병렬','여러 업스트림 DNS 서버 동시 질의, 먼저 온 최종 응답 채택'],['query_statistics','가장 빠른 서버','평균 지연과 최근 실패 기준, 미측정 서버 먼저'],['user_order','순차','앞 서버가 실패하면 다음 서버로 전환'],['round_robin','순환 분배','요청마다 분산']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.strategy===k,onClick:this.setStrategy(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.strategy===k?'var(--accent)':'var(--border)'};background:${s.strategy===k?'var(--accent-bg)':'var(--surface)'}`}));
    const backends=[['forward','업스트림 서버로 전달','지정한 업스트림 DNS 서버로 질의 전달'],['recurse','재귀','루트부터 직접 해석'],['split','분할','도메인별로 전달 또는 직접 해석']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.backend===k,onClick:this.setBackend(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.backend===k?'var(--accent)':'var(--border)'};background:${s.backend===k?'var(--accent-bg)':'var(--surface)'}`}));
    const dnssecSw=switchStyle(s.dnssec,SWITCH_LARGE);
    const authEncSw=switchStyle(s.authEnc,SWITCH_LARGE);
    const encByIp=Object.fromEntries(s.encryptedAuthorities.map(x=>[x.addr,x.protocol==='doq'?'DoQ':'DoT']));
    const splitDef=String(this.app.config.setting('split_default')||'forward').toLowerCase();
    const sdBtn=(val,label)=>({label,onClick:this.setSplitDefault(val),style:`flex:1;padding:9px 12px;border-radius:3px;cursor:pointer;font:inherit;font-size:12.5px;font-weight:600;border:1px solid ${splitDef===val?'var(--accent)':'var(--border)'};background:${splitDef===val?'var(--accent-bg)':'var(--surface)'};color:${splitDef===val?'var(--accent)':'var(--fg2)'}`});
    const splitDefaultBtns=[sdBtn('forward','업스트림 서버로 전달'),sdBtn('recurse','재귀')];
    return {
      isUpstreams:true,
      upstreams, strategies, backends, dnssec:s.dnssec, dnssecTrack:dnssecSw.track, dnssecKnob:dnssecSw.knob, toggleDnssec:this.toggleDnssec, authEnc:s.authEnc, authEncTrack:authEncSw.track, authEncKnob:authEncSw.knob, toggleAuthEnc:this.toggleAuthEnc, addUpstream:this.addUpstream, testUpstreams:this.testUpstreams,
      rootServers:s.rootServers.map(r=>({...r,enc:encByIp[r.ip]||'',onToggle:this.toggleRoot(r.id),toggleLabel:r.name,...switchStyle(r.enabled,SWITCH_SMALL),canRemove:!r.canonical,onRemove:this.removeRoot(r.id),removeLabel:this.tr('{addr} 주소 지우기',{addr:r.ip})})),
      rootActiveLabel:this.tr('{count}개 활성',{count:s.rootServers.filter(r=>r.enabled).length}), isRecursive:s.backend==='recurse'||s.backend==='split', isForwarding:s.backend==='forward'||s.backend==='split',
      isSplit:s.backend==='split', splitDefaultBtns, splitRecurse:this.app.config.listInput('split_recurse'), splitForward:this.app.config.listInput('split_forward')
    };
  }
}
