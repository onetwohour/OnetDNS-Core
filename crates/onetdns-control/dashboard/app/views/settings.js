const GROUP_ORDER = ['general','network','listen','security','upstream','recursion','query','policy','cache','filtering','dnssec','tls','acme','authority','dhcp','cluster','control','other'];
// 전용 편집 화면이 따로 있는 설정과 그 화면. '전체 설정' 목록에서는 빼되 검색에는
// 남겨 어디서 바꾸는지 알려 준다. 값은 화면 id이거나 설정 화면 안의 '빠른 설정'이다.
const DEDICATED_HOME = {
  upstreams:'upstreams', upstream_urls:'upstreams', root_hints:'upstreams', upstream_strategy:'upstreams',
  backend:'upstreams', dnssec:'upstreams', recurse_opportunistic_encryption:'upstreams', split_default:'upstreams', split_recurse:'upstreams', split_forward:'upstreams',
  listen:'encryption', listen_dot:'encryption', listen_doh:'encryption', listen_doq:'encryption',
  listen_doh3:'encryption', listen_dnscrypt:'encryption',
  blocklist_urls:'lists',
  safe_search:'services', safe_browsing:'services', parental_control:'services',
  cache_size:'settings-quick', min_ttl:'settings-quick', max_ttl:'settings-quick', neg_min_ttl:'settings-quick',
  neg_max_ttl:'settings-quick', query_timeout_secs:'settings-quick', max_inflight:'settings-quick',
  edns_buffer_size:'settings-quick', cache_shards:'settings-quick', serve_stale_secs:'settings-quick',
  serve_expired_reply_ttl:'settings-quick', prefetch_interval_secs:'settings-quick', prefetch_min_hits:'settings-quick',
  prefetch_ttl_pct:'settings-quick', blocked_response_ttl:'settings-quick', recursion_limit:'settings-quick',
  cname_limit:'settings-quick', dname_limit:'settings-quick', prefetch:'settings-quick',
  serve_stale_refresh:'settings-quick', cache_enabled:'settings-quick', sharded_cache:'settings-quick',
  rrset_roundrobin:'settings-quick', aggressive_nsec:'settings-quick', dnssec_strict:'settings-quick',
  deny_any:'settings-quick', minimal_responses:'settings-quick', harden_below_nxdomain:'settings-quick',
  rebind_protection:'settings-quick', hide_identity:'settings-quick', hide_version:'settings-quick',
  track_rule_hits:'settings-quick', block_response:'settings-quick',
  rewrites:'lists', clients:'clients', control_admin_tokens:'tokens', control_readonly_tokens:'tokens'
};

class SettingsView extends View {
  icon='settings';
  reads=['/v1/config'];
  title(){ return this.t('설정'); }
  subtitle(){ return this.t('DNS 서버 설정'); }
  help(){ return this.t('DNS 서버 설정'); }
  initial(){
    return {
      cfg:{ cacheSize:0, ttlMin:0, ttlMax:0, negTtl:0, blockMode:'nxdomain', edns:false, prefetch:false, upstreamTimeout:0, serveStale:false, cacheEnabled:true, recursionLimit:0, cnameLimit:8, dnameLimit:8 },
      quickSettingsOpen:true,cfgCat:'',diff:null,configValid:null,forms:{config:'',cfgSearch:''}
    };
  }
  fromConfig(c,s){
    const num=settingNumber,bool=settingBool;
    return {cfg:{...s.cfg,cacheSize:num(c.cache_size,s.cfg.cacheSize),ttlMin:num(c.min_ttl,s.cfg.ttlMin),ttlMax:num(c.max_ttl,s.cfg.ttlMax),
      negTtl:num(c.neg_min_ttl,s.cfg.negTtl),blockMode:({nxdomain:'nxdomain',zeroip:'zero_ip',refused:'refused',custom:'custom'}[String(c.block_response||'').replace(/_/g,'').toLowerCase()]||s.cfg.blockMode),edns:num(c.edns_buffer_size,1)>0,
      prefetch:bool(c.prefetch),upstreamTimeout:num(c.query_timeout_secs,3),serveStale:num(c.serve_stale_secs,0)>0,
      negMaxTtl:num(c.neg_max_ttl,86400),maxInflight:num(c.max_inflight,0),ednsBuf:num(c.edns_buffer_size,1232),cacheShards:num(c.cache_shards,0),
      serveStaleSecs:num(c.serve_stale_secs,0),staleReplyTtl:num(c.serve_expired_reply_ttl,30),prefetchInterval:num(c.prefetch_interval_secs,0),
      prefetchMinHits:num(c.prefetch_min_hits,0),prefetchTtlPct:num(c.prefetch_ttl_pct,0),blockedTtl:num(c.blocked_response_ttl,0),recursionLimit:num(c.recursion_limit,0),cnameLimit:num(c.cname_limit,8),dnameLimit:num(c.dname_limit,8),
      serveStaleRefresh:bool(c.serve_stale_refresh),cacheEnabled:(c.cache_enabled==null?true:bool(c.cache_enabled)),shardedCache:bool(c.sharded_cache),rrsetRoundrobin:bool(c.rrset_roundrobin),aggressiveNsec:bool(c.aggressive_nsec),
      dnssecStrict:bool(c.dnssec_strict),denyAny:bool(c.deny_any),minimalResponses:bool(c.minimal_responses),hardenBelowNx:bool(c.harden_below_nxdomain),
      rebindProtection:bool(c.rebind_protection),hideIdentity:bool(c.hide_identity),hideVersion:bool(c.hide_version),trackRuleHits:bool(c.track_rule_hits)}};
  }
  toggleQuickSettings=()=>this.setState(s=>({quickSettingsOpen:!s.quickSettingsOpen}));
  setCfgNum=(sk,ck)=>(e)=>{const raw=e.target.value;if(raw===''){this.setState(state=>({cfg:{...state.cfg,[sk]:''}}));return;}const n=Number(raw);if(!Number.isSafeInteger(n))return;this.setState(state=>({cfg:{...state.cfg,[sk]:n}}));this.app.config.stageConfig({[ck]:n});};
  toggleCfgKey=(sk,ck,toCfg)=>()=>{const en=!this.state.cfg[sk];this.setState(state=>({cfg:{...state.cfg,[sk]:en}}));this.app.config.stageConfig({[ck]:toCfg?toCfg(en):en});};
  setBlockMode=(m)=>()=>{this.setState(state=>({cfg:{...state.cfg,blockMode:m}}));this.app.config.stageConfig({block_response:m});};
  schemaToggle=(key)=>()=>{const cur=this.app.config.schemaVal(key);this.app.config.stageConfig({[key]:!(cur===true||cur==='true')});};
  /**
   * 비운 입력란은 빈 문자열이 아니라 항목 삭제(null)로 보낸다. 빈 문자열은 정수가 아니어서 설정
   * 전체가 거부된다. 항목을 지우면 기본값으로 돌아간다.
   */
  schemaSetNum=(key)=>(e)=>{const raw=String(e.target.value);this.app.config.stageConfig({[key]:raw===''?null:raw});};
  schemaCommitNum=(key)=>(e)=>{const raw=String(e.target.value).trim();if(raw==='')return;const n=Number(raw);if(!Number.isSafeInteger(n))return this.toastMsg('정수를 입력하세요',true);this.app.config.stageConfig({[key]:n});};
  /** Typing pins the unit shown, so the box does not switch units mid-edit. */
  unitInput(key,units,value,stage){
    const [suffix,factor]=this.app.config.unitStep(key,units,value),typed=(this.state.unitText||{})[key],v=Number(value);
    const text=typed!=null?typed:value==null||value===''?'':Number.isSafeInteger(v)?String(v/factor):String(value);
    const set=(raw,size)=>{const s=String(raw).trim();if(s==='')return stage(null);if(!/^\d+$/.test(s))return;const n=Number(s)*size;if(Number.isSafeInteger(n))stage(n);};
    return {
      value:text,
      onInput:(e)=>{const raw=e.target.value;this.setState(st=>({unitPick:{...st.unitPick,[key]:suffix},unitText:{...st.unitText,[key]:raw}}));set(raw,factor);},
      onBlur:(e)=>{const raw=String(e.target.value).trim();this.setState(st=>{const unitText={...st.unitText};delete unitText[key];return {unitText};});if(raw!==''&&!/^\d+$/.test(raw))this.toastMsg('정수를 입력하세요',true);},
      unitDd:this.app.mkDropdown('unit_'+key,suffix,units.map(([name])=>[name,this.unitName(name)]),(name)=>{const unit=units.find(([u])=>u===name);if(!unit)return;this.setState(st=>({unitPick:{...st.unitPick,[key]:name}}));if(text!=='')set(text,unit[1]);})
    };
  }
  // 비밀 설정은 기존 값을 화면에 되돌려주지 않으므로, 빈 입력란은 "지운다"가 아니라
  // "바꾸지 않는다"로 해석해 draft에서 제외한다.
  schemaSetSecret=(key)=>(e)=>{const v=e.target.value;if(v===''){this.app.config.unstageConfig(key);}else{this.app.config.stageConfig({[key]:v});}};
  /**
   * 기본값이 없는 항목(nullable)의 입력란을 비우면 항목 삭제(null)로 보낸다. 빈 호스트나 빈 경로를
   * 저장하면 설정 전체가 거부된다. 기본값이 있는 항목은 빈 문자열도 값이므로 그대로 보낸다.
   */
  schemaSetStr=(fd)=>(e)=>{const v=e.target.value;this.app.config.stageConfig({[fd.key]:v===''&&fd.nullable===true?null:v});};
  schemaCommitStr=(key)=>(e)=>{if(e.target.value!=='')this.app.config.stageConfig({[key]:e.target.value});};
  enumText(fd,value){ const maps=fd&&fd.enum_labels_i18n,lang=this.state.lang; return (maps&&maps[lang]&&maps[lang][value])||String(value); }
  unitLabel(unit){ const u=String(unit||''); const map={seconds:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},bytes:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'},entries:{ko:'항목',en:'entries',ja:'件',zh:'项'},hits:{ko:'적중',en:'hits',ja:'ヒット',zh:'次命中'},hops:{ko:'단계',en:'hops',ja:'段階',zh:'跳'},threads:{ko:'스레드',en:'threads',ja:'スレッド',zh:'线程'},qps:{ko:'초당 건수',en:'queries/sec',ja:'件/秒',zh:'次/秒'},queries:{ko:'질의',en:'queries',ja:'クエリ',zh:'次查询'},shards:{ko:'분할',en:'partitions',ja:'分割',zh:'分区'},referrals:{ko:'단계',en:'referrals',ja:'段階',zh:'次委派'},'%':{ko:'%',en:'%',ja:'%',zh:'%'}}; return (map[u]&&map[u][this.state.lang])||u; }
  unitName(suffix){ const map={ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},s:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},m:{ko:'분',en:'minutes',ja:'分',zh:'分钟'},h:{ko:'시간',en:'hours',ja:'時間',zh:'小时'},d:{ko:'일',en:'days',ja:'日',zh:'天'},B:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'}}; return (map[suffix]&&map[suffix][this.state.lang])||suffix; }
  schemaApplyMode(key){ if((this.state.schemaHot||[]).includes(key))return 'hot';if((this.state.schemaConditional||[]).includes(key))return 'conditional';return 'restart'; }
  // 거의 모든 설정이 무중단이다. 배지는 재시작할 수 있는 것에만 하나 붙인다.
  schemaApplyMeta(key){ return this.schemaApplyMode(key)==='hot'?{label:'',color:''}:{label:this.t('서비스 다시 시작'),color:'var(--block)'}; }
  settingHelp(fd){
    const localized=this.app.config.fieldText(fd,'description');
    return localized||this.t('이 설정에 대한 설명이 없습니다.');
  }
  buildSchemaGroups(){
    const q=(this.state.forms.cfgSearch||'').trim().toLowerCase();
    const raw=this.state.cfgRaw||{};
    const norm=(x)=>String(x==null?'':x).replace(/_/g,'').toLowerCase();
    const groups={},order=[],rank={},elsewhere=[];
    for(const fd of (this.state.schema||[])){
      const label=this.app.config.fieldText(fd,'label')||fd.key,help=this.settingHelp(fd),group=this.app.config.fieldText(fd,'group')||fd.group,apply=this.schemaApplyMeta(fd.key);
      const hit=!q || fd.key.toLowerCase().indexOf(q)>=0 || label.toLowerCase().indexOf(q)>=0 || help.toLowerCase().indexOf(q)>=0;
      const home=DEDICATED_HOME[fd.key];
      if(home){ if(q&&hit)elsewhere.push(this.dedicatedHint(fd.key,label,help,home)); continue; }
      if(!hit) continue;
      const cur=raw[fd.key];
      const secret=fd.sensitive===true||fd.write_only===true||(fd.kind==='string'&&/(?:secret|password|token|private_key)$/i.test(fd.key));
      const editable=fd.editable!==false&&!fd.write_only?true:fd.editable!==false;
      const pending=(this.state.configStatus&&Array.isArray(this.state.configStatus.changed_keys)&&this.state.configStatus.changed_keys.includes(fd.key));
      const row={key:fd.key,label,help,unit:this.unitLabel(fd.unit||''),applyLabel:apply.label,applyColor:apply.color,pending,pendingLabel:this.t('파일에서 변경됨'),isBool:fd.kind==='bool'&&editable,isNum:fd.kind==='int'&&editable,isStr:fd.kind==='string'&&!secret&&editable,isSecret:secret&&editable,isEnum:fd.kind==='enum'&&editable,isArr:fd.kind==='array'&&editable,isTable:fd.kind==='table'||!editable,isReadonly:!editable};
      if(fd.kind==='bool'){ const on=(cur===true||cur==='true'); row.boolValue=on; row.toggleLabel=this.tr(on?'{label} 끄기':'{label} 켜기',{label}); Object.assign(row,switchStyle(on,SWITCH,'var(--accent)','var(--border)')); row.onToggle=this.schemaToggle(fd.key); }
      else if(fd.kind==='int'){
        const units=Array.isArray(fd.units)?fd.units:[];
        if(units.length){ const u=this.unitInput(fd.key,units,cur,(n)=>this.app.config.stageConfig({[fd.key]:n})); row.value=u.value; row.onInput=u.onInput; row.onBlur=u.onBlur; row.unitDd=u.unitDd; }
        else { row.value=(cur==null?'':String(cur)); row.onInput=this.schemaSetNum(fd.key); row.onBlur=this.schemaCommitNum(fd.key); row.plainUnit=true; }
      }
      else if(fd.kind==='string'){
        // 비밀 설정은 저장된 값을 절대 돌려주지 않되, 이번에 입력 중인 draft 값은 유지한다.
        // 항상 ''로 고정하면 controlled input이라 타이핑 직후 리렌더에서 지워져 수정 자체가 불가능하다.
        row.value=secret?String((this.state.configDraft||{})[fd.key]??''):(cur==null||cur==='null'?'':String(cur));
        row.onInput=secret?this.schemaSetSecret(fd.key):this.schemaSetStr(fd);
        row.onBlur=this.schemaCommitStr(fd.key);
      }
      else if(fd.kind==='enum'){ const opts=Array.isArray(fd.enum_values)?fd.enum_values:String(fd.meta||'').split('|').filter(Boolean); const cv=norm(cur); const sel=(opts.find(o=>norm(o)===cv)||opts[0]||''); row.dd=this.app.mkDropdown('cfgenum_'+fd.key,sel,opts.map(o=>[o,this.enumText(fd,o)]),(v)=>this.app.config.stageConfig({[fd.key]:v})); }
      else if(fd.kind==='array'&&editable){row.value=(Array.isArray(cur)?cur.join(String.fromCharCode(10)):'');const ints=fd.items==='int';row.onInput=this.app.config.schemaSetArr(fd.key,ints);row.onBlur=this.app.config.schemaCommitArr(fd.key,ints);}else if(fd.kind==='table'||!editable){row.readonlyValue=this.t('여기서는 바꿀 수 없습니다');}
      if(!groups[group]){ groups[group]=[]; order.push(group); rank[group]=GROUP_ORDER.indexOf(fd.group); }
      groups[group].push(row);
    }
    const at=g=>rank[g]<0?GROUP_ORDER.length:rank[g];
    order.sort((a,b)=>at(a)-at(b));
    return {groups:order.map(name=>({name,fields:groups[name]})),elsewhere};
  }
  /**
   * 전용 화면에서 관리하는 설정을 검색 결과에 알려 준다. 이 목록이 없으면 검색이
   * 화면 절반만 뒤지고도 "없다"고 답한다.
   */
  dedicatedHint(key,label,help,home){
    const quick=home==='settings-quick',name=quick?this.t('빠른 설정'):this.app.views[home].title();
    return {key,label,help,
      whereLabel:name,
      goLabel:quick?this.t('빠른 설정 열기'):this.tr('{name} 화면으로 이동',{name}),
      onGo:quick?this.openQuickSettings:this.app.go(home)};
  }
  openQuickSettings=()=>this.setState({quickSettingsOpen:true});
  /**
   * 검증 결과와 비교 결과는 그 결과를 낸 입력에만 해당한다. 입력이 바뀐 뒤에도 남겨 두거나
   * 늦게 도착한 이전 입력의 응답을 보여 주면, 고친 입력이 여전히 틀렸다고 읽힌다.
   */
  onConfigText=(e)=>{const val=e.target.value;this.setState(s=>({forms:{...s.forms,config:val},configValid:null,diff:null}));};
  validateConfig=()=>{ const text=this.state.forms.config||''; this.apiSend('/v1/config/validate','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; this.setState({configValid:r.ok?this.t('설정이 유효합니다'):(this.t('설정이 유효하지 않습니다')+': '+this.errorText(r))}); this.toastMsg(r.ok?'검증 통과':'검증 실패',!r.ok); }); };
  diffConfig=()=>{ const text=this.state.forms.config||''; this.apiSend('/v1/config/diff','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; if(r.ok&&r.body){const restart=!!r.body.restart_required,effective=r.body.effective_changed||[];this.setState({diff:{addedLabels:this.app.config.configLabels(r.body.added),removedLabels:this.app.config.configLabels(r.body.removed),changedLabels:this.app.config.configLabels(r.body.changed),effectiveLabels:this.app.config.configLabels(effective),restartRequired:restart,hotOnly:effective.length>0&&!restart,hasEffectiveChanges:effective.length>0,noEffectiveChanges:effective.length===0}});} this.toastMsg(r.ok?'변경 비교를 마쳤습니다':'변경 내용을 비교하지 못했습니다',!r.ok); }); };
  applyConfig=async()=>{const text=this.state.forms.config||'';const preview=await this.apiSend('/v1/config/diff','POST',text);if(!preview.ok){this.toastMsg(this.t('변경 내용을 비교하지 못했습니다')+': '+this.errorText(preview),true);return;}if(preview.body&&preview.body.restart_required&&!await this.app.config.confirmServiceRestart(preview.body.service_restart||[]))return;const r=await this.apiSend('/v1/config/apply','POST',text);this.setState({diff:null,configValid:null});const m=r.body&&r.body.mode;if(r.ok&&m==='service_restart')this.app.stream.expectRestart();const msg=m==='hot_reload'?'설정을 바로 적용했습니다 (서비스 재시작 없음)':m==='service_restart'?'설정을 반영하고 DNS 서비스를 다시 시작했습니다':m==='no_change'?'변경된 설정이 없습니다':'설정을 적용했습니다';this.toastMsg(r.ok?msg:(this.t('적용 실패')+': '+this.errorText(r)),!r.ok);if(r.ok)await this.app.config.loadConfigState();};
  rollbackConfig=()=>{ this.apiSend('/v1/config/rollback','POST').then(r=>{const m=r.body&&r.body.mode;if(r.ok&&m==='service_restart')this.app.stream.expectRestart();this.toastMsg(r.ok?(m==='hot_reload'?'직전 설정으로 바로 되돌렸습니다':m==='service_restart'?'이전 설정으로 되돌리고 DNS 서비스를 다시 시작했습니다':'직전 저장본으로 되돌렸습니다'):'되돌리기 실패',!r.ok);}); };
  vals(){
    const s=this.state;
    const diff=s.diff;
    const c=s.cfg;
    const numSpec=[
      ['cacheSize','cache_size','캐시 항목 수','entries'],
      ['ttlMin','min_ttl','최소 TTL','seconds'],
      ['ttlMax','max_ttl','최대 TTL','seconds'],
      ['negTtl','neg_min_ttl','부정 응답 TTL','seconds'],
      ['negMaxTtl','neg_max_ttl','최대 부정 응답 TTL','seconds'],
      ['upstreamTimeout','query_timeout_secs','업스트림 DNS 서버 응답 대기 시간','seconds'],
      ['maxInflight','max_inflight','최대 동시 질의','queries'],
      ['ednsBuf','edns_buffer_size','EDNS 버퍼','bytes'],
      ['cacheShards','cache_shards','캐시 분할 수','shards'],
      ['serveStaleSecs','serve_stale_secs','만료된 캐시 제공 기간','seconds'],
      ['staleReplyTtl','serve_expired_reply_ttl','만료 응답 TTL','seconds'],
      ['prefetchInterval','prefetch_interval_secs','사전 갱신 점검 주기','seconds'],
      ['prefetchMinHits','prefetch_min_hits','사전 갱신 최소 적중 횟수','hits'],
      ['prefetchTtlPct','prefetch_ttl_pct','사전 갱신 시작 시점','%'],
      ['blockedTtl','blocked_response_ttl','차단 응답 TTL','seconds'],
      ['recursionLimit','recursion_limit','위임 추적 한계','referrals'],
      ['cnameLimit','cname_limit','CNAME 추적 한계','hops'],
      ['dnameLimit','dname_limit','DNAME 추적 한계','hops']
    ];
    const cfgNums=numSpec.map(([sk,ck,label,unit])=>{
      const fd=(s.schema||[]).find(x=>x.key===ck)||{key:ck,label,kind:'int',meta:unit},units=Array.isArray(fd.units)?fd.units:[];
      const row={label:this.app.config.fieldText(fd,'label')||this.t(label),help:this.settingHelp(fd)};
      if(!units.length)return {...row,unit:this.unitLabel(unit),value:(c[sk]==null?'':String(c[sk])),onInput:this.setCfgNum(sk,ck)};
      const u=this.unitInput(ck,units,c[sk],(n)=>{this.setState(state=>({cfg:{...state.cfg,[sk]:n==null?'':n}}));if(n!=null)this.app.config.stageConfig({[ck]:n});});
      return {...row,unit:'',value:u.value,onInput:u.onInput,onBlur:u.onBlur,unitDd:u.unitDd};
    });
    const blockModes=[['nxdomain','NXDOMAIN','존재하지 않는 도메인으로 응답'],['zero_ip','영 주소','0.0.0.0 / :: 로 응답'],['refused','REFUSED','질의 자체를 거부']].map(([m,label,desc])=>({m,label:this.t(label),desc:this.t(desc),on:c.blockMode===m,onClick:this.setBlockMode(m),
      style:`flex:1;text-align:left;padding:11px 13px;border-radius:3px;cursor:pointer;font:inherit;border:1.5px solid ${c.blockMode===m?'var(--accent)':'var(--border)'};background:${c.blockMode===m?'var(--accent-bg)':'var(--surface)'}`}));
    const boolSpec=[
      ['cacheEnabled','응답 캐시','해석 결과를 캐싱해 반복 질의를 가속','cache_enabled'],
      ['edns','EDNS(0)','확장 DNS 옵션 지원','edns_buffer_size',en=>en?1232:0],
      ['prefetch','만료 전 사전 갱신','인기 레코드를 만료 전 미리 갱신','prefetch'],
      ['serveStale','만료된 캐시 응답 제공','업스트림 DNS 서버 장애 시 만료된 캐시 응답 제공','serve_stale_secs',en=>en?86400:0],
      ['serveStaleRefresh','만료 응답 제공 후 즉시 갱신','만료 응답을 먼저 제공하고 별도 작업으로 갱신','serve_stale_refresh'],
      ['shardedCache','분할 캐시','응답 캐시를 여러 구역으로 나눠 동시 처리 성능 향상','sharded_cache'],
      ['rrsetRoundrobin','RRSet 순환 분배','응답 레코드 순서 회전','rrset_roundrobin'],
      ['aggressiveNsec','NSEC 기반 부재 응답 재사용','검증한 NSEC 범위로 없는 이름에 즉시 응답','aggressive_nsec'],
      ['dnssecStrict','엄격한 DNSSEC 검증','서명 검증에 실패한 응답을 SERVFAIL로 거부','dnssec_strict'],
      ['denyAny','ANY 질의 거부','ANY 타입 질의 차단','deny_any'],
      ['minimalResponses','최소 응답','부가 섹션 최소화','minimal_responses'],
      ['hardenBelowNx','존재하지 않는 이름의 하위 질의 차단','없는 이름의 하위 질의를 업스트림 서버로 보내지 않음','harden_below_nxdomain'],
      ['rebindProtection','DNS 리바인딩 보호','공개 도메인의 응답에 포함된 사설·루프백 주소 제거','rebind_protection'],
      ['hideIdentity','신원 숨김','CHAOS id.server 차단','hide_identity'],
      ['hideVersion','버전 숨김','CHAOS version.bind 차단','hide_version'],
      ['trackRuleHits','규칙별 적중 횟수 기록','규칙별 적중 횟수','track_rule_hits']
    ];
    const cfgToggles=boolSpec.map(([sk,label,desc,ck,toCfg])=>{const on=!!c[sk];return {label:this.t(label),desc:this.t(desc),on,toggleLabel:this.tr(on?'{label} 끄기':'{label} 켜기',{label:this.t(label)}),onToggle:this.toggleCfgKey(sk,ck,toCfg),...switchStyle(on,SWITCH)};});
    const _built=this.buildSchemaGroups();
    const _sg=_built.groups;
    const schemaElsewhere=_built.elsewhere;
    const _searching=(s.forms.cfgSearch||'').trim().length>0;
    const _cats=_sg.map(g=>g.name);
    let _activeCat=s.cfgCat;
    if(_cats.indexOf(_activeCat)<0)_activeCat=_cats[0]||'';
    const schemaShown=(_searching?_sg:_sg.filter(g=>g.name===_activeCat)).map(g=>({name:g.name,fields:g.fields,showHeader:_searching}));
    const schemaCount=_sg.reduce((a,g)=>a+g.fields.length,0);
    const schemaHasElsewhere=schemaElsewhere.length>0;
    const schemaNoMatch=_searching&&schemaCount===0&&!schemaHasElsewhere;
    return {
      isSettings:true,
      onConfigText:this.onConfigText,
      quickSettingsOpen:s.quickSettingsOpen, quickSettingsRotation:s.quickSettingsOpen?180:0, toggleQuickSettings:this.toggleQuickSettings,
      cfgNums, blockModes, cfgToggles,
      schemaShown, schemaCount, schemaElsewhere, schemaHasElsewhere, schemaNoMatch,
      cfgCatDD:this.app.mkDropdown('cfgCat',_activeCat,_cats.map(c=>[c,c]),(v)=>this.setState({cfgCat:v})),
      validateConfig:this.validateConfig, diffConfig:this.diffConfig, applyConfig:this.applyConfig, rollbackConfig:this.rollbackConfig,
      configValid:s.configValid, diff
    };
  }
}
