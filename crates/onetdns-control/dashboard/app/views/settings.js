const GROUP_ORDER = ['general','network','listen','security','upstream','recursion','query','policy','cache','filtering','dnssec','tls','acme','authority','dhcp','cluster','control','other'];
const QUICK_NUMBERS = ['cache_size','min_ttl','max_ttl','neg_min_ttl','neg_max_ttl','query_timeout_secs','max_inflight','edns_buffer_size','cache_shards','serve_stale_secs','serve_expired_reply_ttl','prefetch_interval_secs','prefetch_min_hits','prefetch_ttl_pct','blocked_response_ttl','recursion_limit','cname_limit','dname_limit'];
const QUICK_SWITCHES = ['cache_enabled','prefetch','serve_stale_refresh','sharded_cache','rrset_roundrobin','aggressive_nsec','dnssec_strict','deny_any','minimal_responses','harden_below_nxdomain','rebind_protection','hide_identity','hide_version','track_rule_hits'];
// 전용 편집 화면이 따로 있는 설정과 그 화면. '전체 설정' 목록에서는 빼되 검색에는
// 남겨 어디서 바꾸는지 알려 준다. 값은 화면 id이거나 설정 화면 안의 '빠른 설정'이다.
const DEDICATED_HOME = {
  upstreams:'upstreams', upstream_urls:'upstreams', root_hints:'upstreams', upstream_strategy:'upstreams',
  backend:'upstreams', dnssec:'upstreams', recurse_opportunistic_encryption:'upstreams', split_default:'upstreams', split_recurse:'upstreams', split_forward:'upstreams',
  listen:'encryption', listen_dot:'encryption', listen_doh:'encryption', listen_doq:'encryption',
  listen_doh3:'encryption', listen_dnscrypt:'encryption',
  blocklist_urls:'lists',
  safe_search:'services', safe_browsing:'services', parental_control:'services',
  rewrites:'lists', clients:'clients', control_admin_tokens:'tokens', control_readonly_tokens:'tokens',
  ...Object.fromEntries([...QUICK_NUMBERS,...QUICK_SWITCHES,'block_response'].map(key=>[key,'settings-quick']))
};
// The label of the switch that turns serve_stale_secs on and off.
const SERVE_STALE = '만료된 캐시 응답 제공';

class SettingsView extends View {
  icon='settings';
  reads=['/v1/config'];
  title(){ return this.t('설정'); }
  subtitle(){ return this.t('DNS 서버 설정'); }
  help(){ return this.t('DNS 서버 설정'); }
  initial(){ return {quickSettingsOpen:true,cfgCat:'',diff:null,configValid:null,forms:{config:'',cfgSearch:''}}; }
  reset(){ this._staleSecs=0; }
  opened(){ this.setState({typing:{}});if(!this.state.schema.length)this.app.config.loadSchema();if(!this.state.cfgSaved)this.app.config.loadConfigState(); }
  toggleQuickSettings=()=>this.setState(s=>({quickSettingsOpen:!s.quickSettingsOpen}));
  stage(key,value){ this.app.config.stageConfig({[key]:value}); }
  setBlockMode=(m)=>()=>this.stage('block_response',m);
  /** A period of 0 turns it off. Turning it on again brings the last period back. */
  toggleServeStale=()=>{
    const secs=Number(this.app.config.setting('serve_stale_secs'))||0,saved=Number(this.state.cfgSaved.serve_stale_secs)||0;
    if(secs>0)this._staleSecs=secs;
    this.stage('serve_stale_secs',secs>0?0:this._staleSecs||saved||86400);
  };
  /** The box for an integer, and the picker of its unit. The number stays when another unit is picked. */
  numberInput(fd,label){
    const key=fd.key,config=this.app.config,value=config.setting(key),[suffix,factor]=config.unitStep(key,fd.units,value);
    const box=config.typedInput(key,value==null?'':Number.isSafeInteger(value)?String(value/factor):String(value),text=>integerOf(text,factor));
    if(!fd.units.length)return box;
    const use=name=>this.setState(s=>({unitPick:{...s.unitPick,[key]:name}}));
    const pick=name=>{
      const n=integerOf(box.value,fd.units.find(([other])=>other===name)[1]);
      use(name);
      if(n!=null)this.stage(key,n);
    };
    return {...box,onInput:e=>{use(suffix);box.onInput(e);},
      unitDd:{...this.picker('unit_'+key,this.tr('{label} 단위',{label}),suffix,fd.units.map(([name])=>[name,this.unitName(name)]),pick),id:'cfg-'+key+'-units'}};
  }
  /**
   * The box for text. A setting without a default is removed when its box is empty, because an empty
   * host or path makes the server refuse the whole configuration.
   */
  textInput(fd){
    const value=this.app.config.setting(fd.key);
    return {value:value==null?'':String(value),placeholder:this.t('(미설정)'),onInput:e=>{const text=e.target.value;this.stage(fd.key,text===''&&fd.nullable?null:text);}};
  }
  // 비밀 설정은 저장된 값을 돌려받지 않으므로 이번에 입력한 초안만 보여 준다. 빈 입력란은
  // "지운다"가 아니라 "바꾸지 않는다"이다.
  secretInput(fd){
    const config=this.app.config;
    return {value:String(this.state.configDraft[fd.key]??''),onInput:e=>{const text=e.target.value;if(text==='')config.unstageConfig(fd.key);else this.stage(fd.key,text);}};
  }
  /** The query log goes to a folder beside the config file unless another is set; an empty path keeps it off the disk. */
  querylogDirInput(fd){
    const box=this.textInput(fd),value=this.app.config.setting(fd.key),kept=value!=='';
    return {...box,placeholder:this.t('(기본 폴더)'),hasStore:true,kept,...switchStyle(kept,SWITCH,'var(--accent)','var(--border)'),
      onStore:()=>this.stage(fd.key,kept?'':this.state.cfgSaved[fd.key]||null)};
  }
  enumText(fd,value){ const maps=fd&&fd.enum_labels_i18n,lang=this.state.lang; return (maps&&maps[lang]&&maps[lang][value])||String(value); }
  enumPicker(fd,label){
    const value=this.app.config.setting(fd.key),options=fd.enum_values.map(option=>[option,this.enumText(fd,option)]);
    if(fd.nullable)options.unshift(['',this.t('미지정')]);
    return this.picker('cfgenum_'+fd.key,label,value??'',options,option=>this.stage(fd.key,option===''?null:option));
  }
  unitLabel(unit){ const u=String(unit||''); const map={seconds:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},bytes:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'},entries:{ko:'항목',en:'entries',ja:'件',zh:'项'},hits:{ko:'적중',en:'hits',ja:'ヒット',zh:'次命中'},hops:{ko:'단계',en:'hops',ja:'段階',zh:'跳'},threads:{ko:'스레드',en:'threads',ja:'スレッド',zh:'线程'},qps:{ko:'초당 건수',en:'queries/sec',ja:'件/秒',zh:'次/秒'},'%':{ko:'%',en:'%',ja:'%',zh:'%'}}; return (map[u]&&map[u][this.state.lang])||u; }
  unitName(suffix){ const map={ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},s:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},m:{ko:'분',en:'minutes',ja:'分',zh:'分钟'},h:{ko:'시간',en:'hours',ja:'時間',zh:'小时'},d:{ko:'일',en:'days',ja:'日',zh:'天'},B:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'}}; return (map[suffix]&&map[suffix][this.state.lang])||suffix; }
  schemaApplyMode(key){ if((this.state.schemaHot||[]).includes(key))return 'hot';if((this.state.schemaConditional||[]).includes(key))return 'conditional';return 'restart'; }
  // 거의 모든 설정이 무중단이다. 배지는 재시작할 수 있는 것에만 하나 붙인다.
  schemaApplyMeta(key){ return this.schemaApplyMode(key)==='hot'?{label:'',color:''}:{label:this.t('서비스 다시 시작'),color:'var(--block)'}; }
  settingHelp(fd){
    const localized=this.app.config.fieldText(fd,'description');
    return localized||this.t('이 설정에 대한 설명이 없습니다.');
  }
  /** What every control of a setting shows of it. */
  fieldRow(fd){
    const key=fd.key,label=this.app.config.fieldText(fd,'label')||key,id='cfg-'+key,unit=fd.units.length?'':this.unitLabel(fd.unit);
    const helpId=id+'-help',unitId=id+'-unit';
    return {key,label,id,help:this.settingHelp(fd),helpId,unit,unitId,describedBy:(fd.units.length?id+'-units ':unit?unitId+' ':'')+helpId};
  }
  switchRow(fd){
    const row=this.fieldRow(fd),on=this.app.config.setting(fd.key)===true;
    return {...row,on,toggleLabel:this.tr(on?'{label} 끄기':'{label} 켜기',{label:row.label}),onToggle:()=>this.stage(fd.key,!on),...switchStyle(on,SWITCH,'var(--accent)','var(--border)')};
  }
  serveStaleRow(){
    const on=Number(this.app.config.setting('serve_stale_secs'))>0,label=this.t(SERVE_STALE);
    return {key:'serve_stale',label,help:this.t('업스트림 DNS 서버 장애 시 만료된 캐시 응답 제공'),id:'cfg-serve_stale',helpId:'cfg-serve_stale-help',
      on,toggleLabel:this.tr(on?'{label} 끄기':'{label} 켜기',{label}),onToggle:this.toggleServeStale,...switchStyle(on,SWITCH,'var(--accent)','var(--border)')};
  }
  settingRow(fd){
    const row=this.fieldRow(fd),apply=this.schemaApplyMeta(fd.key),editable=fd.editable!==false,secret=fd.write_only===true;
    const pending=(this.state.configStatus.changed_keys||[]).includes(fd.key);
    Object.assign(row,{applyLabel:apply.label,applyColor:apply.color,pending,pendingLabel:this.t('파일에서 변경됨')});
    if(!editable)return {...row,isTable:true,readonlyValue:this.t('여기서는 바꿀 수 없습니다')};
    if(secret)return {...row,isSecret:true,...this.secretInput(fd)};
    if(fd.kind==='bool')return {...row,...this.switchRow(fd),isBool:true};
    if(fd.kind==='int')return {...row,isNum:true,...this.numberInput(fd,row.label)};
    if(fd.kind==='enum')return {...row,isEnum:true,dd:this.enumPicker(fd,row.label)};
    if(fd.kind==='array')return {...row,isArr:true,...this.app.config.listInput(fd.key)};
    return {...row,isStr:true,kept:true,...(fd.key==='querylog_dir'?this.querylogDirInput(fd):this.textInput(fd))};
  }
  /** The settings that match the search, by group, and those that are changed elsewhere. */
  buildSchemaGroups(){
    const q=this.state.forms.cfgSearch.trim().toLowerCase(),groups=new Map(),elsewhere=[];
    for(const fd of this.state.schema){
      const {label,help}=this.fieldRow(fd),home=DEDICATED_HOME[fd.key];
      const names=[fd.key,label,help,fd.key==='serve_stale_secs'?this.t(SERVE_STALE):''];
      if(q&&!names.some(name=>name.toLowerCase().includes(q)))continue;
      if(home){if(q)elsewhere.push(this.dedicatedHint(fd.key,label,help,home));continue;}
      if(!groups.has(fd.group))groups.set(fd.group,{id:fd.group,name:this.app.config.fieldText(fd,'group'),fields:[]});
      groups.get(fd.group).fields.push(fd);
    }
    const at=({id})=>GROUP_ORDER.includes(id)?GROUP_ORDER.indexOf(id):GROUP_ORDER.length;
    return {groups:[...groups.values()].sort((a,b)=>at(a)-at(b)),elsewhere};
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
      onGo:quick?this.openQuickSetting(key):this.app.go(home)};
  }
  openQuickSetting=(key)=>()=>this.setState({quickSettingsOpen:true},()=>{const el=document.getElementById('cfg-'+key);if(el){el.focus({preventScroll:true});el.scrollIntoView({block:'center'});}});
  /**
   * 검증 결과와 비교 결과는 그 결과를 낸 입력에만 해당한다. 입력이 바뀐 뒤에도 남겨 두거나
   * 늦게 도착한 이전 입력의 응답을 보여 주면, 고친 입력이 여전히 틀렸다고 읽힌다.
   */
  onConfigText=(e)=>{const val=e.target.value;this.setState(s=>({forms:{...s.forms,config:val},configValid:null,diff:null}));};
  validateConfig=()=>{ const text=this.state.forms.config||''; this.apiSend('/v1/config/validate','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; this.setState({configValid:r.ok?this.t('설정이 유효합니다'):(this.t('설정이 유효하지 않습니다')+': '+this.errorText(r))}); this.toastMsg(r.ok?'검증 통과':'검증 실패',!r.ok); }); };
  // 비교는 파일과 실행 중인 설정에 대한 것이라 둘 중 하나가 바뀌면 낡는다.
  diffConfig=()=>{ const {cfgSaved,cfgApplied}=this.state,text=this.state.forms.config||''; this.apiSend('/v1/config/diff','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; if(r.ok&&r.body)this.setState({diff:{cfgSaved,cfgApplied,answer:r.body}}); this.toastMsg(r.ok?'변경 비교를 마쳤습니다':'변경 내용을 비교하지 못했습니다',!r.ok); }); };
  diffModel(){
    const {diff,cfgSaved,cfgApplied}=this.state;
    if(!diff||diff.cfgSaved!==cfgSaved||diff.cfgApplied!==cfgApplied)return null;
    const {added,removed,changed,effective_changed,restart_required}=diff.answer,labels=keys=>this.app.config.configLabels(keys),effective=labels(effective_changed);
    return {addedLabels:labels(added),removedLabels:labels(removed),changedLabels:labels(changed),effectiveLabels:effective,
      restartRequired:!!restart_required,hotOnly:effective.length>0&&!restart_required,hasEffectiveChanges:effective.length>0,noEffectiveChanges:effective.length===0};
  }
  applyConfig=async()=>{const text=this.state.forms.config||'';const preview=await this.apiSend('/v1/config/diff','POST',text);if(!preview.ok){this.toastMsg(this.t('변경 내용을 비교하지 못했습니다')+': '+this.errorText(preview),true);return;}if(preview.body&&preview.body.restart_required&&!await this.app.config.confirmServiceRestart(preview.body.service_restart||[]))return;const r=await this.apiSend('/v1/config/apply','POST',text);this.setState({diff:null,configValid:null});const m=r.body&&r.body.mode;if(r.ok&&m==='service_restart')this.app.stream.expectRestart();const msg=m==='hot_reload'?'설정을 바로 적용했습니다 (서비스 재시작 없음)':m==='service_restart'?'설정을 반영하고 DNS 서비스를 다시 시작했습니다':m==='no_change'?'변경된 설정이 없습니다':'설정을 적용했습니다';this.toastMsg(r.ok?msg:(this.t('적용 실패')+': '+this.errorText(r)),!r.ok);if(r.ok)await this.app.config.loadConfigState();};
  rollbackConfig=async()=>{const r=await this.apiSend('/v1/config/rollback','POST'),m=r.body&&r.body.mode;if(!r.ok)return this.toastMsg(this.t('되돌리기 실패')+': '+this.errorText(r),true);if(m==='service_restart')this.app.stream.expectRestart();this.toastMsg(m==='hot_reload'?'직전 설정으로 바로 되돌렸습니다':m==='service_restart'?'이전 설정으로 되돌리고 DNS 서비스를 다시 시작했습니다':'직전 저장본으로 되돌렸습니다');await this.app.config.loadConfigState();};
  vals(){
    const s=this.state,config=this.app.config,settingsReady=s.schema.length>0&&!!s.cfgSaved;
    const common={
      isSettings:true,settingsReady,
      onConfigText:this.onConfigText,validateConfig:this.validateConfig,diffConfig:this.diffConfig,applyConfig:this.applyConfig,rollbackConfig:this.rollbackConfig,
      configValid:s.configValid,diff:this.diffModel(),
      quickSettingsOpen:s.quickSettingsOpen,quickSettingsRotation:s.quickSettingsOpen?180:0,toggleQuickSettings:this.toggleQuickSettings
    };
    if(!settingsReady)return {...common,cfgNums:[],blockModes:[],cfgToggles:[],schemaShown:[],schemaCount:'',schemaElsewhere:[],schemaHasElsewhere:false,schemaNoMatch:false,schemaHasCats:false,cfgCatDD:null};
    const rows=(keys,row)=>keys.map(key=>config.field(key)).filter(Boolean).map(row);
    const cfgNums=rows(QUICK_NUMBERS,fd=>{const row=this.fieldRow(fd);return {...row,...this.numberInput(fd,row.label)};});
    const cfgToggles=rows(QUICK_SWITCHES,fd=>this.switchRow(fd));
    cfgToggles.splice(2,0,this.serveStaleRow());
    const mode=config.setting('block_response');
    const blockModes=[['nxdomain','NXDOMAIN','존재하지 않는 도메인으로 응답'],['zero_ip','영 주소','0.0.0.0 / :: 로 응답'],['refused','REFUSED','질의 자체를 거부']].map(([m,label,desc])=>({m,label:this.t(label),desc:this.t(desc),on:mode===m,onClick:this.setBlockMode(m),
      style:`flex:1;text-align:left;padding:11px 13px;border-radius:3px;cursor:pointer;font:inherit;border:1.5px solid ${mode===m?'var(--accent)':'var(--border)'};background:${mode===m?'var(--accent-bg)':'var(--surface)'}`}));
    const {groups,elsewhere}=this.buildSchemaGroups(),searching=s.forms.cfgSearch.trim()!=='';
    const open=groups.find(g=>g.id===s.cfgCat)||groups[0];
    const schemaShown=(searching?groups:open?[open]:[]).map(g=>({name:g.name,showHeader:searching,fields:g.fields.map(fd=>this.settingRow(fd))}));
    const found=groups.reduce((n,g)=>n+g.fields.length,0)+elsewhere.length;
    return {
      ...common,
      cfgNums,blockModes,cfgToggles,schemaShown,
      schemaCount:this.tr('{n}개 항목',{n:found.toLocaleString(this.app.language.locale())}),
      schemaElsewhere:elsewhere,schemaHasElsewhere:elsewhere.length>0,schemaNoMatch:searching&&found===0,
      // 검색 결과는 모든 분류를 보여 준다.
      schemaHasCats:!searching,
      cfgCatDD:open?this.picker('cfgCat',this.t('설정 분류'),open.id,groups.map(g=>[g.id,g.name]),id=>this.setState({cfgCat:id})):null
    };
  }
}
