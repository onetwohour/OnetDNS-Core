// The settings the server runs with and the changes staged for it.

/** `127.0.0.1:8553`, `[::1]:8553` 꼴의 수신 주소를 나눈다. 서버가 받지 않는 꼴이면 null. */
function listenAddr(value){
  const text=String(value??'').trim();
  const m=/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(text)||/^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(text);
  const port=m?Number(m[2]):-1;
  return port>=0&&port<65536?{host:m[1],port}:null;
}

class Config extends Part {
  initial(){
    return {
      mode:'personal',schema:[],schemaHot:[],schemaConditional:[],cfgRaw:{},cfgApplied:{},unitPick:{},unitText:{},
      configStatus:{in_sync:true,source:'runtime',changed_keys:[],error:null},security:{ anonymize:false, querylog:false },configDraft:{},
      configDraftDirty:{}
    };
  }
  start(){ this.app.every(5000,()=>this.loadConfigStatus()); }
  load(){ return [this.loadSchema(),this.loadConfigState()]; }
  async loadSchema(){const r=await this.apiGet('/v1/config/schema');if(!(r.ok&&r.body&&Array.isArray(r.body.fields)))return false;this.setState({schema:r.body.fields,schemaHot:Array.isArray(r.body.hot_reload_keys)?r.body.hot_reload_keys:[],schemaConditional:Array.isArray(r.body.conditional_hot_reload_keys)?r.body.conditional_hot_reload_keys:[]});return true;}
  async loadConfigState(){
    const fresh=this.app.api.writeGuard('config');
    const [desiredResp,appliedResp,statusResp]=await Promise.all([
      this.apiGet('/v1/config'),this.apiGet('/v1/config/effective'),this.apiGet('/v1/config/status')
    ]);
    const desiredBody=desiredResp.ok&&desiredResp.body&&typeof desiredResp.body==='object'?desiredResp.body:null;
    const desired=desiredBody&&desiredBody._valid!==false?desiredBody:null;
    const applied=appliedResp.ok&&appliedResp.body&&typeof appliedResp.body==='object'?appliedResp.body:null;
    if((!applied&&!desired)||!fresh())return false;
    const c=applied||desired, d=desired||c;
    // 상태 조회가 실패하면 "일치"로 단정하지 않는다 — 확인하지 못했다는 사실을 남겨야
    // 화면이 동기화 상태를 확인한 것처럼 보이지 않는다.
    const status=statusResp.ok&&statusResp.body&&typeof statusResp.body==='object'?statusResp.body:{in_sync:null,check_failed:true,source:'unknown',changed_keys:[],error:this.errorText(statusResp)};
    if(desiredBody&&desiredBody._valid===false&&!status.error)status.error=String(desiredBody._error||this.t('설정 파일을 읽을 수 없습니다.'));
    this.setState(s=>({
      ...Object.assign({},...this.app.parts.map(part=>part.fromConfig(c,s))),
      security:{anonymize:settingBool(c.anonymize_client_ip),querylog:settingBool(c.querylog)},
      mode:(String(c.mode).toLowerCase()==='public'?'public':'personal'),cfgRaw:Object.keys(s.configDraftDirty||{}).length?{...d,...s.configDraft}:d,cfgApplied:c,configStatus:status,
      ...this.restartClassFrom(s,status)
    }));
    this.app.views.encryption.loadListenerStatus();this.app.views.operations.loadAdapters();this.app.views.operations.loadBootService();
    return true;
  }
  async loadConfigStatus(){
    if(!this.state.loggedIn)return;
    const response=await this.apiGet('/v1/config/status');
    if(!(response.ok&&response.body&&typeof response.body==='object')){
      // 폴링 실패도 조용히 넘기지 않는다. 마지막으로 확인된 상태를 그대로 두면
      // 이미 어긋난 설정을 계속 "일치"로 보여 준다.
      this.setState(s=>({configStatus:{...(s.configStatus||{}),in_sync:null,check_failed:true,error:this.errorText(response)}}));
      return;
    }
    const next=response.body, prev=this.state.configStatus||{};
    this.setState(s=>this.restartClassFrom(s,next));
    const a=JSON.stringify(next.changed_keys||[]),b=JSON.stringify(prev.changed_keys||[]);
    if(next.in_sync!==prev.in_sync||next.error!==prev.error||a!==b){
      // 설정 파일이 외부에서 바뀌거나 다른 관리 경로에서 적용된 경우, 상태 배지만
      // 갱신하지 말고 저장값과 실제 적용값을 함께 다시 읽어 화면 전체를 맞춘다.
      await this.loadConfigState();
    }
  }
  /** 반영하기 직전에 상태를 다시 읽어, 파일을 반영하면 서비스를 다시 시작한다는 서버 판정이면 먼저 묻는다. */
  applyDiskConfig=async()=>{
    const status=await this.apiGet('/v1/config/status');
    if(!(status.ok&&status.body&&typeof status.body==='object'))return this.toastMsg(this.t('설정 적용 실패')+': '+this.errorText(status),true);
    if(status.body.restart_required&&!await this.confirmServiceRestart(status.body.service_restart||[]))return;
    const response=await this.apiSend('/v1/config/reload','POST',{});
    if(!response.ok)return this.toastMsg(this.t('설정 적용 실패')+': '+this.errorText(response),true);
    if(response.body&&response.body.restart_required)this.app.stream.expectRestart();
    this.toastMsg(response.body&&response.body.mode==='no_change'?this.t('현재 적용값과 파일 저장값이 일치합니다.'):this.t('설정을 적용했습니다'));
    setTimeout(()=>this.loadConfigState(),900);
  };
  // 속도 제한이 없는 공개 모드가 위험한 것과, 그것을 고를 수 있어야 하는 것은 다른
  // 얘기다. 위험은 서버가 알려 준다. 여기서 막지 않는다.
  toggleMode=async()=>{const cur=this.state.mode,next=cur==='personal'?'public':'personal';
    if(next==='public'&&!await this.app.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    const ok=await this.cset({mode:next},{successMessage:next==='public'?'공개 모드로 전환했습니다':'개인 모드로 전환했습니다',errorPrefix:'모드 변경 실패'});
    if(ok)this.setState({mode:next});else this.setState({mode:cur});
  };
  sameConfigValue(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  stageConfig(obj){
    this.setState(state=>{const draft={...state.configDraft},dirty={...state.configDraftDirty},raw={...state.cfgRaw};
      for(const [key,value] of Object.entries(obj||{})){raw[key]=value;if(this.sameConfigValue(value,state.cfgApplied&&state.cfgApplied[key])){delete draft[key];delete dirty[key];}else{draft[key]=value;dirty[key]=true;}}
      return {cfgRaw:raw,configDraft:draft,configDraftDirty:dirty};});
  }
  schemaVal(key){return this.state.cfgRaw?this.state.cfgRaw[key]:undefined;}
  /** The unit picked for the key while the value divides by it, else the largest unit that does. */
  unitStep(key,units,value){
    const v=Number(value),whole=([,factor])=>Number.isSafeInteger(v)&&v%factor===0;
    const picked=units.find(([suffix])=>suffix===(this.state.unitPick||{})[key]);
    if(picked&&whole(picked))return picked;
    return units.slice().reverse().find(unit=>v>0&&whole(unit))||units[0];
  }
  /** Sends unit settings as "90d", so the config file keeps the unit. */
  unitWire(obj){
    const out={...obj};
    for(const [key,value] of Object.entries(obj||{})){
      const fd=(this.state.schema||[]).find(x=>x.key===key),units=fd&&Array.isArray(fd.units)?fd.units:[];
      if(!units.length||!Number.isSafeInteger(value))continue;
      const [suffix,factor]=this.unitStep(key,units,value);
      if(factor>1)out[key]=String(value/factor)+suffix;
    }
    return out;
  }
  unstageConfig(key){
    this.setState(state=>{
      const draft={...state.configDraft},dirty={...state.configDraftDirty},raw={...state.cfgRaw};
      delete draft[key];delete dirty[key];
      if(state.cfgApplied&&Object.prototype.hasOwnProperty.call(state.cfgApplied,key))raw[key]=state.cfgApplied[key];else delete raw[key];
      return {cfgRaw:raw,configDraft:draft,configDraftDirty:dirty};
    });
  }
  schemaSetArr=(key,ints)=>(e)=>{this.stageConfig({[key]:e.target.value.split(String.fromCharCode(10)).map(x=>ints&&/^\d+$/.test(x)?Number(x):x)});};
  schemaCommitArr=(key,ints)=>(e)=>{const lines=e.target.value.split(String.fromCharCode(10)).map(x=>x.trim()).filter(Boolean);if(!ints)return this.stageConfig({[key]:lines});const nums=lines.map(Number);if(!nums.every(Number.isSafeInteger))return this.toastMsg('정수를 입력하세요',true);this.stageConfig({[key]:nums});};
  discardConfigDraft=()=>{this.setState({cfgRaw:{...(this.state.cfgApplied||{})},configDraft:{},configDraftDirty:{}},()=>this.loadConfigState());};
  applyConfigDraft=async()=>{const draft={...(this.state.configDraft||{})};if(!Object.keys(draft).length)return;
    // 설정 화면에서 공개 모드를 고른 경우에도 모드 토글과 같은 경고를 거친다.
    const toPublic=String(draft.mode||'').toLowerCase()==='public'&&String((this.state.cfgApplied||{}).mode||'').toLowerCase()!=='public';
    if(toPublic&&!await this.app.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    if(!await this.withPublicOrigin(draft))return;
    const move=this.pageAddressChange(draft);
    if(move&&!await this.app.askConfirm(move.message,move.detail))return;
    const ok=await this.cset(draft,{successMessage:this.t('설정을 적용했습니다'),leave:move});if(ok)this.setState({configDraft:{},configDraftDirty:{}});};
  /**
   * HTTPS 수신 주소는 공개 주소로 들어온 요청에만 답하므로, 공개 주소가 비어 있으면 서버가 저장을
   * 거부한다. 거부되기 전에 인증서 이름과 수신 포트로 만든 공개 주소를 함께 저장할지 묻고, 그렇게
   * 하면 draft 에 넣는다. 저장을 멈춰야 하면 false.
   */
  async withPublicOrigin(draft){
    const has=key=>Object.prototype.hasOwnProperty.call(draft,key),applied=this.state.cfgApplied||{};
    const value=key=>has(key)?draft[key]:applied[key];
    const https=listenAddr(value('control_listen_https'));
    const origins=(Array.isArray(value('control_public_origins'))?value('control_public_origins'):[]).filter(o=>String(o).trim());
    if(!https||origins.length||!(has('control_listen_https')||has('control_public_origins')))return true;
    const names=[...(Array.isArray(value('acme_domains'))?value('acme_domains'):[]),value('tls_self_signed_host'),value('ddr_name')];
    const host=names.map(n=>String(n??'').trim()).find(n=>n&&!n.startsWith('*'));
    if(!host){this.toastMsg('HTTPS 관리 화면은 관리 화면 공개 주소로 들어온 요청에만 답합니다. 관리 화면 공개 주소에 접속할 HTTPS 주소를 함께 입력하세요',true);return false;}
    const origin='https://'+host+(https.port===443?'':':'+https.port);
    if(!await this.app.askConfirm('관리 화면 공개 주소도 함께 저장할까요?',this.tr('HTTPS 관리 화면은 관리 화면 공개 주소로 들어온 요청에만 답합니다. 공개 주소: {url}',{url:origin})))return false;
    draft.control_public_origins=[origin];
    this.stageConfig({control_public_origins:[origin]});
    return true;
  }
  /**
   * 저장하면 현재 주소가 바뀌거나 닫히는지 본다. 그렇다면 확인 문구를 돌려주고, 브라우저가 수신
   * 주소에 바로 붙어 있으면 옮겨 갈 새 주소(url)도 돌려준다. 프록시, SSH 터널, 포트 포워딩을 거친
   * 화면은 바깥에서 보이는 새 주소를 알 수 없어 옮기지 않는다.
   */
  pageAddressChange(draft){
    const has=key=>Object.prototype.hasOwnProperty.call(draft,key);
    const applied=this.state.cfgApplied||{},route=this.state.authRoute||'local';
    const key=route==='https'?'control_listen_https':'control_listen';
    const origins=has('control_public_origins')?draft.control_public_origins:applied.control_public_origins;
    const listed=origin=>Array.isArray(origins)&&origins.some(o=>{try{return new URL(String(o).trim()).origin===origin;}catch(e){return false;}});
    const next=has(key)?String(draft[key]??'').trim():null;
    if(next!==null&&next!==String(applied[key]??'').trim()){
      if(!next)return {message:this.t('현재 주소를 지울까요?')};
      const from=listenAddr(applied[key]),to=listenAddr(next);
      if(!to)return null;
      const message=this.t('현재 주소를 바꿀까요?'),secure=location.protocol==='https:',port=Number(location.port)||(secure?443:80);
      if(route==='proxy'||!from||from.port!==port||!to.port)return {message};
      const host=secure||to.host===from.host?location.hostname:(to.host.includes(':')?'['+to.host+']':to.host);
      const origin=new URL((secure?'https://':'http://')+host+':'+to.port).origin;
      if(secure&&!listed(origin))return {message,detail:this.tr('새 주소가 공개 주소 목록에 없어 접속할 수 없습니다: {url}',{url:origin})};
      return {message,url:origin+location.pathname+location.search+location.hash};
    }
    if(route!=='local'&&has('control_public_origins')&&!listed(location.origin))return {message:this.t('현재 주소를 공개 주소에서 뺄까요?')};
    return null;
  }
  fieldText(fd,name){ const map=fd&&fd[name+'_i18n']; return (map&&map[this.state.lang])||(fd&&fd[name])||''; }
  /**
   * 상태 응답의 조건부 항목 목록으로 항목 분류를 다시 나눈다. 무중단 항목과 조건부 항목을 합친 집합은
   * 설정에 따라 바뀌지 않고, 클라이언트 경로처럼 지금 설정에 따라 그 안에서 조건부 항목만 달라진다.
   * 상태는 주기적으로 읽으므로, 화면을 연 뒤에 설정이 바뀌어도 항목 표시가 서버의 지금 분류를 따른다.
   */
  restartClassFrom(s,status){const conditional=status&&status.conditional_hot_reload_keys;if(!Array.isArray(conditional))return {};const all=[...(s.schemaHot||[]),...(s.schemaConditional||[])];return {schemaConditional:conditional,schemaHot:all.filter(key=>!conditional.includes(key))};}
  configLabels(keys){return (keys||[]).map(key=>{const fd=(this.state.schema||[]).find(item=>item.key===key);return (fd&&this.fieldText(fd,'label'))||key;});}
  /**
   * 서비스를 다시 시작하는지는 서버가 이번 변경을 보고 낸 판정으로만 묻는다. 항목 분류는 지금 설정에서
   * 항목 하나만 바꾼다고 보고 정한 것이라, 클라이언트 경로를 더하면서 캐시 설정을 바꾸는 것처럼 함께
   * 바꾼 항목에 따라 결과가 달라지고, 화면이 분류를 받은 뒤에 설정이 바뀌었을 수도 있다.
   */
  confirmServiceRestart(keys){return this.app.askConfirm(this.t('이 설정을 적용하면 DNS 서비스를 다시 시작합니다. 계속하시겠습니까?'),this.configLabels(keys).join(', '));}
  /** 적용하기 전에 같은 본문으로 변경 미리보기를 받아, 서비스를 다시 시작하는 변경이면 먼저 묻는다. */
  async cset(obj,options){
    const keys=Object.keys(obj||{});
    obj=this.unitWire(obj);
    if(!(options&&options.skipConfirm)){
      const preview=await this.apiSend('/v1/config/set/diff','POST',obj);
      if(!preview.ok){if(!(options&&options.silent))this.toastMsg(this.t((options&&options.errorPrefix)||'설정 적용 실패')+': '+this.errorText(preview),true);await this.loadConfigState();return false;}
      if(preview.body&&preview.body.restart_required&&!await this.confirmServiceRestart(preview.body.service_restart||[])){await this.loadConfigState();return false;}
    }
    const r=await this.app.api.serialWrite('config',()=>this.apiSend('/v1/config/set','POST',obj,{background:true}));
    if(r.ok){
      // 방금 적용한 키가 초안에 남아 있으면, 설정을 다시 읽을 때 초안 값이 화면을 덮고
      // 나중에 초안을 적용하는 순간 방금 바꾼 값을 되돌린다. 마지막으로 한 동작이 이긴다.
      this.setState(state=>{const draft={...state.configDraft},dirty={...state.configDraftDirty};for(const key of keys){delete draft[key];delete dirty[key];}return {configDraft:draft,configDraftDirty:dirty};});
      // 이 화면이 쓰던 주소는 더 이상 답하지 않으므로 설정을 다시 읽지 않는다.
      if(options&&options.leave){this.toastMsg((options.successMessage)||this.t('설정을 적용했습니다'));if(options.leave.url)location.assign(options.leave.url);return true;}
      if(r.body&&r.body.mode==='service_restart')this.app.stream.expectRestart();else this.app.api.watchFilterApply();
      if(!(options&&options.silent))this.toastMsg((options&&options.successMessage)||this.t('설정을 적용했습니다'),!!(options&&options.successBad));
      await this.loadConfigState();return true;
    }
    if(!(options&&options.silent))this.toastMsg(this.t((options&&options.errorPrefix)||'설정 적용 실패')+': '+this.errorText(r),true);
    await this.loadConfigState();return false;
  }
}
