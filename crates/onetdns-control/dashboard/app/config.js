// The settings the server runs with and the changes staged for it.

/** `127.0.0.1:8553`, `[::1]:8553` 꼴의 수신 주소를 나눈다. 서버가 받지 않는 꼴이면 null. */
function listenAddr(value){
  const text=String(value??'').trim();
  const m=/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(text)||/^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(text);
  const port=m?Number(m[2]):-1;
  return port>=0&&port<65536?{host:m[1],port}:null;
}

/** Whether two settings are equal. A missing one is null. */
function sameSetting(a,b){return JSON.stringify(a??null)===JSON.stringify(b??null);}

/** The integer `text` stands for, in units of `factor`: null when blank, undefined when it is none. */
function integerOf(text,factor=1){
  const digits=text.trim(),n=Number(digits)*factor;
  return digits===''?null:/^\d+$/.test(digits)&&Number.isSafeInteger(n)?n:undefined;
}

/**
 * The entries of `text`, one a line; undefined when one should be an integer and is not. Blank
 * lines do not count, except that list titles go with the list URLs by position.
 */
function entriesOf(text,fd){
  const body=text.trimEnd(),lines=body?body.split('\n').map(line=>line.trim()):[];
  if(fd.key==='blocklist_titles')return lines;
  const entries=lines.filter(Boolean);
  if(fd.items!=='int')return entries;
  const numbers=entries.map(entry=>integerOf(entry));
  return numbers.includes(undefined)?undefined:numbers;
}

/** The staged values `saved` does not hold. */
function draftLeft(draft,saved){return Object.fromEntries(Object.entries(draft).filter(([key,value])=>!sameSetting(value,saved[key])));}

class Config extends Part {
  // cfgSaved is the config file, cfgApplied what runs. configTag names the state of the file that
  // cfgSaved was read from.
  initial(){
    return {
      mode:'personal',schema:[],schemaHot:[],schemaConditional:[],cfgSaved:null,cfgApplied:{},configTag:null,configDraft:{},typing:{},unitPick:{},
      configStatus:{in_sync:true,source:'runtime',changed_keys:[],error:null},security:{ anonymize:false, querylog:false }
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
      mode:(c.mode==='public'?'public':'personal'),
      cfgSaved:sameSetting(s.cfgSaved,d)?s.cfgSaved:d,cfgApplied:sameSetting(s.cfgApplied,c)?s.cfgApplied:c,
      // A proxy that compresses marks the tag weak.
      configTag:(desiredResp.etag||'').replace(/^W\//,'')||null,
      configDraft:draftLeft(s.configDraft,d),configStatus:status,
      ...this.restartClassFrom(s,status)
    }));
    this.app.openView().configRead();
    return true;
  }
  async loadConfigStatus(){
    if(!this.state.loggedIn)return;
    const response=await this.apiGet('/v1/config/status',true);
    if(!(response.ok&&response.body&&typeof response.body==='object')){
      // 폴링 실패도 조용히 넘기지 않는다. 마지막으로 확인된 상태를 그대로 두면
      // 이미 어긋난 설정을 계속 "일치"로 보여 준다.
      this.setState(s=>({configStatus:{...(s.configStatus||{}),in_sync:null,check_failed:true,error:this.errorText(response)}}));
      return;
    }
    const next=response.body, {configStatus:prev,configTag}=this.state;
    this.setState(s=>this.restartClassFrom(s,next));
    const rewritten=!!configTag&&!!next.etag&&next.etag!==configTag;
    if(rewritten||['in_sync','error','start_error','changed_keys'].some(name=>!sameSetting(next[name],prev[name]))){
      // 설정 파일이 외부에서 바뀌거나 다른 관리 경로에서 적용된 경우, 상태 배지만
      // 갱신하지 말고 저장값과 실제 적용값을 함께 다시 읽어 화면 전체를 맞춘다.
      await this.loadConfigState();
    }
  }
  /**
   * 반영하기 직전에 상태를 다시 읽어, 파일을 반영하면 서비스를 다시 시작한다는 서버 판정이면 먼저 묻는다.
   * 화면이 읽은 뒤에 파일이 또 바뀌었으면 서버가 412로 거절하므로, 바뀐 값을 보여 주고 멈춘다.
   */
  applyDiskConfig=async()=>{
    const ifMatch=this.state.configTag;
    const status=await this.apiGet('/v1/config/status');
    if(!(status.ok&&status.body&&typeof status.body==='object'))return this.toastMsg(this.t('설정 적용 실패')+': '+this.errorText(status),true);
    if(status.body.restart_required&&!await this.confirmServiceRestart(status.body.service_restart||[]))return;
    const response=await this.apiSend('/v1/config/reload','POST',{},{ifMatch});
    if(!response.ok){this.toastMsg(this.t('설정 적용 실패')+': '+this.errorText(response),true);await this.loadConfigState();return;}
    if(response.body&&response.body.restart_required)this.app.stream.expectRestart();
    this.toastMsg(response.body&&response.body.mode==='no_change'?this.t('현재 적용값과 파일 저장값이 일치합니다.'):this.t('설정을 적용했습니다'));
    setTimeout(()=>this.loadConfigState(),900);
  };
  // 속도 제한이 없는 공개 모드가 위험한 것과, 그것을 고를 수 있어야 하는 것은 다른
  // 얘기다. 위험은 서버가 알려 준다. 여기서 막지 않는다.
  toggleMode=async()=>{const cur=this.state.mode,next=cur==='personal'?'public':'personal';
    if(next==='public'&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    const ok=await this.cset({mode:next},{successMessage:next==='public'?'공개 모드로 전환했습니다':'개인 모드로 전환했습니다',errorPrefix:'모드 변경 실패'});
    if(ok)this.setState({mode:next});else this.setState({mode:cur});
  };
  /** The setting with the staged change; undefined until the settings were read. */
  setting(key){const {configDraft,cfgSaved}=this.state;return key in configDraft?configDraft[key]:cfgSaved?cfgSaved[key]:undefined;}
  field(key){return this.state.schema.find(fd=>fd.key===key);}
  stageConfig(patch){this.setState(s=>({configDraft:draftLeft({...s.configDraft,...patch},s.cfgSaved||{})}));}
  unstageConfig(key){this.setState(s=>{const configDraft={...s.configDraft};delete configDraft[key];return {configDraft};});}
  discardConfigDraft=()=>this.setState({configDraft:{},typing:{},unitPick:{}});
  /**
   * A box whose text stands for another value. The text stays as typed until the box loses focus,
   * and the value it stands for is staged as it is typed.
   */
  typedInput(key,shown,parse){
    const typed=this.state.typing[key];
    return {
      value:typed===undefined?shown:typed,
      onInput:e=>{const text=e.target.value,value=parse(text);this.setState(s=>({typing:{...s.typing,[key]:text}}));if(value!==undefined)this.stageConfig({[key]:value});},
      onBlur:e=>{this.setState(s=>{const typing={...s.typing};delete typing[key];return {typing};});if(parse(e.target.value)===undefined)this.toastMsg('정수를 입력하세요',true);}
    };
  }
  /** A box with one entry a line. */
  listInput(key){
    const shown=settingList(this.setting(key)).map(entry=>String(entry).replace(/\s*\n\s*/g,' ')).join('\n');
    return this.typedInput(key,shown,text=>entriesOf(text,this.field(key)||{key}));
  }
  /** The unit in use for the key while the value divides by it, else the largest unit that does. */
  unitStep(key,units,value){
    const v=Number(value),whole=([,factor])=>Number.isSafeInteger(v)&&v%factor===0;
    const picked=units.find(([suffix])=>suffix===this.state.unitPick[key]);
    if(picked&&whole(picked))return picked;
    return units.slice().reverse().find(unit=>v>0&&whole(unit))||units[0]||['',1];
  }
  /** Sends unit settings as "90d", so the config file keeps the unit. */
  unitWire(obj){
    const out={...obj};
    for(const [key,value] of Object.entries(obj||{})){
      const units=(this.field(key)||{}).units||[];
      if(!units.length||!Number.isSafeInteger(value))continue;
      const [suffix,factor]=this.unitStep(key,units,value);
      if(factor>1)out[key]=String(value/factor)+suffix;
    }
    return out;
  }
  applyConfigDraft=async()=>{const draft={...this.state.configDraft};if(!Object.keys(draft).length)return;
    // 설정 화면에서 공개 모드를 고른 경우에도 모드 토글과 같은 경고를 거친다.
    const toPublic=String(draft.mode||'').toLowerCase()==='public'&&String((this.state.cfgApplied||{}).mode||'').toLowerCase()!=='public';
    if(toPublic&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    if(!await this.withPublicOrigin(draft))return;
    const move=this.pageAddressChange(draft);
    if(move&&!await this.askConfirm(move.message,move.detail))return;
    await this.cset(draft,{successMessage:this.t('설정을 적용했습니다'),leave:move});};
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
    if(!await this.askConfirm('관리 화면 공개 주소도 함께 저장할까요?',this.tr('HTTPS 관리 화면은 관리 화면 공개 주소로 들어온 요청에만 답합니다. 공개 주소: {url}',{url:origin})))return false;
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
  configLabels(keys){return (keys||[]).map(key=>{const fd=this.field(key);return (fd&&this.fieldText(fd,'label'))||key;});}
  /**
   * 서비스를 다시 시작하는지는 서버가 이번 변경을 보고 낸 판정으로만 묻는다. 항목 분류는 지금 설정에서
   * 항목 하나만 바꾼다고 보고 정한 것이라, 클라이언트 경로를 더하면서 캐시 설정을 바꾸는 것처럼 함께
   * 바꾼 항목에 따라 결과가 달라지고, 화면이 분류를 받은 뒤에 설정이 바뀌었을 수도 있다.
   */
  confirmServiceRestart(keys){return this.askConfirm(this.t('이 설정을 적용하면 DNS 서비스를 다시 시작합니다. 계속하시겠습니까?'),this.configLabels(keys).join(', '));}
  /**
   * 적용하기 전에 같은 본문으로 변경 미리보기를 받아, 서비스를 다시 시작하는 변경이면 먼저 묻는다.
   * 변경은 만든 순서대로 저장한다: 앞 변경이 저장 순서에 들어간 뒤에 다음 변경이 미리보기를 받는다.
   */
  async cset(obj,options){
    const prior=this._csetTurn||Promise.resolve();
    let release;this._csetTurn=new Promise(resolve=>{release=resolve;});
    await prior;
    try{return await this.csetInTurn(obj,options,release);}finally{release();}
  }
  async csetInTurn(obj,options,release){
    const {errorPrefix,successMessage,successBad,silent,skipConfirm,leave}=options||{};
    const before=this.state.configDraft,wire=this.unitWire(obj);
    const failed=async r=>{if(!silent)this.toastMsg(this.t(errorPrefix||'설정 적용 실패')+': '+this.errorText(r),true);await this.loadConfigState();return false;};
    if(!skipConfirm){
      const preview=await this.apiSend('/v1/config/set/diff','POST',wire);
      if(!preview.ok)return failed(preview);
      if(preview.body&&preview.body.restart_required&&!await this.confirmServiceRestart(preview.body.service_restart||[])){await this.loadConfigState();return false;}
    }
    const write=this.app.api.serialWrite('config',()=>this.apiSend('/v1/config/set','POST',wire,{background:true}));
    release();
    const r=await write;
    if(!r.ok)return failed(r);
    // 보내기 전에 이 항목에 쌓아 둔 초안은 방금 적용한 값보다 낡았으므로 버린다. 남겨 두면 나중에
    // 초안을 적용할 때 방금 바꾼 값을 되돌린다. 보낸 뒤에 고친 것은 아직 적용하지 않은 변경이다.
    this.setState(s=>{
      const staged=Object.fromEntries(Object.entries(s.configDraft).filter(([key,value])=>!(key in obj&&value===before[key])));
      const shown=Object.entries(obj).filter(([key])=>!(this.field(key)||{}).write_only);
      const cfgSaved=s.cfgSaved&&{...s.cfgSaved,...Object.fromEntries(shown)};
      return {cfgSaved,configDraft:draftLeft(staged,cfgSaved||{})};
    });
    // 이 화면이 쓰던 주소는 더 이상 답하지 않으므로 설정을 다시 읽지 않는다.
    if(leave){this.toastMsg(successMessage||this.t('설정을 적용했습니다'));if(leave.url)location.assign(leave.url);return true;}
    if(r.body&&r.body.mode==='service_restart')this.app.stream.expectRestart();else this.app.api.watchFilterApply();
    if(!silent)this.toastMsg(successMessage||this.t('설정을 적용했습니다'),!!successBad);
    await this.loadConfigState();return true;
  }
}
