function listenAddr(value){
  const text=String(value??'').trim();
  const m=/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(text)||/^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(text);
  const port=m?Number(m[2]):-1;
  return port>=0&&port<65536?{host:m[1],port}:null;
}

function sameSetting(a,b){return JSON.stringify(a??null)===JSON.stringify(b??null);}

function integerOf(text,factor=1){
  const digits=text.trim(),n=Number(digits)*factor;
  return digits===''?null:/^\d+$/.test(digits)&&Number.isSafeInteger(n)?n:undefined;
}

function entriesOf(text,fd){
  const body=text.trimEnd(),lines=body?body.split('\n').map(line=>line.trim()):[];
  if(fd.key==='blocklist_titles')return lines;
  const entries=lines.filter(Boolean);
  if(fd.items!=='int')return entries;
  const numbers=entries.map(entry=>integerOf(entry));
  return numbers.includes(undefined)?undefined:numbers;
}

function draftLeft(draft,saved){return Object.fromEntries(Object.entries(draft).filter(([key,value])=>!sameSetting(value,saved[key])));}

class Config extends Part {
  // cfgSaved is the config file, cfgApplied what runs.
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
    // A status that could not be read must not show as in sync.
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
      this.setState(s=>({configStatus:{...(s.configStatus||{}),in_sync:null,check_failed:true,error:this.errorText(response)}}));
      return;
    }
    const next=response.body, {configStatus:prev,configTag}=this.state;
    this.setState(s=>this.restartClassFrom(s,next));
    const rewritten=!!configTag&&!!next.etag&&next.etag!==configTag;
    if(rewritten||['in_sync','error','start_error','changed_keys'].some(name=>!sameSetting(next[name],prev[name]))){
      await this.loadConfigState();
    }
  }
  // The server answers 412 when the file changed again after this page read it.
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
  toggleMode=async()=>{const cur=this.state.mode,next=cur==='personal'?'public':'personal';
    if(next==='public'&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    const ok=await this.cset({mode:next},{successMessage:next==='public'?'공개 모드로 전환했습니다':'개인 모드로 전환했습니다',errorPrefix:'모드 변경 실패'});
    if(ok)this.setState({mode:next});else this.setState({mode:cur});
  };
  setting(key){const {configDraft,cfgSaved}=this.state;return key in configDraft?configDraft[key]:cfgSaved?cfgSaved[key]:undefined;}
  field(key){return this.state.schema.find(fd=>fd.key===key);}
  stageConfig(patch){this.setState(s=>({configDraft:draftLeft({...s.configDraft,...patch},s.cfgSaved||{})}));}
  unstageConfig(key){this.setState(s=>{const configDraft={...s.configDraft};delete configDraft[key];return {configDraft};});}
  discardConfigDraft=()=>this.setState({configDraft:{},typing:{},unitPick:{}});
  typedInput(key,shown,parse){
    const typed=this.state.typing[key];
    return {
      value:typed===undefined?shown:typed,
      onInput:e=>{const text=e.target.value,value=parse(text);this.setState(s=>({typing:{...s.typing,[key]:text}}));if(value!==undefined)this.stageConfig({[key]:value});},
      onBlur:e=>{this.setState(s=>{const typing={...s.typing};delete typing[key];return {typing};});if(parse(e.target.value)===undefined)this.toastMsg('정수를 입력하세요',true);}
    };
  }
  listInput(key){
    const shown=settingList(this.setting(key)).map(entry=>String(entry).replace(/\s*\n\s*/g,' ')).join('\n');
    return this.typedInput(key,shown,text=>entriesOf(text,this.field(key)||{key}));
  }
  // The unit in use for the key while the value divides by it, else the largest that does.
  unitStep(key,units,value){
    const v=Number(value),whole=([,factor])=>Number.isSafeInteger(v)&&v%factor===0;
    const picked=units.find(([suffix])=>suffix===this.state.unitPick[key]);
    if(picked&&whole(picked))return picked;
    return units.slice().reverse().find(unit=>v>0&&whole(unit))||units[0]||['',1];
  }
  // Sends unit settings as "90d", so the config file keeps the unit.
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
    const toPublic=String(draft.mode||'').toLowerCase()==='public'&&String((this.state.cfgApplied||{}).mode||'').toLowerCase()!=='public';
    if(toPublic&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    if(!await this.withPublicOrigin(draft))return;
    const move=this.pageAddressChange(draft);
    if(move&&!await this.askConfirm(move.message,move.detail))return;
    await this.cset(draft,{successMessage:this.t('설정을 적용했습니다'),leave:move});};
  // The server refuses an HTTPS listener without a public address, so offer one first.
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
  // Behind a proxy, an SSH tunnel or port forwarding the new address cannot be known.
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
  restartClassFrom(s,status){const conditional=status&&status.conditional_hot_reload_keys;if(!Array.isArray(conditional))return {};const all=[...(s.schemaHot||[]),...(s.schemaConditional||[])];return {schemaConditional:conditional,schemaHot:all.filter(key=>!conditional.includes(key))};}
  configLabels(keys){return (keys||[]).map(key=>{const fd=this.field(key);return (fd&&this.fieldText(fd,'label'))||key;});}
  // Changes made together can restart the service though none of them would alone.
  confirmServiceRestart(keys){return this.askConfirm(this.t('이 설정을 적용하면 DNS 서비스를 다시 시작합니다. 계속하시겠습니까?'),this.configLabels(keys).join(', '));}
  // The next change is previewed once this one is in the write queue.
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
    // An older draft of this key would undo what was just applied.
    this.setState(s=>{
      const staged=Object.fromEntries(Object.entries(s.configDraft).filter(([key,value])=>!(key in obj&&value===before[key])));
      const shown=Object.entries(obj).filter(([key])=>!(this.field(key)||{}).write_only);
      const cfgSaved=s.cfgSaved&&{...s.cfgSaved,...Object.fromEntries(shown)};
      return {cfgSaved,configDraft:draftLeft(staged,cfgSaved||{})};
    });
    if(leave){this.toastMsg(successMessage||this.t('설정을 적용했습니다'));if(leave.url)location.assign(leave.url);return true;}
    if(r.body&&r.body.mode==='service_restart')this.app.stream.expectRestart();else this.app.api.watchFilterApply();
    if(!silent)this.toastMsg(successMessage||this.t('설정을 적용했습니다'),!!successBad);
    await this.loadConfigState();return true;
  }
}
