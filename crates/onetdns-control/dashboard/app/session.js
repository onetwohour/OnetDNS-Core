class Session extends Part {
  initial(){
    return {
      loggedIn:false,authPending:true,loginEnabled:true,loginNotice:'',setupCodeFile:'',authRoute:'local',authRole:'none',
      account:{user:'',display:''},forms:{setupUser:'admin',setupPassword:'',setupConfirm:'',setupCode:'',loginUser:'',loginPassword:''}
    };
  }
  reset(){ this._booted=false; }
  sessionResetPatch(connectionState,notice){
    const {theme,lang,view,quickSettingsOpen,qpsRange,loginEnabled,setupCodeFile,authRoute,forms}=this.state;
    return {...this.app.freshState(),theme,lang,view,quickSettingsOpen,qpsRange,loginEnabled,setupCodeFile,authRoute,
      authPending:false,connectionState:connectionState||'offline',loginNotice:notice||'',
      forms:{...forms,loginPassword:'',currentPassword:'',newPassword:'',confirmPassword:'',config:'',certPem:'',keyPem:'',revocationPem:'',cpKey:'',cpVal:'',rewriteDomain:'',rewriteAnswer:'',
        certFileName:'fullchain.pem 선택…',keyFileName:'privkey.pem 선택…',revocationFileName:'fullchain.pem 선택…',restoreFileName:'백업 파일 선택…'}};
  }
  clearSession(reason){
    for(const part of this.app.parts)part.reset();
    try{localStorage.removeItem('onetdns_token');}catch(e){}
    if(typeof document!=='undefined')document.querySelectorAll('input[type="file"]').forEach(input=>{try{input.value='';}catch(e){}});
    const state=reason==='auth-expired'?'auth-expired':'offline';
    const notice=reason==='auth-expired'?'로그인이 만료되었습니다. 다시 로그인하세요'
      :reason==='password-changed'?'비밀번호를 변경했습니다. 새 비밀번호로 로그인하세요':'';
    this.setState(this.sessionResetPatch(state,notice));
  }
  // Sessions are in memory, so a 401 after an update means the server started over.
  authExpired(){if(this.app.updates._updateWatch&&this.app.updates._updateWatch.kind!=='check')return this.reloadAfterRestart();this.clearSession('auth-expired');}
  reloadAfterRestart(){this.app.updates._updateWatch=null;try{sessionStorage.setItem('onetdns_notice','update-restart');}catch(e){}window.location.reload();}
  reloadAfterHandoff(version){this.app.updates._updateWatch=null;try{sessionStorage.setItem('onetdns_notice','update-handoff:'+version);}catch(e){}window.location.reload();}
  async checkAuth(){
    this.setState({authPending:true,connectionState:'connecting'});
    const r=await this.apiGet('/v1/auth');
    if(!r.ok){
      if(!r.stale)this.setState({authPending:false,loggedIn:false,loginEnabled:true,restOnline:r.status!==0&&r.status!==408,streamOnline:false,connectionState:(r.status===0||r.status===408)?'offline':'online'});
      return false;
    }
    const a=r.body||{};
    const role=String(a.role||'none');
    const logged=!!a.authenticated;
    const user=String(a.user||'');
    this.setState({authPending:false,loginEnabled:a.login_enabled!==false,setupCodeFile:a.setup_code_file||'',authRoute:String(a.route||'local'),loggedIn:logged,authRole:role,restOnline:true,account:{user,display:user},connectionState:'degraded'},()=>{ if(logged) this.bootLoad(); });
    return logged;
  }
  bootLoad(){
    if(this._booted) return;
    this._booted=true;
    this.app.stream._socketClosed=false;
    Promise.allSettled([this.loadCollections()]);
    this.app.updates.loadUpdate().then(update=>this.app.updates.checkUpdateOnVisit(update));
    this.app.stream.openSocket(this.app.stream.loadDashboardFallback());
  }
  async loadCollections(){
    const failed=await this.app.api.failuresOf(()=>Promise.allSettled(this.app.parts.flatMap(part=>part.load())));
    if(failed.size){
      const views=[...failed.keys()].map(view=>view.title()).join(', ');
      this.toastMsg(this.t('다음 화면의 정보를 불러오지 못했습니다: ')+views+'. '+this.errorText([...failed.values()][0]),true);
    }
    this.app.openView().loadOpen();
  }
  logout=async()=>{await this.apiSend('/v1/logout','POST');this.clearSession('logged-out');};
  loginKeyDown=(e)=>{if(e.key==='Enter')this.login();};
  login=async()=>{
    if(this.state.authPending)return;
    this.setState({authPending:true});
    if(!this.state.loginEnabled){this.setState({authPending:false});return;}
    const user=(this.state.forms.loginUser||'').trim(),password=this.state.forms.loginPassword||'';
    if(!user||!password){this.setState({authPending:false});return this.toastMsg('사용자 이름과 비밀번호를 입력하세요',true);}
    const r=await this.app.api.request('/v1/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user,password})});
    if(r.ok){
      this._booted=false;
      this.setState(s=>({authPending:false,forms:{...s.forms,loginPassword:''}}));
      // setState has not finished yet, so the state may still say logged out.
      const logged=await this.checkAuth();
      if(logged)this.toastMsg('로그인되었습니다');else this.toastMsg('인증 정보를 확인하세요',true);
    }else{
      this.setState({authPending:false});
      this.toastMsg('인증 실패: '+this.errorText(r),true);
    }
  };
  setupKeyDown=(e)=>{if(e.key==='Enter')this.createAccount();};
  // The server answers 409 once any account exists, so this page need not be trusted.
  createAccount=async()=>{
    if(this.state.authPending)return;
    const f=this.state.forms;
    const user=(f.setupUser||'').trim(),password=f.setupPassword||'',confirm=f.setupConfirm||'',code=(f.setupCode||'').trim();
    if(!user)return this.toastMsg('아이디를 입력하세요',true);
    if(password!==confirm)return this.toastMsg('두 비밀번호가 서로 다릅니다',true);
    if(!code)return this.toastMsg('설정 코드를 입력하세요',true);
    this.setState({authPending:true});
    const r=await this.app.api.request('/v1/setup',{method:'POST',headers:this.app.api.apiHdr({'Content-Type':'application/json'}),body:JSON.stringify({user,password,code})});
    if(!r.ok){
      this.setState({authPending:false});
      return this.toastMsg('계정을 만들지 못했습니다: '+this.errorText(r),true);
    }
    this._booted=false;
    this.setState(s=>({authPending:false,forms:{...s.forms,setupPassword:'',setupConfirm:'',setupCode:''}}));
    const logged=await this.checkAuth();
    if(logged)this.toastMsg('관리자 계정을 만들고 로그인했습니다');
    else this.toastMsg('계정을 만들었습니다. 방금 만든 계정으로 로그인하세요',true);
  };
}
