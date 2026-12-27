// The page: navigation, the theme and what every view shares.

/** The page's data-dc-script calls this with support.js's base class. */
function dashboardComponent(DCLogic) {
class Component extends DCLogic {
  language=new Language(this);
  overlays=new Overlays(this);
  toasts=new Toasts(this);
  api=new Api(this);
  session=new Session(this);
  stream=new Stream(this);
  config=new Config(this);
  rules=new Rules(this);
  updates=new Updates(this);
  detail=new Detail(this);
  views={dashboard:new DashboardView(this),querylog:new QueryLogView(this),lists:new ListsView(this),services:new ServicesView(this),
    clients:new ClientsView(this),upstreams:new UpstreamsView(this),encryption:new EncryptionView(this),zones:new ZonesView(this),
    dhcp:new DhcpView(this),explain:new ExplainView(this),cluster:new ClusterView(this),operations:new OperationsView(this),
    settings:new SettingsView(this),account:new AccountView(this),tokens:new TokensView(this)};
  parts=[this.language,this.overlays,this.toasts,this.api,this.session,this.stream,this.config,this.rules,this.updates,this.detail,...Object.values(this.views)];
  polls=[];
  t(s){ return this.language.t(s); }
  tr(s,vars){ return this.language.tr(s,vars); }
  openView(){ return this.views[this.state.view]; }
  every(ms,run){ this.polls.push(setInterval(run,ms)); }
  freshState(){
    const state={
      theme:this.initialTheme(),
      view:'dashboard',
      // 폭 0은 "좁은 화면"이 아니라 "아직 배치되지 않음"이다. 숨은 탭이나 표시되지 않은
      // 틀에서 마운트되면 0이 오는데, 그것을 모바일로 읽으면 데스크톱에서 사이드바가
      // 사라진 채 고착된다.
      vw:window.innerWidth||1280,vh:window.innerHeight||800,forms:{}
    };
    for(const part of this.parts){
      const {forms,...own}=part.initial();
      Object.assign(state,own);
      Object.assign(state.forms,forms);
    }
    return state;
  }
  state = this.freshState();
  componentDidMount(){
    if(typeof document!=='undefined') document.documentElement.lang=this.state.lang;
    this.applyDocumentTheme(this.state.theme);
    for(const part of this.parts)part.start();
    for(const [id,view] of Object.entries(this.views))if(view.refreshMs)this.every(view.refreshMs,()=>{if(this.state.loggedIn&&this.state.view===id)view.refresh();});
    // 이전 버전이 저장소에 넣어 둔 제어 토큰을 지운다. 이제 쓰지 않는 값이고, 남겨 두면
    // 스크립트가 읽을 수 있는 곳에 비밀이 그대로 있는 셈이다.
    try{localStorage.removeItem('onetdns_token');}catch(e){}
    requestAnimationFrame(this.language.localizeDom);
    this._onResize=()=>{if(window.innerWidth>0)this.setState(s=>({vw:window.innerWidth,vh:window.innerHeight,navOpen:s.navOpen&&window.innerWidth<SIDEBAR_WIDTH}));};
    // 숨은 채로 마운트되면 배치가 늦어 resize가 오지 않을 수 있다. 보일 때 다시 측정한다.
    this._onVisible=()=>{this.toasts.runCountdowns();if(document.visibilityState==='visible')this._onResize();};
    this._onSubmitEnter=(e)=>{if(e.key!=='Enter'||e.shiftKey||e.ctrlKey||e.altKey||e.metaKey||e.isComposing)return;const target=e.target;if(!target||target.tagName!=='INPUT'||!target.hasAttribute('data-dc-tpl'))return;const box=target.closest&&target.closest('[data-submit-enter]');if(!box)return;const submit=box.querySelector('[data-enter-submit]:not([disabled])');if(!submit||submit.offsetParent===null)return;e.preventDefault();e.stopImmediatePropagation();submit.click();};
    this._onPopState=()=>{const view=this.viewFromLocation();if(view!==this.state.view)this.show(view);};
    window.addEventListener('resize',this._onResize);
    document.addEventListener('visibilitychange',this._onVisible);
    window.addEventListener('popstate',this._onPopState);
    // 초안은 이 탭의 메모리에만 있다. 경고 없이 떠나면 적용한 줄 알았던 변경이 사라진다.
    this._onBeforeUnload=(e)=>{if(Object.keys(this.state.configDraft).length){e.preventDefault();e.returnValue='';}};
    window.addEventListener('beforeunload',this._onBeforeUnload);
    document.addEventListener('keydown',this._onSubmitEnter,true);
    const initialView=this.viewFromLocation();if(initialView!==this.state.view)this.setState({view:initialView});else this.showTitle();
    try{
      const notice=sessionStorage.getItem('onetdns_notice')||'';
      if(notice==='update-restart'){sessionStorage.removeItem('onetdns_notice');this.setState({loginNotice:'OnetDNS가 업데이트로 다시 시작했습니다. 다시 로그인하세요'});}
      else if(notice.startsWith('update-handoff:')){sessionStorage.removeItem('onetdns_notice');this.toasts.show(this.tr('{version} 버전으로 업데이트됨',{version:notice.slice('update-handoff:'.length)}));}
    }catch(e){}
    this.session.checkAuth();
  }
  componentWillUnmount(){
    for(const poll of this.polls)clearInterval(poll);
    for(const part of this.parts)part.stop();
    window.removeEventListener('resize',this._onResize);
    document.removeEventListener('visibilitychange',this._onVisible);
    window.removeEventListener('popstate',this._onPopState);
    window.removeEventListener('beforeunload',this._onBeforeUnload);
    document.removeEventListener('keydown',this._onSubmitEnter,true);
  }
  componentDidUpdate(prevProps,prevState){
    const view=this.openView(),turned=!!prevState&&prevState.view!==this.state.view;
    view.updated(prevState);
    if(turned||prevState&&prevState.lang!==this.state.lang)this.showTitle();
    if(turned&&this.state.loggedIn){view.opened();document.getElementById('main-content').scrollTop=0;document.getElementById('view-title').focus();}
    this.stream.updated(prevState);this.overlays.updated(prevState);this.toasts.updated(prevState);
    this.syncReadonlyControls();requestAnimationFrame(this.language.localizeDom);
  }
  showTitle(){ document.title=this.openView().title()+' · OnetDNS'; }
  hasView(v){ return Object.prototype.hasOwnProperty.call(this.views,v); }
  viewFromLocation(){ const id=location.hash.replace(/^#\/?/,''); return this.hasView(id)?id:'dashboard'; }
  go(v){return ()=>{if(!this.hasView(v))return;if(v===this.state.view)return this.overlays.closeNav();history.pushState({view:v},'','#/'+v);this.show(v);};}
  show(v){ this.setState({view:v,...this.overlays.leaveView()}); }
  /**
   * 읽기 전용 세션에서 변경 컨트롤을 잠근다.
   *
   * 템플릿이 그린 것만 고르면 React로 만든 버튼이 그대로 눌린다. 서랍은 본문 밖에
   * 그려지므로 본문만 훑어도 놓친다. 둘 다 훑고, 조회에만 쓰는 것은
   * data-readonly-safe로 빼 준다.
   */
  syncReadonlyControls(){
    if(typeof document==='undefined')return;
    const readonly=this.state.authRole==='readonly';
    const roots=['main-content','query-drawer'].map(id=>document.getElementById(id)).filter(Boolean);
    for(const root of roots){
      root.querySelectorAll('button,input,textarea,select').forEach(el=>{const safe=!!el.closest('[data-readonly-safe]');if(readonly&&!safe){if(!el.disabled){el.__onetdnsReadonlyDisabled=true;el.disabled=true;el.setAttribute('aria-disabled','true');}}else if(el.__onetdnsReadonlyDisabled){el.disabled=false;el.removeAttribute('aria-disabled');delete el.__onetdnsReadonlyDisabled;}});
    }
  }
  ic(name){
    const P={
      dashboard:'M3 13h7V3H3v10Zm0 8h7v-6H3v6Zm11 0h7V11h-7v10Zm0-18v6h7V3h-7Z',
      log:'M5 12h3l2-5 3 11 2-6h4',
      filter:'M3 5h18M6 12h12M10 19h4',
      services:'M4 4h6v6H4V4Zm10 0h6v6h-6V4ZM4 14h6v6H4v-6Zm10 0h6v6h-6v-6Z',
      clients:'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75',
      upstream:'M4 7h16M4 7l3-3M4 7l3 3M20 17H4m16 0-3-3m3 3-3 3',
      lock:'M6 10V7a6 6 0 0 1 12 0v3M5 10h14v11H5z',
      globe:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm-9 9h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
      dhcp:'M3 8h18M3 8l3-4h12l3 4M3 8v12h18V8M8 14h8',
      explain:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM9.5 9a2.5 2.5 0 0 1 5 .3c0 1.7-2.5 2-2.5 3.7M12 17h.01',
      cluster:'M6 3h4v4H6V3Zm8 0h4v4h-4V3ZM10 17h4v4h-4v-4ZM8 7v3a2 2 0 0 0 2 2h4a2 2 0 0 0 2-2V7M12 12v5',
      settings:'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Zm8 3a8 8 0 0 0-.2-1.8l2-1.5-2-3.4-2.3 1a8 8 0 0 0-3-1.7L14 1h-4l-.5 2.6a8 8 0 0 0-3 1.7l-2.3-1-2 3.4 2 1.5A8 8 0 0 0 4 12c0 .6.1 1.2.2 1.8l-2 1.5 2 3.4 2.3-1a8 8 0 0 0 3 1.7L10 23h4l.5-2.6a8 8 0 0 0 3-1.7l2.3 1 2-3.4-2-1.5c.1-.6.2-1.2.2-1.8Z',
      cache:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6'
    };
    return React.createElement('svg',{width:17,height:17,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:P[name]}));
  }
  themeIconEl(){
    const dark=this.state.theme==='dark';
    return dark
      ? React.createElement('svg',{width:17,height:17,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('circle',{cx:12,cy:12,r:4}),React.createElement('path',{d:'M12 2v2m0 16v2M4 12H2m20 0h-2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19'}))
      : React.createElement('svg',{width:17,height:17,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z'}));
  }
  themeTokens(theme){
    if((theme||this.state.theme)==='dark') return {
      '--bg':'#141518','--surface':'#141518','--surface2':'#1c1e22','--surface3':'#25282d','--border':'#2e3136','--fg':'#e9ebee','--fg2':'#c3c7cd','--muted':'#9a9fa8','--faint':'#9a9fa8',
      '--accent':'#9fb3cf','--accent-bg':'#1d232c','--accent-bd':'#38445a','--on-accent':'#141518',
      '--ok':'#5cbf86','--ok-bg':'#14261b','--block':'#ef7d72','--block-bg':'#2d1917','--warn':'#deb056','--warn-bg':'#2a2312','--on-warn':'#17120a','--violet':'#b39ce0','--violet-bg':'#231e2e',
      '--shadow':'none','--sb':'#383b41','--sb2':'#54585f',
      '--tr-udp':'#a3abbd','--tr-tcp':'#bfb6a4','--tr-doh':'#9fb3cf','--tr-doh3':'#86a7c8','--tr-dot':'#7fc497','--tr-doq':'#b39ce0','--tr-dnscrypt':'#e0a06a'
    };
    return {
      '--bg':'#ffffff','--surface':'#ffffff','--surface2':'#f4f5f7','--surface3':'#e9ebef','--border':'#e1e4e8','--fg':'#1b1f24','--fg2':'#454c56','--muted':'#626973','--faint':'#626973',
      '--accent':'#2f4a6b','--accent-bg':'#e9eef4','--accent-bd':'#ccd6e3','--on-accent':'#fff',
      '--ok':'#1b7a45','--ok-bg':'#e7f4ec','--block':'#c0332b','--block-bg':'#fbe9e7','--warn':'#8f6100','--warn-bg':'#fbf1dc','--on-warn':'#fff','--violet':'#6b4fa8','--violet-bg':'#f0ecf8',
      '--shadow':'none','--sb':'#d3d7dd','--sb2':'#aeb4bd',
      '--tr-udp':'#7d8594','--tr-tcp':'#9a8f7c','--tr-doh':'#2f4a6b','--tr-doh3':'#4f7298','--tr-dot':'#3d7f55','--tr-doq':'#6b4fa8','--tr-dnscrypt':'#b0602a'
    };
  }
  navModel(){
    const item=(id)=>{
      const active=this.state.view===id,view=this.views[id];
      return { id,label:view.title(),current:active?'page':undefined,
        icon:this.ic(view.icon),
        onClick:this.go(id),
        style:`display:flex;align-items:center;gap:11px;width:100%;padding:9px 11px;margin-bottom:1px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:13px;font-weight:${active?'700':'500'};text-align:left;background:${active?'var(--accent-bg)':'transparent'};color:${active?'var(--accent)':'var(--fg2)'};transition:background .12s`
      };
    };
    return [
      {label:this.t('개요'),items:['dashboard','querylog'].map(item)},
      {label:this.t('필터링'),items:['lists','services'].map(item)},
      {label:this.t('네트워크'),items:['clients','upstreams','encryption','zones','dhcp'].map(item)},
      {label:this.t('도구'),items:['explain','cluster','operations','settings'].map(item)}
    ];
  }
  initialTheme(){
    try{const saved=localStorage.getItem('onetdns_theme');if(saved==='dark'||saved==='light')return saved;}catch(e){}
    if(typeof matchMedia!=='undefined'&&matchMedia('(prefers-color-scheme: dark)').matches)return 'dark';
    return this.props.defaultTheme||'light';
  }
  // The page outside the app shell and native form controls follow the theme too.
  applyDocumentTheme(theme){
    if(typeof document==='undefined')return;
    const root=document.documentElement;
    root.style.colorScheme=theme;
    root.style.background=this.themeTokens(theme)['--bg'];
  }
  toggleTheme=()=>this.setState(s=>{
    const next=s.theme==='dark'?'light':'dark';
    try{localStorage.setItem('onetdns_theme',next);}catch(e){}
    this.applyDocumentTheme(next);
    return {theme:next};
  });
  goAccount=()=>{this.overlays.closeAccount();this.go('account')();};
  goTokens=()=>{this.overlays.closeAccount();this.go('tokens')();};
  setForm(k,v){ this.setState(s=>({forms:{...s.forms,[k]:v}})); }
  onForm=(e)=>{ const k=e.target.dataset.k, val=e.target.value; this.setState(s=>({forms:{...s.forms,[k]:val}})); };
  renderVals(){
    const s=this.state;
    const tok=this.themeTokens();
    const mobile=this.overlays.mobile;
    const shell=Object.assign({}, tok, {display:'flex',minHeight:'100vh',background:'var(--bg)',color:'var(--fg)',fontFamily:"var(--font-sans)",fontSize:(mobile?'13px':'14px')});
    const modeBg = s.mode==='personal'?'var(--accent-bg)':'var(--violet-bg)';
    const modeIcon = React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:s.mode==='personal'?'var(--accent)':'var(--violet)','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},
      React.createElement('path',{d:s.mode==='personal'?'M5 21V10l7-5 7 5v11M9 21v-6h6v6':'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18'}));
    const view=this.openView();
    const langDD=this.overlays.picker('lang',this.t('언어'),s.lang,LANGUAGES,this.language.setLang);
    const configStatus=s.configStatus||{in_sync:true,changed_keys:[]};
    // 확인 실패도 배너로 드러낸다. 어긋남과 구분해 문구·적용 버튼을 달리한다.
    const configCheckFailed=configStatus.check_failed===true;
    const configOutOfSync=configStatus.in_sync===false||configCheckFailed;
    const configStatusKeys=configCheckFailed?'':(configStatus.changed_keys||[]).join(', ');
    const configStatusText=configCheckFailed
      ?(this.t('설정 동기화 상태를 확인할 수 없습니다.')+(configStatus.error?' '+configStatus.error:''))
      :configStatus.error?(this.t('설정 파일을 읽을 수 없습니다.')+' '+configStatus.error)
      :configStatus.start_error?(this.t('설정 파일로 시작하지 못해 마지막으로 시작한 설정으로 동작합니다.')+' '+configStatus.start_error)
      :this.t('현재 서버와 설정 파일이 다릅니다.');
    const updateView=this.updates.updateModel();
    return {
      shell, brand:(this.props.brand||'OnetDNS'),
      configOutOfSync, configStatusTitle:this.t(configCheckFailed?'설정 동기화 상태 확인 실패':'미적용 설정 파일 변경'), configStatusText, configStatusKeys, configApplyLabel:this.t('설정 파일 변경 적용'), configApplyDisabled:configCheckFailed||Object.keys(s.mutationPending||{}).length>0||s.authRole!=='admin', configApplyOpacity:(configCheckFailed||Object.keys(s.mutationPending||{}).length>0||s.authRole!=='admin')?'0.55':'1', applyDiskConfig:this.config.applyDiskConfig,
      loginEnabled:s.loginEnabled, noAccounts:!s.loginEnabled,
      setupCodeHint:s.setupCodeFile?this.t('OnetDNS가 이 파일에 적어 둔 코드를 붙여 넣으세요:')+' '+s.setupCodeFile:this.t('OnetDNS를 다시 시작하면 설정 파일 옆의 setup-code.txt에 코드를 적습니다.'), authPending:s.authPending, authButtonOpacity:s.authPending?'0.55':'1', loginButtonLabel:this.t(s.authPending?'확인 중…':'로그인'),
      // 제어 토큰은 API 전용이다. 사람이 외워 넣을 값이 아니므로 웹 콘솔은 계정으로만 받는다.
      createAccount:this.session.createAccount, setupKeyDown:this.session.setupKeyDown,
      setupButtonLabel:this.t(s.authPending?'만드는 중…':'관리자 계정 만들기'),
      // 세션이 끊겨 돌아온 것과 처음 여는 것은 다르다. 이유를 말하지 않으면 사용자는
      // 자기가 로그아웃했는지 무언가 고장 났는지 알 수 없다.
      loginSubtitle:this.t(!s.loginEnabled?'처음 실행입니다. 관리자 계정을 만드세요'
        :s.loginNotice?s.loginNotice
        :'등록된 사용자 계정으로 로그인하세요'),
      loginKeyDown:this.session.loginKeyDown,
      connectionLabel:this.t({online:'연결됨',connecting:'연결 중',degraded:'일부 오류',offline:'연결 끊김','auth-expired':'인증 만료'}[s.connectionState]||'상태 불명'), connectionColor:s.connectionState==='online'?'var(--ok)':s.connectionState==='connecting'?'var(--warn)':'var(--block)',
      accountInitial:((s.account.display||this.t('계정'))||'?').slice(0,1).toUpperCase(), accountRoleLabel:this.t(s.authRole==='admin'?'관리자 · 전체 변경 권한':s.authRole==='readonly'?'읽기 전용 · 조회 권한':'인증되지 않음'),
      mobile, desktop:!mobile,
      sideStyle: mobile
        ? `width:266px;flex:0 0 266px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;max-height:100dvh;position:fixed;top:0;left:0;z-index:90;transform:translateX(${s.navOpen?'0':'-101%'});transition:transform .25s ease;box-shadow:${s.navOpen?'8px 0 40px rgba(0,0,0,.25)':'none'}`
        : `width:248px;flex:0 0 248px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;position:sticky;top:0`,
      mainPad: mobile?'18px 16px 36px':'30px 34px 40px',
      titleSize: mobile?'18px':'23px',
      headerPad: mobile?'0 16px':'0 34px',
      headerH: mobile?'62px':'80px',
      g2: mobile?'1fr':'1fr 1fr',
      g3: mobile?'1fr':'repeat(3,minmax(0,1fr))',
      nav:this.navModel(),
      viewTitle:view.title(), viewSub:view.subtitle(),
      toggleTheme:this.toggleTheme, themeIcon:this.themeIconEl(), themeTitle:this.t(s.theme==='dark'?'밝은 테마로 전환':'어두운 테마로 전환'),
      langDD, langLabel:s.lang.toUpperCase(), langTitle:langDD.name+' ('+s.lang.toUpperCase()+')',
      toggleMode:this.config.toggleMode, modeBg, modeIcon,
      modeLabel:s.mode==='personal'?this.t('개인 모드'):this.t('공개 모드'),
      helpText:view.help(), helpIcon:this.ic(view.icon),
      accountName:s.account.display||this.t('계정'),
      goAccount:this.goAccount, goTokens:this.goTokens, logout:this.session.logout, login:this.session.login, loggedOut:!s.loggedIn,
      forms:s.forms,
      onForm:this.onForm,
      drawerOpen:!!s.drawer, closeDrawer:this.detail.closeDrawer,
      drawerBody:this.detail.drawerBodyEl(),
      readOnly:s.authRole==='readonly', mutationBusy:Object.keys(s.mutationPending||{}).length>0, activityShown:s.filterApplying||Object.keys(s.mutationPending||{}).length>0, activityLabel:this.t(s.filterApplying?'필터 적용 중…':'처리 중…'),
      updateBanner:updateView.banner, updateBannerAction:updateView.bannerAction, goUpdate:this.updates.goUpdate,
      hasConfigDraft:Object.keys(s.configDraft).length>0, configDraftLabel:this.tr('미적용 변경 {n}개',{n:Object.keys(s.configDraft).length.toLocaleString(this.language.locale())}), configDraftNames:this.config.configLabels(Object.keys(s.configDraft)).join(', '), applyConfigDraft:this.config.applyConfigDraft, discardConfigDraft:this.config.discardConfigDraft,
      ...view.vals(),
      ...this.toasts.vals(),
      ...this.overlays.vals()
    };
  }
}
return Component;
}
