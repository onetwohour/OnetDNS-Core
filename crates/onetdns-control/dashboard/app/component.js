// The page: navigation, dialogs, notifications and what every view shares.

// Notifications shown at once; the oldest goes first.
const TOAST_LIMIT = 4;

/** The page's data-dc-script calls this with support.js's base class. */
function dashboardComponent(DCLogic) {
class Component extends DCLogic {
  language=new Language(this);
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
  parts=[this.language,this.api,this.session,this.stream,this.config,this.rules,this.updates,this.detail,...Object.values(this.views)];
  polls=[];
  t(s){ return this.language.t(s); }
  tr(s,vars){ return this.language.tr(s,vars); }
  openView(){ return this.views[this.state.view]; }
  every(ms,run){ this.polls.push(setInterval(run,ms)); }
  _lastOverlayTrigger = null;
  freshState(){
    const state={
      theme:this.initialTheme(),
      view:'dashboard',
      // 폭 0은 "좁은 화면"이 아니라 "아직 배치되지 않음"이다. 숨은 탭이나 표시되지 않은
      // 틀에서 마운트되면 0이 오는데, 그것을 모바일로 읽으면 데스크톱에서 사이드바가
      // 사라진 채 고착된다.
      vw:(typeof window!=='undefined'&&window.innerWidth>0?window.innerWidth:1280),
      navOpen:false,helpOpen:false,accountOpen:false,dropdown:null,ddRect:{x:0,y:0,w:160},ddOptions:[],toasts:[],confirm:null,forms:{}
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
    // 로그인 잠금은 첫 페인트부터 걸려 있어야 한다. rAF는 숨은 탭에서 돌지 않으므로
    // 배경 탭으로 복원되면 그 사이 뒤 화면이 탭 순서에 남는다.
    this.syncLoginGate();
    requestAnimationFrame(()=>{this.syncNavAccessibility();this.syncLoginGate();this.language.localizeDom();});
    this._onResize=()=>{if(window.innerWidth>0)this.setState({vw:window.innerWidth});};
    // 숨은 채로 마운트되면 배치가 늦어 resize가 오지 않을 수 있다. 보일 때 다시 측정한다.
    this._onVisible=()=>{if(document.visibilityState==='visible')this._onResize();};
    this._onSubmitEnter=(e)=>{if(e.key!=='Enter'||e.shiftKey||e.ctrlKey||e.altKey||e.metaKey||e.isComposing)return;const target=e.target;if(!target||target.tagName!=='INPUT'||!target.hasAttribute('data-dc-tpl'))return;const box=target.closest&&target.closest('[data-submit-enter]');if(!box)return;const submit=box.querySelector('[data-enter-submit]:not([disabled])');if(!submit||submit.offsetParent===null)return;e.preventDefault();e.stopImmediatePropagation();submit.click();};
    this._onGlobalKeyDown=(e)=>{
      if(this.state.dropdown&&['ArrowDown','ArrowUp','Home','End'].includes(e.key)){const popup=document.querySelector('[role="listbox"]');const items=popup?[...popup.querySelectorAll('[role="option"]')]:[];if(items.length){e.preventDefault();let index=Math.max(0,items.indexOf(document.activeElement));if(e.key==='ArrowDown')index=(index+1)%items.length;else if(e.key==='ArrowUp')index=(index-1+items.length)%items.length;else if(e.key==='Home')index=0;else index=items.length-1;items[index].focus();}return;}
      const overlayId=this.state.drawer?'query-drawer':this.state.helpOpen?'help-dialog':this.state.accountOpen?'account-menu':(this.state.navOpen&&this.state.vw<=820)?'primary-navigation':null;
      if(e.key==='Tab'&&overlayId){const root=document.getElementById(overlayId);if(root){const items=[...root.querySelectorAll('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter(el=>el.offsetParent!==null);if(items.length){const first=items[0],last=items[items.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}}}return;}
      if(e.key==='Escape'&&this.state.confirm){e.preventDefault();return this.confirmCancel();}
      if(e.key!=='Escape')return;if(this.state.dropdown){e.preventDefault();return this.closeDropdown();}if(this.state.drawer){e.preventDefault();return this.detail.closeDrawer();}if(this.state.helpOpen){e.preventDefault();return this.closeHelp();}if(this.state.accountOpen){e.preventDefault();return this.closeAccount();}if(this.state.navOpen){e.preventDefault();return this.closeNav();}};
    this._onPopState=()=>{const view=this.viewFromLocation();if(view!==this.state.view)this.setState({view,navOpen:false,dropdown:null,ddOptions:[]});};
    window.addEventListener('resize',this._onResize);
    document.addEventListener('visibilitychange',this._onVisible);
    window.addEventListener('popstate',this._onPopState);
    // 초안은 이 탭의 메모리에만 있다. 경고 없이 떠나면 적용한 줄 알았던 변경이 사라진다.
    this._onBeforeUnload=(e)=>{if(Object.keys(this.state.configDraft||{}).length){e.preventDefault();e.returnValue='';}};
    window.addEventListener('beforeunload',this._onBeforeUnload);
    document.addEventListener('keydown',this._onSubmitEnter,true);
    document.addEventListener('keydown',this._onGlobalKeyDown,true);
    const initialView=this.viewFromLocation();if(initialView!==this.state.view)this.setState({view:initialView});
    try{
      const notice=sessionStorage.getItem('onetdns_notice')||'';
      if(notice==='update-restart'){sessionStorage.removeItem('onetdns_notice');this.setState({loginNotice:'OnetDNS가 업데이트로 다시 시작했습니다. 다시 로그인하세요'});}
      else if(notice.startsWith('update-handoff:')){sessionStorage.removeItem('onetdns_notice');this.toastMsg(this.tr('{version} 버전으로 업데이트됨',{version:notice.slice('update-handoff:'.length)}));}
    }catch(e){}
    this.session.checkAuth();
  }
  componentWillUnmount(){
    for(const poll of this.polls)clearInterval(poll);
    for(const part of this.parts)part.stop();
    this.clearToastTimers();
    window.removeEventListener('resize',this._onResize);
    document.removeEventListener('visibilitychange',this._onVisible);
    window.removeEventListener('popstate',this._onPopState);
    window.removeEventListener('beforeunload',this._onBeforeUnload);
    document.removeEventListener('keydown',this._onSubmitEnter,true);
    document.removeEventListener('keydown',this._onGlobalKeyDown,true);
  }
  componentDidUpdate(prevProps,prevState){
    const view=this.openView(),turned=!!prevState&&prevState.view!==this.state.view;
    view.updated(prevState);
    // 탭 제목은 화면뿐 아니라 언어가 바뀔 때도 다시 만든다. 화면 전환 때만 만들면
    // 언어를 바꾼 뒤에도 탭에는 이전 언어가 남아, 구간이 여럿일 때 찾을 수가 없다.
    if((turned||prevState&&prevState.lang!==this.state.lang)&&typeof document!=='undefined')document.title=view.title()+' · OnetDNS';
    if(turned&&this.state.loggedIn)view.opened();
    if(prevState){
      if(!prevState.helpOpen&&this.state.helpOpen)this.focusOverlay('help-dialog');
      if(!prevState.accountOpen&&this.state.accountOpen)this.focusOverlay('account-menu');
      if(!prevState.drawer&&this.state.drawer)this.focusOverlay('query-drawer');
    }
    this.syncReadonlyControls();this.syncNavAccessibility();this.syncLoginGate();requestAnimationFrame(this.language.localizeDom);
  }
  // 오류 문구는 서버 설명이 붙어 길다. 고정 2.6초로 지우면 다 읽기 전에 사라지고
  // 토스트는 기록이 남지 않아 다시 볼 방법이 없다. 길이에 맞춰 머무는 시간을 늘린다.
  // 오류 알림은 닫을 때까지 남고, 나머지는 잠시 뒤 사라진다. 마우스나 포커스가 올라가 있는 동안은
  // 사라지지 않는다. 같은 알림이 다시 오면 쌓지 않고 맨 아래로 옮긴다.
  toastTimers(){return this._toastTimers||(this._toastTimers=new Map());}
  clearToastTimers(){for(const timer of this.toastTimers().values())clearTimeout(timer);this.toastTimers().clear();}
  toastMsg(msg,bad,action){
    const text=this.t(String(msg==null?'':msg)),toast={id:this._toastSeq=(this._toastSeq||0)+1,text,bad:!!bad,action:action||null};
    this.setState(s=>({toasts:[...(s.toasts||[]).filter(x=>x.text!==text||x.bad!==toast.bad),toast].slice(-TOAST_LIMIT)}));
    this.scheduleToast(toast);
  }
  scheduleToast(toast){
    this.holdToast(toast.id);
    if(toast.bad)return;
    this.toastTimers().set(toast.id,setTimeout(()=>this.dismissToast(toast.id),toast.action?8000:2600));
  }
  holdToast(id){clearTimeout(this.toastTimers().get(id));this.toastTimers().delete(id);}
  releaseToast(id){const toast=(this.state.toasts||[]).find(x=>x.id===id);if(toast)this.scheduleToast(toast);}
  dismissToast(id){this.holdToast(id);this.setState(s=>({toasts:(s.toasts||[]).filter(x=>x.id!==id)}));}
  runToastAction(id){const toast=(this.state.toasts||[]).find(x=>x.id===id);this.dismissToast(id);if(toast&&toast.action)toast.action.run();}
  hasView(v){ return Object.prototype.hasOwnProperty.call(this.views,v); }
  viewFromLocation(){if(typeof location==='undefined')return 'dashboard';const value=decodeURIComponent(String(location.hash||'').replace(/^#\/?/,''));return this.hasView(value)?value:'dashboard';}
  go(v){return ()=>{if(!this.hasView(v))return;if(typeof history!=='undefined'&&this.viewFromLocation()!==v)history.pushState({view:v},'','#/'+encodeURIComponent(v));this.setState({view:v,navOpen:false,dropdown:null,ddOptions:[]});};}
  toggleNav=(e)=>{this._lastOverlayTrigger=e&&e.currentTarget||this._lastOverlayTrigger;this.setState(s=>({navOpen:!s.navOpen}));};
  closeNav=()=>this.setState({navOpen:false},()=>this.restoreOverlayFocus());
  focusOverlay(id){requestAnimationFrame(()=>{const el=document.getElementById(id);if(el){const target=el.querySelector('button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex="0"]')||el;try{target.focus();}catch(e){}}});}
  restoreOverlayFocus(){const target=this._lastOverlayTrigger;this._lastOverlayTrigger=null;if(target&&document.contains(target))requestAnimationFrame(()=>{try{target.focus();}catch(e){}});}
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
  syncNavAccessibility(){if(typeof document==='undefined')return;const nav=document.getElementById('primary-navigation');if(!nav)return;const hidden=this.state.vw<=820&&!this.state.navOpen;nav.inert=hidden||!this.state.loggedIn;nav.setAttribute('aria-hidden',(hidden||!this.state.loggedIn)?'true':'false');}
  // 로그인 화면은 덮개일 뿐이라 그대로 두면 뒤의 대시보드가 탭 순서와 접근성 트리에
  // 남는다. 키보드 사용자는 쓸 수 없는 화면을 스물몇 번 지나야 토큰 입력란에 닿는다.
  syncLoginGate(){
    if(typeof document==='undefined')return;
    const content=document.getElementById('app-content');const locked=!this.state.loggedIn;
    if(content){content.inert=locked;content.setAttribute('aria-hidden',locked?'true':'false');}
    if(locked&&!this._loginFocused){this._loginFocused=true;this.focusOverlay('login-gate');}
    if(!locked)this._loginFocused=false;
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
      return { id,label:view.title(),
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
  toggleHelp=(e)=>{this._lastOverlayTrigger=e&&e.currentTarget||document.activeElement;this.setState(s=>({helpOpen:!s.helpOpen,accountOpen:false}));};
  closeHelp=()=>this.setState({helpOpen:false},()=>this.restoreOverlayFocus());
  toggleAccount=(e)=>{this._lastOverlayTrigger=e&&e.currentTarget||document.activeElement;this.setState(s=>({accountOpen:!s.accountOpen,helpOpen:false}));};
  closeAccount=()=>this.setState({accountOpen:false},()=>this.restoreOverlayFocus());
  goAccount=()=>{this.closeAccount();this.go('account')();};
  goTokens=()=>{this.closeAccount();this.go('tokens')();};
  setForm(k,v){ this.setState(s=>({forms:{...s.forms,[k]:v}})); }
  closeDropdown=()=>this.setState({dropdown:null,ddOptions:[]},()=>{const t=this._dropdownTrigger;this._dropdownTrigger=null;if(t&&document.contains(t))try{t.focus();}catch(e){}});
  mkDropdown(id,value,pairs,onPick){
    const open=this.state.dropdown===id;
    const found=pairs.find(p=>p[0]===value);
    const opts=pairs.map(([v,l])=>({value:v,label:this.t(l),check:v===value,
      onSelect:()=>{onPick(v);this.closeDropdown();},
      style:`display:flex;align-items:center;gap:8px;width:100%;text-align:left;padding:9px 12px;border:0;background:${v===value?'var(--accent-bg)':'transparent'};color:${v===value?'var(--accent)':'var(--fg2)'};font:inherit;font-size:13px;font-weight:${v===value?'700':'500'};cursor:pointer;border-radius:3px`}));
    const toggle=(e)=>{let rect=this.state.ddRect;if(e&&e.currentTarget){this._dropdownTrigger=e.currentTarget;const r=e.currentTarget.getBoundingClientRect();rect={x:r.left,y:r.bottom,w:r.width};}this.setState(state=>state.dropdown===id?{dropdown:null,ddOptions:[]}:{dropdown:id,ddRect:rect,ddOptions:opts},()=>{if(this.state.dropdown===id)requestAnimationFrame(()=>{const popup=document.querySelector('[role="listbox"]');const target=popup&&(popup.querySelector('[aria-selected="true"]')||popup.querySelector('[role="option"]'));if(target)target.focus();});});};
    return {
      open, label:this.t((found||pairs[0]||['',''])[1]), ariaLabel:this.tr('{label} 선택',{label:this.t((found||pairs[0]||['',''])[1])}), toggle,
      keyDown:(event)=>{if(event.key==='Enter'||event.key===' '||event.key==='ArrowDown'){event.preventDefault();toggle(event);}else if(event.key==='Escape'){event.preventDefault();this.closeDropdown();}}
    };
  }
  /**
   * 화면 안에서 묻는다. 브라우저 기본 대화상자는 렌더러를 전부 멈추고, 화면 밖에
   * 떠서 이 콘솔의 것으로 보이지도 않는다.
   */
  askConfirm(message,detail){
    if(typeof window==='undefined')return Promise.resolve(true);
    return new Promise(resolve=>{
      this._confirmResolve=resolve;
      this._lastOverlayTrigger=document.activeElement;
      this.setState({confirm:{message:this.t(message),detail:String(detail||'')}},()=>{
        const ok=document.querySelector('[data-confirm-ok]');
        if(ok)ok.focus();
      });
    });
  }
  closeConfirm(ok){
    const resolve=this._confirmResolve;
    this._confirmResolve=null;
    this.setState({confirm:null},()=>{this.restoreOverlayFocus();if(resolve)resolve(!!ok);});
  }
  confirmOk=()=>this.closeConfirm(true);
  confirmCancel=()=>this.closeConfirm(false);
  confirmDestructive(message){return this.askConfirm(message);}
  onForm=(e)=>{ const k=e.target.dataset.k, val=e.target.value; this.setState(s=>({forms:{...s.forms,[k]:val}})); };
  renderVals(){
    const s=this.state;
    const tok=this.themeTokens();
    const mobile = s.vw < 820;
    const shell=Object.assign({}, tok, {display:'flex',minHeight:'100vh',background:'var(--bg)',color:'var(--fg)',fontFamily:"var(--font-sans)",fontSize:(mobile?'13px':'14px')});
    const modeBg = s.mode==='personal'?'var(--accent-bg)':'var(--violet-bg)';
    const modeIcon = React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:s.mode==='personal'?'var(--accent)':'var(--violet)','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},
      React.createElement('path',{d:s.mode==='personal'?'M5 21V10l7-5 7 5v11M9 21v-6h6v6':'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18'}));
    const view=this.openView();
    const toastStackStyle=`position:fixed;left:50%;bottom:26px;transform:translateX(-50%);z-index:100;display:flex;flex-direction:column;align-items:center;gap:8px;width:max-content;max-width:min(92vw,620px)`;
    const toastStyle=bad=>`max-width:100%;display:flex;align-items:flex-start;gap:9px;padding:11px 9px 11px 17px;border-radius:3px;background:var(--surface);border:1px solid var(--border);border-left:3px solid ${bad?'var(--block)':'var(--ok)'};box-shadow:0 12px 40px rgba(13,18,30,.2);font-size:13px;font-weight:600;color:var(--fg);animation:odToast .2s ease`;
    const toastIcon=bad=>React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:bad?'var(--block)':'var(--ok)','strokeWidth':1.85,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:bad?'M12 8v5m0 3h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z':'M20 6 9 17l-5-5'}));
    const toasts=(s.toasts||[]).map(x=>({id:x.id,text:x.text,role:x.bad?'alert':'status',live:x.bad?'assertive':'polite',style:toastStyle(x.bad),icon:toastIcon(x.bad),
      action:!!x.action,actionLabel:x.action?x.action.label:'',onAction:()=>this.runToastAction(x.id),onClose:()=>this.dismissToast(x.id),
      onHold:()=>this.holdToast(x.id),onRelease:()=>this.releaseToast(x.id),closeLabel:this.t('알림 닫기')}));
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
      mobile, desktop:!mobile, navOpen:s.navOpen, navHidden:mobile&&!s.navOpen,
      sideStyle: mobile
        ? `width:266px;flex:0 0 266px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;position:fixed;top:0;left:0;z-index:90;transform:translateX(${s.navOpen?'0':'-101%'});transition:transform .25s ease;box-shadow:${s.navOpen?'8px 0 40px rgba(0,0,0,.25)':'none'}`
        : `width:248px;flex:0 0 248px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;position:sticky;top:0`,
      navBackdrop: (mobile&&s.navOpen)?React.createElement('div',{onClick:this.closeNav,style:{position:'fixed',inset:0,background:'rgba(0,0,0,.42)',zIndex:89}}):null,
      toggleNav:this.toggleNav,
      mainPad: mobile?'18px 16px 36px':'30px 34px 40px',
      titleSize: mobile?'18px':'23px',
      helpPopPos: mobile?'position:fixed;top:56px;left:12px;right:12px;width:auto':'position:fixed;top:84px;left:282px;width:388px;max-width:calc(100vw - 60px)',
      headerPad: mobile?'0 16px':'0 34px',
      headerH: mobile?'62px':'80px',
      g2: mobile?'1fr':'1fr 1fr',
      g3: mobile?'1fr':'repeat(3,minmax(0,1fr))',
      nav:this.navModel(),
      viewTitle:view.title(), viewSub:view.subtitle(),
      toggleTheme:this.toggleTheme, themeIcon:this.themeIconEl(), themeTitle:this.t('테마 전환'),
      langDD:this.mkDropdown('lang',s.lang,LANGUAGES,this.language.setLang), langLabel:({ko:'KO',en:'EN',ja:'JA',zh:'ZH'})[s.lang]||'KO', langTitle:this.t('언어 전환'),
      toggleMode:this.config.toggleMode, modeBg, modeIcon,
      confirmOpen:!!s.confirm, confirmMessage:s.confirm?s.confirm.message:'', confirmDetail:s.confirm?s.confirm.detail:'',
      onConfirmOk:this.confirmOk, onConfirmCancel:this.confirmCancel,
      modeLabel:s.mode==='personal'?this.t('개인 모드'):this.t('공개 모드'),
      toggleHelp:this.toggleHelp, closeHelp:this.closeHelp, helpOpen:s.helpOpen, helpText:view.help(), helpIcon:this.ic(view.icon),
      toggleAccount:this.toggleAccount, closeAccount:this.closeAccount, accountOpen:s.accountOpen, accountName:s.account.display||this.t('계정'),
      goAccount:this.goAccount, goTokens:this.goTokens, logout:this.session.logout, login:this.session.login, loggedOut:!s.loggedIn,
      forms:s.forms,
      onForm:this.onForm,
      drawerOpen:!!s.drawer, closeDrawer:this.detail.closeDrawer,
      drawerBody:this.detail.drawerBodyEl(),
      toasts, hasToasts:toasts.length>0, toastStackStyle,
      readOnly:s.authRole==='readonly', mutationBusy:Object.keys(s.mutationPending||{}).length>0, activityShown:s.filterApplying||Object.keys(s.mutationPending||{}).length>0, activityLabel:this.t(s.filterApplying?'필터 적용 중…':'처리 중…'),
      ddPopStyle:`position:fixed;top:${s.ddRect.y+6}px;left:${Math.max(8,Math.min(s.ddRect.x,(s.vw||1280)-Math.max(s.ddRect.w,160)-8))}px;min-width:${Math.max(s.ddRect.w,160)}px;max-height:260px;overflow:auto;z-index:71;background:var(--surface2);border:1px solid var(--border);border-radius:4px;box-shadow:0 16px 40px rgba(40,33,20,.22);padding:6px;animation:odSlideIn .12s ease`, ddOptions:s.ddOptions||[], dropdownOpen:!!s.dropdown, closeDropdown:this.closeDropdown,
      updateBanner:updateView.banner, updateBannerAction:updateView.bannerAction, goUpdate:this.updates.goUpdate,
      hasConfigDraft:Object.keys(s.configDraft||{}).length>0, configDraftCount:Object.keys(s.configDraft||{}).length.toLocaleString(this.language.locale()), configDraftNames:this.config.configLabels(Object.keys(s.configDraft||{})).join(', '), applyConfigDraft:this.config.applyConfigDraft, discardConfigDraft:this.config.discardConfigDraft,
      ...view.vals()
    };
  }
}
return Component;
}
