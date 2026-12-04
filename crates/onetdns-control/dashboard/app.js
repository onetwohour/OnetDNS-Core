// The dashboard's state and actions. index.html holds the template, i18n/*.js the text.

/** Text by language; each i18n/<lang>.js adds its own. */
const I18N = {};

/** The page's data-dc-script calls this with support.js's base class. */
function dashboardComponent(DCLogic) {
/** `127.0.0.1:8553`, `[::1]:8553` 꼴의 수신 주소를 나눈다. 서버가 받지 않는 꼴이면 null. */
function listenAddr(value){
  const text=String(value??'').trim();
  const m=/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(text)||/^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(text);
  const port=m?Number(m[2]):-1;
  return port>=0&&port<65536?{host:m[1],port}:null;
}

const UPDATE_CHANNELS = [['stable','정식판'],['alpha','알파']];
const LANGUAGES = [['ko','한국어'],['en','English'],['ja','日本語'],['zh','中文']];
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

// 대시보드를 IP 로 열었으면 그 주소를 클라이언트 접속 주소의 기본값으로 쓴다. 루프백은 다른 기기가 쓸 수 없다.
function pageAddress(){
  try{const host=window.location.hostname.replace(/^\[|\]$/g,'');
    if(host==='::1'||host.startsWith('127.'))return '';
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)||host.includes(':')?host:'';}catch(e){return '';}
}

// The client setup inputs last used in this browser, so the stamps can be made again after a reload.
const CLIENT_SETUP_KEY = 'onetdns_client_setup';
// Notifications shown at once; the oldest goes first.
const TOAST_LIMIT = 4;
// The view that shows what each request of the first load reads. A path also covers the paths under it.
const LOAD_VIEWS = [['/v1/upstreams','upstreams'],['/v1/clients','clients'],['/v1/access','clients'],['/v1/rewrites','lists'],
  ['/v1/zones','zones'],['/v1/dhcp','dhcp'],['/v1/cluster','cluster'],['/v1/config','settings'],['/v1/services','services'],
  ['/v1/tls','encryption'],['/v1/tokens','tokens'],['/v1/filter','lists'],['/v1/audit','operations']];
function clientSetupForms(){
  let saved=null;
  try{saved=JSON.parse(localStorage.getItem(CLIENT_SETUP_KEY)||'null');}catch(e){}
  const text=v=>typeof v==='string'?v:'';
  if(!saved||typeof saved!=='object')return {setupAddress:pageAddress(),setupHost:'',setupSsids:''};
  return {setupAddress:text(saved.address),setupHost:text(saved.hostname),setupSsids:text(saved.ssids)};
}

// 접속할 때 새 릴리스를 다시 확인하려면 마지막 확인에서 이만큼(초) 지나야 한다. 새로고침할 때마다
// 확인하면 출발 주소당 요청 수가 제한된 GitHub API 를 그 한도까지 부를 수 있다.
const UPDATE_VISIT_CHECK_AGE = 60*60;
// Query log entries kept in the browser, live and paused alike.
const LOG_CAP = 5000;
// Query log filters. A range is milliseconds back from now.
const QL_RANGES = [['1h','최근 1시간',3600e3],['24h','최근 24시간',86400e3],['7d','최근 7일',7*86400e3]];
const QL_RCODES = ['NOERROR','NXDOMAIN','SERVFAIL','REFUSED','FORMERR','NOTIMP','DROPPED'];
const QL_QTYPES = ['A','AAAA','HTTPS','SVCB','CNAME','MX','TXT','PTR','SRV','NS','SOA','CAA','DS','DNSKEY','NAPTR','ANY'];
// DNS flags by their name in the query log, with how the dashboard shows them.
const DNS_FLAGS = [['secure','AD'],['authoritative','AA'],['truncated','TC'],['rd','RD'],['cd','CD'],['do','DO'],['edns','EDNS']];

class Component extends DCLogic {
  seq = 1;
  qps = [];

  // 현재 언어로 번역. API가 제공하는 i18n 메타데이터를 우선하고,
  // 고정 UI 문자열은 이 사전을 사용한다. 미등록 문장은 한국어 원문으로 남긴다.
  t(s){
    const key=String(s==null?'':s),lang=this.state&&this.state.lang,d=I18N[lang];
    if(!d)return key;
    if(Object.prototype.hasOwnProperty.call(d,key))return d[key];
    // 오류 원문·서버명·수치가 뒤나 앞에 붙는 동적 문장도 번역한다. 가장 긴
    // 접두/접미사부터 적용해 "삭제 실패: 상세" 같은 문장이 일부만 매칭되지 않게 한다.
    this._i18nAffix=this._i18nAffix||{};
    let affix=this._i18nAffix[lang];
    if(!affix){
      const all=Object.keys(d);
      affix={
        prefix:all.filter(k=>!k.startsWith(' ')&&k.endsWith(' ')).sort((a,b)=>b.length-a.length),
        suffix:all.filter(k=>(k.startsWith(' ')||k.startsWith('개 ')||k.startsWith('개를 ')||k.startsWith('번 ')||k.startsWith('" DNS'))).sort((a,b)=>b.length-a.length)
      };
      this._i18nAffix[lang]=affix;
    }
    for(const source of affix.prefix)if(key.startsWith(source))return d[source]+key.slice(source.length);
    for(const source of affix.suffix)if(key.endsWith(source))return key.slice(0,key.length-source.length)+d[source];
    return key;
  }
  tr(s,vars){let out=this.t(s);Object.entries(vars||{}).forEach(([key,value])=>{out=out.split('{'+key+'}').join(String(value));});return out;}
  locale(){ return ({ko:'ko-KR',en:'en-US',ja:'ja-JP',zh:'zh-CN'})[this.state&&this.state.lang]||'ko-KR'; }
  normalizeLang(v){ const x=String(v||'').toLowerCase(); return x.startsWith('ja')?'ja':x.startsWith('zh')?'zh':x.startsWith('en')?'en':'ko'; }
  setLang=(next)=>{
    try{ localStorage.setItem('onetdns_lang',next); }catch(e){}
    if(typeof document!=='undefined') document.documentElement.lang=next;
    this.setState({lang:next});
  };
  localizeDom=()=>{
    if(typeof document==='undefined')return;
    const root=document.querySelector('#dc-root')||document.querySelector('x-dc');if(!root)return;
    const lang=this.state.lang;
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);let node;
    while((node=walker.nextNode())){
      const owner=node.parentElement;
      if(!owner||!owner.hasAttribute('data-dc-tpl'))continue;
      const current=node.nodeValue||'';
      // React가 같은 Text 노드의 내용을 갱신하면 이전 원문 캐시를 폐기한다.
      if(node.__onetdnsLast!=null&&current!==node.__onetdnsLast)node.__onetdnsSource=current;
      if(node.__onetdnsSource==null)node.__onetdnsSource=current;
      const raw=node.__onetdnsSource;
      const m=String(raw||'').match(/^(\s*)(.*?)(\s*)$/s);if(!m||!m[2]||m[2].includes('{{'))continue;
      const translated=this.t(m[2]);
      const output=m[1]+translated+m[3];
      if(current!==output)node.nodeValue=output;
      node.__onetdnsLast=output;
    }
    root.querySelectorAll('[data-dc-tpl][placeholder],[data-dc-tpl][title],[data-dc-tpl][aria-label]').forEach(el=>{
      ['placeholder','title','aria-label'].forEach(attr=>{
        if(!el.hasAttribute(attr))return;
        const sourceSlot='__onetdns_'+attr;const lastSlot=sourceSlot+'_last';const current=el.getAttribute(attr)||'';
        if(el[lastSlot]!=null&&current!==el[lastSlot])el[sourceSlot]=current;
        if(el[sourceSlot]==null)el[sourceSlot]=current;
        const raw=el[sourceSlot];if(!raw||raw.includes('{{'))return;
        const output=this.t(raw);if(current!==output)el.setAttribute(attr,output);el[lastSlot]=output;
      });
    });
  };
  qpsBlocked = [];
  qpsT = [];
  _flip = {};
  _refCbs = {};
  _flipReady = false;
  tally = { domains:{}, blocked:{}, clients:{} };
  _streamRetryMs = 1000;
  _confirmed = {};
  _sessionGeneration = 0;
  _requestControllers = new Set();
  _lastOverlayTrigger = null;

  ACT = {
    resolved:{label:'정상 응답',c:'var(--ok)',bg:'var(--ok-bg)'},
    blocked:{label:'차단',c:'var(--block)',bg:'var(--block-bg)'},
    rewritten:{label:'응답 변경',c:'var(--violet)',bg:'var(--violet-bg)'},
    denied:{label:'거부',c:'var(--warn)',bg:'var(--warn-bg)'},
    throttled:{label:'속도 제한',c:'var(--muted)',bg:'var(--surface2)'},
    servfail:{label:'실패',c:'var(--block)',bg:'var(--block-bg)'},
    refused:{label:'거절',c:'var(--warn)',bg:'var(--warn-bg)'}
  };
  TRANSPORT = {
    'do53-udp':{label:'UDP',desc:'암호화하지 않은 DNS(포트 53)',color:'var(--tr-udp)'},
    'do53-tcp':{label:'TCP',desc:'암호화하지 않은 DNS(포트 53)',color:'var(--tr-tcp)'},
    'doh':{label:'DoH',desc:'HTTPS / 포트 443',color:'var(--tr-doh)'},
    'doh3':{label:'DoH3',desc:'HTTP/3 / QUIC',color:'var(--tr-doh3)'},
    'dot':{label:'DoT',desc:'TLS / 포트 853',color:'var(--tr-dot)'},
    'doq':{label:'DoQ',desc:'QUIC / 포트 853',color:'var(--tr-doq)'},
    'dnscrypt':{label:'DNSCrypt',desc:'UDP · TCP',color:'var(--tr-dnscrypt)'}
  };

  state = {
    theme: this.initialTheme(),
    lang: this.normalizeLang((typeof localStorage!=='undefined' && localStorage.getItem('onetdns_lang')) || (typeof navigator!=='undefined'?navigator.language:'ko')),
    view: 'dashboard',
    quickSettingsOpen:true,
    feedPaused: false,
    mode: 'personal',
    loggedIn:false, authPending:true, loginEnabled:true, authRole:'none', connectionState:'connecting', restOnline:false, streamOnline:false, connectionAt:0, helpOpen:false, accountOpen:false, dropdown:null, ddRect:{x:0,y:0,w:160}, ddOptions:[],
    // 폭 0은 "좁은 화면"이 아니라 "아직 배치되지 않음"이다. 숨은 탭이나 표시되지 않은
    // 틀에서 마운트되면 0이 오는데, 그것을 모바일로 읽으면 데스크톱에서 사이드바가
    // 사라진 채 고착된다.
    vw: (typeof window!=='undefined'&&window.innerWidth>0?window.innerWidth:1280), navOpen: false,
    account:{user:'',display:'',tokenReveal:false},
    qpsRange: 60,
    historyByRange: {},


    rootServers: [],
    cfg: { cacheSize:0, ttlMin:0, ttlMax:0, negTtl:0, blockMode:'nxdomain', edns:false, prefetch:false, upstreamTimeout:0, serveStale:false, cacheEnabled:true, recursionLimit:0, cnameLimit:8, dnameLimit:8 },
    schema: [], schemaHot:[], schemaConditional:[], cfgRaw: {}, cfgApplied:{}, unitPick:{}, unitText:{},
    configStatus:{in_sync:true,source:'runtime',changed_keys:[],error:null},
    log: [],
    audit: [],
    m: { total:0, resolved:0, blocked:0, rewritten:0, denied:0, throttled:0, servfail:0, refused:0,
         byTransport:{}, avgLatency:0, cacheHit:0, clients:0, droppedLog:0, droppedStream:0, droppedStore:0, persistFailures:0 },
    qlWindow: 100,
    hover: null,
    drawer: null,
    toasts: [],
    forms: { qlText:'', qlAction:'all', qlTransport:'all', qlRcode:'all', qlQtype:'all', qlFlag:'all', qlRange:'all', qlSince:'', qlUntil:'', qlClientId:'',
             block:'', allowD:'', ruleText:'', ruleType:'block', subName:'', subUrl:'',
             clName:'', clId:'', exQname:'', exQtype:'A', exClient:'',
             upAddr:'', zoneName:'', zoneOrigin:'', zoneText:'', recName:'', recType:'A', recVal:'', config:'', acmeMethod:'DNS-01',
             acmeDomain:'', certPem:'', keyPem:'', certFileName:'fullchain.pem 선택…', keyFileName:'privkey.pem 선택…', revocationPem:'', revocationFileName:'fullchain.pem 선택…',
             resIdentity:'', resIp:'', resHost:'', rootAddr:'', cpKey:'', cpVal:'', cfgSearch:'', setupUser:'admin',setupPassword:'',setupConfirm:'',setupCode:'', loginUser:'',loginPassword:'',currentPassword:'',newPassword:'',confirmPassword:'',tokRole:'readonly',
             rewriteDomain:'',rewriteAnswer:'',restoreFileName:'백업 파일 선택…',
             ...clientSetupForms() },

    blocklists: [],
    pendingSubs: [],
    blockRules: [],
    allowRules: [],
    services: [],
    safeSearch: false, safeBrowsing: false, parental: false,
    clients: [],
    upstreams: [],
    encryptedAuthorities: [],
    strategy:'parallel', backend:'forwarding', dnssec:false, authEnc:false, cfgCat:'',
    listeners: [],
    listenerStatus: [],
    sysAdapters: [],
    sysPlatform: '',
    bootService: {supported:false,installed:false,running:false},
    cert:{configured:false,domain:'미설정',daysLeft:null,daysLeftLabel:'—',valid:null},
    clientSetup: null,
    zones: [],
    leases: { v4:[], v6:[] },
    tokens: [],
    jobs: [],
    update: null, updateBusy: null,
    rewrites:[],filterPlugins:[],filterReport:null,topRules:null,filterSources:null,access:null,revocation:null,zoneDnssec:null,
    cluster: { self:{role:'standalone',listeners:0}, peers:[] },
    security: { rateLimit:0, anonymize:false, querylog:false, aclAllow:'', aclDeny:'' },
    reservations: [],
    confirm:null, lnEdit:null, diff:null, configValid:null, pageExplain:null, listsUpdating:false, pendingItems:{}, filterApplying:false, pausedEvents:[], pausedDropped:0, mutationPending:{}, tokenSecret:null, configDraft:{}, configDraftDirty:{}
  };

  componentDidMount(){
    if(typeof document!=='undefined') document.documentElement.lang=this.state.lang;
    this.applyDocumentTheme(this.state.theme);
    this._qWin=0;
    this._bWin=0;
    this._lastTick=Date.now();
    const t0=Date.now();
    for(let i=0;i<300;i++){
      this.qps.push(0);
      this.qpsBlocked.push(0);
      this.qpsT.push(t0-(300-i)*1000);
    }
    this.timer=setInterval(()=>this.tick(),1000);
    this._configPoll=setInterval(()=>this.loadConfigStatus(),5000);
    // Upstream stats do not come over the stream, so the open upstreams page reads them again.
    this._upstreamPoll=setInterval(()=>{if(this.state.loggedIn&&this.state.view==='upstreams')this.loadUpstreams();},5000);
    this._topRulePoll=setInterval(()=>{if(this.state.loggedIn&&this.state.view==='dashboard')this.loadTopRules();},10000);
    this._auditPoll=setInterval(()=>{if(this.state.loggedIn)this.loadAudit();},10000);
    this._updatePoll=setInterval(()=>{if(this.state.loggedIn&&!this._updateWatch)this.loadUpdate();},60000);
    this._fallbackPoll=setInterval(()=>{
      if(!this.state.loggedIn||this.state.streamOnline)return;
      // REST가 다시 답하는데 실시간 연결만 죽어 있으면 늘어난 재연결 간격을 되돌리고 곧장 붙는다.
      // 이것이 없으면 오래 끊긴 뒤 서버가 살아나도 최대 30초를 더 기다린다.
      this.loadDashboardFallback().then(alive=>{
        if(!alive||this._ws||this._socketClosed||!this.state.loggedIn)return;
        this._socketRetryMs=1000;
        this.openSocket();
      });
    },10000);
    // 이전 버전이 저장소에 넣어 둔 제어 토큰을 지운다. 이제 쓰지 않는 값이고, 남겨 두면
    // 스크립트가 읽을 수 있는 곳에 비밀이 그대로 있는 셈이다.
    try{localStorage.removeItem('onetdns_token');}catch(e){}
    // 로그인 잠금은 첫 페인트부터 걸려 있어야 한다. rAF는 숨은 탭에서 돌지 않으므로
    // 배경 탭으로 복원되면 그 사이 뒤 화면이 탭 순서에 남는다.
    this.syncLoginGate();
    requestAnimationFrame(()=>{this.syncNavAccessibility();this.syncLoginGate();this.localizeDom();});
    this._onResize=()=>{if(window.innerWidth>0)this.setState({vw:window.innerWidth});};
    // 숨은 채로 마운트되면 배치가 늦어 resize가 오지 않을 수 있다. 보일 때 다시 측정한다.
    this._onVisible=()=>{if(document.visibilityState==='visible')this._onResize();};
    this._onSubmitEnter=(e)=>{if(e.key!=='Enter'||e.shiftKey||e.ctrlKey||e.altKey||e.metaKey||e.isComposing)return;const target=e.target;if(!target||target.tagName!=='INPUT'||!target.hasAttribute('data-dc-tpl'))return;const box=target.closest&&target.closest('[data-submit-enter]');if(!box)return;const submit=box.querySelector('[data-enter-submit]:not([disabled])');if(!submit||submit.offsetParent===null)return;e.preventDefault();e.stopImmediatePropagation();submit.click();};
    this._onGlobalKeyDown=(e)=>{
      if(this.state.dropdown&&['ArrowDown','ArrowUp','Home','End'].includes(e.key)){const popup=document.querySelector('[role="listbox"]');const items=popup?[...popup.querySelectorAll('[role="option"]')]:[];if(items.length){e.preventDefault();let index=Math.max(0,items.indexOf(document.activeElement));if(e.key==='ArrowDown')index=(index+1)%items.length;else if(e.key==='ArrowUp')index=(index-1+items.length)%items.length;else if(e.key==='Home')index=0;else index=items.length-1;items[index].focus();}return;}
      const overlayId=this.state.drawer?'query-drawer':this.state.helpOpen?'help-dialog':this.state.accountOpen?'account-menu':(this.state.navOpen&&this.state.vw<=820)?'primary-navigation':null;
      if(e.key==='Tab'&&overlayId){const root=document.getElementById(overlayId);if(root){const items=[...root.querySelectorAll('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter(el=>el.offsetParent!==null);if(items.length){const first=items[0],last=items[items.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}}}return;}
      if(e.key==='Escape'&&this.state.confirm){e.preventDefault();return this.confirmCancel();}
      if(e.key!=='Escape')return;if(this.state.dropdown){e.preventDefault();return this.closeDropdown();}if(this.state.drawer){e.preventDefault();return this.closeDrawer();}if(this.state.helpOpen){e.preventDefault();return this.closeHelp();}if(this.state.accountOpen){e.preventDefault();return this.closeAccount();}if(this.state.navOpen){e.preventDefault();return this.closeNav();}};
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
    this.checkAuth();
  }
  componentWillUnmount(){
    clearInterval(this.timer);
    clearInterval(this._configPoll);
    clearInterval(this._upstreamPoll);clearInterval(this._topRulePoll);
    clearInterval(this._auditPoll);
    clearInterval(this._updatePoll);
    clearInterval(this._fallbackPoll);
    clearTimeout(this._socketRetry);
    clearTimeout(this._resyncT);
    clearTimeout(this._bootSubsT);
    clearTimeout(this._cfgFlush);
    clearTimeout(this._reverify);
    this.clearToastTimers();
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
    this.abortRequests();
    window.removeEventListener('resize',this._onResize);
    document.removeEventListener('visibilitychange',this._onVisible);
    window.removeEventListener('popstate',this._onPopState);
    window.removeEventListener('beforeunload',this._onBeforeUnload);
    document.removeEventListener('keydown',this._onSubmitEnter,true);
    document.removeEventListener('keydown',this._onGlobalKeyDown,true);
  }
  // 제어 토큰은 API 전용이다. 브라우저는 HttpOnly 세션 쿠키만 쓰므로 여기서 토큰을
  // 보관하거나 담아 보내지 않는다. 저장소에 남은 이전 값은 시작할 때 지운다.
  apiHdr(extra){
    const h=Object.assign({'X-OnetDNS-CSRF':'1'},extra||{});
    return h;
  }
  errorText(r){
    if(!r) return this.t('알 수 없는 오류');
    if(r.status===0) return this.t('서버에 연결할 수 없습니다');
    let raw='';
    if(r.body&&typeof r.body==='object'&&r.body.error) raw=String(r.body.error);
    else if(typeof r.body==='string'&&r.body.trim()) raw=r.body.trim();
    if(raw){
      const translated=this.t(raw);
      if(this.state.lang==='en'||translated!==raw)return translated;
      // 2xx는 요청 자체가 성공한 것이다. 본문이 실패를 알릴 뿐이므로, 요청이 실패했다고
      // 말하는 상태 문구를 앞에 붙이면 거짓이 된다.
      if(r.status>=200&&r.status<300)return raw;
    }
    const statusMessage={
      400:'입력값을 확인하세요',401:'로그인이 필요합니다',403:'요청을 처리할 권한이 없습니다',
      404:'요청한 항목을 찾을 수 없습니다',409:'다른 변경과 충돌했습니다',
      429:'요청이 너무 많습니다. 잠시 후 다시 시도하세요'
    }[r.status]||(r.status>=500?'서버에서 요청을 처리하지 못했습니다':'요청을 처리하지 못했습니다');
    const generic=this.t(statusMessage)+' (HTTP '+r.status+')';
    // 번역이 없는 서버 설명이라도 버리지 않는다. 일반 문구만 남기면 무엇이 잘못됐는지
    // 알 수 없다 -- 어느 항목이 어떤 형식이어야 하는지는 서버만 안다.
    return raw?generic+' — '+raw:generic;
  }
  abortRequests(){
    for(const controller of this._requestControllers){try{controller.abort();}catch(e){}}
    this._requestControllers.clear();
  }
  sessionResetPatch(connectionState,notice){
    const f=this.state.forms||{};
    return {loggedIn:false,authRole:'none',authPending:false,restOnline:false,streamOnline:false,connectionState:connectionState||'offline',connectionAt:0,loginNotice:notice||'',
      accountOpen:false,helpOpen:false,navOpen:false,dropdown:null,ddOptions:[],drawer:null,toasts:[],confirm:null,lnEdit:null,mutationPending:{},pendingItems:{},filterApplying:false,listsUpdating:false,
      account:{user:'',display:'',tokenReveal:false},tokenSecret:null,configDraft:{},configDraftDirty:{},diff:null,configValid:null,pageExplain:null,
      log:[],audit:[],clients:[],upstreams:[],zones:[],tokens:[],jobs:[],update:null,updateBusy:null,reservations:[],reservationsAvailable:null,listeners:[],listenerStatus:[],sysAdapters:[],clientSetup:null,
      rewrites:[],filterPlugins:[],filterReport:null,topRules:null,filterSources:null,access:null,revocation:null,zoneDnssec:null,
      blocklists:[],pendingSubs:[],blockRules:[],allowRules:[],services:[],leases:{v4:[],v6:[]},pausedEvents:[],pausedDropped:0,schema:[],schemaHot:[],schemaConditional:[],cfgRaw:{},cfgApplied:{},configStatus:{in_sync:true,source:'runtime',changed_keys:[],error:null},
      forms:{...f,loginPassword:'',currentPassword:'',newPassword:'',confirmPassword:'',config:'',certPem:'',keyPem:'',revocationPem:'',cpKey:'',cpVal:'',rewriteDomain:'',rewriteAnswer:'',
        certFileName:'fullchain.pem 선택…',keyFileName:'privkey.pem 선택…',revocationFileName:'fullchain.pem 선택…',restoreFileName:'백업 파일 선택…'}};
  }
  clearSession(reason){
    this._sessionGeneration+=1;
    this.abortRequests();
    clearTimeout(this._socketRetry);clearTimeout(this._resyncT);clearTimeout(this._bootSubsT);clearTimeout(this._cfgFlush);clearTimeout(this._reverify);
    clearTimeout(this._flushT);this._flushT=null;this._pendingEvents=[];this._pendingDropped=0;
    this._socketClosed=true;
    if(this._ws){this._ws.onclose=null;try{this._ws.close();}catch(e){}this._ws=null;}
    this._mutationRequests={};this._writes={};this._filterWatch=false;this._filterItems=[];this.releaseFilterWaiters();this._booted=false;this._lastSeq=0;this._resyncPending=false;this._restoreBackup=null;this._filterDiagnosticsLoading=false;this._updateWatch=null;
    try{localStorage.removeItem('onetdns_token');}catch(e){}
    if(typeof document!=='undefined')document.querySelectorAll('input[type="file"]').forEach(input=>{try{input.value='';}catch(e){}});
    const state=reason==='auth-expired'?'auth-expired':'offline';
    // 왜 로그인 화면으로 돌아왔는지는 이유마다 다르다. 비밀번호를 스스로 바꾼 것을
    // 만료라고 하면 바뀌었는지조차 알 수 없다.
    const notice=reason==='auth-expired'?'로그인이 만료되었습니다. 다시 로그인하세요'
      :reason==='password-changed'?'비밀번호를 변경했습니다. 새 비밀번호로 로그인하세요':'';
    this.setState(this.sessionResetPatch(state,notice));
  }
  // 업데이트로 다시 시작하면 메모리에 있던 세션이 사라진다. 그때의 401은 만료가 아니라
  // 다시 시작했다는 뜻이므로, 새 버전의 화면을 받도록 페이지를 다시 읽는다.
  authExpired(){if(this._updateWatch&&this._updateWatch.kind!=='check')return this.reloadAfterRestart();this.clearSession('auth-expired');}
  reloadAfterRestart(){this._updateWatch=null;try{sessionStorage.setItem('onetdns_notice','update-restart');}catch(e){}window.location.reload();}
  reloadAfterHandoff(version){this._updateWatch=null;try{sessionStorage.setItem('onetdns_notice','update-handoff:'+version);}catch(e){}window.location.reload();}
  async request(path,opts){
    const generation=this._sessionGeneration;
    const controller=new AbortController();
    this._requestControllers.add(controller);
    const options=Object.assign({credentials:'same-origin'},opts||{});
    const externalSignal=options.signal;
    if(externalSignal){if(externalSignal.aborted)controller.abort();else externalSignal.addEventListener('abort',()=>controller.abort(),{once:true});}
    options.signal=controller.signal;
    const method=String(options.method||'GET').toUpperCase();
    const timeout=setTimeout(()=>controller.abort(),method==='GET'?12000:30000);
    try{
      const r=await fetch(path,options);
      let body;
      // A binary body read as text loses every byte that is not valid UTF-8.
      if(options.binary&&r.ok)body=new Uint8Array(await r.arrayBuffer());
      else{const t=await r.text();try{body=t?JSON.parse(t):null;}catch(e){body=t;}}
      if(generation!==this._sessionGeneration)return {ok:false,status:499,body:null,stale:true};
      if(r.status===401&&path!=='/v1/auth'&&path!=='/v1/login'){this.authExpired();return {ok:false,status:401,body,stale:true};}
      if(r.ok){const streamOnline=!!(this._ws&&this._ws.readyState===WebSocket.OPEN);this.setState({restOnline:true,streamOnline,connectionState:streamOnline||!this.state.loggedIn?'online':'degraded',connectionAt:Date.now()});}
      else if(r.status>=500)this.setState({restOnline:true,connectionState:'degraded'});
      if(!r.ok)this.noteLoadFailure(method,path,{ok:false,status:r.status,body});
      return {ok:r.ok,status:r.status,body};
    }catch(e){
      if(generation!==this._sessionGeneration)return {ok:false,status:499,body:null,stale:true};
      const aborted=controller.signal.aborted;
      const streamOnline=!!(this._ws&&this._ws.readyState===WebSocket.OPEN);
      this.setState({restOnline:false,streamOnline,connectionState:streamOnline?'degraded':'offline'});
      return {ok:false,status:aborted?408:0,body:aborted?'요청 시간이 초과되었습니다':String(e&&e.message||e),aborted};
    }finally{clearTimeout(timeout);this._requestControllers.delete(controller);}
  }
  apiGet(path){ return this.request(path,{headers:this.apiHdr()}); }
  // Collects what the first load after login could not read, by the view that shows it. A role
  // without access (403) or a feature this build lacks (404) is expected and stays quiet, and an
  // unreachable server already shows in the connection state.
  noteLoadFailure(method,path,response){
    const failed=this._loadFailures;
    if(!failed||method!=='GET'||response.status===403||response.status===404)return;
    const view=LOAD_VIEWS.find(([prefix])=>path===prefix||path.startsWith(prefix+'/'));
    if(view&&!failed.has(view[1]))failed.set(view[1],response);
  }
  apiSend(path,method,body,options){
    const readonlySafe=method==='POST'&&(path==='/v1/explain'||path==='/v1/resolve'||path==='/v1/policies/simulate'||path==='/v1/password');
    if(this.state.authRole==='readonly'&&path!=='/v1/logout'&&!readonlySafe){
      const r={ok:false,status:403,body:{error:'읽기 전용 계정에는 변경 권한이 없습니다'}};
      this.toastMsg(this.errorText(r),true);
      return Promise.resolve(r);
    }
    const isStr=typeof body==='string';
    // dedup 키에 본문을 포함한다. 같은 경로라도 본문이 다르면(예: 서로 다른 설정 patch)
    // 별개 요청으로 전송되어야 하며, 본문이 동일한 중복만 합쳐진다.
    const bodyKey=body==null?'':(isStr?body:JSON.stringify(body));
    const key=method+' '+path+'\n'+bodyKey;
    this._mutationRequests=this._mutationRequests||{};
    if(this._mutationRequests[key])return this._mutationRequests[key];
    this.setState(st=>({mutationPending:{...st.mutationPending,[key]:true}}));
    const generation=this._sessionGeneration;
    const headers={...(body==null?{}:{'Content-Type':isStr?'text/plain':'application/json'}),...(options&&options.background?{Prefer:'respond-async'}:{})};
    const promise=this.request(path,{method,headers:this.apiHdr(headers),body:body==null?undefined:(isStr?body:JSON.stringify(body)),binary:!!(options&&options.binary)}).finally(()=>{
      delete this._mutationRequests[key];
      if(generation===this._sessionGeneration)this.setState(st=>{const next={...st.mutationPending};delete next[key];return {mutationPending:next};});
    });
    this._mutationRequests[key]=promise;
    return promise;
  }
  // Writes to one resource go out in the order they were made, so the last action wins.
  writeQueue(resource){this._writes=this._writes||{};return this._writes[resource]||(this._writes[resource]={tail:Promise.resolve(),count:0,epoch:0});}
  // A read that overlapped a write to its resource is out of date and must not reach the screen.
  writeGuard(resource){const q=this.writeQueue(resource),epoch=q.epoch;return ()=>q.epoch===epoch&&q.count===0;}
  serialWrite(resource,send){
    const q=this.writeQueue(resource);q.epoch++;q.count++;
    const run=q.tail.then(send);
    q.tail=run.catch(()=>{});
    return run.finally(()=>{q.count--;q.epoch++;});
  }
  listInsert(list,index,item){const next=list.slice();next.splice(index<0?next.length:index,0,item);return next;}
  clearPendingItems(keys){
    if(!keys.length)return;
    this.setState(state=>{const next={...state.pendingItems};for(const key of keys){if(next[key]>1)next[key]-=1;else delete next[key];}return {pendingItems:next};});
  }
  // Changes the screen first, then sends. A rejected write is undone and its reason shown.
  async optimistic(resource,{item,background,apply,revert,send,reload,failure}){
    const key=item==null?null:resource+':'+item,generation=this._sessionGeneration;
    this.setState(state=>{const patch=apply?apply(state):null;return key==null?patch:{...patch,pendingItems:{...state.pendingItems,[key]:(state.pendingItems[key]||0)+1}};});
    const r=await this.serialWrite(resource,send);
    if(r.stale||generation!==this._sessionGeneration)return false;
    if(!r.ok){if(revert)this.setState(revert);this.toastMsg(failure+this.errorText(r),true);}
    if(r.ok&&background){if(key!=null)(this._filterItems=this._filterItems||[]).push(key);this.watchFilterApply();}
    else if(key!=null)this.clearPendingItems([key]);
    if(reload&&this.writeQueue(resource).count===0)reload();
    return r.ok;
  }
  // Follows a saved change until the running filter has it. One poller serves every change.
  watchFilterApply(){
    this._filterWatchDirty=true;
    if(this._filterWatch)return;
    this._filterWatch=true;
    const generation=this._sessionGeneration,live=()=>generation===this._sessionGeneration;
    (async()=>{
      let error=null,failures=0,sawPending=false;
      while(live()){
        this._filterWatchDirty=false;
        const r=await this.apiGet('/v1/filter/apply');
        if(!live())return;
        if(r.ok&&r.body){
          failures=0;
          if(!r.body.pending&&!this._filterWatchDirty){error=sawPending&&r.body.error||null;break;}
          if(r.body.pending){sawPending=true;this.setState(state=>state.filterApplying?null:{filterApplying:true});}
        }else if(++failures>=10)break;
        await new Promise(resolve=>setTimeout(resolve,700));
        if(!live())return;
      }
      if(!live())return;
      this._filterWatch=false;
      const items=this._filterItems||[];this._filterItems=[];
      this.clearPendingItems(items);
      this.setState({filterApplying:false});
      this.releaseFilterWaiters();
      if(error)this.toastMsg(this.t('필터를 적용하지 못했습니다')+': '+this.t(String(error)),true);
      if(sawPending){this.reloadSubs();if(this.state.view==='lists')this.loadFilterDiagnostics();}
    })();
  }
  filterSettled(){return this._filterWatch?new Promise(resolve=>{(this._filterWaiters=this._filterWaiters||[]).push(resolve);}):Promise.resolve();}
  releaseFilterWaiters(){const waiters=this._filterWaiters||[];this._filterWaiters=[];waiters.forEach(resolve=>resolve());}
  async waitForJob(id,alive){
    while(id){
      await new Promise(resolve=>setTimeout(resolve,1500));
      if(!alive())return {abandoned:true};
      const j=await this.apiGet('/v1/jobs/'+encodeURIComponent(String(id)));
      if(!alive()||j.stale)return {abandoned:true};
      const job=j.ok&&j.body&&typeof j.body==='object'?j.body:null;
      if(job&&job.status==='running')continue;
      if(!job&&(j.status===0||j.status===408||j.status>=500))continue;
      if(job&&job.status==='done')return {done:true,failure:''};
      return {done:false,failure:job?this.t(String(job.result||'')):this.errorText(j)};
    }
    return {done:true,failure:''};
  }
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
    this.setState({authPending:false,loginEnabled:a.login_enabled!==false,setupCodeFile:a.setup_code_file||'',authRoute:String(a.route||'local'),loggedIn:logged,authRole:role,restOnline:true,account:{user,display:user,tokenReveal:false},connectionState:'degraded'},()=>{ if(logged) this.bootLoad(); });
    return logged;
  }
  bootLoad(){
    if(this._booted) return;
    this._booted=true;
    this._socketClosed=false;
    Promise.allSettled([this.loadCollections()]);
    this.loadUpdate().then(update=>this.checkUpdateOnVisit(update));
    this.loadDashboardFallback();
    this.openSocket();
  }
  sendSocket(message){
    if(this._ws&&this._ws.readyState===WebSocket.OPEN) this._ws.send(JSON.stringify(message));
  }
  applyMetrics(x){
    if(!x) return;
    this.setState(s=>{
      const m={...s.m,total:x.total||0,resolved:x.resolved||0,blocked:x.blocked||0,denied:x.denied||0,
        throttled:x.throttled||0,servfail:x.servfail||0,rewritten:x.rewritten||0,refused:x.refused||0,byTransport:x.by_transport||{},
        droppedLog:x.dropped_log_events||0,droppedStat:x.dropped_stat_events||0,droppedStream:x.dropped_stream_events||0,droppedStore:x.dropped_store_events||0,persistFailures:x.persist_failures||0};
      if(x.cache_hit_pct!=null){const value=Number(x.cache_hit_pct);m.cacheHit=Number.isFinite(value)?Math.max(0,Math.min(100,value)):0;}
      if(x.avg_latency_ms!=null){const value=Number(x.avg_latency_ms);m.avgLatency=Number.isFinite(value)?Math.max(0,value):0;}
      return {m};
    });
  }
  applyTop(b){
    if(!b) return;
    const mk=(arr)=>{const out={};(arr||[]).forEach(pair=>{out[this.stripDot(pair[0])]=pair[1];});return out;};
    this.tally.domains=mk(b.domains);this.tally.blocked=mk(b.blocked);this.tally.clients=mk(b.clients);
    this.setState(s=>({m:{...s.m,clients:Object.keys(this.tally.clients).length}}));
  }
  applyJobs(items){
    if(!Array.isArray(items)) return;
    this.setState({jobs:items.map(j=>({id:j.id,kind:j.kind||'',status:j.status||'unknown',created:Number(j.created)||0,result:j.result||''}))});
  }
  handleSocketMessage(message){
    if(!message||typeof message!=='object') return;
    if(message.type==='hello'){
      // 다시 붙은 서버의 버전이 다르면 인계나 재시작으로 바뀐 것이므로 새 버전의 화면을 받는다.
      if(typeof message.version==='string'){
        if(this._serverVersion&&this._serverVersion!==message.version)return this.reloadAfterHandoff(message.version);
        this._serverVersion=message.version;
      }
      if(message.replay_gap){
        this._lastSeq=0;
        // 서버 재시작이나 보존 한도 초과로 연속 재생이 불가능해도 화면을 비우지
        // 않는다. REST의 최신 스냅샷을 합쳐 운영자가 직전 문맥을 계속 볼 수 있게 한다.
        this.resyncRecent();
      }
      return;
    }
    if(message.type==='snapshot'){
      this.applyMetrics(message.data&&message.data.metrics);
      return;
    }
    if(message.type==='top'){this.applyTop(message.data);return;}
    if(message.type==='jobs'){this.applyJobs(message.data);return;}
    if(message.type==='history'&&message.data&&Array.isArray(message.data.points)){
      const range=Number(message.data.range_secs)||this.state.qpsRange;
      const points=message.data.points.map(p=>({ts_ms:Number(p.ts_ms)||0,queries:Number(p.queries)||0,blocked:Number(p.blocked)||0,avg_latency_ms:Number(p.avg_latency_ms)||0,cache_hit_pct:Number(p.cache_hit_pct)||0}));
      const bucketSecs=Number(message.data.bucket_secs)||0;
      this.setState(s=>({historyByRange:{...s.historyByRange,[range]:{points,bucketSecs}}}));
      return;
    }
    if(message.type==='query'&&message.event){
      if(this.detectGap(message.event.id)) this.ingest(this.transform(message.event),!message.replay);
    }
  }
  openSocket(){
    clearTimeout(this._socketRetry);
    if(this._socketClosed||!this.state.loggedIn) return;
    if(this._ws){this._ws.onclose=null;this._ws.close();}
    const generation=this._sessionGeneration;
    const protocols=['onetdns.v1'];
    const resume=Number(this._lastSeq)||0;if(resume>0)protocols.push('resume.'+resume);
    const scheme=location.protocol==='https:'?'wss:':'ws:';
    const socket=new WebSocket(scheme+'//'+location.host+'/v1/dashboard/ws',protocols);
    this._ws=socket;this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'connecting'});
    socket.onopen=()=>{
      if(this._ws!==socket||generation!==this._sessionGeneration)return;
      this._socketRetryMs=1000;this._restartUntil=0;
      this.setState({streamOnline:true,connectionState:'online',connectionAt:Date.now()});
      this.sendSocket({type:'history',range:this.state.qpsRange});
    };
    socket.onmessage=(event)=>{if(this._ws!==socket||generation!==this._sessionGeneration)return;try{this.handleSocketMessage(JSON.parse(event.data));}catch(e){}};
    socket.onerror=()=>{if(this._ws===socket)socket.close();};
    socket.onclose=(event)=>{
      if(this._ws!==socket||this._socketClosed||generation!==this._sessionGeneration)return;
      this._ws=null;if(event.code===1008){this.authExpired();return;}
      this.setState({streamOnline:false,connectionState:this.state.restOnline?'degraded':'offline'});
      this.scheduleReconnect(generation);
    };
  }
  /**
   * 끊긴 사이의 화면을 REST로 먼저 맞추고, 그 응답을 보고 다시 붙을 시점을 정한다.
   * 서버가 답하고 있으면 물러설 이유가 없다 -- 설정을 바꿔 다시 뜨는 동안 간격을
   * 늘리면 서버가 살아난 뒤에도 수십 초를 더 기다리게 된다.
   */
  scheduleReconnect(generation){
    clearTimeout(this._socketRetry);
    const probe=this._dashboardFallbackLoading
      ? Promise.resolve(!!this.state.restOnline)
      : this.loadDashboardFallback();
    probe.catch(()=>false).then(alive=>{
      if(this._socketClosed||this._ws||generation!==this._sessionGeneration)return;
      const expecting=this._restartUntil&&Date.now()<this._restartUntil;
      let delay;
      if(expecting){delay=500;this._socketRetryMs=1000;}
      else if(alive){delay=1000;this._socketRetryMs=1000;}
      else{delay=this._socketRetryMs||1000;this._socketRetryMs=Math.min(15000,Math.round(delay*1.8));}
      this._socketRetry=setTimeout(()=>this.openSocket(),delay);
    });
  }
  expectRestart(){ this._restartUntil=Date.now()+15000; this._socketRetryMs=1000; }
  stripDot(n){ return String(n==null?'':n).replace(/\.$/,''); }
  fmtLatency(us){ const n=Number(us)||0; if(n<=0) return '—'; if(n<1000) return n+' µs'; const ms=n/1000; return (ms<10?ms.toFixed(1):String(Math.round(ms)))+' ms'; }
  latColorFor(us){ const ms=(Number(us)||0)/1000; if(ms<=0) return 'var(--muted)'; if(ms<30) return 'var(--ok)'; if(ms<120) return 'var(--warn)'; return 'var(--block)'; }
  transform(ev){ const tr=ev.transport||'do53-udp', act=ev.action||'resolved';
    const T=this.TRANSPORT[tr]||{label:tr}, A=this.ACT[act]||{label:act||this.t('알 수 없음'),c:'var(--muted)',bg:'var(--surface2)'};
    const serverId=Number(ev.id); const hasServerId=Number.isSafeInteger(serverId)&&serverId>0;
    return { id:hasServerId?('s'+serverId):('c'+this.seq++), serverId:hasServerId?serverId:null,
      tsMs:ev.ts_ms||Date.now(), ts:this.fmtClock(ev.ts_ms||Date.now()),
      name:this.stripDot(ev.name), cat:'', client:ev.client||'', ip:ev.client||'', qtype:ev.qtype||'A',
      transport:tr, transportLabel:T.label, action:act, actLabel:this.t(A.label), actColor:A.c, actBg:A.bg,
      latencyUs:Number(ev.latency_us)||0, latency:this.fmtLatency(ev.latency_us), latColor:this.latColorFor(ev.latency_us),
      // Keep the resolver's execution-time diagnostics intact. Dropping these
      // fields made a failed query look like a fresh /v1/explain dry-run and
      // incorrectly displayed "해석 / NOERROR" in the query-log drawer.
      rcode:String(ev.rcode||''), reason:String(ev.reason||''),
      stage:String(ev.stage||''), detail:String(ev.detail||''),
      answers:String(ev.answers||''), upstream:String(ev.upstream||''), rule:String(ev.rule||''), list:String(ev.list||''),
      flags:Array.isArray(ev.flags)?ev.flags.map(String):[], clientId:String(ev.client_id||''), responseSize:Number(ev.response_size)||0 }; }
  mergeLog(items,cap){
    cap=cap||LOG_CAP;
    const seen=new Set(), out=[];
    for(const item of items){
      if(item.serverId!=null){ if(seen.has(item.serverId)) continue; seen.add(item.serverId); }
      out.push(item);
    }
    out.sort((a,b)=>(b.tsMs-a.tsMs)||((b.serverId||0)-(a.serverId||0)));
    return out.slice(0,cap);
  }
  detectGap(id){
    const value=Number(id);
    if(!Number.isSafeInteger(value)||value<=0) return true;
    if(this._lastSeq&&value>this._lastSeq+1){
      // 빠진 구간이 있어도 연결은 그대로 둔다. 끊고 다시 붙으면 그 사이가 또 비고
      // 재연결 대기까지 얹히지만, 빠진 것은 REST로 그대로 메울 수 있다.
      this._lastSeq=value;
      this.scheduleResync();
      return true;
    }
    this._lastSeq=Math.max(this._lastSeq||0,value);
    return true;
  }
  /** 빠진 구간 메우기를 모아 한 번만 한다. 번호가 연달아 튀면 요청이 그만큼 늘어난다. */
  scheduleResync(){
    if(this._resyncPending) return;
    this._resyncPending=true;
    const generation=this._sessionGeneration;
    this._resyncT=setTimeout(()=>{
      this._resyncPending=false;
      if(this._socketClosed||generation!==this._sessionGeneration) return;
      this.resyncRecent().catch(()=>{});
    },400);
  }
  // Events are applied in batches: a render per query freezes the page under load.
  ingest(e,countRate=true){
    if(countRate){
      this._qWin=(this._qWin||0)+1;
      if(e.action==='blocked') this._bWin=(this._bWin||0)+1;
    }
    const pending=this._pendingEvents||(this._pendingEvents=[]);
    pending.push(e);
    if(pending.length>LOG_CAP){this._pendingDropped=(this._pendingDropped||0)+pending.length-LOG_CAP;pending.splice(0,pending.length-LOG_CAP);}
    if(!this._flushT) this._flushT=setTimeout(this.flushEvents,250);
  }
  flushEvents=()=>{
    this._flushT=null;
    const batch=(this._pendingEvents||[]).reverse(),dropped=this._pendingDropped||0;
    this._pendingEvents=[];this._pendingDropped=0;
    if(!batch.length) return;
    if(this.state.feedPaused){
      this.setState(s=>{
        const merged=this.prependLog(batch,s.pausedEvents,LOG_CAP+1);
        const over=Math.max(0,merged.length-LOG_CAP)+dropped;
        return over?{pausedEvents:merged.slice(0,LOG_CAP),pausedDropped:(s.pausedDropped||0)+over}:{pausedEvents:merged};
      });
      return;
    }
    this.setState(s=>({log:this.prependLog(batch,s.log)}));
  };
  // `batch` is newest first. When it already sorts above the whole log, as live stream events
  // do, it goes on top without re-sorting the log; anything else takes the full merge.
  prependLog(batch,log,cap){
    cap=cap||LOG_CAP;
    const after=(a,b)=>a.serverId!=null&&b.serverId!=null&&a.serverId>b.serverId&&a.tsMs>=b.tsMs;
    const ordered=batch.every((e,i)=>i===0||after(batch[i-1],e));
    if(batch.length&&ordered&&(!log.length||after(batch[batch.length-1],log[0]))) return batch.concat(log).slice(0,cap);
    return this.mergeLog([...batch,...log],cap);
  }
  applyRecentEvents(items){
    if(!Array.isArray(items))return false;
    const events=items.map(event=>this.transform(event));
    const newest=events.reduce((max,event)=>Math.max(max,Number(event.serverId)||0),0);
    this._lastSeq=Math.max(Number(this._lastSeq)||0,newest);
    this.setState(state=>state.feedPaused
      ? {pausedEvents:this.mergeLog([...events,...state.pausedEvents])}
      : {log:this.mergeLog([...events,...state.log])}
    );
    return true;
  }
  async resyncRecent(){
    const response=await this.apiGet('/v1/queries');
    return !!(response.ok&&response.body&&this.applyRecentEvents(response.body.recent));
  }
  async loadDashboardFallback(){
    if(this._dashboardFallbackLoading||!this.state.loggedIn)return false;
    this._dashboardFallbackLoading=true;
    try{
      const range=Number(this.state.qpsRange)||60;
      const [stats,top,history]=await Promise.all([
        this.apiGet('/v1/stats'),this.apiGet('/v1/top'),this.apiGet('/v1/stats/history/'+range)
      ]);
      if(stats.ok&&stats.body){this.applyMetrics(stats.body.metrics);this.applyRecentEvents(stats.body.recent);}
      if(top.ok&&top.body)this.applyTop(top.body);
      if(history.ok&&history.body&&Array.isArray(history.body.points))this.handleSocketMessage({type:'history',data:history.body});
      return !!(stats.ok||top.ok||history.ok);
    }finally{this._dashboardFallbackLoading=false;}
  }
  auditDetailText(raw){
    const text=String(raw||'').trim();
    if(!text)return this.t('변경 내용 없음');
    const labels={changed_keys:'변경 항목',request_keys:'요청 항목',name:'이름',id:'식별자',service:'서비스',kind:'종류',mac:'MAC 주소',adapter:'네트워크 어댑터',port:'포트',body_bytes:'요청 크기'};
    const matches=[];
    const re=/(?:^|\s)(changed_keys|request_keys|name|id|service|kind|mac|adapter|port|body_bytes)=/g;
    let match;
    while((match=re.exec(text))!==null)matches.push({key:match[1],start:match.index+(match[0].startsWith(' ')?1:0),valueStart:re.lastIndex});
    if(!matches.length)return text;
    return matches.map((item,index)=>{
      const end=index+1<matches.length?matches[index+1].start:text.length;
      let value=text.slice(item.valueStart,end).trim();
      if(item.key==='changed_keys'||item.key==='request_keys'){
        value=value.split(',').filter(Boolean).map(key=>{
          const field=(this.state.schema||[]).find(candidate=>candidate.key===key);
          return field?(this.fieldText(field,'label')||key):key;
        }).join(', ');
      }else if(item.key==='body_bytes'){
        const number=Number(value);
        if(Number.isFinite(number))value=number.toLocaleString(this.locale())+' '+this.t('바이트');
      }
      return this.t(labels[item.key]||item.key)+': '+value;
    }).join(' · ');
  }
  async loadAudit(){
    const r=await this.apiGet('/v1/audit');
    if(!(r.ok&&r.body&&Array.isArray(r.body.entries))) return false;
    const entries=r.body.entries.slice().reverse().map((e,index)=>({
      id:String(e.ts_ms||0)+'-'+index,
      ts_ms:Number(e.ts_ms)||0,
      time:e.ts_ms?new Date(Number(e.ts_ms)).toLocaleString(this.locale()):'—',
      actor:String(e.actor||'system')||'system',
      actorTitle:(String(e.actor||'system')||'system')+' · '+(String(e.peer||'—')||'—'),
      role:String(e.role||'none'),
      roleLabel:this.t(String(e.role||'none')==='admin'?'관리자':String(e.role||'none')==='readonly'?'읽기 전용':'인증되지 않음'),
      method:String(e.method||'GET').toUpperCase(),
      action:String(e.action||'read'),
      actionLabel:this.t(({create_or_run:'요청 실행',replace:'전체 변경',update:'일부 변경',delete:'삭제',read:'읽기'}[String(e.action||'read')])||'읽기'),
      path:String(e.path||''),
      peer:String(e.peer||'—')||'—',
      detail:this.auditDetailText(e.detail),
      detailTitle:this.auditDetailText(e.detail),
      status:Number(e.status)||0,
      ok:Number(e.status)>=200&&Number(e.status)<400,
      statusColor:Number(e.status)>=400?'var(--block)':'var(--ok)',
      statusBg:Number(e.status)>=400?'var(--block-bg)':'var(--ok-bg)'
    }));
    this.setState({audit:entries});
    return true;
  }
  async loadCollections(){
    const failed=this._loadFailures=new Map();
    const tasks=[this.loadUpstreams(),this.loadClients(),this.loadAccess(),this.loadRewrites(),this.loadZones(),this.loadLeases(),this.loadReservations(),this.loadCluster(),this.loadSchema(),this.loadServices(),this.loadTls(),this.loadTokens(),this.bootSubs(),this.loadConfigState(),this.loadRuleState(),this.loadAudit()];
    await Promise.allSettled(tasks);
    if(this._loadFailures===failed)this._loadFailures=null;
    if(failed.size){
      const views=[...failed.keys()].map(view=>this.titleFor(view)[0]).join(', ');
      this.toastMsg(this.t('다음 화면의 정보를 불러오지 못했습니다: ')+views+'. '+this.errorText([...failed.values()][0]),true);
    }
    if(this.state.view==='lists')await this.loadFilterDiagnostics();
    if(this.state.view==='dashboard')await this.loadTopRules();
    if(this.state.view==='encryption'&&this.state.authRole==='admin')await this.loadClientSetup(true);
  }
  async loadClients(){
    const fresh=this.writeGuard('clients');const r=await this.apiGet('/v1/clients');if(!(r.ok&&Array.isArray(r.body))||!fresh())return false;
    this.setState({clients:r.body.map((c,i)=>({id:i+1,name:c.name,nets:c.nets||[],clientIds:c.client_ids||[],ids:[...(c.nets||[]),...(c.client_ids||[])],tags:c.tags||[],blockCount:Number(c.block_rules)||0,block:[],disable:!!c.disable_filtering}))});return true;
  }
  async loadZones(){
    const fresh=this.writeGuard('zones');const r=await this.apiGet('/v1/zones');if(!(r.ok&&Array.isArray(r.body)))return false;
    const zones=await Promise.all(r.body.map(async z=>{
      if(Array.isArray(z.record_items))return {origin:z.origin,serial:z.serial,records:z.record_items.map(x=>({name:x.name,type:x.type,ttl:Number(x.ttl),value:x.value}))};
      const d=await this.apiGet('/v1/zones/'+encodeURIComponent(z.origin));
      return {origin:z.origin,serial:z.serial,records:d.ok&&d.body&&Array.isArray(d.body.records)?d.body.records.map(x=>({name:x.name,type:x.type,ttl:Number(x.ttl),value:x.value})):[]};
    }));if(!fresh())return false;this.setState({zones});return true;
  }
  async loadLeases(){
    const r=await this.apiGet('/v1/dhcp/leases');if(!(r.ok&&r.body))return false;const rem=l=>l.infinite===true?this.t('무기한'):(l.remaining==null?'—':this.duration(l.remaining));
    this.setState({leases:{v4:(Array.isArray(r.body.v4)?r.body.v4:[]).map(l=>({ip:l.ip,identity:l.identity||'',mac:l.mac||'',vendor:l.vendor||'',hostname:l.hostname||'',remaining:rem(l)})),v6:(Array.isArray(r.body.v6)?r.body.v6:[]).map(l=>({ip:l.ip,duid:l.duid||'',iaid:l.iaid||'',remaining:rem(l)}))}});return true;
  }
  async loadReservations(){const fresh=this.writeGuard('reservations');const r=await this.apiGet('/v1/dhcp/static');if(!(r.ok&&r.body&&Array.isArray(r.body.reservations))||!fresh())return false;this.setState({reservationsAvailable:r.body.available===true,reservations:r.body.reservations.map(x=>({identity:x.identity||'',ip:x.ip||'',hostname:x.hostname||''}))});return true;}
  async loadCluster(){const r=await this.apiGet('/v1/cluster/nodes');if(!(r.ok&&r.body))return false;this.setState({cluster:{identity:r.body.identity||null,self:r.body.self||{role:'standalone',listeners:0},peers:(r.body.peers||[]).map(x=>({url:x.url,healthy:x.healthy,role:x.role,rtt:x.rtt_ms,version:x.version}))}});return true;}
  async loadSchema(){const r=await this.apiGet('/v1/config/schema');if(!(r.ok&&r.body&&Array.isArray(r.body.fields)))return false;this.setState({schema:r.body.fields,schemaHot:Array.isArray(r.body.hot_reload_keys)?r.body.hot_reload_keys:[],schemaConditional:Array.isArray(r.body.conditional_hot_reload_keys)?r.body.conditional_hot_reload_keys:[]});return true;}
  async loadServices(){const fresh=this.writeGuard('services');const r=await this.apiGet('/v1/services');if(!(r.ok&&r.body&&Array.isArray(r.body.services))||!fresh())return false;this.setState({services:r.body.services.map(x=>({id:x.id,name:x.name,group:x.group||'other',ruleCount:Number(x.rule_count)||0,blocked:!!x.blocked}))});return true;}
  async loadTls(){const r=await this.apiGet('/v1/tls');if(!(r.ok&&r.body))return false;const configured=!!r.body.configured;const admin=this.state.authRole==='admin';this.setState({cert:{configured,domain:!configured?'미설정':admin?'검증 대기':'설정됨',daysLeft:null,daysLeftLabel:'—',valid:null}});if(configured&&admin)this.validateTls();return true;}
  async loadTokens(){
    const fresh=this.writeGuard('tokens');const tk=await this.apiGet('/v1/tokens');
    if(tk.ok&&tk.body&&Array.isArray(tk.body.tokens)&&fresh()) this.setState({tokens:tk.body.tokens.map(t=>({id:t.id,name:t.masked,role:t.role}))});
  }
  async loadRewrites(){
    const fresh=this.writeGuard('rewrites');const r=await this.apiGet('/v1/rewrites');
    if(!r.ok||!fresh())return false;
    const rows=Array.isArray(r.body)?r.body:Array.isArray(r.body&&r.body.rewrites)?r.body.rewrites:[];
    this.setState({rewrites:rows.map(x=>({domain:String(x.domain||''),answer:String(x.answer||'')}))});
    return true;
  }
  // A part whose request fails keeps its last value.
  async loadTopRules(){
    const r=await this.apiGet('/v1/filter/top-rules');
    if(r.ok&&r.body)this.setState({topRules:r.body});
  }
  async loadFilterDiagnostics(){
    if(this._filterDiagnosticsLoading)return;this._filterDiagnosticsLoading=true;
    try{
      const [plugins,report,sources]=await Promise.all([
        this.apiGet('/v1/plugins'),this.apiGet('/v1/filter/report'),this.apiGet('/v1/filter/sources')
      ]);
      this.setState(state=>({
        filterPlugins:plugins.ok?(Array.isArray(plugins.body)?plugins.body:Array.isArray(plugins.body&&plugins.body.plugins)?plugins.body.plugins:[]):state.filterPlugins,
        filterReport:report.ok&&report.body?report.body:state.filterReport,
        filterSources:sources.ok&&sources.body?sources.body:state.filterSources
      }));
    }finally{this._filterDiagnosticsLoading=false;}
  }
  async loadAccess(){
    const r=await this.apiGet('/v1/access');
    if(r.ok&&r.body&&typeof r.body==='object')this.setState({access:r.body});
  }
  async loadUpdate(){const r=await this.apiGet('/v1/system/update');if(!(r.ok&&r.body&&typeof r.body==='object'))return null;this.setState({update:r.body});return r.body;}
  // 접속할 때 마지막 확인이 없거나 오래됐으면 새 릴리스를 확인한다. 확인은 관리자만 시작할 수 있다.
  // 주기 확인을 끈 노드는 운영자가 시키지 않은 바깥 연결을 원하지 않으므로 여기서도 확인하지 않는다.
  // 결과는 버튼으로 확인할 때와 달리 알림 없이 화면에만 반영한다.
  async checkUpdateOnVisit(u){
    if(!u||this.state.authRole!=='admin'||u.participating!==true||u.release_check===false||u.task||this._updateWatch)return;
    const checkedAt=Number(u.checked_at);
    if(checkedAt>0&&Date.now()/1000-checkedAt<UPDATE_VISIT_CHECK_AGE)return;
    const r=await this.apiSend('/v1/system/update/check','POST');
    const id=r.ok&&r.body?r.body.id:null;
    if(id==null||this._updateWatch)return;
    const watch={kind:'check',quiet:true};
    this._updateWatch=watch;
    this.setState({updateBusy:'check'});
    await this.followUpdate(watch,id);
  }
  goUpdate=()=>this.go('operations')();
  // A result from the old channel no longer shows, so the new one is checked right away.
  setUpdateChannel=async(next)=>{
    const u=this.state.update||{};
    if(next===(u.channel==='alpha'?'alpha':'stable'))return;
    if(!await this.cset({update_channel:next}))return;
    await this.loadUpdate();
    if(u.participating===true)await this.updateTask('check')();
  };
  updateFailure(kind){return {check:this.t('업데이트를 확인하지 못했습니다'),apply:this.t('업데이트를 설치하지 못했습니다'),rollback:this.t('이전 버전으로 되돌리지 못했습니다')}[kind];}
  updateTask=(kind)=>async()=>{
    if(this._updateWatch)return;
    const u=this.state.update||{};
    const version=String(u.new_version||''),previous=String(u.rollback||'');
    if(kind==='apply'&&!await this.askConfirm(this.tr('{version} 버전으로 업데이트할까요?',{version})))return;
    if(kind==='rollback'&&!await this.askConfirm(this.tr('{version} 버전으로 되돌릴까요?',{version:previous})))return;
    const r=await this.apiSend('/v1/system/update/'+kind,'POST',kind==='apply'?{version}:undefined);
    if(!r.ok){this.loadUpdate();return this.toastMsg(this.updateFailure(kind)+': '+this.errorText(r),true);}
    const id=r.body&&r.body.id;
    if(id==null)return this.loadUpdate();
    const watch={kind,from:String(u.version||''),handoff:u.handoff===true};
    this._updateWatch=watch;
    this.setState({updateBusy:kind});
    await this.followUpdate(watch,id);
  };
  // 설치와 되돌리기가 끝나면 서버가 다시 시작해 작업 결과를 못 받은 채 연결이 끊길 수 있다.
  // 끊김은 다시 시작하는 중으로 보고, 다시 붙었을 때의 401에서 페이지를 다시 읽는다(authExpired).
  // 인계로 바뀌면 세션이 이어지므로, 실행 중인 버전이 바뀐 것을 보고 페이지를 다시 읽는다.
  async followUpdate(watch,id){
    const finish=()=>{if(this._updateWatch===watch){this._updateWatch=null;this.setState({updateBusy:null});}};
    const restarting=()=>{const busy=watch.handoff?'handoff':'restart';if(this.state.updateBusy!==busy)this.setState({updateBusy:busy});};
    for(;;){
      await new Promise(resolve=>setTimeout(resolve,1500));
      if(this._updateWatch!==watch)return;
      const r=await this.apiGet('/v1/jobs/'+encodeURIComponent(String(id)));
      if(this._updateWatch!==watch||r.stale)return;
      const job=r.ok&&r.body&&typeof r.body==='object'?r.body:null;
      if(job&&job.status==='running')continue;
      if(!job&&(r.status===0||r.status===408||r.status>=500)){if(watch.kind!=='check')restarting();continue;}
      if(!job||job.status!=='done'){finish();this.loadUpdate();if(watch.quiet)return;return this.toastMsg(this.updateFailure(watch.kind)+': '+(job?this.t(String(job.result||'')):this.errorText(r)),true);}
      const after=await this.loadUpdate();
      if(this._updateWatch!==watch)return;
      if(watch.kind==='check'){finish();if(watch.quiet)return;return after?this.toastUpdateCheck(after):this.toastMsg(String(job.result||''));}
      if(!after)continue;
      const record=after.record&&typeof after.record==='object'?after.record:{};
      if(after.launch==='manual'){finish();return this.toastMsg(this.tr('{version} 설치됨. 다시 시작하면 적용됩니다',{version:String(record.to||'')}));}
      if(watch.from&&typeof after.version==='string'&&after.version!==watch.from)return this.reloadAfterHandoff(after.version);
      if(record.state==='reverted'){finish();return;}
      restarting();
    }
  }
  toastUpdateCheck(u){
    const version=String(u.new_version||'');
    if(u.result==='available')return this.toastMsg(this.tr('{version} 업데이트가 있습니다',{version}));
    if(u.result==='manual')return this.toastMsg(this.tr('{version} 버전은 직접 설치해야 합니다',{version}),true);
    if(u.result==='failed')return this.toastMsg(this.t('업데이트를 확인하지 못했습니다')+': '+this.t(String(u.detail||'')),true);
    this.toastMsg(this.t('최신 버전입니다'));
  }
  updateModel(){
    const s=this.state,u=s.update&&typeof s.update==='object'?s.update:null;
    const channelDD=this.mkDropdown('updateChannel',u&&u.channel==='alpha'?'alpha':'stable',UPDATE_CHANNELS,this.setUpdateChannel);
    const empty={channelDD,canCheck:false,canApply:false,canRollback:false,busy:true,notice:'',noticeColor:'var(--accent)',noticeBg:'var(--accent-bg)',version:'—',checkLabel:'—',checkColor:'var(--fg2)',checkedAt:'',releaseUrl:'',applyLabel:'',rollbackLabel:''};
    if(!u)return {upd:empty,banner:'',bannerAction:false};
    const record=u.record&&typeof u.record==='object'?u.record:null;
    const task=s.updateBusy||(typeof u.task==='string'?u.task:'');
    const busyText={check:this.t('업데이트 확인 중…'),apply:this.t('업데이트 설치 중…'),rollback:this.t('이전 버전으로 되돌리는 중…'),restart:this.t('다시 시작하는 중…'),handoff:this.t('새 버전으로 전환하는 중…')}[task]||'';
    const participating=u.participating===true;
    const result=typeof u.result==='string'?u.result:'';
    const newVersion=typeof u.new_version==='string'?u.new_version:'';
    const detail=typeof u.detail==='string'&&u.detail?': '+this.t(u.detail):'';
    const pending=!!record&&record.state==='pending';
    const pendingText=pending?this.tr('{version} 설치됨. 다시 시작하면 적용됩니다',{version:String(record.to||'')}):'';
    const tones={accent:['var(--accent)','var(--accent-bg)'],warn:['var(--warn)','var(--warn-bg)'],block:['var(--block)','var(--block-bg)'],muted:['var(--border)','var(--surface2)']};
    let notice=busyText,tone='accent';
    if(!notice&&!participating){notice=this.t(String(u.reason||''));tone='muted';}
    else if(!notice&&pending){notice=pendingText;tone='warn';}
    else if(!notice&&record&&record.state==='reverted'){notice=this.tr('{to} 업데이트 실패, {from} 버전으로 되돌림',{to:String(record.to||''),from:String(record.from||'')})+(record.reason?': '+this.t(String(record.reason)):'');tone='block';}
    const checkLabel=!participating?'—':!result?this.t('아직 확인하지 않았습니다')
      :result==='up_to_date'?this.t('최신 버전입니다')
      :result==='available'?this.tr('{version} 업데이트가 있습니다',{version:newVersion})
      :result==='manual'?this.tr('{version} 버전은 직접 설치해야 합니다',{version:newVersion})+detail
      :this.t('확인하지 못했습니다')+detail;
    const rollbackTo=typeof u.rollback==='string'?u.rollback:'';
    const canApply=participating&&result==='available'&&!!newVersion&&!pending;
    const releaseUrl=(result==='available'||result==='manual')&&typeof u.release_url==='string'&&/^https:\/\//.test(u.release_url)?u.release_url:'';
    const upd={channelDD,canCheck:participating,canApply,canRollback:!!rollbackTo&&!pending,busy:!!task,
      notice,noticeColor:tones[tone][0],noticeBg:tones[tone][1],
      version:String(u.version||'—'),checkLabel,checkColor:result==='available'?'var(--accent)':(result==='manual'||result==='failed')?'var(--warn)':'var(--fg2)',
      checkedAt:u.checked_at?this.relTime(u.checked_at):'',
      releaseUrl,applyLabel:this.tr('{version} 버전 설치',{version:newVersion}),rollbackLabel:this.tr('{version} 버전으로 되돌리기',{version:rollbackTo}),
      onCheck:this.updateTask('check'),onApply:this.updateTask('apply'),onRollback:this.updateTask('rollback')};
    // 운영 화면에서는 바로 아래 업데이트 절이 같은 상태를 보인다.
    let banner='',bannerAction=false;
    if(s.view!=='operations'){
      if(task==='apply'||task==='rollback'||task==='restart')banner=busyText;
      else if(pending)banner=pendingText;
      else if(canApply){banner=this.tr('{version} 업데이트가 있습니다',{version:newVersion});bannerAction=true;}
    }
    return {upd,banner,bannerAction};
  }
  flushCache=async()=>{if(!await this.confirmDestructive('응답 캐시를 모두 비우시겠습니까?'))return;const r=await this.apiSend('/v1/cache/flush','POST',{});if(r.ok)this.toastMsg(this.tr('캐시 항목 {count}개를 비웠습니다',{count:Number(r.body&&r.body.flushed||0).toLocaleString(this.locale())}));else this.toastMsg(this.t('캐시 비우기 실패')+': '+this.errorText(r),true);};
  downloadBackup=async()=>{const r=await this.apiGet('/v1/backup');if(!r.ok)return this.toastMsg(this.t('백업 생성 실패')+': '+this.errorText(r),true);try{const blob=new Blob([JSON.stringify(r.body,null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='onetdns-backup-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);this.toastMsg('백업 파일을 생성했습니다');}catch(e){this.toastMsg('백업 파일을 만들지 못했습니다',true);}};
  onRestoreFile=(e)=>{const input=e.target,file=input.files&&input.files[0];if(!file)return;if(file.size>1024*1024){input.value='';return this.toastMsg('백업 파일은 1MB 이하여야 합니다',true);}const reader=new FileReader();reader.onload=()=>{try{const value=JSON.parse(String(reader.result||''));if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('shape');this._restoreBackup=value;this.setState(state=>({forms:{...state.forms,restoreFileName:file.name}}));}catch(err){this._restoreBackup=null;input.value='';this.setState(state=>({forms:{...state.forms,restoreFileName:'백업 파일 선택…'}}));this.toastMsg('올바른 OnetDNS JSON 백업 파일을 선택하세요',true);}};reader.onerror=()=>this.toastMsg('백업 파일을 읽지 못했습니다',true);reader.readAsText(file);};
  restoreBackup=async()=>{if(!this._restoreBackup)return this.toastMsg('복원할 백업 파일을 먼저 선택하세요',true);if(!await this.confirmDestructive('차단·허용 규칙, 차단 서비스, 거절 도메인, 세이프서치를 선택한 백업으로 전체 교체하시겠습니까?'))return;const r=await this.apiSend('/v1/restore','POST',this._restoreBackup);if(!r.ok)return this.toastMsg(this.t('백업 복원 실패')+': '+this.errorText(r),true);this._restoreBackup=null;this.setState(state=>({forms:{...state.forms,restoreFileName:'백업 파일 선택…'}}));await this.loadCollections();this.toastMsg('백업을 복원했습니다');};
  addRewrite=async()=>{const f=this.state.forms,domain=String(f.rewriteDomain||'').trim(),answer=String(f.rewriteAnswer||'').trim();if(!this.validDomain(domain))return this.toastMsg('유효한 재작성 도메인을 입력하세요',true);if(!(this.validIp(answer)||this.validDomain(answer)))return this.toastMsg('재작성 응답에 유효한 IP 또는 도메인을 입력하세요',true);let previous=null;const rows=s=>Array.isArray(s.rewrites)?s.rewrites:[];this.setState(state=>({forms:{...state.forms,rewriteDomain:'',rewriteAnswer:''}}));if(await this.optimistic('rewrites',{item:domain,background:true,apply:s=>{previous=rows(s).find(x=>x.domain===domain)||null;return {rewrites:[...rows(s).filter(x=>x.domain!==domain),{domain,answer}]};},revert:s=>{const kept=rows(s).filter(x=>x.domain!==domain);return {rewrites:previous?[...kept,previous]:kept};},send:()=>this.apiSend('/v1/rewrites','POST',{domain,answer},{background:true}),reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 추가 실패')+': '}))this.toastMsg('재작성 규칙을 저장했습니다');else this.setState(s=>s.forms.rewriteDomain||s.forms.rewriteAnswer?null:{forms:{...s.forms,rewriteDomain:domain,rewriteAnswer:answer}});};
  removeRewrite=(domain)=>async()=>{if(!await this.confirmDestructive(this.tr('{name} 재작성 규칙을 삭제하시겠습니까?',{name:domain})))return;let index=-1,row=null;const rows=s=>Array.isArray(s.rewrites)?s.rewrites:[];if(await this.optimistic('rewrites',{item:domain,background:true,apply:s=>{index=rows(s).findIndex(x=>x.domain===domain);row=rows(s)[index]||null;return {rewrites:rows(s).filter(x=>x.domain!==domain)};},revert:s=>row?{rewrites:this.listInsert(rows(s),index,row)}:null,send:()=>this.apiSend('/v1/rewrites','DELETE',{domain},{background:true}),reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 삭제 실패')+': '}))this.toastMsg('재작성 규칙을 삭제했습니다');};
  checkTlsRevocation=async()=>{const pem=String(this.state.forms.revocationPem||'').trim();if(!pem)return this.toastMsg('폐기 상태를 확인할 인증서 체인 PEM을 먼저 선택하세요',true);const r=await this.apiSend('/v1/tls/revocation-check','POST',{certificate_chain:pem});this.setState({revocation:r.ok?r.body:{error:this.errorText(r)}});this.toastMsg(r.ok?'인증서 폐기 상태를 확인했습니다':'인증서 폐기 상태 확인 실패',!r.ok);};
  checkZoneDnssec=(origin)=>async()=>{const r=await this.apiGet('/v1/zones/'+encodeURIComponent(origin)+'/dnssec');this.setState({zoneDnssec:r.ok?{origin,...r.body}:{origin,error:this.errorText(r)}});if(!r.ok)this.toastMsg('DNSSEC 상태 조회 실패',true);};
  upstreamRow=(u)=>{
    const addr=u.addr;
    return {id:u.id,addr,proto:/^h3/.test(addr)?'DoH3':/^https/.test(addr)?'DoH':/^tls/.test(addr)?'DoT':/^quic/.test(addr)?'DoQ':'UDP',latency:null,status:'unknown',testError:'',
      queries:Number(u.queries)||0,okCount:Number(u.ok)||0,failCount:Number(u.fail)||0,ewma:u.ewma_ms!=null?Number(u.ewma_ms):null};
  };
  async loadUpstreams(){
    const fresh=this.writeGuard('upstreams');
    const [up,enc]=await Promise.all([this.apiGet('/v1/upstreams'),this.apiGet('/v1/upstreams/authority-encryption')]);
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
  }
  validateTls=async()=>{
    const r=await this.apiSend('/v1/tls/validate','POST');
    if(r.ok&&r.body){
      const x=r.body;
      const names=Array.isArray(x.sans)&&x.sans.length?x.sans.join(', '):(x.subject||'SAN 없음');
      this.setState({cert:{configured:true,valid:x.material_valid===true,domain:names,daysLeft:x.days_left==null?null:Number(x.days_left),daysLeftLabel:x.days_left==null?'—':this.tr('{count}일',{count:Number(x.days_left).toLocaleString(this.locale())})}});
      // 카드에는 이름과 남은 날만 들어간다. 판정과 그 이유는 알림으로 알려야 사라지지 않는다.
      if(x.material_valid!==true){const problems=[x.all_times_valid===false&&this.t('유효 기간 밖'),x.chain_links_valid===false&&this.t('체인 연결 불일치'),x.chain_constraints_valid===false&&this.t('체인 제약 위반')].filter(Boolean).join(', ');this.toastMsg(this.tr('인증서 문제: {problems}',{problems}),true);}
    }else{this.setState(s=>({cert:{...s.cert,valid:false,domain:'검증 실패',daysLeft:null,daysLeftLabel:'—'}}));this.toastMsg(this.tr('인증서 검증 실패: {error}',{error:this.errorText(r)}),true);}
  }
  clientSetupBody(){const f=this.state.forms;return {address:String(f.setupAddress||'').trim(),hostname:String(f.setupHost||'').trim()};}
  rememberClientSetup(){
    const f=this.state.forms;
    try{localStorage.setItem(CLIENT_SETUP_KEY,JSON.stringify({address:String(f.setupAddress||''),hostname:String(f.setupHost||''),ssids:String(f.setupSsids||'')}));}catch(e){}
  }
  // `quiet` is for opening the page: a failure then leaves the section empty instead of raising a toast.
  async loadClientSetup(quiet){
    const r=await this.apiSend('/v1/client-setup/stamps','POST',this.clientSetupBody());
    if(r.stale)return;
    if(!(r.ok&&r.body&&typeof r.body==='object')){if(!quiet)this.toastMsg(this.tr('스탬프를 만들지 못했습니다: {error}',{error:this.errorText(r)}),true);return;}
    if(quiet&&!(Array.isArray(r.body.stamps)&&r.body.stamps.length))return;
    if(!quiet)this.rememberClientSetup();
    this.setState({clientSetup:r.body});
  }
  makeStamps=()=>this.loadClientSetup(false);
  copyStamp=async(stamp)=>{try{await navigator.clipboard.writeText(stamp);this.toastMsg('스탬프를 복사했습니다');}catch(e){this.toastMsg('클립보드 복사 권한이 없습니다',true);}};
  appleProfile=async(protocol)=>{
    const ssids=String(this.state.forms.setupSsids||'').split(',').map(name=>name.trim()).filter(Boolean);
    const r=await this.apiSend('/v1/client-setup/apple-profile','POST',{...this.clientSetupBody(),protocol,ssids,sign:true},{binary:true});
    if(!(r.ok&&r.body instanceof Uint8Array))return this.toastMsg(this.tr('프로필을 만들지 못했습니다: {error}',{error:this.errorText(r)}),true);
    this.rememberClientSetup();
    try{const blob=new Blob([r.body],{type:'application/x-apple-aspen-config'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='onetdns-'+protocol+'.mobileconfig';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
    catch(e){return this.toastMsg('프로필 파일을 저장하지 못했습니다',true);}
    // 이 컴퓨터가 믿지 않는 인증서면 프로필에 루트 인증서가 들어가고, 기기에서 따로 신뢰를 켜야 한다.
    // A signed profile carries the plist as is, so the same search reads both forms.
    this.toastMsg(new TextDecoder().decode(r.body).includes('com.apple.security.root')
      ?'프로필을 내려받았습니다. 기기의 설정 > 일반 > VPN 및 기기 관리에서 설치한 뒤, 설정 > 일반 > 정보 > 인증서 신뢰 설정에서 이 인증서를 켜세요.'
      :'프로필을 내려받았습니다. 기기의 설정 > 일반 > VPN 및 기기 관리에서 설치하세요.');
  };
  appleProfileDoh=()=>this.appleProfile('doh');
  appleProfileDot=()=>this.appleProfile('dot');
  clientSetupView(c){
    if(!c)return {notice:'',rows:[]};
    const names={dns:'DNS',dnscrypt:'DNSCrypt','dnscrypt-relay':this.t('DNSCrypt 릴레이'),doh:'DoH',dot:'DoT',doq:'DoQ'};
    const rows=(Array.isArray(c.stamps)?c.stamps:[]).map(x=>{
      const name=names[x.protocol]||String(x.protocol),address=typeof x.address==='string'?x.address:'';
      const at=address?(address.includes(':')?'['+address+']':address)+':'+x.port:':'+x.port;
      return {label:name+' '+at,stamp:x.stamp,onCopy:()=>this.copyStamp(x.stamp),copyLabel:this.tr('{name} 스탬프 복사',{name})};
    });
    const cert=c.certificate;
    const notice=!rows.length?this.t('만들 수 있는 스탬프가 없습니다')
      :cert&&cert.changes_on_restart?this.t('tls_self_signed_host 인증서는 시작할 때마다 바뀝니다. 다시 시작한 뒤에는 DoH, DoT, DoQ 스탬프를 새로 만들어야 합니다.'):'';
    return {notice,rows};
  }
  async loadRuleState(){
    const fresh=this.writeGuard('rules');const r=await this.apiGet('/v1/filter/rules');
    // 실패했다고 목록을 비우면 규칙이 지워진 것처럼 보인다. 마지막으로 읽은 값을 남긴다.
    if(!(r.ok&&r.body)||!fresh())return false;
    this.setState({blockRules:Array.isArray(r.body.block)?r.body.block:[],allowRules:Array.isArray(r.body.allow)?r.body.allow:[]});
    return true;
  }
  duration(sec){
    const n=Math.max(0,Number(sec)||0);
    if(n<60)return `${Math.round(n)} ${this.t('초')}`;
    if(n<3600)return `${Math.round(n/60)} ${this.t('분')}`;
    if(n<86400)return `${Math.round(n/3600)} ${this.t('시간')}`;
    return `${Math.round(n/86400)} ${this.t('일')}`;
  }
  relTime(unix){
    const u=Number(unix)||0;if(!u)return '—';const d=Math.max(0,Math.floor(Date.now()/1000-u));
    if(d<60)return this.t('방금');if(d<3600)return `${Math.floor(d/60)} ${this.t('분 전')}`;if(d<86400)return `${Math.floor(d/3600)} ${this.t('시간 전')}`;return `${Math.floor(d/86400)} ${this.t('일 전')}`;
  }
  applySubs(body){
    const lists=Array.isArray(body&&body.lists)?body.lists:[];
    this.setState(state=>{const updating=new Set(state.blocklists.filter(x=>x.updating).map(x=>x.url));return {blocklists:lists.map((l,i)=>({id:l.id||i+1,name:String(l.title||l.url||''),url:String(l.url||''),preset:String(l.preset||''),enabled:l.enabled!==false,rules:Number(l.rules)||0,updated:this.relTime(l.updated_unix),updating:updating.has(String(l.url||''))}))};});
  }
  async reloadSubs(){ const fresh=this.writeGuard('subs');const r=await this.apiGet('/v1/filter/subscriptions');if(r.ok&&fresh())this.applySubs(r.body||{});return r; }
  async bootSubs(){ await this.reloadSubs(); }
  async loadConfigState(){
    const fresh=this.writeGuard('config');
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
    const num=(v,fallback)=>{const n=Number(v);return Number.isFinite(n)?n:fallback;};
    const bl=(v)=>v===true||String(v).toLowerCase()==='true';
    const arr=(v)=>Array.isArray(v)?v:[];
    this.setState(s=>({
      cfg:{...s.cfg,cacheSize:num(c.cache_size,s.cfg.cacheSize),ttlMin:num(c.min_ttl,s.cfg.ttlMin),ttlMax:num(c.max_ttl,s.cfg.ttlMax),
        negTtl:num(c.neg_min_ttl,s.cfg.negTtl),blockMode:({nxdomain:'nxdomain',zeroip:'zero_ip',refused:'refused',custom:'custom'}[String(c.block_response||'').replace(/_/g,'').toLowerCase()]||s.cfg.blockMode),edns:num(c.edns_buffer_size,1)>0,
        prefetch:bl(c.prefetch),upstreamTimeout:num(c.query_timeout_secs,3),serveStale:num(c.serve_stale_secs,0)>0,
        negMaxTtl:num(c.neg_max_ttl,86400),maxInflight:num(c.max_inflight,0),ednsBuf:num(c.edns_buffer_size,1232),cacheShards:num(c.cache_shards,0),
        serveStaleSecs:num(c.serve_stale_secs,0),staleReplyTtl:num(c.serve_expired_reply_ttl,30),prefetchInterval:num(c.prefetch_interval_secs,0),
        prefetchMinHits:num(c.prefetch_min_hits,0),prefetchTtlPct:num(c.prefetch_ttl_pct,0),blockedTtl:num(c.blocked_response_ttl,0),recursionLimit:num(c.recursion_limit,0),cnameLimit:num(c.cname_limit,8),dnameLimit:num(c.dname_limit,8),
        serveStaleRefresh:bl(c.serve_stale_refresh),cacheEnabled:(c.cache_enabled==null?true:bl(c.cache_enabled)),shardedCache:bl(c.sharded_cache),rrsetRoundrobin:bl(c.rrset_roundrobin),aggressiveNsec:bl(c.aggressive_nsec),
        dnssecStrict:bl(c.dnssec_strict),denyAny:bl(c.deny_any),minimalResponses:bl(c.minimal_responses),hardenBelowNx:bl(c.harden_below_nxdomain),
        rebindProtection:bl(c.rebind_protection),hideIdentity:bl(c.hide_identity),hideVersion:bl(c.hide_version),trackRuleHits:bl(c.track_rule_hits)},
      security:{...s.security,rateLimit:num(c.rate_limit_per_sec,s.security.rateLimit),anonymize:bl(c.anonymize_client_ip),querylog:bl(c.querylog),
        aclAllow:arr(c.acl_allow).join(String.fromCharCode(10)),aclDeny:arr(c.acl_deny).join(String.fromCharCode(10))},
      safeSearch:bl(c.safe_search),safeBrowsing:bl(c.safe_browsing),parental:bl(c.parental_control),
      strategy:({parallel:'parallel',querystatistics:'fastest',userorder:'sequential',roundrobin:'roundrobin'}[String(c.upstream_strategy||'').replace(/_/g,'').toLowerCase()]||s.strategy),
      backend:({forward:'forwarding',recurse:'recursive',split:'split'}[c.backend]||s.backend),dnssec:bl(c.dnssec),authEnc:bl(c.recurse_opportunistic_encryption),
      mode:(String(c.mode).toLowerCase()==='public'?'public':'personal'),cfgRaw:Object.keys(s.configDraftDirty||{}).length?{...d,...s.configDraft}:d,cfgApplied:c,configStatus:status,
      ...this.restartClassFrom(s,status)
    }));
    const listeners=[];let lid=1;const addL=(values,proto,key)=>{arr(values).forEach(value=>listeners.push({id:`${key}-${String(value)}`,proto,key,addr:String(value),savedAddr:String(value),enabled:true,conns:null}));};
    addL(c.listen,'Do53','listen');addL(c.listen_dot,'DoT','listen_dot');addL(c.listen_doh,'DoH','listen_doh');addL(c.listen_doq,'DoQ','listen_doq');addL(c.listen_doh3,'DoH3','listen_doh3');addL(c.listen_dnscrypt,'DNSCrypt','listen_dnscrypt');
    this.setState({listeners});
    this.applyRoots(c.root_hints);
    this.loadListenerStatus();this.loadAdapters();this.loadBootService();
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
    if(response.body&&response.body.restart_required)this.expectRestart();
    this.toastMsg(response.body&&response.body.mode==='no_change'?this.t('현재 적용값과 파일 저장값이 일치합니다.'):this.t('설정을 적용했습니다'));
    setTimeout(()=>this.loadConfigState(),900);
  };


  applyRoots(hints){
    const defaults=[
      ['A','198.41.0.4','Verisign'],['B','199.9.14.201','USC-ISI'],['C','192.33.4.12','Cogent'],
      ['D','199.7.91.13','University of Maryland'],['E','192.203.230.10','NASA Ames'],['F','192.5.5.241','ISC'],
      ['G','192.112.36.4','US DoD (DISA)'],['H','198.97.190.53','US Army (ARL)'],['I','192.36.148.17','Netnod'],
      ['J','192.58.128.30','Verisign'],['K','193.0.14.129','RIPE NCC'],['L','199.7.83.42','ICANN'],['M','202.12.27.33','WIDE']
    ];
    const hintsList=Array.isArray(hints)?hints.map(String).filter(Boolean):[];
    const configured=new Set(hintsList);
    const useDefaults=hintsList.length===0;
    const canonicalIps=new Set(defaults.map(row=>row[1]));
    const rows=defaults.map(([letter,ip,op])=>({id:'root-'+letter,name:letter+'.ROOT-SERVERS.NET',ip,op,enabled:useDefaults||configured.has(ip),canonical:true}));
    hintsList.filter(ip=>!canonicalIps.has(ip)).forEach((ip,index)=>rows.push({id:'custom-'+index+'-'+ip,name:this.t('사용자 지정 루트'),ip,op:this.t('사용자 설정'),enabled:true,canonical:false}));
    this.setState({rootServers:rows});
  }
  tick(){
    const now=Date.now();
    const dt=Math.max(1,now-(this._lastTick||now-1000));
    this._lastTick=now;
    const n=(this._qWin||0)*1000/dt,nb=(this._bWin||0)*1000/dt;
    this._qWin=0;this._bWin=0;
    this.qps.push(n);this.qpsBlocked.push(nb);this.qpsT.push(now);
    while(this.qps.length>1300)this.qps.shift();
    while(this.qpsBlocked.length>1300)this.qpsBlocked.shift();
    while(this.qpsT.length>1300)this.qpsT.shift();
    // 세로 배율은 목표로 부드럽게 다가간다. 그런데 지수 감쇠는 목표에 정확히 닿지 않아서,
    // 남은 차이가 눈금으로 보이지 않을 만큼 작아진 뒤에도 곡선의 모든 점이 매 초 조금씩
    // 움직인다 — 통계가 그대로인데 그래프만 계속 흔들리는 것으로 보인다. 눈에 보이지 않을
    // 만큼 가까워지면 붙여 버려 멈추게 한다.
    if(this._yMaxTarget!=null&&this._yMax!=null){
      const gap=this._yMaxTarget-this._yMax;
      this._yMax=Math.abs(gap)<Math.max(0.5,this._yMaxTarget*0.005)?this._yMaxTarget:this._yMax+gap*0.16;
    }
    if(this.state.view==='dashboard'&&(typeof document==='undefined'||document.visibilityState!=='hidden'))this.forceUpdate();
  }
  fmt(n){ return Math.round(n).toLocaleString(this.locale()); }

  // 눈금선은 축을 똑같은 간격으로 나눈다. 그래서 축의 최대값이 그 칸 수로 나누어떨어지지
  // 않으면, 같은 간격의 선에 4·3·1·0 처럼 폭이 들쭉날쭉한 숫자가 붙는다. 최대값을 1·2·
  // 2.5·5·10 배수의 칸 크기로 올려 잡아, 칸마다 같은 크기의 정수가 오게 한다. 값이 칸
  // 크기 안에서 오르내리는 동안에는 축이 아예 움직이지 않아 눈금이 덜 흔들리기도 한다.
  niceAxisMax(value,steps){
    const raw=Math.max(value,steps)/steps;
    const magnitude=Math.pow(10,Math.floor(Math.log10(raw)));
    const normalized=raw/magnitude;
    const size=(normalized<=1?1:normalized<=2?2:normalized<=2.5?2.5:normalized<=5?5:10)*magnitude;
    // 질의 수는 정수로 세므로 칸이 1보다 작으면 같은 숫자가 여러 눈금에 붙는다.
    return Math.max(1,Math.ceil(size))*steps;
  }

  // 부드럽게 잇는 곡선은 봉우리와 골에서 데이터 밖으로 부푼다(Catmull-Rom 특성). 삼차
  // 베지에는 제어점 네 개의 볼록껍질 안에 들어가므로, 제어점의 세로만 그릴 수 있는 띠로
  // 자르면 곡선 전체가 그 안에 머문다. 자르지 않으면 봉우리가 위아래에서 잘려 평평해진다.
  smoothPath(pts,lo,hi){
    if(pts.length<2) return pts.length?('M'+pts[0][0].toFixed(2)+' '+pts[0][1].toFixed(2)):'';
    const clampY=(v)=>lo==null?v:Math.min(hi,Math.max(lo,v));
    let d='M'+pts[0][0].toFixed(2)+' '+pts[0][1].toFixed(2);
    for(let i=0;i<pts.length-1;i++){
      const p0=pts[i-1]||pts[i], p1=pts[i], p2=pts[i+1], p3=pts[i+2]||p2;
      const c1x=p1[0]+(p2[0]-p0[0])/6, c1y=clampY(p1[1]+(p2[1]-p0[1])/6);
      const c2x=p2[0]-(p3[0]-p1[0])/6, c2y=clampY(p2[1]-(p3[1]-p1[1])/6);
      d+=' C'+c1x.toFixed(2)+' '+c1y.toFixed(2)+' '+c2x.toFixed(2)+' '+c2y.toFixed(2)+' '+p2[0].toFixed(2)+' '+p2[1].toFixed(2);
    }
    return d;
  }
  _resample(src,n){
    if(!src||!src.length) return new Array(n).fill(0);
    if(src.length===1) return new Array(n).fill(src[0]);
    const out=new Array(n), L=src.length-1;
    for(let i=0;i<n;i++){ const t=i/(n-1)*L, lo=Math.floor(t), hi=Math.min(L,lo+1), fr=t-lo; out[i]=src[lo]*(1-fr)+src[hi]*fr; }
    return out;
  }
  topListEl(listId, rows, color, mono, empty='아직 집계된 질의가 없습니다.'){
    const R=React.createElement;
    // 갓 설치한 서버는 이 목록이 비어 있다. 제목만 남기면 고장인지 빈 것인지 알 수 없다.
    if(!rows.length) return R('div',{style:{padding:'12px 0',fontSize:'12.5px',color:'var(--muted)'}},this.t(empty));
    return rows.map(r=>{
      const fk=listId+'|'+r.name;
      const cb=this._refCbs[fk]||(this._refCbs[fk]=(el)=>{ if(el){ const e=(this._flip[fk]=this._flip[fk]||{}); e.node=el; if(e.pos==null && !this._flipReady){ e.pos={t:el.offsetTop,l:el.offsetLeft}; } } else { delete this._flip[fk]; } });
      return R('div',{ key:fk, ref:cb, style:{position:'relative',display:'flex',justifyContent:'space-between',gap:'8px',padding:'7px 0',borderBottom:'1px solid var(--border)',fontSize:'12.5px',willChange:'transform'} },
        R('span',{style:{position:'absolute',left:0,bottom:0,height:'2px',background:color,opacity:0.4,width:r.pct+'%',transition:'width .55s cubic-bezier(.4,0,.2,1)'}}),
        R('span',{style:{fontFamily:(mono?'var(--font-mono)':'inherit'),color:'var(--fg2)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}},r.name),
        R('span',{style:{fontFamily:'var(--font-mono)',color:(color==='var(--block)'?'var(--block)':'var(--muted)'),fontVariantNumeric:'tabular-nums'}},r.count)
      );
    });
  }
  _runFlip(){
    const m=this._flip, keys=Object.keys(m);
    for(const k of keys){ const e=m[k]; if(e&&e.node){ e.node.style.transition=''; e.node.style.transform=''; } }
    let any=null;
    for(const k of keys){ const e=m[k]; if(!e||!e.node) continue;
      const nt=e.node.offsetTop, nl=e.node.offsetLeft; let dx=0,dy=0;
      if(e.pos){ dx=e.pos.l-nl; dy=e.pos.t-nt; } else { dy=10; }
      e.pos={t:nt,l:nl};
      if(Math.abs(dx)>0.5||Math.abs(dy)>0.5){ e.node.style.transition='none'; e.node.style.transform='translate('+dx+'px,'+dy+'px)'; e._a=true; any=e.node; }
    }
    if(any){ any.getBoundingClientRect();
      for(const k of keys){ const e=m[k]; if(e&&e.node&&e._a){ e.node.style.transition='transform .5s cubic-bezier(.4,0,.2,1)'; e.node.style.transform=''; e._a=false; } }
    }
  }
  _scrollChart(){
    const g=this._scrollG&&this._scrollG.current; if(!g) return;
    if(!this._chartLive || this._colKey==null){ g.style.transition='none'; g.style.transform='none'; this._lastColKey=this._colKey; return; }
    if(this._colKey===this._lastColKey) return;
    this._lastColKey=this._colKey;
    // 미끄러지는 시간은 다음 구간이 올 때까지의 시간과 같아야 이어져 보인다. 짧게 잡으면
    // 움직이다 멈추고 다시 튀는 것으로 보인다 — 0.72로는 매 주기의 28%를 서 있었다.
    // 조금 짧게 두는 것은 타이머가 흔들려 애니메이션이 중간에 끊기면 뒤로 튀기 때문이다.
    const step=this._chartStep, dur=(this._chartBs||1)*0.95;
    g.style.transition='none'; g.style.transform='translateX('+step+'px)';
    g.getBoundingClientRect();
    g.style.transition='transform '+dur+'s linear'; g.style.transform='translateX(0px)';
  }
  componentDidUpdate(prevProps,prevState){
    this._runFlip();this._scrollChart();this._flipReady=true;
    // 탭 제목은 화면뿐 아니라 언어가 바뀔 때도 다시 만든다. 화면 전환 때만 만들면
    // 언어를 바꾼 뒤에도 탭에는 이전 언어가 남아, 구간이 여럿일 때 찾을 수가 없다.
    if(prevState&&(prevState.view!==this.state.view||prevState.lang!==this.state.lang)&&typeof document!=='undefined')document.title=this.titleFor(this.state.view)[0]+' · OnetDNS';
    if(prevState&&prevState.view!==this.state.view&&this.state.loggedIn){
      if(this.state.view==='lists'){this.loadRewrites();this.loadFilterDiagnostics();}
      if(this.state.view==='dashboard')this.loadTopRules();
      if(this.state.view==='clients')this.loadAccess();
      if(this.state.view==='upstreams')this.loadUpstreams();
      if(this.state.view==='operations'&&!this._updateWatch)this.loadUpdate();
    }
    // 임대와 고정 할당은 실시간 스트림으로 오지 않는다. 화면에 들어올 때 다시 읽지 않으면
    // 처음 연 뒤에 나간 임대나 DHCP를 켠 사실이 새로 고칠 때까지 보이지 않는다.
    if(prevState&&prevState.view!==this.state.view&&this.state.view==='dhcp'&&this.state.loggedIn){this.loadLeases();this.loadReservations();}
    if(prevState&&this.state.view==='querylog'&&this.state.loggedIn&&(prevState.view!=='querylog'||this.qlSearchKey(prevState.forms)!==this.qlSearchKey(this.state.forms)))this.scheduleQlSearch();
    if(prevState&&prevState.view!==this.state.view&&this.state.view==='encryption'&&this.state.loggedIn&&this.state.authRole==='admin')this.loadClientSetup(true);
    if(prevState){
      if(!prevState.helpOpen&&this.state.helpOpen)this.focusOverlay('help-dialog');
      if(!prevState.accountOpen&&this.state.accountOpen)this.focusOverlay('account-menu');
      if(!prevState.drawer&&this.state.drawer)this.focusOverlay('query-drawer');
    }
    this.syncReadonlyControls();this.syncNavAccessibility();this.syncLoginGate();requestAnimationFrame(this.localizeDom);
  }
  fmtClock(ms){ const d=new Date(ms),p=n=>String(n).padStart(2,'0'); return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds()); }
  fmtClockHM(ms){ const d=new Date(ms),p=n=>String(n).padStart(2,'0'); return p(d.getHours())+':'+p(d.getMinutes()); }
  fmtDayMD(ms){ const d=new Date(ms); return (d.getMonth()+1)+'/'+d.getDate(); }
  fmtAxisTime(ms,range){ if(range===60||range===300) return this.fmtClock(ms); if(range===604800) return this.fmtDayMD(ms); return this.fmtClockHM(ms); }
  onChartHover=(e)=>{
    const cols=this._chartCols; if(!cols||!cols.length) return;
    const r=e.currentTarget.getBoundingClientRect(); let f=(e.clientX-r.left)/r.width; f=Math.max(0,Math.min(1,f));
    const j=Math.round(f*(cols.length-1)), c=cols[j];
    const g=this._guideRef&&this._guideRef.current, d=this._dotRef&&this._dotRef.current, t=this._tipRef&&this._tipRef.current;
    if(g){ g.style.opacity='1'; g.style.left=c.xPct+'%'; }
    if(d){ d.style.opacity='1'; d.style.left=c.xPct+'%'; d.style.top=c.qyPct+'%'; }
    if(t){ t.style.opacity='1'; t.textContent=this.tr('{time} · 질의 {qps} · 차단 {blocked}',{time:c.label,qps:c.qv,blocked:c.bv}); t.style.left=c.xPct+'%'; t.style.transform=c.xPct>62?'translateX(-100%)':(c.xPct<8?'translateX(0)':'translateX(-50%)'); }
  };
  onChartLeave=()=>{ [this._guideRef,this._dotRef,this._tipRef].forEach(R=>{ if(R&&R.current) R.current.style.opacity='0'; }); };
  onChartKeyDown=(e)=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key)||!this._chartCols||!this._chartCols.length)return;e.preventDefault();const max=this._chartCols.length-1;let i=Number.isInteger(this._chartKeyboardIndex)?this._chartKeyboardIndex:max;if(e.key==='ArrowLeft')i=Math.max(0,i-1);else if(e.key==='ArrowRight')i=Math.min(max,i+1);else if(e.key==='Home')i=0;else i=max;this._chartKeyboardIndex=i;const c=this._chartCols[i],t=this._tipRef&&this._tipRef.current,g=this._guideRef&&this._guideRef.current,d=this._dotRef&&this._dotRef.current;if(g){g.style.opacity='1';g.style.left=c.xPct+'%';}if(d){d.style.opacity='1';d.style.left=c.xPct+'%';d.style.top=c.qyPct+'%';}if(t){t.style.opacity='1';t.textContent=this.tr('{time} · 질의 {qps} · 차단 {blocked}',{time:c.label,qps:c.qv,blocked:c.bv});t.style.left=c.xPct+'%';}};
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
  validViews(){return new Set(['dashboard','querylog','lists','services','clients','upstreams','encryption','zones','dhcp','explain','cluster','operations','settings','account','tokens']);}
  viewFromLocation(){if(typeof location==='undefined')return 'dashboard';const value=decodeURIComponent(String(location.hash||'').replace(/^#\/?/,''));return this.validViews().has(value)?value:'dashboard';}
  go(v){return ()=>{if(!this.validViews().has(v))return;if(typeof history!=='undefined'&&this.viewFromLocation()!==v)history.pushState({view:v},'','#/'+encodeURIComponent(v));this.setState({view:v,navOpen:false,dropdown:null,ddOptions:[]});};}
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
  sic(name){
    const P={
      total:'M3 13h7V3H3v10Zm11 8h7V11h-7v10Z',
      block:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM5.6 5.6l12.8 12.8',
      pct:'M19 5 5 19M7.5 8a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Zm12 8a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Z',
      latency:'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
      cache:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6',
      clients:'M16 11a4 4 0 1 0-8 0M4 21v-1a6 6 0 0 1 12 0v1'
    };
    return React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:P[name]}));
  }
  themeIconEl(){
    const dark=this.state.theme==='dark';
    return dark
      ? React.createElement('svg',{width:17,height:17,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('circle',{cx:12,cy:12,r:4}),React.createElement('path',{d:'M12 2v2m0 16v2M4 12H2m20 0h-2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19'}))
      : React.createElement('svg',{width:17,height:17,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z'}));
  }
  playPauseEl(){
    return this.state.feedPaused
      ? React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'currentColor'},React.createElement('path',{d:'M7 4v16l13-8z'}))
      : React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'currentColor'},React.createElement('path',{d:'M6 4h4v16H6zM14 4h4v16h-4z'}));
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
    const v=this.state.view;
    const item=(id,label,icon,badge)=>{
      const active=v===id;
      return { id,label:this.t(label),badge,
        icon:this.ic(icon),
        onClick:this.go(id),
        style:`display:flex;align-items:center;gap:11px;width:100%;padding:9px 11px;margin-bottom:1px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:13px;font-weight:${active?'700':'500'};text-align:left;background:${active?'var(--accent-bg)':'transparent'};color:${active?'var(--accent)':'var(--fg2)'};transition:background .12s`
      };
    };
    return [
      {label:this.t('개요'),items:[item('dashboard','대시보드','dashboard'),item('querylog','질의 로그','log')]},
      {label:this.t('필터링'),items:[item('lists','필터 목록','filter'),item('services','차단 서비스','services')]},
      {label:this.t('네트워크'),items:[item('clients','클라이언트','clients'),item('upstreams','업스트림 DNS 서버','upstream'),item('encryption','암호화 전송','lock'),item('zones','DNS 영역','globe'),item('dhcp','DHCP','dhcp')]},
      {label:this.t('도구'),items:[item('explain','질의 테스트','explain'),item('cluster','클러스터','cluster'),item('operations','유지보수','cache'),item('settings','설정','settings')]}
    ];
  }

  titleFor(v){
    const T={ dashboard:['대시보드','DNS 상태'],
      querylog:['질의 로그','실시간 DNS 질의'],
      lists:['필터 목록','차단 및 허용 규칙'],
      services:['차단 서비스','서비스별 접속 차단'],
      clients:['클라이언트','클라이언트 정책'],
      upstreams:['업스트림 DNS 서버','질의 처리 방식과 서버'],
      encryption:['암호화 전송','암호화 DNS'],
      zones:['DNS 영역','로컬 DNS 레코드'],
      dhcp:['DHCP','임대 현황'],
      explain:['질의 테스트','질의 처리 과정 확인'],
      cluster:['클러스터','노드 상태'],
      operations:['유지보수','업데이트, 백업, 운영체제, 작업 기록'],
      settings:['설정','DNS 서버 설정'],
      account:['계정','로그인 정보'],
      tokens:['접근 토큰','API 접근 권한'] };
    const pair=T[v]||['',''];
    return [this.t(pair[0]),this.t(pair[1])];
  }

  navIconFor(v){ return {dashboard:'dashboard',querylog:'log',lists:'filter',services:'services',clients:'clients',upstreams:'upstream',encryption:'lock',zones:'globe',dhcp:'dhcp',explain:'explain',cluster:'cluster',operations:'cache',settings:'settings',account:'clients',tokens:'lock'}[v]||'dashboard'; }
  // 도움말 문구는 렌더 데이터로 바로 들어가 템플릿이 그대로 찍는다. 여기서 번역해 두지
  // 않으면 영어·일본어 화면에서도 한국어가 그대로 보인다. this.t로 감싸 두면 사전 검사기가
  // 이 문자열들을 볼 수 있다는 뜻이기도 하다 — 검사기는 t()와 tr()의 인자만 훑는다.
  helpFor(v){
    const H={
      dashboard:this.t('처리량, 차단 현황, 응답 상태'),
      querylog:this.t('질의 검색과 상세 정보'),
      lists:this.t('차단 및 허용 규칙'),
      services:this.t('서비스별 접속 차단'),
      clients:this.t('클라이언트별 설정'),
      upstreams:this.t('업스트림 DNS 서버와 질의 처리 방식'),
      encryption:this.t('암호화 DNS와 인증서'),
      zones:this.t('로컬 DNS 영역과 레코드'),
      dhcp:this.t('임대 현황과 고정 할당'),
      explain:this.t('정책 및 필터 적용 결과'),
      cluster:this.t('노드와 합의 상태'),
      operations:this.t('업데이트, 백업, 운영체제, 작업 기록'),
      settings:this.t('DNS 서버 설정'),
      account:this.t('로그인 정보'),
      tokens:this.t('API 접근 권한')
    };
    return H[v]||'';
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
  toggleQuickSettings=()=>this.setState(s=>({quickSettingsOpen:!s.quickSettingsOpen}));
  toggleFeed=()=>{
    if(!this.state.feedPaused){this.setState({feedPaused:true});return;}
    const dropped=this.state.pausedDropped||0;
    this.setState(s=>({feedPaused:false,log:this.mergeLog([...s.pausedEvents,...s.log]),pausedEvents:[],pausedDropped:0}));
    if(dropped>0)this.toastMsg(this.tr('일시정지 중 저장 한도를 넘어 이벤트 {count}개를 표시하지 못했습니다.',{count:dropped.toLocaleString(this.locale())}),true);
  };



  // 속도 제한이 없는 공개 모드가 위험한 것과, 그것을 고를 수 있어야 하는 것은 다른
  // 얘기다. 위험은 서버가 알려 준다. 여기서 막지 않는다.
  toggleMode=async()=>{const cur=this.state.mode,next=cur==='personal'?'public':'personal';
    if(next==='public'&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    const ok=await this.cset({mode:next},{successMessage:next==='public'?'공개 모드로 전환했습니다':'개인 모드로 전환했습니다',errorPrefix:'모드 변경 실패'});
    if(ok)this.setState({mode:next});else this.setState({mode:cur});
  };
  toggleHelp=(e)=>{this._lastOverlayTrigger=e&&e.currentTarget||document.activeElement;this.setState(s=>({helpOpen:!s.helpOpen,accountOpen:false}));};
  closeHelp=()=>this.setState({helpOpen:false},()=>this.restoreOverlayFocus());
  toggleAccount=(e)=>{this._lastOverlayTrigger=e&&e.currentTarget||document.activeElement;this.setState(s=>({accountOpen:!s.accountOpen,helpOpen:false}));};
  closeAccount=()=>this.setState({accountOpen:false},()=>this.restoreOverlayFocus());
  goAccount=()=>{this.closeAccount();this.go('account')();};
  goTokens=()=>{this.closeAccount();this.go('tokens')();};
  logout=async()=>{await this.apiSend('/v1/logout','POST');this.clearSession('logged-out');};
  loginKeyDown=(e)=>{if(e.key==='Enter')this.login();};
  login=async()=>{
    if(this.state.authPending)return;
    this.setState({authPending:true});
    if(!this.state.loginEnabled){this.setState({authPending:false});return;}
    const user=(this.state.forms.loginUser||'').trim(),password=this.state.forms.loginPassword||'';
    if(!user||!password){this.setState({authPending:false});return this.toastMsg('사용자 이름과 비밀번호를 입력하세요',true);}
    const r=await this.request('/v1/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user,password})});
    if(r.ok){
      this._booted=false;
      this.setState(s=>({authPending:false,forms:{...s.forms,loginPassword:''}}));
      // checkAuth의 setState 완료를 기다리지 않고 state를 읽으면 이전 false를 볼 수 있어
      // 성공 로그인에 실패 토스트가 뜬다. 반환값으로 판단한다.
      const logged=await this.checkAuth();
      if(logged)this.toastMsg('로그인되었습니다');else this.toastMsg('인증 정보를 확인하세요',true);
    }else{
      this.setState({authPending:false});
      this.toastMsg('인증 실패: '+this.errorText(r),true);
    }
  };
  setupKeyDown=(e)=>{if(e.key==='Enter')this.createAccount();};
  /**
   * 첫 관리자 계정을 만들고 그대로 로그인한다. 계정이 하나라도 있으면 서버가 409로
   * 막으므로 화면 조건만으로 막지 않는다.
   */
  createAccount=async()=>{
    if(this.state.authPending)return;
    const f=this.state.forms;
    const user=(f.setupUser||'').trim(),password=f.setupPassword||'',confirm=f.setupConfirm||'',code=(f.setupCode||'').trim();
    if(!user)return this.toastMsg('아이디를 입력하세요',true);
    if([...password].length<12)return this.toastMsg('비밀번호는 12자 이상이어야 합니다',true);
    if(password!==confirm)return this.toastMsg('두 비밀번호가 서로 다릅니다',true);
    if(!code)return this.toastMsg('설정 코드를 입력하세요',true);
    this.setState({authPending:true});
    const r=await this.request('/v1/setup',{method:'POST',headers:this.apiHdr({'Content-Type':'application/json'}),body:JSON.stringify({user,password,code})});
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
  setQpsRange=(r)=>()=>{ this._snapY=true; this.setState({qpsRange:r},()=>this.sendSocket({type:'history',range:r})); };
  setForm(k,v){ this.setState(s=>({forms:{...s.forms,[k]:v}})); }
  qlDropdowns(){ const f=this.state.forms,pick=k=>v=>this.setForm(k,v); return [
    this.mkDropdown('qlTransport',f.qlTransport,[['all','모든 전송'],...Object.entries(this.TRANSPORT).map(([key,T])=>[key,T.label])],pick('qlTransport')),
    this.mkDropdown('qlRcode',f.qlRcode,[['all','모든 응답 코드'],...QL_RCODES.map(c=>[c,c])],pick('qlRcode')),
    this.mkDropdown('qlQtype',f.qlQtype,[['all','모든 유형'],...QL_QTYPES.map(t=>[t,t])],pick('qlQtype')),
    this.mkDropdown('qlFlag',f.qlFlag,[['all','모든 플래그'],['cache_hit','캐시 적중'],['!cache_hit','캐시 미적중'],...DNS_FLAGS,['authenticated','인증된 클라이언트']],pick('qlFlag')),
    this.mkDropdown('qlRange',f.qlRange,[['all','모든 기간'],...QL_RANGES,['custom','직접 지정']],pick('qlRange'))
  ]; }
  ddSet(){ const f=this.state.forms; return {
    recType:this.mkDropdown('recType',f.recType,[['A','A'],['AAAA','AAAA'],['CNAME','CNAME'],['MX','MX'],['TXT','TXT'],['NS','NS']],v=>this.setForm('recType',v)),
    exQtype:this.mkDropdown('exQtype',f.exQtype,[['A','A'],['AAAA','AAAA'],['HTTPS','HTTPS'],['MX','MX'],['TXT','TXT']],v=>this.setForm('exQtype',v)),
    acmeMethod:this.mkDropdown('acmeMethod',f.acmeMethod,[['HTTP-01','HTTP-01'],['DNS-01','DNS-01']],v=>this.setForm('acmeMethod',v))
  }; }
  toggleDropdown=(id)=>(e)=>{ let rect=this.state.ddRect; if(e&&e.currentTarget){ const r=e.currentTarget.getBoundingClientRect(); rect={x:r.left,y:r.bottom,w:r.width}; } this.setState(s=>({dropdown:s.dropdown===id?null:id, ddRect:rect})); };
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


  addRoot=async()=>{
    const value=(this.state.forms.rootAddr||'').trim();
    if(!value)return this.toastMsg('루트 서버 IP를 입력하세요',true);
    if(!this.validIp(value))return this.toastMsg('유효한 IPv4 또는 IPv6 주소를 입력하세요',true);
    const current=this.state.rootServers.filter(row=>row.enabled).map(row=>row.ip);
    if(current.includes(value))return this.toastMsg('이미 활성화된 루트 서버입니다',true);
    const next=[...current,value];
    this.stageConfig({root_hints:next});
    this.applyRoots(next);
    this.setState(st=>({forms:{...st.forms,rootAddr:''}}));
    this.toastMsg('루트 서버 변경을 미적용 목록에 추가했습니다');
  };

  // 사용자가 넣은 루트는 목록에서 아예 뺄 수 있어야 한다. 끄기만 되면 다음 조회에서
  // 행이 사라져 지운 것인지 꺼 둔 것인지 알 수 없다.
  removeRoot=(id)=>async()=>{
    const target=this.state.rootServers.find(r=>r.id===id);
    if(!target||target.canonical)return;
    if(!await this.confirmDestructive(this.tr('{addr} 주소를 지울까요?',{addr:target.ip})))return;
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
    this.setCfgRaw('root_hints',hints);
    this.stageConfig({root_hints:hints});
    return hints;
  }
  toggleRoot=(id)=>async()=>{ const selected=this.state.rootServers.find(r=>r.id===id); if(!selected)return;
    const next=this.state.rootServers.map(r=>r.id===id?{...r,enabled:!r.enabled}:r);
    const onRows=next.filter(r=>r.enabled);
    const canonical=next.filter(r=>r.canonical);
    const allCanonicalOn=canonical.length===13&&canonical.every(r=>r.enabled);
    const customOn=next.some(r=>!r.canonical&&r.enabled);
    const hints=allCanonicalOn&&!customOn?[]:onRows.map(r=>r.ip);
    this.setState({rootServers:next});this.setCfgRaw('root_hints',hints);
    this.stageConfig({root_hints:hints});
    this.toastMsg(hints.length===0?'기본 루트 서버 변경을 미적용 목록에 추가했습니다':this.tr('루트 서버 {count}개 변경을 미적용 목록에 추가했습니다',{count:onRows.length.toLocaleString(this.locale())}));
  };

  sameConfigValue(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  stageConfig(obj){
    this.setState(state=>{const draft={...state.configDraft},dirty={...state.configDraftDirty},raw={...state.cfgRaw};
      for(const [key,value] of Object.entries(obj||{})){raw[key]=value;if(this.sameConfigValue(value,state.cfgApplied&&state.cfgApplied[key])){delete draft[key];delete dirty[key];}else{draft[key]=value;dirty[key]=true;}}
      return {cfgRaw:raw,configDraft:draft,configDraftDirty:dirty};});
  }
  setCfgNum=(sk,ck)=>(e)=>{const raw=e.target.value;if(raw===''){this.setState(state=>({cfg:{...state.cfg,[sk]:''}}));return;}const n=Number(raw);if(!Number.isSafeInteger(n))return;this.setState(state=>({cfg:{...state.cfg,[sk]:n}}));this.stageConfig({[ck]:n});};
  toggleCfgKey=(sk,ck,toCfg)=>()=>{const en=!this.state.cfg[sk];this.setState(state=>({cfg:{...state.cfg,[sk]:en}}));this.stageConfig({[ck]:toCfg?toCfg(en):en});};
  setBlockMode=(m)=>()=>{this.setState(state=>({cfg:{...state.cfg,blockMode:m}}));this.stageConfig({block_response:m});};
  cfgQueue(obj){this.stageConfig(obj);}
  schemaVal(key){return this.state.cfgRaw?this.state.cfgRaw[key]:undefined;}
  setCfgRaw(key,val){this.stageConfig({[key]:val});}
  schemaToggle=(key)=>()=>{const cur=this.schemaVal(key);this.stageConfig({[key]:!(cur===true||cur==='true')});};
  /**
   * 비운 입력란은 빈 문자열이 아니라 항목 삭제(null)로 보낸다. 빈 문자열은 정수가 아니어서 설정
   * 전체가 거부된다. 항목을 지우면 기본값으로 돌아간다.
   */
  schemaSetNum=(key)=>(e)=>{const raw=String(e.target.value);this.stageConfig({[key]:raw===''?null:raw});};
  schemaCommitNum=(key)=>(e)=>{const raw=String(e.target.value).trim();if(raw==='')return;const n=Number(raw);if(!Number.isSafeInteger(n))return this.toastMsg('정수를 입력하세요',true);this.stageConfig({[key]:n});};
  /** The unit picked for the key while the value divides by it, else the largest unit that does. */
  unitStep(key,units,value){
    const v=Number(value),whole=([,factor])=>Number.isSafeInteger(v)&&v%factor===0;
    const picked=units.find(([suffix])=>suffix===(this.state.unitPick||{})[key]);
    if(picked&&whole(picked))return picked;
    return units.slice().reverse().find(unit=>v>0&&whole(unit))||units[0];
  }
  /** Typing pins the unit shown, so the box does not switch units mid-edit. */
  unitInput(key,units,value,stage){
    const [suffix,factor]=this.unitStep(key,units,value),typed=(this.state.unitText||{})[key],v=Number(value);
    const text=typed!=null?typed:value==null||value===''?'':Number.isSafeInteger(v)?String(v/factor):String(value);
    const set=(raw,size)=>{const s=String(raw).trim();if(s==='')return stage(null);if(!/^\d+$/.test(s))return;const n=Number(s)*size;if(Number.isSafeInteger(n))stage(n);};
    return {
      value:text,
      onInput:(e)=>{const raw=e.target.value;this.setState(st=>({unitPick:{...st.unitPick,[key]:suffix},unitText:{...st.unitText,[key]:raw}}));set(raw,factor);},
      onBlur:(e)=>{const raw=String(e.target.value).trim();this.setState(st=>{const unitText={...st.unitText};delete unitText[key];return {unitText};});if(raw!==''&&!/^\d+$/.test(raw))this.toastMsg('정수를 입력하세요',true);},
      unitDd:this.mkDropdown('unit_'+key,suffix,units.map(([name])=>[name,this.unitName(name)]),(name)=>{const unit=units.find(([u])=>u===name);if(!unit)return;this.setState(st=>({unitPick:{...st.unitPick,[key]:name}}));if(text!=='')set(text,unit[1]);})
    };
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
  // 비밀 설정은 기존 값을 화면에 되돌려주지 않으므로, 빈 입력란은 "지운다"가 아니라
  // "바꾸지 않는다"로 해석해 draft에서 제외한다.
  schemaSetSecret=(key)=>(e)=>{const v=e.target.value;if(v===''){this.unstageConfig(key);}else{this.stageConfig({[key]:v});}};
  unstageConfig(key){
    this.setState(state=>{
      const draft={...state.configDraft},dirty={...state.configDraftDirty},raw={...state.cfgRaw};
      delete draft[key];delete dirty[key];
      if(state.cfgApplied&&Object.prototype.hasOwnProperty.call(state.cfgApplied,key))raw[key]=state.cfgApplied[key];else delete raw[key];
      return {cfgRaw:raw,configDraft:draft,configDraftDirty:dirty};
    });
  }
  /**
   * 기본값이 없는 항목(nullable)의 입력란을 비우면 항목 삭제(null)로 보낸다. 빈 호스트나 빈 경로를
   * 저장하면 설정 전체가 거부된다. 기본값이 있는 항목은 빈 문자열도 값이므로 그대로 보낸다.
   */
  schemaSetStr=(fd)=>(e)=>{const v=e.target.value;this.stageConfig({[fd.key]:v===''&&fd.nullable===true?null:v});};
  schemaCommitStr=(key)=>(e)=>{if(e.target.value!=='')this.stageConfig({[key]:e.target.value});};
  schemaSetArr=(key,ints)=>(e)=>{this.stageConfig({[key]:e.target.value.split(String.fromCharCode(10)).map(x=>ints&&/^\d+$/.test(x)?Number(x):x)});};
  schemaCommitArr=(key,ints)=>(e)=>{const lines=e.target.value.split(String.fromCharCode(10)).map(x=>x.trim()).filter(Boolean);if(!ints)return this.stageConfig({[key]:lines});const nums=lines.map(Number);if(!nums.every(Number.isSafeInteger))return this.toastMsg('정수를 입력하세요',true);this.stageConfig({[key]:nums});};
  schemaCommit(key,value){this.stageConfig({[key]:value});return Promise.resolve(true);}
  schemaSetEnum=(key)=>(e)=>{const v=e.target.value;this.stageConfig({[key]:v});};
  setSplitDefault=(v)=>()=>{this.stageConfig({split_default:v});};
  discardConfigDraft=()=>{this.setState({cfgRaw:{...(this.state.cfgApplied||{})},configDraft:{},configDraftDirty:{}},()=>this.loadConfigState());};
  applyConfigDraft=async()=>{const draft={...(this.state.configDraft||{})};if(!Object.keys(draft).length)return;
    // 설정 화면에서 공개 모드를 고른 경우에도 모드 토글과 같은 경고를 거친다.
    const toPublic=String(draft.mode||'').toLowerCase()==='public'&&String((this.state.cfgApplied||{}).mode||'').toLowerCase()!=='public';
    if(toPublic&&!await this.askConfirm('공개 모드로 바꾸면 인터넷 쪽에서도 이 서버에 질의할 수 있습니다. 계속할까요?'))return;
    if(!await this.withPublicOrigin(draft))return;
    const move=this.pageAddressChange(draft);
    if(move&&!await this.askConfirm(move.message,move.detail))return;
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
  setCfgCat=(name)=>()=>this.setState({cfgCat:name});
  onCfgCat=(e)=>this.setState({cfgCat:e.target.value});
  fieldText(fd,name){ const map=fd&&fd[name+'_i18n']; return (map&&map[this.state.lang])||(fd&&fd[name])||''; }
  enumText(fd,value){ const maps=fd&&fd.enum_labels_i18n,lang=this.state.lang; return (maps&&maps[lang]&&maps[lang][value])||String(value); }
  unitLabel(unit){ const u=String(unit||''); const map={seconds:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},bytes:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'},entries:{ko:'항목',en:'entries',ja:'件',zh:'项'},hits:{ko:'적중',en:'hits',ja:'ヒット',zh:'次命中'},hops:{ko:'단계',en:'hops',ja:'段階',zh:'跳'},threads:{ko:'스레드',en:'threads',ja:'スレッド',zh:'线程'},qps:{ko:'초당 건수',en:'queries/sec',ja:'件/秒',zh:'次/秒'},queries:{ko:'질의',en:'queries',ja:'クエリ',zh:'次查询'},shards:{ko:'분할',en:'partitions',ja:'分割',zh:'分区'},referrals:{ko:'단계',en:'referrals',ja:'段階',zh:'次委派'},'%':{ko:'%',en:'%',ja:'%',zh:'%'}}; return (map[u]&&map[u][this.state.lang])||u; }
  unitName(suffix){ const map={ms:{ko:'밀리초',en:'ms',ja:'ミリ秒',zh:'毫秒'},s:{ko:'초',en:'seconds',ja:'秒',zh:'秒'},m:{ko:'분',en:'minutes',ja:'分',zh:'分钟'},h:{ko:'시간',en:'hours',ja:'時間',zh:'小时'},d:{ko:'일',en:'days',ja:'日',zh:'天'},B:{ko:'바이트',en:'bytes',ja:'バイト',zh:'字节'}}; return (map[suffix]&&map[suffix][this.state.lang])||suffix; }
  schemaApplyMode(key){ if((this.state.schemaHot||[]).includes(key))return 'hot';if((this.state.schemaConditional||[]).includes(key))return 'conditional';return 'restart'; }
  /**
   * 상태 응답의 조건부 항목 목록으로 항목 분류를 다시 나눈다. 무중단 항목과 조건부 항목을 합친 집합은
   * 설정에 따라 바뀌지 않고, 클라이언트 경로처럼 지금 설정에 따라 그 안에서 조건부 항목만 달라진다.
   * 상태는 주기적으로 읽으므로, 화면을 연 뒤에 설정이 바뀌어도 항목 표시가 서버의 지금 분류를 따른다.
   */
  restartClassFrom(s,status){const conditional=status&&status.conditional_hot_reload_keys;if(!Array.isArray(conditional))return {};const all=[...(s.schemaHot||[]),...(s.schemaConditional||[])];return {schemaConditional:conditional,schemaHot:all.filter(key=>!conditional.includes(key))};}
  // 거의 모든 설정이 무중단이다. 배지는 재시작할 수 있는 것에만 하나 붙인다.
  schemaApplyMeta(key){ return this.schemaApplyMode(key)==='hot'?{label:'',color:''}:{label:this.t('서비스 다시 시작'),color:'var(--block)'}; }
  settingHelp(fd){
    const localized=this.fieldText(fd,'description');
    return localized||this.t('이 설정에 대한 설명이 없습니다.');
  }

  buildSchemaGroups(){
    const q=(this.state.forms.cfgSearch||'').trim().toLowerCase();
    const raw=this.state.cfgRaw||{};
    const sw=(on)=>({track:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${on?'var(--accent)':'var(--border)'}`,knob:`position:absolute;top:2px;left:${on?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`});
    const norm=(x)=>String(x==null?'':x).replace(/_/g,'').toLowerCase();
    const groups={}; const order=[]; const rank={};


    const elsewhere=[];
    for(const fd of (this.state.schema||[])){
      const label=this.fieldText(fd,'label')||fd.key,help=this.settingHelp(fd),group=this.fieldText(fd,'group')||fd.group,apply=this.schemaApplyMeta(fd.key);
      const hit=!q || fd.key.toLowerCase().indexOf(q)>=0 || label.toLowerCase().indexOf(q)>=0 || help.toLowerCase().indexOf(q)>=0;
      const home=DEDICATED_HOME[fd.key];
      if(home){ if(q&&hit)elsewhere.push(this.dedicatedHint(fd.key,label,help,home)); continue; }
      if(!hit) continue;
      const cur=raw[fd.key];
      const secret=fd.sensitive===true||fd.write_only===true||(fd.kind==='string'&&/(?:secret|password|token|private_key)$/i.test(fd.key));
      const editable=fd.editable!==false&&!fd.write_only?true:fd.editable!==false;
      const pending=(this.state.configStatus&&Array.isArray(this.state.configStatus.changed_keys)&&this.state.configStatus.changed_keys.includes(fd.key));
      const row={key:fd.key,label,help,unit:this.unitLabel(fd.unit||''),applyLabel:apply.label,applyColor:apply.color,pending,pendingLabel:this.t('파일에서 변경됨'),isBool:fd.kind==='bool'&&editable,isNum:fd.kind==='int'&&editable,isStr:fd.kind==='string'&&!secret&&editable,isSecret:secret&&editable,isEnum:fd.kind==='enum'&&editable,isArr:fd.kind==='array'&&editable,isTable:fd.kind==='table'||!editable,isReadonly:!editable};
      if(fd.kind==='bool'){ const on=(cur===true||cur==='true'); const s=sw(on); row.boolValue=on; row.toggleLabel=this.tr(on?'{label} 끄기':'{label} 켜기',{label}); row.track=s.track; row.knob=s.knob; row.onToggle=this.schemaToggle(fd.key); }
      else if(fd.kind==='int'){
        const units=Array.isArray(fd.units)?fd.units:[];
        if(units.length){ const u=this.unitInput(fd.key,units,cur,(n)=>this.stageConfig({[fd.key]:n})); row.value=u.value; row.onInput=u.onInput; row.onBlur=u.onBlur; row.unitDd=u.unitDd; }
        else { row.value=(cur==null?'':String(cur)); row.onInput=this.schemaSetNum(fd.key); row.onBlur=this.schemaCommitNum(fd.key); row.plainUnit=true; }
      }
      else if(fd.kind==='string'){
        // 비밀 설정은 저장된 값을 절대 돌려주지 않되, 이번에 입력 중인 draft 값은 유지한다.
        // 항상 ''로 고정하면 controlled input이라 타이핑 직후 리렌더에서 지워져 수정 자체가 불가능하다.
        row.value=secret?String((this.state.configDraft||{})[fd.key]??''):(cur==null||cur==='null'?'':String(cur));
        row.onInput=secret?this.schemaSetSecret(fd.key):this.schemaSetStr(fd);
        row.onBlur=this.schemaCommitStr(fd.key);
        if(secret)row.help=help+' '+this.t('기존 비밀값은 표시하지 않습니다. 변경할 때만 새 값을 입력하세요.');
      }
      else if(fd.kind==='enum'){ const opts=Array.isArray(fd.enum_values)?fd.enum_values:String(fd.meta||'').split('|').filter(Boolean); const cv=norm(cur); const sel=(opts.find(o=>norm(o)===cv)||opts[0]||''); row.dd=this.mkDropdown('cfgenum_'+fd.key,sel,opts.map(o=>[o,this.enumText(fd,o)]),(v)=>{this.setCfgRaw(fd.key,v);this.cfgQueue({[fd.key]:v});}); }
      else if(fd.kind==='array'&&editable){row.value=(Array.isArray(cur)?cur.join(String.fromCharCode(10)):'');const ints=fd.items==='int';row.onInput=this.schemaSetArr(fd.key,ints);row.onBlur=this.schemaCommitArr(fd.key,ints);}else if(fd.kind==='table'||!editable){row.readonlyValue=this.t('여기서는 바꿀 수 없습니다');}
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
    const quick=home==='settings-quick';
    return {key,label,help,
      whereLabel:quick?this.t('빠른 설정'):this.titleFor(home)[0],
      goLabel:quick?this.t('빠른 설정 열기'):this.tr('{name} 화면으로 이동',{name:this.titleFor(home)[0]}),
      onGo:quick?this.openQuickSettings:this.go(home)};
  }
  openQuickSettings=()=>this.setState({quickSettingsOpen:true});
  revealToken=()=>this.toastMsg('현재 세션은 HttpOnly 쿠키로 보호되어 원문 토큰을 표시하지 않습니다');
  copyToken=async()=>this.toastMsg('현재 세션 토큰은 브라우저 스크립트에서 읽을 수 없습니다');
  maskToken(){return 'HttpOnly 세션 쿠키로 보호됨';}
  changePw=async()=>{const f=this.state.forms;const current=f.currentPassword||'',next=f.newPassword||'',confirm=f.confirmPassword||'';if(!current)return this.toastMsg('현재 비밀번호를 입력하세요',true);if([...next].length<12)return this.toastMsg('비밀번호는 12자 이상이어야 합니다',true);if(next!==confirm)return this.toastMsg('두 비밀번호가 서로 다릅니다',true);const r=await this.apiSend('/v1/password','POST',{current_password:current,new_password:next});if(r.ok){this.setState(s=>({forms:{...s.forms,currentPassword:'',newPassword:'',confirmPassword:''}}));this.clearSession('password-changed');}else this.toastMsg('변경 실패: '+this.errorText(r),true);};
  validIpv6(value){
    let v=String(value||'').trim().replace(/%.+$/,'');
    if(v.indexOf(':')<0) return false;
    const groupOk=g=>/^[0-9a-fA-F]{1,4}$/.test(g);
    const parts=v.split('::');
    if(parts.length>2) return false;
    if(parts.length===2){
      const head=parts[0]===''?[]:parts[0].split(':');
      const tail=parts[1]===''?[]:parts[1].split(':');
      if(!head.every(groupOk)||!tail.every(groupOk)) return false;
      return head.length+tail.length<=7;
    }
    const g=v.split(':');
    return g.length===8&&g.every(groupOk);
  }
  validIp(value){
    const v=String(value||'').trim();
    const ipv4=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&v.split('.').every(x=>Number(x)>=0&&Number(x)<=255);
    return ipv4||this.validIpv6(v);
  }
  validPort(p){return /^\d+$/.test(String(p))&&Number(p)>=1&&Number(p)<=65535;}
  validDomain(value,allowWildcard=false){
    let v=String(value||'').trim().replace(/\.$/,'');
    if(allowWildcard&&v.startsWith('*.'))v=v.slice(2);
    if(!v||v.length>253||v.includes('..'))return false;
    return v.split('.').every(label=>label.length<=63&&/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
  }
  validRecordName(value){
    const v=String(value||'').trim().replace(/\.$/,'');
    if(v==='@'||v==='*')return true;
    return !!v&&v.length<=253&&v.split('.').every(label=>label.length<=63&&/^(?:\*|[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)$/.test(label));
  }
  validSocketAddress(value){
    const v=String(value||'').trim();
    let m=v.match(/^\[([^\]]+)\]:(\d+)$/);if(m)return this.validIpv6(m[1])&&this.validPort(m[2]);
    m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);return !!m&&this.validIp(m[1])&&this.validPort(m[2]);
  }
  validRecordValue(type,value){
    const v=String(value||'').trim(),t=String(type||'').toUpperCase();if(!v)return false;
    if(t==='A')return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&this.validIp(v);
    if(t==='AAAA')return this.validIpv6(v);
    if(t==='CNAME'||t==='NS')return this.validDomain(v);
    if(t==='MX'){const m=v.match(/^(\d{1,5})\s+(.+)$/);return !!m&&Number(m[1])<=65535&&this.validDomain(m[2]);}
    if(t==='TXT')return v.length<=4096&&!/[\r\n]/.test(v);
    return true;
  }
  validMac(value){return /^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(String(value||'').trim());}
  validUpstream(value){
    const v=String(value||'').trim();
    if(!v) return false;
    let m=v.match(/^\[([0-9a-fA-F:]+)\](?::(\d+))?$/);
    if(m) return this.validIpv6(m[1])&&(m[2]===undefined||this.validPort(m[2]));
    m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);
    if(m) return this.validIp(m[1])&&this.validPort(m[2]);
    if(this.validIp(v)) return true;
    if(/^sdns:\/\/[A-Za-z0-9_-]+(?:#sdns:\/\/[A-Za-z0-9_-]+)?$/.test(v)) return true;
    try{const u=new URL(v);if(!['https:','tls:','quic:','h3:'].includes(u.protocol)||!u.hostname||u.username||u.password)return false;if(u.port&&!this.validPort(u.port))return false;return this.validDomain(u.hostname)||this.validIp(u.hostname.replace(/^\[|\]$/g,''));}catch(e){return false;}
  }

  onCertFile=(e)=>{ const inp=e.target; const pem=inp.dataset.k, lab=inp.dataset.label; const file=inp.files&&inp.files[0]; if(!file) return;
    const fr=new FileReader(); fr.onload=()=>{ this.setState(s=>({forms:{...s.forms,[pem]:String(fr.result||''),[lab]:file.name}})); }; fr.onerror=()=>this.toastMsg('파일을 읽지 못했습니다',true); fr.readAsText(file); };
  uploadCert=()=>{ const f=this.state.forms; if(!f.certPem.trim()||!f.keyPem.trim()) return this.toastMsg('인증서와 개인키 파일을 선택하세요',true);
    this.toastMsg('인증서 적용 중…');
    this.apiSend('/v1/tls/configure','POST',{certificate_chain:f.certPem,private_key:f.keyPem}).then(r=>{if(r.ok)this.loadTls();this.toastMsg(r.ok?'인증서를 적용하고 암호화 DNS 수신 서비스를 다시 시작했습니다':(this.t('적용 실패: ')+this.errorText(r)),!r.ok);}); };
  requestAcme=()=>{ const f=this.state.forms; const dom=(f.acmeDomain||'').trim(),wildcard=dom.startsWith('*.'); if(!this.validDomain(dom,true)) return this.toastMsg('유효한 도메인을 입력하세요',true);
    if(wildcard&&f.acmeMethod!=='DNS-01')return this.toastMsg('와일드카드 인증서는 DNS-01 방식으로만 발급할 수 있습니다',true);
    const ch=({'HTTP-01':'http01','DNS-01':'dns01'})[f.acmeMethod]||'http01';
    this.toastMsg('ACME 발급 요청 중…');
    this.apiSend('/v1/acme/issue','POST',{domains:[dom],challenge:ch}).then(r=>{
      if(r.ok&&r.body&&r.body.issued){this.loadTls();return this.toastMsg(this.t('인증서 발급 완료: ')+dom);}
      if(r.ok&&r.body&&r.body.account)return this.toastMsg('ACME 계정을 등록했습니다');
      this.toastMsg(this.t('인증서 발급 실패: ')+this.errorText(r),true);
    }); };
  addReservation=()=>{ const f=this.state.forms; const identity=(f.resIdentity||'').trim().toLowerCase(), ip=(f.resIp||'').trim(); if(!(/^(?:mac:[0-9a-f]{12}|id:(?:[0-9a-f]{2}){2,255})$/.test(identity))||!this.validIp(ip)) return this.toastMsg('유효한 클라이언트 식별자와 IP를 입력하세요',true);
    const host=(f.resHost||'').trim();if(host&&!this.validDomain(host))return this.toastMsg('유효한 호스트 이름을 입력하세요',true); const body={identity,ip}; if(host) body.hostname=host;
    this.apiSend('/v1/dhcp/static','POST',body).then(r=>{ if(r.ok){ this.setState(s=>({reservations:[...s.reservations.filter(x=>x.identity!==identity),{identity,ip,hostname:host}],forms:{...s.forms,resIdentity:'',resIp:'',resHost:''}})); this.toastMsg('고정 할당을 추가했습니다'); } else this.toastMsg(this.t('추가 실패: ')+this.errorText(r),true); }); };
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
  removeReservation=(identity)=>async()=>{if(!await this.confirmDestructive(this.tr('{name} 예약을 삭제하시겠습니까?',{name:identity})))return;let index=-1,row=null;if(await this.optimistic('reservations',{apply:s=>{index=s.reservations.findIndex(x=>x.identity===identity);row=s.reservations[index]||null;return {reservations:s.reservations.filter(x=>x.identity!==identity)};},revert:s=>row?{reservations:this.listInsert(s.reservations,index,row)}:null,send:()=>this.apiSend('/v1/dhcp/static','DELETE',{identity}),failure:'삭제 실패: '}))this.toastMsg('예약을 삭제했습니다');};
  clusterPropose=()=>{const self=this.state.cluster.self;if(this.state.authRole!=='admin'||self.role!=='leader')return this.toastMsg('리더 관리자 노드에서만 설정 동기화 요청을 보낼 수 있습니다',true); const f=this.state.forms; const k=(f.cpKey||'').trim(); if(!k) return this.toastMsg('설정 항목을 입력하세요',true);
    const v=(f.cpVal||'').trim(); const fd=(this.state.schema||[]).find(x=>x.key===k)||{}; let pv=v;
    if(fd.kind==='bool'&&(v==='true'||v==='false'))pv=v==='true';
    else if(fd.kind==='int'){pv=Number(v);if(v===''||!Number.isSafeInteger(pv))return this.toastMsg('정수를 입력하세요',true);}
    else if(fd.kind==='array'){pv=v.split(',').map(x=>x.trim()).filter(Boolean);if(fd.items==='int'){pv=pv.map(Number);if(!pv.every(Number.isSafeInteger))return this.toastMsg('정수를 입력하세요',true);}}
    const patch={[k]:pv};
    this.apiSend('/v1/cluster/propose','POST',{patch}).then(r=>this.toastMsg(r.ok?this.tr('클러스터 설정 동기화 요청을 보냈습니다 (인덱스 {index})',{index:(r.body&&r.body.index)||'?'}):(this.t('제안 실패: ')+this.errorText(r)),!r.ok)); };
  onForm=(e)=>{ const k=e.target.dataset.k, val=e.target.value; this.setState(s=>({forms:{...s.forms,[k]:val}})); };
  setQlAction=(a)=>()=>this.setState(s=>({forms:{...s.forms,qlAction:a}}));
  /**
   * 필터가 있으면 브라우저가 받은 최근 질의가 아니라 서버에 쌓인 기록 전체에서 찾는다.
   * 응답이 오기 전까지는 받은 질의 안에서 거른 결과를 보인다.
   */
  qlFilter(f){
    const p={},put=(k,v)=>{if(v&&v!=='all')p[k]=String(v);};
    put('q',f.qlText.trim());put('action',f.qlAction);put('transport',f.qlTransport);
    put('rcode',f.qlRcode);put('qtype',f.qlQtype);put('client_id',f.qlClientId.trim());
    if(f.qlFlag.startsWith('!'))put('not_flags',f.qlFlag.slice(1));else put('flags',f.qlFlag);
    if(f.qlRange==='custom'){put('since',Date.parse(f.qlSince));put('until',Date.parse(f.qlUntil));}
    else put('range',f.qlRange);
    return p;
  }
  // A recent range stays a name until a search starts, so the search key does not move with the clock.
  qlPinned({range,...p}){ const r=QL_RANGES.find(x=>x[0]===range); if(r)p.since=String(Date.now()-r[2]); return p; }
  qlSearchKey(f){ return new URLSearchParams(this.qlFilter(f)).toString(); }
  // Matches a row the way the server matches these search parameters.
  qlRowFilter(p){
    const since=Number(p.since||0),until=p.until?Number(p.until):Infinity,q=(p.q||'').toLowerCase(),has=s=>s.toLowerCase().includes(q);
    return r=>(!p.action||r.action===p.action)&&(!p.transport||r.transport===p.transport)
      &&(!p.rcode||r.rcode===p.rcode)&&(!p.qtype||r.qtype===p.qtype)&&(!p.client_id||r.clientId===p.client_id)
      &&(!p.flags||r.flags.includes(p.flags))&&!(p.not_flags&&r.flags.includes(p.not_flags))
      &&r.tsMs>=since&&r.tsMs<until&&(!q||has(r.name)||has(r.client)||has(r.answers)||has(r.rule));
  }
  scheduleQlSearch(){
    clearTimeout(this._qlSearchTimer);
    if(!this.qlSearchKey(this.state.forms)){ this._qlSearchSeq=(this._qlSearchSeq||0)+1; if(this.state.qlSearch)this.setState({qlSearch:null}); return; }
    this._qlSearchTimer=setTimeout(()=>this.runQlSearch(false),300);
  }
  async runQlSearch(more){
    const f=this.state.forms,key=this.qlSearchKey(f),prev=this.state.qlSearch;
    if(more&&!(prev&&prev.key===key&&prev.next!=null))return;
    // Later pages keep the time the first one was pinned to.
    const params=more?prev.params:new URLSearchParams({limit:'100',...this.qlPinned(this.qlFilter(f))}).toString();
    const seq=this._qlSearchSeq=(this._qlSearchSeq||0)+1;
    const r=await this.apiGet('/v1/querylog/search?'+params+(more?'&before='+prev.next:''));
    if(seq!==this._qlSearchSeq)return;
    if(!r.ok||!r.body){this.toastMsg('검색 실패: '+this.errorText(r),true);return;}
    const rows=(r.body.queries||[]).map(ev=>this.transform(ev)),next=r.body.next_before==null?null:r.body.next_before;
    this.setState(s=>({qlSearch:{key,params,rows:(more&&s.qlSearch?s.qlSearch.rows:[]).concat(rows),next}}));
  }
  clearLog=async()=>{if(!await this.confirmDestructive('서버의 최근 질의 로그를 모두 삭제하시겠습니까?'))return;const r=await this.apiSend('/v1/querylog/clear','POST');if(r.ok){this.setState({log:[],pausedEvents:[],qlSearch:null});this.toastMsg('서버의 최근 질의 로그를 비웠습니다');}else this.toastMsg('로그 삭제 실패: '+this.errorText(r),true);};
  hoverOn=(e)=>{ e.currentTarget.style.background='var(--surface2)'; };
  hoverOff=(e)=>{ e.currentTarget.style.background='none'; };

  async explainData(qname,qtype,client){
    const r=await this.apiSend('/v1/explain','POST',{qname,qtype,client:client||'127.0.0.1'});
    if(!r.ok||!r.body||r.body.error){this.toastMsg(this.t('질의 진단 실패: ')+this.errorText(r),true);return null;}
    // 처분 설명만으로는 "그래서 뭘로 풀리나"를 알 수 없다. 실제 응답도 함께 받는다.
    // 실패해도 진단 자체는 보여 준다 — 못 물어본 것과 진단이 안 되는 것은 다르다.
    const rv=await this.apiSend('/v1/resolve','POST',{qname,qtype});
    const resolved=(rv.ok&&rv.body&&!rv.body.error)?rv.body:{error:this.errorText(rv)};
    const x=r.body,decision=String(x.decision||'continue');
    const key=decision.startsWith('rewrite')?'rewritten':decision==='block'?'blocked':decision==='refuse'?'refused':'resolved';
    const a=this.ACT[key]||this.ACT.resolved;
    const stages=[
      {label:'정책',val:x.policy||'continue'},
      {label:'필터',val:x.filter_matched||x.filter||'unknown'},
      ...(x.filter_list?[{label:x.filter==='block'?'차단한 목록':'규칙이 있는 목록',val:this.listLabel(x.filter_list)}]:[]),
      {label:'Safe Search',val:x.client_safe_search==null?'기본값':String(x.client_safe_search)},
      {label:'처리 경로',val:x.route||'unknown'},
      {label:'DNSSEC',val:x.dnssec?'활성':'비활성'}
    ];
    return {resolved,qname:x.qname||qname,qtype:x.qtype||qtype,client:x.client||client,decision:key,decisionLabel:a.label,decisionColor:a.c,rcode:x.rcode||'UNKNOWN',stages};
  }
  reasonLabel(code){
    const labels={
      UPSTREAM_SERVFAIL:'업스트림 DNS 서버 SERVFAIL',RESOLVER_TRANSPORT_EXHAUSTED:'업스트림 DNS 서버 응답 없음',
      RESOLVER_PERMANENT_FAILURE:'해석 실패',EMPTY_NOERROR_RESPONSE:'빈 NOERROR 응답',
      UNSPECIFIED_SERVFAIL:'서버 오류',POLICY_REFUSED:'정책 거부',FILTER_BLOCKED:'필터 차단',
      MAX_INFLIGHT:'처리량 초과',RATE_LIMITED:'속도 제한'
    };
    return labels[code]||code||'기록 없음';
  }
  stageLabel(stage){
    return {upstream:'업스트림 DNS 서버',resolver:'해석',response_validation:'응답 검증',policy:'정책',filter:'필터'}[stage]||stage||'기록 없음';
  }
  openExplainFor=(ev)=>{
    if(!ev) return;
    const key=ev.action||'resolved',a=this.ACT[key]||this.ACT.resolved;
    const failed=key==='servfail',refused=key==='refused'||key==='denied',dropped=key==='throttled'&&ev.rcode==='DROPPED';
    const inferredRcode=failed?'SERVFAIL':refused?'REFUSED':key==='blocked'?'NXDOMAIN':key==='throttled'?'DROPPED':'NOERROR';
    const rcode=ev.rcode||inferredRcode;
    const stages=[];
    if(failed||ev.reason) stages.push({label:'원인',val:this.reasonLabel(ev.reason||(failed?'UNSPECIFIED_SERVFAIL':''))});
    if(failed||ev.stage) stages.push({label:'구간',val:this.stageLabel(ev.stage)});
    if(ev.rule) stages.push({label:'매칭 규칙',val:ev.rule});
    if(ev.list) stages.push({label:key==='blocked'?'차단한 목록':'규칙이 있는 목록',val:this.listLabel(ev.list)});
    stages.push({label:'전송',val:ev.transportLabel||ev.transport||'unknown'});
    if(ev.upstream) stages.push({label:'응답 서버',val:this.t(ev.upstream)});
    const flags=ev.flags||[],authenticated=flags.includes('authenticated');
    if(ev.clientId||authenticated) stages.push({label:'클라이언트 ID',val:(ev.clientId||'—')+(authenticated?' ('+this.t('인증됨')+')':'')});
    const shown=DNS_FLAGS.filter(([flag])=>flags.includes(flag)).map(([,abbr])=>abbr);
    if(shown.length) stages.push({label:'DNS 플래그',val:shown.join(' ')});
    if(ev.responseSize>0) stages.push({label:'응답 크기',val:ev.responseSize.toLocaleString(this.locale())+' B'});
    if(ev.latencyUs>0) stages.push({label:'처리시간',val:ev.latency});
    if(key==='rewritten'&&ev.detail&&ev.detail!==ev.answers) stages.push({label:'재작성 응답',val:ev.detail});
    if(ev.answers||key==='rewritten') stages.push({label:'응답',val:ev.answers||'없음'});
    this._lastOverlayTrigger=typeof document!=='undefined'?document.activeElement:null;
    const qname=ev.name,qtype=ev.qtype;
    this.setState({drawer:{qname,qtype,client:ev.ip||ev.client,decision:key,decisionLabel:a.label,decisionColor:a.c,rcode,stages}});
  };
  closeDrawer=()=>this.setState({drawer:null},()=>this.restoreOverlayFocus());
  runExplain=async()=>{const f=this.state.forms;const q=(f.exQname||'').trim();if(!this.validDomain(q))return this.toastMsg('유효한 도메인을 입력하세요',true);const x=await this.explainData(q,f.exQtype,(f.exClient||'').trim());if(x)this.setState({pageExplain:x});};





  configLabels(keys){return (keys||[]).map(key=>{const fd=(this.state.schema||[]).find(item=>item.key===key);return (fd&&this.fieldText(fd,'label'))||key;});}
  /**
   * 서비스를 다시 시작하는지는 서버가 이번 변경을 보고 낸 판정으로만 묻는다. 항목 분류는 지금 설정에서
   * 항목 하나만 바꾼다고 보고 정한 것이라, 클라이언트 경로를 더하면서 캐시 설정을 바꾸는 것처럼 함께
   * 바꾼 항목에 따라 결과가 달라지고, 화면이 분류를 받은 뒤에 설정이 바뀌었을 수도 있다.
   */
  confirmServiceRestart(keys){return this.askConfirm(this.t('이 설정을 적용하면 DNS 서비스를 다시 시작합니다. 계속하시겠습니까?'),this.configLabels(keys).join(', '));}
  /** 적용하기 전에 같은 본문으로 변경 미리보기를 받아, 서비스를 다시 시작하는 변경이면 먼저 묻는다. */
  async cset(obj,options){
    const keys=Object.keys(obj||{});
    obj=this.unitWire(obj);
    if(!(options&&options.skipConfirm)){
      const preview=await this.apiSend('/v1/config/set/diff','POST',obj);
      if(!preview.ok){if(!(options&&options.silent))this.toastMsg(this.t((options&&options.errorPrefix)||'설정 적용 실패')+': '+this.errorText(preview),true);await this.loadConfigState();return false;}
      if(preview.body&&preview.body.restart_required&&!await this.confirmServiceRestart(preview.body.service_restart||[])){await this.loadConfigState();return false;}
    }
    const r=await this.serialWrite('config',()=>this.apiSend('/v1/config/set','POST',obj,{background:true}));
    if(r.ok){
      // 방금 적용한 키가 초안에 남아 있으면, 설정을 다시 읽을 때 초안 값이 화면을 덮고
      // 나중에 초안을 적용하는 순간 방금 바꾼 값을 되돌린다. 마지막으로 한 동작이 이긴다.
      this.setState(state=>{const draft={...state.configDraft},dirty={...state.configDraftDirty};for(const key of keys){delete draft[key];delete dirty[key];}return {configDraft:draft,configDraftDirty:dirty};});
      // 이 화면이 쓰던 주소는 더 이상 답하지 않으므로 설정을 다시 읽지 않는다.
      if(options&&options.leave){this.toastMsg((options.successMessage)||this.t('설정을 적용했습니다'));if(options.leave.url)location.assign(options.leave.url);return true;}
      if(r.body&&r.body.mode==='service_restart')this.expectRestart();else this.watchFilterApply();
      if(!(options&&options.silent))this.toastMsg((options&&options.successMessage)||this.t('설정을 적용했습니다'),!!(options&&options.successBad));
      await this.loadConfigState();return true;
    }
    if(!(options&&options.silent))this.toastMsg(this.t((options&&options.errorPrefix)||'설정 적용 실패')+': '+this.errorText(r),true);
    await this.loadConfigState();return false;
  }
  refreshOneList=(id)=>async()=>{
    const b=this.state.blocklists.find(x=>x.id===id);if(!b||b.updating)return;
    const url=b.url,generation=this._sessionGeneration,live=()=>generation===this._sessionGeneration;
    const mark=v=>s=>({blocklists:s.blocklists.map(x=>x.url===url?{...x,updating:v}:x)});
    this.setState(mark(true));
    const r=await this.apiSend('/v1/filter/subscriptions/refresh','POST',{url},{background:true});
    if(!r.ok){if(!r.stale){this.setState(mark(false));this.toastMsg('갱신 실패: '+this.errorText(r),true);}return;}
    this.toastMsg('필터 목록 갱신 작업을 시작했습니다');
    const result=await this.waitForJob(r.body&&r.body.id,live);
    if(result.abandoned)return;
    this.setState(mark(false));
    if(result.done)this.watchFilterApply();else this.toastMsg('갱신 실패: '+result.failure,true);
    await this.reloadSubs();
  };
  refreshLists=async()=>{
    if(this.state.listsUpdating)return;
    const generation=this._sessionGeneration,live=()=>generation===this._sessionGeneration;
    this.setState({listsUpdating:true});
    const r=await this.apiSend('/v1/jobs/refresh','POST');
    const id=r.ok&&r.body&&!r.body.error?r.body.id:null;
    if(id==null){if(!r.stale){this.setState({listsUpdating:false});this.toastMsg('갱신 실패: '+this.errorText(r),true);}return;}
    this.toastMsg('필터 목록 갱신을 시작했습니다');
    const result=await this.waitForJob(id,live);
    if(result.abandoned)return;
    this.setState({listsUpdating:false});
    if(!result.done)this.toastMsg('갱신 실패: '+result.failure,true);
    await this.reloadSubs();
    if(this.state.view==='lists')this.loadFilterDiagnostics();
  };
  addSub=async()=>{
    const f=this.state.forms,url=(f.subUrl||'').trim(),title=(f.subName||'').trim();
    if(!/^https?:\/\//i.test(url))return this.toastMsg('HTTP 또는 HTTPS URL을 입력하세요',true);
    const pending=()=>this.state.pendingSubs.some(p=>p.url===url);
    if(pending())return this.toastMsg('이 목록을 이미 받고 있습니다',true);
    const drop=()=>this.setState(s=>({pendingSubs:s.pendingSubs.filter(p=>p.url!==url)}));
    this.setState(s=>({pendingSubs:[...s.pendingSubs,{url,name:title||url}],forms:{...s.forms,subName:'',subUrl:''}}));
    const r=await this.apiSend('/v1/filter/subscriptions','POST',{url,title,enabled:true,background:true});
    if(!r.ok){drop();return this.toastMsg('추가 실패: '+this.errorText(r),true);}
    const {abandoned,done,failure}=await this.waitForJob(r.body&&r.body.id,pending);
    if(abandoned)return;
    if(done)this.watchFilterApply();
    const listed=await this.reloadSubs();
    drop();
    const lists=listed.ok&&listed.body&&Array.isArray(listed.body.lists)?listed.body.lists:[];
    if(done||lists.some(l=>l.url===url))return this.toastMsg('차단 목록을 추가했습니다');
    this.toastMsg('추가 실패: '+(failure||this.errorText(listed)),true);
  };
  removeSub=(id)=>async()=>{const b=this.state.blocklists.find(x=>x.id===id);if(!b||!await this.confirmDestructive(this.tr('{name} 차단 목록을 삭제하시겠습니까?',{name:b.name})))return;const url=b.url;let index=-1;if(await this.optimistic('subs',{item:url,background:true,apply:s=>{index=s.blocklists.findIndex(x=>x.url===url);return {blocklists:s.blocklists.filter(x=>x.url!==url)};},revert:s=>({blocklists:this.listInsert(s.blocklists,index,b)}),send:()=>this.apiSend('/v1/filter/subscriptions','DELETE',{url},{background:true}),reload:()=>this.reloadSubs(),failure:'삭제 실패: '}))this.toastMsg('차단 목록을 삭제했습니다');};
  toggleSub=(id)=>()=>{const b=this.state.blocklists.find(x=>x.id===id);if(!b)return;const url=b.url,enabled=!b.enabled,set=v=>s=>({blocklists:s.blocklists.map(x=>x.url===url?{...x,enabled:v}:x)});return this.optimistic('subs',{item:url,background:true,apply:set(enabled),revert:set(b.enabled),send:()=>this.apiSend('/v1/filter/subscriptions','PATCH',{url,enabled},{background:true}),reload:()=>this.reloadSubs(),failure:'상태 변경 실패: '});};
  mutateRule=(action,kind,rule)=>{const add=action==='POST',target=kind==='allow'||rule.startsWith('@@')?'allowRules':'blockRules';let had={};return this.optimistic('rules',{item:rule,background:true,
    apply:s=>{had={blockRules:s.blockRules.includes(rule),allowRules:s.allowRules.includes(rule)};if(add)return had[target]?null:{[target]:[...s[target],rule]};return {blockRules:s.blockRules.filter(x=>x!==rule),allowRules:s.allowRules.filter(x=>x!==rule)};},
    revert:s=>{if(add)return had[target]?null:{[target]:s[target].filter(x=>x!==rule)};const back=name=>had[name]&&!s[name].includes(rule)?[...s[name],rule]:s[name];return {blockRules:back('blockRules'),allowRules:back('allowRules')};},
    send:()=>this.apiSend('/v1/filter/rules',action,{kind,rule},{background:true}),reload:()=>this.loadRuleState(),failure:'규칙 변경 실패: '});};
  addBlockRule=async()=>{const v=(this.state.forms.block||'').trim();if(!v)return;this.setState(s=>({forms:{...s.forms,block:''}}));if(!await this.mutateRule('POST','block',v))this.setState(s=>s.forms.block?null:{forms:{...s.forms,block:v}});};
  setRuleType=(t)=>()=>this.setState(s=>({forms:{...s.forms,ruleType:t}}));
  addCustomRule=async()=>{const f=this.state.forms,v=(f.ruleText||'').trim();if(!v)return this.toastMsg('규칙을 입력하세요',true);this.setState(s=>({forms:{...s.forms,ruleText:''}}));if(!await this.mutateRule('POST',f.ruleType==='allow'?'allow':'block',v))this.setState(s=>s.forms.ruleText?null:{forms:{...s.forms,ruleText:v}});};
  // 규칙은 목록을 정리하며 여러 개를 연달아 지우는 일이 많아 확인창 대신 되돌리기를 준다.
  removeRuleWithUndo=async(kind,rule)=>{if(!await this.mutateRule('DELETE',kind,rule))return;
    this.toastMsg(this.tr(kind==='allow'?'허용 규칙을 삭제했습니다: {rule}':'차단 규칙을 삭제했습니다: {rule}',{rule}),false,
      {label:this.t('실행 취소'),run:async()=>{if(await this.mutateRule('POST',kind,rule))this.toastMsg('규칙을 되돌렸습니다');}});};
  rmBlockRule=(r)=>()=>this.removeRuleWithUndo('block',r);
  addAllowRule=async()=>{const v=(this.state.forms.allowD||'').trim();if(!v)return;if(await this.mutateRule('POST','allow',v))this.setState(s=>({forms:{...s.forms,allowD:''}}));};
  rmAllowRule=(r)=>()=>this.removeRuleWithUndo('allow',r);
  toggleBlockDomain=(d,action)=>()=>this.domainAction(d,action).run();
  // 클라이언트 차단은 '*$client=<주소>' 차단 규칙으로 건다. refused_domain 종류는 REFUSED로
  // 답할 도메인 접미사라, 거기에 주소를 넣으면 어떤 질의 이름과도 맞지 않아 아무 일도 하지 않는다.
  clientRule(ip){return '*$client='+ip;}
  toggleBlockClient=(ip)=>async()=>{const rule=this.clientRule(ip);if(await this.mutateRule(this.clientBlocked(ip)?'DELETE':'POST','block',rule)){await this.filterSettled();await this.refreshExplainPanel();}};
  // 규칙을 바꾼 뒤 조회 결과를 다시 받는다. 버튼 이름만 바뀌고 상태·필터 열이 이전 값으로
  // 남으면 차단했는데 "정상 응답"이 그대로 보인다.
  refreshExplainPanel=async()=>{const d=this.state.pageExplain;if(!d)return;const x=await this.explainData(d.qname,d.qtype,d.client);if(x)this.setState({pageExplain:x});};
  runDomainAction=(qname,action)=>async()=>{if(await this.domainAction(qname,action).run()){await this.filterSettled();await this.refreshExplainPanel();}};
  domainBlocked(d){return this.state.blockRules.includes('||'+d+'^');}
  // 목록 때문에 막힌 질의에 '차단'을 내밀면 이미 막힌 이름에 같은 규칙만 하나 더 생긴다.
  // 직접 넣은 규칙이 있으면 그것을 거두고, 없는데 막혔으면 허용 규칙으로 목록을 넘어선다.
  domainAction(name,action){
    const blockRule='||'+name+'^',allowRule='@@||'+name+'^';
    if(this.state.blockRules.includes(blockRule))return {lift:true,label:this.t('도메인 차단 해제'),title:this.tr('{name} 차단 해제',{name}),run:()=>this.mutateRule('DELETE','block',blockRule)};
    if(this.state.allowRules.includes(allowRule))return {lift:false,label:this.t('도메인 허용 해제'),title:this.tr('{name} 허용 해제',{name}),run:()=>this.mutateRule('DELETE','allow',allowRule)};
    if(action==='blocked')return {lift:true,label:this.t('도메인 허용'),title:this.tr('{name} 허용',{name}),run:()=>this.mutateRule('POST','allow',allowRule)};
    return {lift:false,label:this.t('도메인 차단'),title:this.tr('{name} 차단',{name}),run:()=>this.mutateRule('POST','block',blockRule)};
  }
  // 구독 주소를 화면의 목록 이름으로 바꾼다. 내장 목록은 이름이 같으므로 파일 이름을 붙여 가른다.
  listLabel(url){
    const b=(this.state.blocklists||[]).find(x=>x.url===url);
    if(b&&b.preset){const kind={safe_browsing:'위험 사이트 차단 (내장 목록)',parental_control:'자녀 보호 (내장 목록)'}[b.preset]||'위험 사이트 차단 (내장 목록)';return this.t(kind)+' · '+String(url).split('/').pop();}
    if(b&&(b.title||b.name))return String(b.title||b.name);
    return String(url||'');
  }
  clientBlocked(ip){return this.state.blockRules.includes(this.clientRule(ip));}
  toggleService=(id)=>async()=>{const cur=this.state.services.find(x=>x.id===id),en=!(cur&&cur.blocked),set=v=>s=>({services:s.services.map(x=>x.id===id?{...x,blocked:v}:x)});if(await this.optimistic('services',{item:id,background:true,apply:set(en),revert:set(!en),send:()=>this.apiSend('/v1/services','POST',{service:id,enable:en},{background:true}),reload:()=>this.loadServices(),failure:'적용 실패: '}))this.toastMsg(en?'서비스 차단':'서비스 허용');};
  toggleSafe=(k)=>async()=>{const en=!this.state[k],set=v=>()=>({[k]:v});if(k==='safeSearch'){await this.optimistic('config',{apply:set(en),revert:set(!en),send:()=>this.apiSend('/v1/safesearch','POST',{enable:en}),failure:'적용 실패: '});return;}this.setState(set(en));const patch=k==='safeBrowsing'?{safe_browsing:en}:{parental_control:en};const ok=await this.cset(patch,{successMessage:en?'보호 기능을 켰습니다':'보호 기능을 껐습니다'});if(!ok)this.setState(set(!en));};

  addClient=async()=>{const f=this.state.forms,name=(f.clName||'').trim(),ids=(f.clId||'').split(',').map(x=>x.trim()).filter(Boolean);if(!name||!ids.length)return this.toastMsg('이름과 식별자를 입력하세요',true);if(name.length>64)return this.toastMsg('클라이언트 이름은 64자 이하여야 합니다',true);for(const id of ids){if(id.includes('/')){const parts=id.split('/'),ip=parts[0],prefix=parts[1],max=ip.includes(':')?128:32;if(parts.length!==2||!this.validIp(ip)||!/^\d+$/.test(prefix)||Number(prefix)<0||Number(prefix)>max)return this.toastMsg('CIDR 형식이 올바르지 않습니다: '+id,true);}else if(/[.:]/.test(id)&&!this.validIp(id))return this.toastMsg('IP 형식이 올바르지 않습니다: '+id,true);}const typed={clName:f.clName,clId:f.clId},row={id:'pending:'+name,name,nets:[],clientIds:[],ids,tags:[],blockCount:0,block:[],disable:false};this.setState(s=>({forms:{...s.forms,clName:'',clId:''}}));if(await this.optimistic('clients',{item:name,background:true,apply:s=>({clients:[...s.clients,row]}),revert:s=>({clients:s.clients.filter(x=>x.id!==row.id)}),send:()=>this.apiSend('/v1/clients','POST',{name,ids},{background:true}),reload:()=>this.loadClients(),failure:'추가 실패: '}))this.toastMsg('클라이언트를 추가했습니다');else this.setState(s=>s.forms.clName||s.forms.clId?null:{forms:{...s.forms,...typed}});};
  removeClient=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c||!await this.confirmDestructive(this.tr('{name} 클라이언트를 삭제하시겠습니까?',{name:c.name})))return;let index=-1;if(await this.optimistic('clients',{item:c.name,background:true,apply:s=>{index=s.clients.findIndex(x=>x.name===c.name);return {clients:s.clients.filter(x=>x.name!==c.name)};},revert:s=>({clients:this.listInsert(s.clients,index,c)}),send:()=>this.apiSend('/v1/clients','DELETE',{name:c.name},{background:true}),reload:()=>this.loadClients(),failure:'삭제 실패: '}))this.toastMsg('클라이언트를 삭제했습니다');};
  toggleClientDisable=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c)return;const set=v=>s=>({clients:s.clients.map(x=>x.name===c.name?{...x,disable:v}:x)});if(await this.optimistic('clients',{item:c.name,background:true,apply:set(!c.disable),revert:set(c.disable),send:()=>this.apiSend('/v1/clients','PATCH',{name:c.name,disable_filtering:!c.disable},{background:true}),reload:()=>this.loadClients(),failure:'변경 실패: '}))this.toastMsg(c.disable?'클라이언트 필터링을 활성화했습니다':'클라이언트 필터링을 비활성화했습니다');};
  addUpstream=async()=>{
    const tokens=(this.state.forms.upAddr||'').split(/[\s,;]+/).map(t=>t.trim()).filter(Boolean);
    if(!tokens.length)return this.toastMsg(this.t('업스트림 DNS 서버의 IP 주소 또는 URL을 입력하세요'),true);
    const bad=tokens.filter(t=>!this.validUpstream(t));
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
    await Promise.all([this.loadConfigState(),this.loadUpstreams()]);
    this.toastMsg(dead.length?`${this.t('업스트림 DNS 서버를 추가했습니다')} (${added.length}) · ${this.t('응답하지 않는 업스트림 DNS 서버')}: ${dead.join(', ')}`:`${this.t('업스트림 DNS 서버를 추가했습니다')} (${added.length})`,dead.length>0);
  };
  removeUpstream=(id)=>async()=>{
    const u=this.state.upstreams.find(x=>x.id===id);if(!u||!await this.confirmDestructive(this.tr('{name} 업스트림 DNS 서버를 삭제하시겠습니까?',{name:u.addr})))return;
    let index=-1;
    const ok=await this.optimistic('upstreams',{apply:s=>{index=s.upstreams.findIndex(x=>x.addr===u.addr);return {upstreams:s.upstreams.filter(x=>x.addr!==u.addr)};},revert:s=>({upstreams:this.listInsert(s.upstreams,index,u)}),send:()=>this.apiSend('/v1/upstreams','DELETE',{addr:u.addr}),reload:()=>Promise.all([this.loadConfigState(),this.loadUpstreams()]),failure:this.t('삭제')+' '+this.t('실패')+': '});
    if(ok){this._upstreamProbeRun=(this._upstreamProbeRun||0)+1;this.toastMsg(this.t('업스트림 DNS 서버를 삭제했습니다'));}
  };

  setStrategy=(v)=>()=>{ this.setState({strategy:v}); this.cset({upstream_strategy:({parallel:'parallel',fastest:'query_statistics',sequential:'user_order',roundrobin:'round_robin'}[v]||v)}); };
  setBackend=(v)=>()=>{ this.setState({backend:v}); this.cset({backend:({forwarding:'forward',recursive:'recurse',split:'split'}[v]||v)}); };
  toggleAuthEnc=()=>{ const en=!this.state.authEnc; this.setState({authEnc:en}); this.cset({recurse_opportunistic_encryption:en}); };
  toggleDnssec=()=>{ const en=!this.state.dnssec; this.setState({dnssec:en}); this.cset({dnssec:en}); };
  // 수신 주소는 설정 배열 그 자체다. 켜고 끄는 상태가 따로 없으므로 고치거나 지운다.
  listenerRow(id){ return (this.state.listeners||[]).find(x=>x.id===id); }
  listenerArray(key){ const raw=this.state.cfgRaw||{}; return Array.isArray(raw[key])?raw[key].map(String):[]; }
  // 주소와 포트를 갈라 담는다. IPv6는 대괄호를 벗겨 두고 다시 씌운다.
  splitSocketAddress(value){
    const raw=String(value||'').trim();
    const at=raw.lastIndexOf(':');
    if(at<0) return {host:raw,port:''};
    let host=raw.slice(0,at),port=raw.slice(at+1);
    if(host.charAt(0)==='['&&host.charAt(host.length-1)===']') host=host.slice(1,-1);
    return {host,port};
  }
  joinSocketAddress(host,port){
    const h=String(host||'').trim(),p=String(port||'').trim();
    if(!h||!p) return '';
    return (h.indexOf(':')>=0?'['+h+']':h)+':'+p;
  }
  beginListenerEdit=(id)=>()=>{
    const l=this.listenerRow(id); if(!l||!l.key) return;
    const parts=this.splitSocketAddress(l.savedAddr);
    this.setState({lnEdit:{id,key:l.key,host:parts.host,port:parts.port}});
  };
  cancelListenerEdit=()=>this.setState({lnEdit:null});
  setListenerEditField=(field)=>(e)=>{const value=e.target.value;this.setState(s=>({lnEdit:{...s.lnEdit,[field]:value}}));};
  setListenerKind=(key)=>this.setState(s=>({forms:{...s.forms,lnKind:key}}));
  addListener=()=>this.addListenerRow(this.state.forms.lnKind||'listen_dot')();
  setListenerEditKind=(nextKey)=>this.setState(s=>({lnEdit:{...s.lnEdit,key:nextKey}}));
  saveListenerEdit=async()=>{
    const edit=this.state.lnEdit; if(!edit) return;
    const l=this.listenerRow(edit.id); if(!l||!l.key) return;
    const was=String(l.savedAddr||''),addr=this.joinSocketAddress(edit.host,edit.port);
    if(!this.validSocketAddress(addr)) return this.toastMsg('주소와 포트를 확인하세요 (예: 0.0.0.0 / 53)',true);
    if(addr===was&&edit.key===l.key) return this.setState({lnEdit:null});
    const patch={};
    if(edit.key===l.key){
      const cur=this.listenerArray(l.key),at=cur.indexOf(was);
      if(at<0) {this.setState({lnEdit:null});return this.loadConfigState();}
      if(cur.includes(addr)) return this.toastMsg('이미 등록된 서비스 주소입니다',true);
      cur[at]=addr; patch[l.key]=cur;
    }else{
      const to=this.listenerArray(edit.key);
      if(to.includes(addr)) return this.toastMsg('이미 등록된 서비스 주소입니다',true);
      to.push(addr);
      patch[l.key]=this.listenerArray(l.key).filter(x=>x!==was);
      patch[edit.key]=to;
    }
    this.setState({lnEdit:null});
    await this.cset(patch,{successMessage:'서비스 주소를 바꿨습니다',errorPrefix:'서비스 주소 변경 실패'});
    await this.loadListenerStatus();
  };
  removeListenerRow=(id)=>async()=>{
    const l=this.listenerRow(id); if(!l||!l.key) return;
    const addr=String(l.savedAddr||'');
    if(!await this.confirmDestructive(this.tr('{addr} 주소를 지울까요?',{addr}))) return;
    await this.cset({[l.key]:this.listenerArray(l.key).filter(x=>x!==addr)},{successMessage:'서비스 주소를 지웠습니다',errorPrefix:'서비스 주소 삭제 실패'});
    await this.loadListenerStatus();
  };

  async loadListenerStatus(){ const r=await this.apiGet('/v1/listeners'); if(r.ok&&Array.isArray(r.body)) this.setState({listenerStatus:r.body}); }
  async loadBootService(){ const r=await this.apiGet('/v1/system/service'); if(r.ok&&r.body) this.setState({bootService:{supported:!!r.body.supported,installed:!!r.body.installed,running:!!r.body.running}}); }
  setBootService=(action)=>async()=>{ const r=await this.apiSend('/v1/system/service','POST',{action}); if(r.ok){ this.toastMsg(String((r.body&&r.body.message)||this.t('부팅 서비스 등록을 바꿨습니다'))); await this.loadBootService(); } else this.toastMsg(this.t('부팅 서비스 변경 실패: ')+this.errorText(r),true); };
  async loadAdapters(){ const r=await this.apiGet('/v1/system/network-adapters'); if(r.ok&&r.body&&Array.isArray(r.body.adapters)){ this.setState({sysAdapters:r.body.adapters,sysPlatform:String(r.body.platform||'')}); } else this.toastMsg('어댑터 조회 실패: '+this.errorText(r),true); }
  addListenerRow=(key)=>async()=>{ const f=this.state.forms,addr=this.joinSocketAddress(f.lnHost,f.lnPort); if(!this.validSocketAddress(addr)) return this.toastMsg('주소와 포트를 확인하세요 (예: 0.0.0.0 / 53)',true); const raw=this.state.cfgRaw||{}; const cur=Array.isArray(raw[key])?raw[key].slice():[]; if(cur.includes(addr)) return this.toastMsg('이미 등록된 서비스 주소입니다',true); cur.push(addr); const ok=await this.cset({[key]:cur},{successMessage:'서비스 주소를 추가하고 네트워크 서비스를 다시 시작했습니다',errorPrefix:'서비스 주소 추가 실패'}); if(ok){this.setState(s=>({forms:{...s.forms,lnHost:'',lnPort:''}}));await this.loadListenerStatus();} };
  fwAllow=(port)=>async()=>{ const r=await this.apiSend('/v1/system/firewall','POST',{port:Number(port),udp:true,tcp:true,action:'allow'}); this.toastMsg(r.ok?this.tr('{port}번 포트의 방화벽 수신을 허용했습니다',{port:Number(port).toLocaleString(this.locale())}):'방화벽 설정 실패: '+this.errorText(r),!r.ok); };
  fwPortNum(){ const p=Number(String(this.state.forms.fwPort||'').trim()); return Number.isInteger(p)&&p>=1&&p<=65535?p:null; }
  fwAllowPort=async()=>{ const p=this.fwPortNum(); if(p==null)return this.toastMsg('1–65535 사이 포트를 입력하세요',true); const r=await this.apiSend('/v1/system/firewall','POST',{port:p,udp:true,tcp:true,action:'allow'}); this.toastMsg(r.ok?this.tr('{port}번 포트의 수신을 허용했습니다',{port:p.toLocaleString(this.locale())}):'방화벽 설정 실패: '+this.errorText(r),!r.ok); };
  fwRemovePort=async()=>{ const p=this.fwPortNum(); if(p==null)return this.toastMsg('1–65535 사이 포트를 입력하세요',true); const r=await this.apiSend('/v1/system/firewall','POST',{port:p,udp:true,tcp:true,action:'remove'}); this.toastMsg(r.ok?this.tr('{port}번 포트의 방화벽 규칙을 삭제했습니다',{port:p.toLocaleString(this.locale())}):'방화벽 설정 실패: '+this.errorText(r),!r.ok); };
  setAdapterDns=(adapter)=>async()=>{ const r=await this.apiSend('/v1/system/dns-client','POST',{adapter,servers:['127.0.0.1']}); if(r.ok){ this.toastMsg(this.tr('{name} DNS를 127.0.0.1로 설정(이전 값 백업)',{name:'"'+adapter+'"'})); await this.loadAdapters(); } else this.toastMsg(this.t('DNS 설정 실패: ')+this.errorText(r),true); };
  restoreAdapterDns=(adapter)=>async()=>{ const r=await this.apiSend('/v1/system/dns-client/restore','POST',{adapter}); if(r.ok){ this.toastMsg(this.tr('{name} DNS를 이전 값으로 복원',{name:'"'+adapter+'"'})); await this.loadAdapters(); } else this.toastMsg(this.t('DNS 복원 실패: ')+this.errorText(r),true); };

  createZone=async()=>{const f=this.state.forms,origin=(f.zoneOrigin||'').trim(),text=(f.zoneText||'').trim();if(!this.validDomain(origin)||!text)return this.toastMsg('유효한 DNS 영역 이름과 영역 파일 내용을 입력하세요',true);const r=await this.apiSend('/v1/zones/'+encodeURIComponent(origin),'PUT',text);if(r.ok){this.setState(st=>({forms:{...st.forms,zoneOrigin:'',zoneText:''}}));await this.loadZones();const served=!(r.body&&typeof r.body==='object'&&r.body.served===false);const kept=!(r.body&&typeof r.body==='object'&&r.body.persisted===false);if(!served)this.toastMsg('DNS 영역을 만들었지만 이 서버는 DNS 영역으로 응답하지 않습니다. 설정에서 영역 원본(zones_dir 등)을 지정하세요',true);else if(!kept)this.toastMsg('DNS 영역을 만들었지만 저장되지 않아 다시 시작하면 사라집니다',true);else this.toastMsg('DNS 영역을 생성했습니다');}else this.toastMsg('DNS 영역 만들기 실패: '+this.errorText(r),true);};
  removeZone=(origin)=>async()=>{if(!origin||!await this.confirmDestructive(this.tr('{name} DNS 영역과 모든 레코드를 삭제하시겠습니까?',{name:origin})))return;let index=-1,row=null;if(await this.optimistic('zones',{apply:s=>{index=s.zones.findIndex(z=>z.origin===origin);row=s.zones[index]||null;return {zones:s.zones.filter(z=>z.origin!==origin)};},revert:s=>row?{zones:this.listInsert(s.zones,index,row)}:null,send:()=>this.apiSend('/v1/zones/'+encodeURIComponent(origin),'DELETE'),reload:()=>this.loadZones(),failure:'DNS 영역 삭제 실패: '}))this.toastMsg('DNS 영역을 삭제했습니다');};
  addRecord=async()=>{ const f=this.state.forms,name=f.recName.trim(),type=f.recType,val=f.recVal.trim(); if(!this.validRecordName(name)) return this.toastMsg('유효한 레코드 이름을 입력하세요',true);if(!this.validRecordValue(type,val))return this.toastMsg('레코드 유형에 맞는 값을 입력하세요',true);
    const z0=this.state.zones.find(z=>z.origin===f.zoneName)||(this.state.zones.length===1?this.state.zones[0]:null);if(!z0)return this.toastMsg('레코드를 추가할 DNS 영역을 선택하세요',true);
    const r=await this.apiSend('/v1/zones/'+encodeURIComponent(z0.origin)+'/records','POST',name+' 300 IN '+type+' '+val);
    if(r.ok){this.setState(s=>({forms:{...s.forms,recName:'',recVal:''}}));await this.loadZones();this.toastMsg('레코드를 추가했습니다');}else this.toastMsg('추가 실패: '+this.errorText(r),true); };
  removeRecord=(zi,ri)=>async()=>{const z=this.state.zones[zi],rec=z&&z.records[ri];if(!z||!rec||!await this.confirmDestructive(this.tr('{name} {type} 레코드를 삭제하시겠습니까?',{name:rec.name,type:rec.type})))return;const origin=z.origin,setRecords=edit=>s=>({zones:s.zones.map(x=>x.origin===origin?{...x,records:edit(x.records)}:x)});if(await this.optimistic('zones',{apply:setRecords(records=>records.filter(x=>x!==rec)),revert:setRecords(records=>this.listInsert(records,ri,rec)),send:()=>this.apiSend('/v1/zones/'+encodeURIComponent(origin)+'/records','DELETE',{name:rec.name,type:rec.type,value:rec.value}),reload:()=>this.loadZones(),failure:'삭제 실패: '}))this.toastMsg('레코드를 삭제했습니다');};

  /**
   * 검증 결과와 비교 결과는 그 결과를 낸 입력에만 해당한다. 입력이 바뀐 뒤에도 남겨 두거나
   * 늦게 도착한 이전 입력의 응답을 보여 주면, 고친 입력이 여전히 틀렸다고 읽힌다.
   */
  onConfigText=(e)=>{const val=e.target.value;this.setState(s=>({forms:{...s.forms,config:val},configValid:null,diff:null}));};
  validateConfig=()=>{ const text=this.state.forms.config||''; this.apiSend('/v1/config/validate','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; this.setState({configValid:r.ok?this.t('설정이 유효합니다'):(this.t('설정이 유효하지 않습니다')+': '+this.errorText(r))}); this.toastMsg(r.ok?'검증 통과':'검증 실패',!r.ok); }); };
  diffConfig=()=>{ const text=this.state.forms.config||''; this.apiSend('/v1/config/diff','POST',text).then(r=>{ if((this.state.forms.config||'')!==text)return; if(r.ok&&r.body){const restart=!!r.body.restart_required,effective=r.body.effective_changed||[],added=r.body.added||[],removed=r.body.removed||[],changed=r.body.changed||[];this.setState({diff:{added,removed,changed,addedLabels:this.configLabels(added),removedLabels:this.configLabels(removed),changedLabels:this.configLabels(changed),effectiveChanged:effective,effectiveLabels:this.configLabels(effective),hotReload:r.body.hot_reload||[],serviceRestart:r.body.service_restart||[],restartRequired:restart,hotOnly:effective.length>0&&!restart,hasEffectiveChanges:effective.length>0,noEffectiveChanges:effective.length===0}});} this.toastMsg(r.ok?'변경 비교를 마쳤습니다':'변경 내용을 비교하지 못했습니다',!r.ok); }); };
  applyConfig=async()=>{const text=this.state.forms.config||'';const preview=await this.apiSend('/v1/config/diff','POST',text);if(!preview.ok){this.toastMsg(this.t('변경 내용을 비교하지 못했습니다')+': '+this.errorText(preview),true);return;}if(preview.body&&preview.body.restart_required&&!await this.confirmServiceRestart(preview.body.service_restart||[]))return;const r=await this.apiSend('/v1/config/apply','POST',text);this.setState({diff:null,configValid:null});const m=r.body&&r.body.mode;if(r.ok&&m==='service_restart')this.expectRestart();const msg=m==='hot_reload'?'설정을 바로 적용했습니다 (서비스 재시작 없음)':m==='service_restart'?'설정을 반영하고 DNS 서비스를 다시 시작했습니다':m==='no_change'?'변경된 설정이 없습니다':'설정을 적용했습니다';this.toastMsg(r.ok?msg:(this.t('적용 실패')+': '+this.errorText(r)),!r.ok);if(r.ok)await this.loadConfigState();};
  rollbackConfig=()=>{ this.apiSend('/v1/config/rollback','POST').then(r=>{const m=r.body&&r.body.mode;if(r.ok&&m==='service_restart')this.expectRestart();this.toastMsg(r.ok?(m==='hot_reload'?'직전 설정으로 바로 되돌렸습니다':m==='service_restart'?'이전 설정으로 되돌리고 DNS 서비스를 다시 시작했습니다':'직전 저장본으로 되돌렸습니다'):'되돌리기 실패',!r.ok);}); };
  copyRaftPeerEntry=async()=>{const id=this.state.cluster.identity;if(!id||!id.peer_entry)return;try{await navigator.clipboard.writeText(id.peer_entry);this.toastMsg('피어 항목을 복사했습니다');}catch(e){this.toastMsg('클립보드 복사 권한이 없습니다',true);}};
  copyNewToken=async()=>{if(!this.state.tokenSecret)return;try{await navigator.clipboard.writeText(this.state.tokenSecret);this.toastMsg('새 토큰을 복사했습니다');}catch(e){this.toastMsg('클립보드 복사 권한이 없습니다',true);}};
  addToken=async()=>{const role=this.state.forms.tokRole==='admin'?'admin':'readonly';const r=await this.apiSend('/v1/tokens','POST',{role});if(r.ok&&r.body&&r.body.token){this.setState({tokenSecret:r.body.token});this.toastMsg('토큰을 발급했습니다. 전체 값은 이번 화면에서만 확인할 수 있습니다.');await this.loadTokens();}else this.toastMsg('발급 실패: '+this.errorText(r),true);};
  removeToken=(id)=>async()=>{const token=this.state.tokens.find(x=>x.id===id);if(!await this.confirmDestructive(this.tr('{name} 토큰을 회수하시겠습니까?',{name:token&&token.name||id})))return;let index=-1,row=null;if(await this.optimistic('tokens',{apply:s=>{index=s.tokens.findIndex(x=>x.id===id);row=s.tokens[index]||null;return {tokens:s.tokens.filter(x=>x.id!==id)};},revert:s=>row?{tokens:this.listInsert(s.tokens,index,row)}:null,send:()=>this.apiSend('/v1/tokens','DELETE',{id}),reload:()=>this.loadTokens(),failure:'회수 실패: '}))this.toastMsg('토큰을 회수했습니다');};
  SEC_CFG_KEYS={querylog:'querylog',anonymize:'anonymize_client_ip',rateLimit:'rate_limit_per_sec',aclAllow:'acl_allow',aclDeny:'acl_deny'};
  setSecurity=(k)=>(e)=>{const isCheck=e.target.type==='checkbox';const raw=isCheck?e.target.checked:e.target.value;this.setState(s=>({security:{...s.security,[k]:raw}}));if(isCheck)this.cfgQueue({[this.SEC_CFG_KEYS[k]]:raw});};
  commitSecurity=(k)=>(e)=>{const raw=e.target.value;const out=(k==='aclAllow'||k==='aclDeny')?String(raw).split(/\n/).map(x=>x.trim()).filter(Boolean):(k==='rateLimit'?Math.max(0,Number(raw)||0):raw);this.schemaCommit(this.SEC_CFG_KEYS[k],out);};
  toggleSecBool=(k)=>()=>{const en=!this.state.security[k],key=k==='querylog'?'querylog':'anonymize_client_ip';this.setState(s=>({security:{...s.security,[k]:en}}));this.stageConfig({[key]:en});};

  /**
   * 질의 로그가 비어 있는 이유는 셋이고 대응이 다르다. 아무 말도 없으면 로그가 꺼진
   * 것과 DNS가 죽은 것을 구분할 수 없다.
   */
  qlEmptyEl(){
    const R=React.createElement,f=this.state.forms;
    const filtering=!!this.qlSearchKey(f);
    const text=!this.state.security.querylog
      ? this.t('질의 로그가 꺼져 있습니다. 설정에서 켜면 여기에 질의가 쌓입니다.')
      : filtering?this.t('필터와 일치하는 질의가 없습니다.'):this.t('아직 기록된 질의가 없습니다.');
    return R('div',{style:{padding:'34px 18px',textAlign:'center',color:'var(--muted)',fontSize:12.5}},text);
  }
  qlRowsEl(rows){
    const R=React.createElement;
    if(!rows.length) return this.qlEmptyEl();
    if(this.state.vw<700){
      return rows.map(r=>R('div',{key:r.id,onClick:r.onClick,style:{padding:'12px 14px',borderBottom:'1px solid var(--border)',cursor:'pointer',animation:'odRowGrow .42s cubic-bezier(.4,0,.2,1)'}},
        R('div',{style:{display:'flex',alignItems:'center',gap:8}},
          R('span',{style:{fontFamily:'var(--font-mono)',fontSize:12.5,color:'var(--fg)',fontWeight:600,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',flex:1}},r.name),
          R('span',{style:{fontSize:11,fontWeight:700,color:r.actColor,background:r.actBg,padding:'2px 8px',borderRadius:6,flex:'0 0 auto'}},r.actLabel),
          R('button',{onClick:r.onToggleBlock,title:r.blockTitle,'aria-label':r.blockTitle,style:{width:28,height:28,borderRadius:7,border:'1px solid var(--border)',background:'var(--surface)',cursor:'pointer',display:'flex',alignItems:'center',justifyContent:'center',color:r.domBlocked?'var(--ok)':'var(--block)',flex:'0 0 28px'}},R('svg',{width:13,height:13,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:2.2,strokeLinecap:'round',strokeLinejoin:'round'},R('path',{d:r.domBlocked?'M20 6 9 17l-5-5':'M4.9 4.9 19 19M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z'})))),
        R('div',{style:{display:'flex',gap:8,marginTop:7,fontSize:11,color:'var(--muted)',flexWrap:'wrap'}},R('span',null,r.ts),R('span',null,r.client),R('span',{style:{fontFamily:'var(--font-mono)'}},r.qtype),R('span',{style:{fontFamily:'var(--font-mono)'}},r.transportLabel),R('span',{style:{fontFamily:'var(--font-mono)',color:r.latColor}},r.latency))
      ));
    }
    return rows.map(r=>R('div',{key:r.id,onClick:r.onClick,style:{display:'grid',gridTemplateColumns:'84px 1fr 150px 64px 70px 64px 86px 44px',gap:0,padding:'9px 18px',borderBottom:'1px solid var(--border)',cursor:'pointer',alignItems:'center',overflow:'hidden',animation:'odRowGrow .42s cubic-bezier(.4,0,.2,1)'}},
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--faint)',fontVariantNumeric:'tabular-nums'}},r.ts),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'12.5px',color:'var(--fg)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',paddingRight:'14px'}},r.name),
      R('span',{style:{fontSize:'12px',color:'var(--fg2)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',paddingRight:'10px'}},r.client),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--muted)'}},r.qtype),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--muted)'}},r.transportLabel),
      R('span',{style:{fontFamily:'var(--font-mono)',fontSize:'11px',color:r.latColor,textAlign:'right',fontVariantNumeric:'tabular-nums',paddingRight:'12px'}},r.latency),
      R('span',{style:{textAlign:'right'}},R('span',{style:{display:'inline-block',fontSize:'11px',fontWeight:700,color:r.actColor,background:r.actBg,padding:'2px 9px',borderRadius:'2px'}},r.actLabel)),
      R('span',{style:{display:'flex',justifyContent:'flex-end'}},R('button',{onClick:r.onToggleBlock,title:r.blockTitle,'aria-label':r.blockTitle,style:{width:'26px',height:'26px',borderRadius:'2px',border:'1px solid var(--border)',background:'var(--surface)',cursor:'pointer',display:'flex',alignItems:'center',justifyContent:'center',color:r.domBlocked?'var(--ok)':'var(--block)',flex:'0 0 26px'}},R('svg',{width:13,height:13,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:2.2,strokeLinecap:'round',strokeLinejoin:'round'},R('path',{d:r.domBlocked?'M20 6 9 17l-5-5':'M4.9 4.9 19 19M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z'}))))
    ));
  }
  renderVals(){
    const s=this.state, m=s.m;
    const tok=this.themeTokens();
    const mobile = s.vw < 820;
    const shell=Object.assign({}, tok, {display:'flex',minHeight:'100vh',background:'var(--bg)',color:'var(--fg)',fontFamily:"var(--font-sans)",fontSize:(mobile?'13px':'14px')});


    const VIS=58,W=600,H=100,tickSec=1;
    const rangeSec=s.qpsRange;
    const liveSec={60:48,300:300,3600:3600,86400:86400,604800:604800}[rangeSec]||60;
    const useHistory=rangeSec>300;
    const live=!s.feedPaused;
    const nowMs=Date.now();
    const step=W/(VIS-1);
    let cols=[],bs=1,lastB=0;
    if(useHistory){
      const history=(s.historyByRange||{})[rangeSec];
      const source=(history?history.points:[]).slice(-VIS-1);
      bs=(history&&history.bucketSecs)||Math.max(1,Math.round(rangeSec/VIS));
      // The server's bins sit on the clock and its first point is a whole bin, so that point
      // changes exactly when the series moves by one bin.
      lastB=source.length?source[0].ts_ms:null;
      const widthMs=bs*1000;
      while(source.length<VIS+1)source.unshift({ts_ms:nowMs-widthMs*(source.length+1),queries:0,blocked:0});
      cols=source.map((point,index)=>({q:Number(point.queries)||0,b:Number(point.blocked)||0,t:Number(point.ts_ms)||nowMs-widthMs*(VIS-index)}));
    }else{
      bs=Math.max(1,Math.round((liveSec/tickSec)/VIS));
      // 구간의 경계는 시각에 건다. 표본 배열은 상한에 닿으면 앞에서 하나씩 빠지는 링 버퍼라,
      // 배열 인덱스에 걸면 같은 구간이 매초 다른 범위를 평균하게 된다. 통계가 그대로인데도
      // 곡선이 계속 흔들리고, 구간 번호가 변하지 않아 미끄러지는 움직임도 걸리지 않는다.
      lastB=Math.floor(nowMs/(bs*1000));
      const acc=new Map();
      for(let g=0;g<this.qps.length;g++){
        const ts=this.qpsT[g]; if(ts==null) continue;
        const b=Math.floor(ts/(bs*1000)); if(b>lastB||b<lastB-VIS) continue;
        let e=acc.get(b); if(!e){e={sq:0,sb:0};acc.set(b,e);}
        e.sq+=this.qps[g];e.sb+=this.qpsBlocked[g];
      }
      for(let i=0;i<=VIS;i++){
        const b=lastB-(VIS-i),e=acc.get(b);
        cols.push({q:e?e.sq:0,b:e?e.sb:0,t:b*bs*1000});
      }
    }
    this._colKey=lastB;this._chartBs=bs;
    this._chartStep=step;this._chartLive=live;
    const dataMax=Math.max(4,...cols.map(c=>c.q));
    if(this._yMax==null||this._snapY){this._yMax=dataMax;this._snapY=false;}
    this._yMaxTarget=dataMax;
    const yFracs=[1,0.75,0.5,0.25,0];
    const yMax=this.niceAxisMax(Math.max(this._yMax,dataMax),yFracs.length-1);
    const cyAt=(v)=>H-(v/yMax)*(H-3)-1.5;
    const xAtK=(k)=>live?(k-1)*step:(k*(W/(cols.length-1)));
    const qpts=cols.map((c,k)=>[xAtK(k),cyAt(c.q)]),bpts=cols.map((c,k)=>[xAtK(k),cyAt(c.b)]);
    // cyAt이 값을 [1.5, H-1.5]로 옮기므로 곡선도 그 띠 안에 있어야 한다.
    const cyLo=cyAt(yMax),cyHi=cyAt(0);
    const qpsPath=this.smoothPath(qpts,cyLo,cyHi),qpsBlockedPath=this.smoothPath(bpts,cyLo,cyHi);
    const rx=qpts[qpts.length-1][0].toFixed(1),lx=qpts[0][0].toFixed(1);
    const qpsArea=qpsPath+` L ${rx} ${H} L ${lx} ${H} Z`;
    const qpsBlockedArea=qpsBlockedPath+` L ${rx} ${H} L ${lx} ${H} Z`;
    const yTicks=yFracs.map(f=>this.fmt(yMax*f));
    const gridYs=yFracs.map(f=>cyAt(yMax*f).toFixed(1));
    const visCols=live?cols.slice(1):cols;
    const xTicks=[];for(let t=0;t<5;t++){const idx=Math.round(t/4*(visCols.length-1));xTicks.push(this.fmtAxisTime(visCols[idx].t,rangeSec));}
    this._chartCols=visCols.map((c,vi)=>({qv:Math.round(c.q),bv:Math.round(c.b),xPct:(vi/(visCols.length-1))*100,qyPct:cyAt(c.q),label:this.fmtAxisTime(c.t,rangeSec)}));
    this._guideRef=this._guideRef||React.createRef();this._dotRef=this._dotRef||React.createRef();this._tipRef=this._tipRef||React.createRef();this._scrollG=this._scrollG||React.createRef();
    const qpsNow=visCols.length?(visCols[visCols.length-1].q||0):0;
    const qpsRanges=[[60,'1분'],[300,'5분'],[3600,'1시간'],[86400,'1일'],[604800,'1주']].map(([r,label])=>({r,label:this.t(label),on:rangeSec===r,onClick:this.setQpsRange(r),
      style:`padding:4px 10px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:11.5px;font-weight:${rangeSec===r?'700':'500'};background:${rangeSec===r?'var(--surface)':'transparent'};color:${rangeSec===r?'var(--accent)':'var(--muted)'};box-shadow:${rangeSec===r?'var(--shadow)':'none'}`}));
    const bucketLabel=bs<60?this.tr('{n}초',{n:bs}):bs<3600?this.tr('{n}분',{n:Math.round(bs/60)}):bs%3600?this.tr('{h}시간 {m}분',{h:Math.floor(bs/3600),m:Math.round(bs%3600/60)}):this.tr('{n}시간',{n:bs/3600});
    const qpsRangeLabel=this.tr('{range} · {bucket}당 질의 수',{range:this.t({60:'최근 1분',300:'최근 5분',3600:'최근 1시간',86400:'최근 24시간',604800:'최근 7일'}[rangeSec]),bucket:bucketLabel});


    const blockedPct = m.total?(m.blocked/m.total*100):0;
    const statsRaw=[
      {label:this.t('총 질의'),value:this.fmt(m.total),unit:'',icon:this.sic('total'),color:'var(--accent)',delta:this.t('프로세스 누적'),deltaColor:'var(--muted)'},
      {label:this.t('차단됨'),value:this.fmt(m.blocked),unit:'',icon:this.sic('block'),color:'var(--block)',delta:this.tr('전체의 {percent}%',{percent:blockedPct.toFixed(1)}),deltaColor:'var(--block)'},
      {label:this.t('평균 지연'),value:m.avgLatency.toFixed(0),unit:'ms',icon:this.sic('latency'),color:'var(--warn)',delta:this.t('누적 평균'),deltaColor:'var(--muted)'},
      {label:this.t('캐시 적중'),value:m.cacheHit.toFixed(0),unit:'%',icon:this.sic('cache'),color:'var(--ok)',delta:this.t('누적 적중률'),deltaColor:'var(--ok)'}
    ];
    const stats=statsRaw.map((x,i)=>({...x, cellStyle: mobile ? 'padding:4px 0' : (i<statsRaw.length-1 ? 'padding:2px 22px 2px 0;margin-right:22px;border-right:1px solid var(--border)' : 'padding:2px 0')}));


    const order=['resolved','blocked','rewritten','denied','servfail','throttled','refused'];
    const actionRows=order.filter(k=>m[k]>0).map(k=>{
      const pct=m.total?(m[k]/m.total*100):0;
      return {key:k,label:this.t(this.ACT[k].label),color:this.ACT[k].c,valueFmt:this.fmt(m[k]),pct:pct.toFixed(1),
        barStyle:`width:${pct}%;background:${this.ACT[k].c};height:100%`};
    });
    const acx=50,acy=50,aMinR=14,aMaxR=44,aGap=0.045;
    const aMax=Math.max(1,...actionRows.map(a=>m[a.key]||0));
    const aTotal=Math.max(1,actionRows.reduce((t,a)=>t+(m[a.key]||0),0));
    let aCur=-Math.PI/2;
    const actionPetals=actionRows.map((a)=>{
      const c=m[a.key]||0; const span=(c/aTotal)*2*Math.PI; const r=aMinR+(c/aMax)*(aMaxR-aMinR);
      const a0=aCur+aGap/2, a1=aCur+span-aGap/2; aCur+=span;
      const x0=acx+r*Math.cos(a0), y0=acy+r*Math.sin(a0), x1=acx+r*Math.cos(a1), y1=acy+r*Math.sin(a1);
      const large=(a1-a0)>Math.PI?1:0;
      const lx=acx+(aMaxR+6)*Math.cos((a0+a1)/2), ly=acy+(aMaxR+6)*Math.sin((a0+a1)/2);
      return {d:`M${acx} ${acy} L${x0.toFixed(2)} ${y0.toFixed(2)} A${r.toFixed(2)} ${r.toFixed(2)} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)} Z`,
        color:a.color, label:a.label, lx:lx.toFixed(1), ly:ly.toFixed(1)};
    });


    // Transports with no listener and no traffic are left out.
    const lproto=new Set((this.state.listeners||[]).map(l=>l.proto)),tproto={'do53-udp':'Do53','do53-tcp':'Do53',doh:'DoH',doh3:'DoH3',dot:'DoT',doq:'DoQ',dnscrypt:'DNSCrypt'};
    const torder=Object.keys(this.TRANSPORT).filter(t=>!lproto.size||lproto.has(tproto[t])||(m.byTransport[t]||0)>0);
    const tmax=Math.max(1,...torder.map(t=>m.byTransport[t]||0));
    const transportRows=torder.map(t=>{ const c=m.byTransport[t]||0,T=this.TRANSPORT[t]; return {key:t,label:T.label,desc:this.t(T.desc),valueFmt:this.fmt(c),color:T.color,
      pct:m.total?((c/m.total)*100).toFixed(0):'0',
      barStyle:`display:block;height:100%;border-radius:4px;background:${T.color};width:${(c/tmax*100).toFixed(1)}%;transition:width .55s cubic-bezier(.4,0,.2,1)`}; });


    const topOf=(obj,color)=>{ const arr=Object.entries(obj).sort((a,b)=>b[1]-a[1]).slice(0,7); const mx=arr.length?arr[0][1]:1;
      return arr.map(([name,count])=>({name,count:this.fmt(count),pct:(count/mx*100).toFixed(0)})); };
    const topDomains=topOf(this.tally.domains);
    const topBlocked=topOf(this.tally.blocked);
    const topClients=topOf(this.tally.clients);
    const topDomainsEl=this.topListEl('dom', topDomains, 'var(--accent)', true);
    const topBlockedEl=this.topListEl('blk', topBlocked, 'var(--block)', true);
    const topClientsEl=this.topListEl('cli', topClients, 'var(--ok)', false);
    const ruleTop=this.state.topRules,showTopRules=!!ruleTop&&ruleTop.enabled===true;
    const ruleArr=showTopRules&&Array.isArray(ruleTop.top)?ruleTop.top.slice(0,7):[],ruleMax=ruleArr.length?Number(ruleArr[0].hits)||1:1;
    const topRulesEl=this.topListEl('rul', ruleArr.map(r=>({name:String(r.rule||''),count:this.fmt(Number(r.hits)||0),pct:((Number(r.hits)||0)/ruleMax*100).toFixed(0)})), 'var(--violet)', true, '집계된 규칙 적중 기록이 없습니다.');


    const feed=s.log.slice(0,16).map((r,i)=>({...r, onClick:()=>this.openExplainFor(r),
      rowStyle:`display:flex;gap:9px;width:100%;padding:9px 16px;border:0;border-bottom:1px solid var(--border);background:${i===0?'var(--accent-bg)':'none'};cursor:pointer;text-align:left;font:inherit;align-items:flex-start`}));


    const f=s.forms;
    const localizedForms={...s.forms,certFileName:this.t(s.forms.certFileName),keyFileName:this.t(s.forms.keyFileName),revocationFileName:this.t(s.forms.revocationFileName),restoreFileName:this.t(s.forms.restoreFileName)};
    const qlKey=this.qlSearchKey(f),qlSearch=s.qlSearch&&s.qlSearch.key===qlKey?s.qlSearch:null;
    const qlMatched=qlSearch?qlSearch.rows:qlKey?s.log.filter(this.qlRowFilter(this.qlPinned(this.qlFilter(f)))):s.log;
    const QL_WINDOW=this.state.qlWindow||100;
    const filteredLog=(qlSearch?qlMatched:qlMatched.slice(0,QL_WINDOW)).map(r=>{ const da=this.domainAction(r.name,r.action),db=da.lift; return {...r, onClick:()=>this.openExplainFor(r),
      pillStyle:`display:inline-block;font-size:11px;font-weight:700;color:${r.actColor};background:${r.actBg};padding:2px 9px;border-radius:2px`,
      domBlocked:db, notBlocked:!db, onToggleBlock:(e)=>{ if(e&&e.stopPropagation)e.stopPropagation(); this.toggleBlockDomain(r.name,r.action)(); },
      blockBtnStyle:`width:26px;height:26px;border-radius:2px;border:1px solid var(--border);background:var(--surface);cursor:pointer;display:flex;align-items:center;justify-content:center;color:${db?'var(--ok)':'var(--block)'};flex:0 0 26px`,
      blockTitle:da.title }; });
    const qlFiltered=!!qlKey,serverDropped=(s.m&&s.m.droppedLog)||0,diskDropped=(s.m&&s.m.droppedStore)||0;
    const qlCountLabel=[
      qlFiltered?this.tr('{count}개 일치',{count:qlMatched.length.toLocaleString(this.locale())+(qlSearch&&qlSearch.next!=null?'+':'')}):'',
      s.feedPaused&&s.pausedDropped?this.tr('일시정지 중 표시하지 못한 질의 {count}개',{count:s.pausedDropped.toLocaleString(this.locale())}):'',
      serverDropped>0?this.tr('서버가 기록하지 못한 질의 {count}개',{count:serverDropped.toLocaleString(this.locale())}):'',
      qlSearch&&diskDropped>0?this.tr('디스크에 저장하지 못한 질의 {count}개',{count:diskDropped.toLocaleString(this.locale())}):''
    ].filter(Boolean).join(' · ');
    const qlHasMore=qlSearch?qlSearch.next!=null:qlMatched.length>QL_WINDOW;
    const qlLoadMore=qlSearch?()=>this.runQlSearch(true):()=>this.setState(st=>({qlWindow:(st.qlWindow||100)+200}));
    const qlMoreLabel=qlSearch?this.t('더 보기'):`${this.t('더 보기')} (+${Math.min(200,qlMatched.length-QL_WINDOW).toLocaleString(this.locale())})`;

    const actionFilters=[['all','전체'],['resolved','해석'],['blocked','차단'],['rewritten','재작성'],['denied','거부'],['throttled','속도 제한'],['servfail','실패'],['refused','거절']].map(([k,label])=>{
      const on=f.qlAction===k;
      return {key:k,label:this.t(label),onClick:this.setQlAction(k),
        style:`padding:6px 12px;border-radius:2px;border:0;cursor:pointer;font:inherit;font-size:12px;font-weight:${on?'700':'500'};background:${on?'var(--surface)':'transparent'};color:${on?'var(--accent)':'var(--muted)'};box-shadow:${on?'var(--shadow)':'none'}`};
    });


    const modeBg = s.mode==='personal'?'var(--accent-bg)':'var(--violet-bg)';
    const modeIcon = React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:s.mode==='personal'?'var(--accent)':'var(--violet)','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},
      React.createElement('path',{d:s.mode==='personal'?'M5 21V10l7-5 7 5v11M9 21v-6h6v6':'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18'}));


    const scanBar = null;

    const [vt,vs]=this.titleFor(s.view);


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
      :(configStatus.error?(this.t('설정 파일을 읽을 수 없습니다.')+' '+configStatus.error):this.t('현재 서버와 설정 파일이 다릅니다.'));

    return {
      shell,brand:(this.props.brand||'OnetDNS'),
      configOutOfSync,configStatusTitle:this.t(configCheckFailed?'설정 동기화 상태 확인 실패':'미적용 설정 파일 변경'),configStatusText,configStatusKeys,configApplyLabel:this.t('설정 파일 변경 적용'),configApplyDisabled:configCheckFailed||Object.keys(s.mutationPending||{}).length>0||s.authRole!=='admin',configApplyOpacity:(configCheckFailed||Object.keys(s.mutationPending||{}).length>0||s.authRole!=='admin')?'0.55':'1',applyDiskConfig:this.applyDiskConfig,
      loginEnabled:s.loginEnabled,noAccounts:!s.loginEnabled,
      setupCodeHint:s.setupCodeFile?this.t('OnetDNS가 이 파일에 적어 둔 코드를 붙여 넣으세요:')+' '+s.setupCodeFile:this.t('OnetDNS를 다시 시작하면 설정 파일 옆의 setup-code.txt에 코드를 적습니다.'),authPending:s.authPending,authButtonOpacity:s.authPending?'0.55':'1',loginButtonLabel:this.t(s.authPending?'확인 중…':'로그인'),
      // 제어 토큰은 API 전용이다. 사람이 외워 넣을 값이 아니므로 웹 콘솔은 계정으로만 받는다.
      createAccount:this.createAccount, setupKeyDown:this.setupKeyDown,
      setupButtonLabel:this.t(s.authPending?'만드는 중…':'관리자 계정 만들기'),
      // 세션이 끊겨 돌아온 것과 처음 여는 것은 다르다. 이유를 말하지 않으면 사용자는
      // 자기가 로그아웃했는지 무언가 고장 났는지 알 수 없다.
      loginSubtitle:this.t(!s.loginEnabled?'처음 실행입니다. 관리자 계정을 만드세요'
        :s.loginNotice?s.loginNotice
        :'등록된 사용자 계정으로 로그인하세요'),
      loginKeyDown:this.loginKeyDown,
      connectionLabel:this.t({online:'연결됨',connecting:'연결 중',degraded:'일부 오류',offline:'연결 끊김','auth-expired':'인증 만료'}[s.connectionState]||'상태 불명'),connectionColor:s.connectionState==='online'?'var(--ok)':s.connectionState==='connecting'?'var(--warn)':'var(--block)',
      accountInitial:((s.account.display||this.t('계정'))||'?').slice(0,1).toUpperCase(),accountRoleLabel:this.t(s.authRole==='admin'?'관리자 · 전체 변경 권한':s.authRole==='readonly'?'읽기 전용 · 조회 권한':'인증되지 않음'),
      mobile, desktop:!mobile,navOpen:s.navOpen,navHidden:mobile&&!s.navOpen,
      sideStyle: mobile
        ? `width:266px;flex:0 0 266px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;position:fixed;top:0;left:0;z-index:90;transform:translateX(${s.navOpen?'0':'-101%'});transition:transform .25s ease;box-shadow:${s.navOpen?'8px 0 40px rgba(0,0,0,.25)':'none'}`
        : `width:248px;flex:0 0 248px;display:flex;flex-direction:column;background:var(--surface);border-right:1px solid var(--border);height:100vh;position:sticky;top:0`,
      navBackdrop: (mobile&&s.navOpen)?React.createElement('div',{onClick:this.closeNav,style:{position:'fixed',inset:0,background:'rgba(0,0,0,.42)',zIndex:89}}):null,
      toggleNav:this.toggleNav,
      mainPad: mobile?'18px 16px 36px':'30px 34px 40px',
      titleSize: mobile?'18px':'23px',
      statGap: mobile?'16px 16px':'0',
      certBtnMt: mobile?'16px':'auto',
      chartHeadWrap: mobile?'wrap':'nowrap', chartTitleBasis: mobile?'100%':'auto',
      helpPopPos: mobile?'position:fixed;top:56px;left:12px;right:12px;width:auto':'position:fixed;top:84px;left:282px;width:388px;max-width:calc(100vw - 60px)',
      headerPad: mobile?'0 16px':'0 34px',
      headerH: mobile?'62px':'80px',
      g4: mobile?'1fr 1fr':'repeat(4,1fr)',
      g2: mobile?'1fr':'1fr 1fr',
      g3: mobile?'1fr':'repeat(3,minmax(0,1fr))',
      g2cat: mobile?'1fr':'repeat(2,1fr)',
      gUp: mobile?'1fr':'1.3fr 1fr',
      gEx: mobile?'1fr':'minmax(0,1fr) 120px minmax(0,1fr) auto',
      nav:this.navModel(),
      isDashboard:s.view==='dashboard', isQuerylog:s.view==='querylog',
      view:s.view, viewTitle:vt, viewSub:vs,
      toggleTheme:this.toggleTheme, themeIcon:this.themeIconEl(), themeTitle:this.t('테마 전환'),
      langDD:this.mkDropdown('lang',s.lang,LANGUAGES,this.setLang), langLabel:({ko:'KO',en:'EN',ja:'JA',zh:'ZH'})[s.lang]||'KO', langTitle:this.t('언어 전환'),
      toggleFeed:this.toggleFeed, feedToggleIcon:this.playPauseEl(),
      feedToggleLabel:s.feedPaused?this.t('재개'):this.t('일시정지'),
      feedDot:s.feedPaused?'var(--faint)':'var(--ok)',
      toggleMode:this.toggleMode, modeBg, modeIcon,
      confirmOpen:!!s.confirm,confirmMessage:s.confirm?s.confirm.message:'',confirmDetail:s.confirm?s.confirm.detail:'',
      onConfirmOk:this.confirmOk,onConfirmCancel:this.confirmCancel,
      modeLabel:s.mode==='personal'?this.t('개인 모드'):this.t('공개 모드'),
      toggleHelp:this.toggleHelp,closeHelp:this.closeHelp, helpOpen:s.helpOpen, helpText:this.helpFor(s.view),
      helpIcon:this.ic(this.navIconFor(s.view)),
      toggleAccount:this.toggleAccount,closeAccount:this.closeAccount, accountOpen:s.accountOpen, accountName:s.account.display||this.t('계정'),
      goAccount:this.goAccount, goTokens:this.goTokens, logout:this.logout, login:this.login, loggedOut:!s.loggedIn,
      stats, qpsPath, qpsArea, qpsNow, qpsRanges, qpsRangeLabel,
      qpsBlockedPath, qpsBlockedArea, yTicks, gridYs, xTicks,
      onChartHover:this.onChartHover,onChartLeave:this.onChartLeave,onChartKeyDown:this.onChartKeyDown,chartSummary:this.tr('실시간 처리량 차트. 마지막 {bucket} 동안 질의 {qps}, 차단 {blocked}. 방향키로 시점을 탐색할 수 있습니다.',{bucket:bucketLabel,qps:this.fmt(qpsNow),blocked:this.fmt(visCols.length?(visCols[visCols.length-1].b||0):0)}),
      guideRef:this._guideRef, dotRef:this._dotRef, tipRef:this._tipRef, scrollG:this._scrollG,
      actionRows, actionPetals, transportRows, topDomainsEl, topBlockedEl, topClientsEl, topRulesEl, showTopRules, topListCols:mobile?'1fr':showTopRules?'repeat(2,minmax(0,1fr))':'repeat(3,minmax(0,1fr))',
      feed, scanBar,
      filteredLog, qlRows:this.qlRowsEl(filteredLog), qlCountLabel, actionFilters, forms:localizedForms,
      qlDropdowns:this.qlDropdowns(), qlCustomRange:f.qlRange==='custom',
      qlMoreBtn: qlHasMore?React.createElement('button',{onClick:qlLoadMore,'data-readonly-safe':'',style:{margin:'8px auto',display:'block',padding:'7px 18px',borderRadius:'2px',border:'1px solid var(--border)',background:'var(--surface)',color:'var(--accent)',font:'inherit',fontSize:'12px',fontWeight:600,cursor:'pointer'}},qlMoreLabel):null,
      onForm:this.onForm, onConfigText:this.onConfigText, clearLog:this.clearLog, hoverOn:this.hoverOn, hoverOff:this.hoverOff,
      drawerOpen:!!s.drawer, drawer:s.drawer, closeDrawer:this.closeDrawer,
      drawerBody:this.drawerBodyEl(),
      toasts, hasToasts:toasts.length>0, toastStackStyle,
      ...this.viewVals()
    };
  }

  swTrack(on){ return `width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;transition:background .16s;background:${on?'var(--accent)':'var(--surface3,#d4dbe6)'}`; }
  swKnob(on){ return `position:absolute;top:2px;left:${on?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;transition:left .16s;box-shadow:0 1px 3px rgba(0,0,0,.25)`; }
  card(){ return 'background:var(--surface);border-radius:4px'; }

  viewVals(){
    const s=this.state, R=React.createElement;
    const localizedForms={...s.forms,certFileName:this.t(s.forms.certFileName),keyFileName:this.t(s.forms.keyFileName),revocationFileName:this.t(s.forms.revocationFileName),restoreFileName:this.t(s.forms.restoreFileName)};
    const v=s.view;
    const SW3='var(--surface3,#d8dee9)';
    const mkRootSw=(on)=>({track:`width:36px;height:21px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 36px;background:${on?'var(--accent)':SW3}`,knob:`position:absolute;top:2px;left:${on?'17px':'2px'};width:17px;height:17px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`});


    const listPal=['var(--accent)','var(--block)','var(--ok)','var(--violet)','var(--warn)'];
    // 내장 목록은 위험 사이트 차단과 자녀 보호 설정이 켜고 끈다. 여기서 끄거나 지우는 단추를
    // 보여 주면 누른 뒤에 되살아나 버튼이 고장 난 것처럼 보인다.
    const presetName={safe_browsing:'위험 사이트 차단 (내장 목록)',parental_control:'자녀 보호 (내장 목록)'};
    const presetNote={safe_browsing:'설정의 위험 사이트 차단으로 켜고 끕니다',parental_control:'설정의 자녀 보호로 켜고 끕니다'};
    const pendingLists=s.pendingSubs.map(p=>({id:'pending:'+p.url,name:p.name,url:p.url,preset:'',enabled:true,rules:0,updated:this.relTime(0),updating:true,pending:true}));
    const pendingItems=s.pendingItems||{};
    const srcData=s.filterSources||{},srcHitsOn=srcData.hits_enabled===true,srcAll=Array.isArray(srcData.sources)?srcData.sources:[];
    const srcHits=new Map(srcAll.map(r=>[String(r.source||''),Number(r.hits)||0]));
    const hitsSuffix=src=>srcHitsOn&&srcHits.has(src)?' · '+this.tr('{hits} 적중',{hits:srcHits.get(src).toLocaleString(this.locale())}):'';
    const blocklists=[...s.blocklists,...pendingLists].map((b,bi)=>({...b, rulesFmt:this.fmt(b.rules),hitsSuffix:hitsSuffix(b.url),applying:!!pendingItems['subs:'+b.url],
      name:b.preset?this.t(presetName[b.preset]||presetName.safe_browsing):b.name,
      editable:!b.preset&&!b.pending, presetNote:b.preset?this.t(presetNote[b.preset]||presetNote.safe_browsing):b.pending?this.t('목록을 받고 있습니다'):'',
      iconColor:listPal[bi%listPal.length],
      icon:React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:'M12 2 4 5v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V5l-8-3Z'}),React.createElement('path',{d:'m9 12 2 2 4-4'})),
      onToggle:this.toggleSub(b.id), onRemove:this.removeSub(b.id),
      toggleLabel:this.tr(b.enabled?'{name} 목록 비활성화':'{name} 목록 활성화',{name:b.name}), removeLabel:this.tr('{name} 목록 삭제',{name:b.name}),
      onUpdate:this.refreshOneList(b.id),
      updateIcon:React.createElement('svg',{width:14,height:14,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round',style:b.updating?{animation:'odSpin .8s linear infinite'}:null},React.createElement('path',{d:'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5'})),
      updateTitle:this.t(b.pending?'목록을 받고 있습니다':b.updating?'업데이트 중…':'이 목록만 업데이트'),
      track:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${b.enabled?'var(--accent)':SW3}`,
      knob:`position:absolute;top:2px;left:${b.enabled?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`}));
    const blockRules=s.blockRules.map(r=>({rule:r,applying:!!pendingItems['rules:'+r],onRemove:this.rmBlockRule(r),removeLabel:this.tr('차단 규칙 {rule} 삭제',{rule:r})}));
    const allowRules=s.allowRules.map(r=>({rule:r,applying:!!pendingItems['rules:'+r],onRemove:this.rmAllowRule(r),removeLabel:this.tr('허용 규칙 {rule} 삭제',{rule:r})}));
    const ruleBadge=c=>`flex:0 0 auto;font-size:11px;font-weight:600;padding:1px 7px;border-radius:4px;border:1px solid var(--border);color:${c}`;
    const customRules=[...blockRules.map(r=>({...r,kindLabel:this.t('차단'),badge:ruleBadge('var(--block)')})),...allowRules.map(r=>({...r,kindLabel:this.t('허용'),badge:ruleBadge('var(--ok)')}))];
    const listUrls=new Set(blocklists.map(b=>b.url));
    const fileLists=srcAll.filter(r=>r.source!=='inline'&&!listUrls.has(r.source)).map(r=>({source:String(r.source),name:String(r.source).split(/[\\/]/).pop(),rulesLabel:(Number(r.rules)||0).toLocaleString(this.locale()),hitsSuffix:hitsSuffix(r.source)}));
    const totalRules=this.fmt(srcAll.length?srcAll.reduce((a,r)=>a+(Number(r.rules)||0),0):s.blocklists.filter(b=>b.enabled).reduce((a,b)=>a+b.rules,0));
    const lrSecs=Number((s.cfgRaw||{}).list_refresh_secs)||0;
    const lrPresets=[[0,'자동 갱신 끔'],[3600,'1시간마다'],[21600,'6시간마다'],[43200,'12시간마다'],[86400,'24시간마다']].map(([v,label])=>[v,this.t(label)]);
    if(!lrPresets.some(([v])=>v===lrSecs)) lrPresets.push([lrSecs,lrSecs%3600===0?this.tr('{n}시간',{n:(lrSecs/3600).toLocaleString(this.locale())}):lrSecs%60===0?this.tr('{n}분',{n:(lrSecs/60).toLocaleString(this.locale())}):this.tr('{n}초',{n:lrSecs.toLocaleString(this.locale())})]);
    const listRefreshOpts=lrPresets.map(([v,t])=>({v:String(v),t}));


    const serviceGroups={ai:'AI',cdn:'CDN',dating:'데이트',gambling:'도박',gaming:'게임',hosting:'호스팅',messenger:'메신저',privacy:'개인정보',shopping:'쇼핑',social_network:'소셜 네트워크',software:'소프트웨어',streaming:'스트리밍',other:'기타'};
    const services=s.services.map(x=>({...x,applying:!!pendingItems['services:'+x.id],
      groupLabel:this.t(serviceGroups[x.group]||x.group||'기타'),
      onToggle:this.toggleService(x.id), toggleLabel:this.tr(x.blocked?'{name} 차단 해제':'{name} 차단',{name:x.name}),
      track:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${x.blocked?'var(--block)':SW3}`,
      knob:`position:absolute;top:2px;left:${x.blocked?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`,
      rulesText:this.tr('{count}개 규칙',{count:(x.ruleCount||0).toLocaleString(this.locale())})}));
    const groupOrder=Object.keys(serviceGroups),groupRank=g=>{const i=groupOrder.indexOf(g);return i<0?groupOrder.length-1:i;};
    const serviceGroupRows=[...new Set(services.map(x=>groupOrder.includes(x.group)?x.group:'other'))].sort((a,b)=>groupRank(a)-groupRank(b)).map(g=>{
      const items=services.filter(x=>(groupOrder.includes(x.group)?x.group:'other')===g),n=items.filter(x=>x.blocked).length;
      return {key:g,label:this.t(serviceGroups[g]),items,blockedText:n?this.tr('{n}개 차단 중',{n}):''};
    });
    const safeToggles=[['safeSearch','안전 검색','Google·Bing·YouTube 강제 SafeSearch'],['safeBrowsing','세이프 브라우징','악성·피싱 도메인 보호'],['parental','자녀 보호','성인 콘텐츠 전역 차단']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s[k],
      onToggle:this.toggleSafe(k),toggleLabel:this.tr(s[k]?'{label} 끄기':'{label} 켜기',{label:this.t(label)}),
      track:`width:44px;height:26px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 44px;background:${s[k]?'var(--accent)':SW3}`,
      knob:`position:absolute;top:3px;left:${s[k]?'21px':'3px'};width:20px;height:20px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`}));


    const clients=s.clients.map(c=>({...c, applying:!!pendingItems['clients:'+c.name], idsStr:c.ids.join(', '),
      tagsArr:c.tags,blockStr:c.blockCount?this.tr('{count}개 규칙',{count:c.blockCount}):this.t('없음'),
      onRemove:this.removeClient(c.id), onToggle:this.toggleClientDisable(c.id),
      filteringEnabled:!c.disable,toggleLabel:this.tr(c.disable?'{name} 필터링 켜기':'{name} 필터링 끄기',{name:c.name}),removeLabel:this.tr('{name} 클라이언트 삭제',{name:c.name}),
      statusLabel:this.t(c.disable?'필터 꺼짐':'필터 켜짐'), statusColor:c.disable?'var(--muted)':'var(--ok)',
      track:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${!c.disable?'var(--accent)':SW3}`,
      knob:`position:absolute;top:2px;left:${!c.disable?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`}));


    const protoColor={UDP:'var(--muted)',TCP:'var(--muted)',DoH:'var(--accent)',DoH3:'var(--accent)',DoT:'var(--accent)',DoQ:'var(--violet)'};
    const upstreams=s.upstreams.map(u=>{
      // The test latency shows once: in the speed column without live traffic, in the stats line with it.
      const live=u.queries>0&&u.ewma!=null,speed=live?Math.round(u.ewma):u.latency;
      const test=u.status==='error'&&u.testError?this.tr('테스트 실패: {error}',{error:this.t(u.testError)}):u.status==='ok'&&live&&u.latency!=null?this.tr('테스트 {ms}ms',{ms:u.latency}):'';
      return {...u, onRemove:this.removeUpstream(u.id),removeLabel:this.tr('{addr} 업스트림 DNS 서버 삭제',{addr:u.addr}),
      protoColor:protoColor[u.proto]||'var(--muted)',
      latColor:speed==null?'var(--muted)':speed<20?'var(--ok)':speed<40?'var(--warn)':'var(--block)',latencyLabel:speed==null?this.t('미측정'):speed+'ms',statusLabel:this.t(u.status==='ok'?'정상':u.status==='error'?'실패':u.status==='unavailable'?'테스트 미지원':'미측정'),statusColor:u.status==='ok'?'var(--ok)':u.status==='error'?'var(--block)':'var(--muted)',
      statsLabel:[u.queries>0?this.tr('{queries} 질의 · 성공 {success}%',{queries:u.queries.toLocaleString(this.locale()),success:Math.round(u.okCount/u.queries*100)}):'',test].filter(Boolean).join(' · ')};});
    const strategies=[['parallel','병렬','모든 업스트림 DNS 서버 동시 질의, 최초 응답 채택'],['fastest','가장 빠른 서버','지연 기준 가장 빠른 서버'],['sequential','순차','앞 서버가 실패하면 다음 서버로 전환'],['roundrobin','순환 분배','요청마다 분산']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.strategy===k,onClick:this.setStrategy(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.strategy===k?'var(--accent)':'var(--border)'};background:${s.strategy===k?'var(--accent-bg)':'var(--surface)'}`}));
    const backends=[['forwarding','업스트림 서버로 전달','지정한 업스트림 DNS 서버로 질의 전달'],['recursive','재귀','루트부터 직접 해석'],['split','분할','도메인별로 전달 또는 직접 해석']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s.backend===k,onClick:this.setBackend(k),
      style:`text-align:left;padding:12px 14px;border-radius:6px;cursor:pointer;font:inherit;border:1.5px solid ${s.backend===k?'var(--accent)':'var(--border)'};background:${s.backend===k?'var(--accent-bg)':'var(--surface)'}`}));
    const dnssecTrack=`width:44px;height:26px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 44px;background:${s.dnssec?'var(--accent)':SW3}`;
    const dnssecKnob=`position:absolute;top:3px;left:${s.dnssec?'21px':'3px'};width:20px;height:20px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`;
    const authEncTrack=`width:44px;height:26px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 44px;background:${s.authEnc?'var(--accent)':SW3}`;
    const authEncKnob=`position:absolute;top:3px;left:${s.authEnc?'21px':'3px'};width:20px;height:20px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`;
    const encByIp=Object.fromEntries(s.encryptedAuthorities.map(x=>[x.addr,x.protocol==='doq'?'DoQ':'DoT']));


    const lprotoColor={Do53:'var(--muted)',DoH:'var(--accent)',DoH3:'var(--accent)',DoT:'var(--accent)',DoQ:'var(--violet)',DNSCrypt:'var(--violet)'};
    const lnSockets={Do53:'UDP · TCP',DoT:'TCP',DoH:'TCP',DoQ:'UDP',DoH3:'UDP',DNSCrypt:'UDP · TCP'};
    const lstat=Array.isArray(s.listenerStatus)?s.listenerStatus:[];
    // 행 하나는 주소 하나다. 접두사로 고르면 DoH 행에 DoH3 주소가 섞이고, 같은 프로토콜의 모든 행에 같은 목록이 나온다.
    const boundFor=(l)=>{ const key=String(l.proto).toLowerCase(); const hits=lstat.filter(x=>{const p=String(x.protocol||'');return (p===key||(key==='do53'&&p.startsWith('do53-')))&&String(x.configured)===String(l.savedAddr);}); return hits.length?this.tr('수신 중 · {bound}',{bound:[...new Set(hits.map(h=>h.bound))].join(', ')}):null; };
    const lnKinds=[['listen','DNS'],['listen_dot','DoT'],['listen_doh','DoH'],['listen_doq','DoQ'],['listen_doh3','DoH3'],['listen_dnscrypt','DNSCrypt']];
    const lnEdit=s.lnEdit;
    const listeners=s.listeners.map(l=>({...l, proto:(l.proto==='Do53'?'DNS':l.proto),
      pc:lprotoColor[l.proto]||'var(--muted)',
      sockets:lnSockets[l.proto]||'',
      connsLabel:boundFor(l)||this.t('설정됨 (bind 미확인)'),
      connsColor:boundFor(l)?'var(--ok)':'var(--muted)',
      isEditing:!!(lnEdit&&lnEdit.id===l.id),
      editKindDd:lnEdit&&lnEdit.id===l.id?this.mkDropdown('lnkind_'+l.id,lnEdit.key,lnKinds,this.setListenerEditKind):null,
      editHost:lnEdit&&lnEdit.id===l.id?lnEdit.host:'',
      editPort:lnEdit&&lnEdit.id===l.id?lnEdit.port:'',
      editLabel:this.tr('{addr} 고치기',{addr:l.savedAddr}),
      deleteLabel:this.tr('{addr} 주소 지우기',{addr:l.savedAddr}),
      onEdit:this.beginListenerEdit(l.id),
      onDelete:this.removeListenerRow(l.id)}));
    const onListenerHost=this.setListenerEditField('host'),onListenerPort=this.setListenerEditField('port');
    const lnAddDd=this.mkDropdown('lnadd',s.forms.lnKind||'listen_dot',lnKinds,this.setListenerKind);
    const bs=s.bootService||{};
    const bootSvc={supported:!!bs.supported,
      label:bs.installed?(bs.running?this.t('등록됨 · 실행 중'):this.t('등록됨 · 멈춤')):this.t('등록되지 않음'),
      installed:!!bs.installed,
      onInstall:this.setBootService('install'),onUninstall:this.setBootService('uninstall')};
    const sysAdapters=(Array.isArray(s.sysAdapters)?s.sysAdapters:[]).map(a=>({name:String(a.name||''),dnsLabel:(Array.isArray(a.dns)&&a.dns.length?a.dns.join(', '):this.t('(자동/DHCP)')),onSetLocal:this.setAdapterDns(String(a.name||'')),onRestore:this.restoreAdapterDns(String(a.name||''))}));


    // The last DNSSEC check shows on the card of the zone it was run for.
    const zoneKey=o=>String(o||'').toLowerCase().replace(/\.$/,''),dz=s.zoneDnssec&&typeof s.zoneDnssec==='object'?s.zoneDnssec:null;
    const dnssecOf=origin=>{
      if(!dz||zoneKey(dz.origin)!==zoneKey(origin))return {dnssecShown:false};
      const signed=!dz.error&&dz.signed===true,keys=Array.isArray(dz.dnskeys)?dz.dnskeys:[];
      return {dnssecShown:true,dnssecLabel:this.t(dz.error?'조회 실패':signed?'서명됨':'서명되지 않음'),dnssecColor:dz.error?'var(--block)':signed?'var(--ok)':'var(--warn)',
        dnssecDetail:dz.error?String(dz.error):this.tr('DNSKEY {keys}개 · DS {ds}',{keys:keys.length,ds:dz.ds?this.t('있음'):this.t('없음')})};
    };
    const typeColor={SOA:'var(--violet)',A:'var(--accent)',AAAA:'var(--accent)',CNAME:'var(--warn)',MX:'var(--ok)',TXT:'var(--muted)',NS:'var(--violet)'};
    const zones=s.zones.map((z,zi)=>({origin:z.origin,serial:z.serial,count:z.records.length,onAddRecord:()=>{this.setState(st=>({forms:{...st.forms,zoneName:z.origin}}),this.addRecord);},onRemoveZone:this.removeZone(z.origin),onCheckDnssec:this.checkZoneDnssec(z.origin),...dnssecOf(z.origin),
      records:z.records.map((r,ri)=>({...r,tc:typeColor[r.type]||'var(--muted)',onRemove:this.removeRecord(zi,ri),removeLabel:this.tr('{name} {type} 레코드 삭제',{name:r.name,type:r.type}),removable:r.type!=='SOA'}))}));


    const leasesV4=s.leases.v4, leasesV6=s.leases.v6;
    const dhcpOff=(s.cfgRaw||{}).dhcp_enable===false;


    const exPanel=this.explainEl(s.pageExplain);
    const hasExPanel=!!s.pageExplain;


    const cself=s.cluster.self;
    const clusterSelfDetail=[typeof cself.version==='string'?this.tr('버전 {value}',{value:cself.version}):null,cself.term!=null?this.tr('현재 임기 {value}',{value:cself.term}):null,cself.leader?this.tr('리더 {value}',{value:cself.leader}):null,cself.listeners!=null?this.tr('서비스 주소 {count}개',{count:this.fmt(cself.listeners)}):null].filter(Boolean).join(' · ')||this.t('클러스터 정보가 없습니다');
    const clusterHealthy=cself.healthy===true;
    const clusterCanPropose=s.authRole==='admin'&&cself.role==='leader';
    const roleNames={leader:this.t('리더'),follower:this.t('팔로워'),candidate:this.t('후보'),standalone:this.t('단독 실행'),unknown:this.t('알 수 없음')};
    // 버전이 다른 노드는 응답하더라도 서로의 클러스터 메시지를 버리므로, 응답 여부보다 먼저 알린다.
    const peers=s.cluster.peers.map(p=>{
      const otherVersion=typeof p.version==='string'&&typeof cself.version==='string'&&p.version!==cself.version;
      return {...p,role:roleNames[p.role]||p.role,
        dot:otherVersion?'var(--warn)':p.healthy===true?'var(--ok)':p.healthy===false?'var(--block)':'var(--muted)',
        label:this.t(otherVersion?'버전이 다릅니다':p.healthy===true?'정상':p.healthy===false?'응답 없음':'상태 불명'),
        labelColor:otherVersion?'var(--warn)':p.healthy===true?'var(--ok)':p.healthy===false?'var(--block)':'var(--muted)',
        versionLabel:typeof p.version==='string'?p.version:'—',
        rttLabel:p.rtt!=null?(p.rtt+'ms'):'—'};
    });


    const roleColor={admin:'var(--violet)',readonly:'var(--muted)'};
    const tokens=s.tokens.map(t=>({...t, onRemove:this.removeToken(t.id),removeLabel:this.tr('{name} 삭제',{name:t.name||this.t('접근 토큰')}),
      rc:roleColor[t.role], roleLabel:this.t(t.role==='admin'?'관리자':'읽기 전용')}));
    const jobStatus={done:[this.t('완료'),'var(--ok)','var(--ok-bg)'],running:[this.t('진행 중'),'var(--accent)','var(--accent-bg)'],failed:[this.t('실패'),'var(--block)','var(--block-bg)']};
    const jobKinds={'refresh-lists':this.t('필터 목록 전체 갱신'),'refresh-list':this.t('필터 목록 개별 갱신'),'add-list':this.t('필터 목록 추가'),'update-check':this.t('업데이트 확인'),'update-apply':this.t('업데이트 설치'),'update-rollback':this.t('이전 버전으로 되돌리기')};
    const updateView=this.updateModel();
    const jobs=s.jobs.map(j=>{const st=jobStatus[j.status]||[j.status||this.t('알 수 없음'),'var(--muted)','var(--surface2)'];return {...j,kindLabel:jobKinds[j.kind]||j.kind,createdLabel:this.relTime(j.created),stLabel:st[0],stColor:st[1],stBg:st[2]};});
    const diff=s.diff;
    const sec=s.security;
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
      const row={label:this.fieldText(fd,'label')||this.t(label),help:this.settingHelp(fd)};
      if(!units.length)return {...row,unit:this.unitLabel(unit),value:(c[sk]==null?'':String(c[sk])),onInput:this.setCfgNum(sk,ck)};
      const u=this.unitInput(ck,units,c[sk],(n)=>{this.setState(state=>({cfg:{...state.cfg,[sk]:n==null?'':n}}));if(n!=null)this.stageConfig({[ck]:n});});
      return {...row,unit:'',value:u.value,onInput:u.onInput,onBlur:u.onBlur,unitDd:u.unitDd};
    });
    const blockModes=[['nxdomain','NXDOMAIN','존재하지 않는 도메인으로 응답'],['zero_ip','영 주소','0.0.0.0 / :: 로 응답'],['refused','REFUSED','질의 자체를 거부']].map(([m,label,desc])=>({m,label:this.t(label),desc:this.t(desc),on:c.blockMode===m,onClick:this.setBlockMode(m),
      style:`flex:1;text-align:left;padding:11px 13px;border-radius:3px;cursor:pointer;font:inherit;border:1.5px solid ${c.blockMode===m?'var(--accent)':'var(--border)'};background:${c.blockMode===m?'var(--accent-bg)':'var(--surface)'}`}));
    const mkSw=(on)=>({track:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${on?'var(--accent)':SW3}`,knob:`position:absolute;top:2px;left:${on?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`});
    const boolSpec=[
      ['cacheEnabled','응답 캐시','해석 결과를 캐싱해 반복 질의를 가속','cache_enabled'],
      ['edns','EDNS(0)','확장 DNS 옵션 지원','edns_buffer_size',en=>en?1232:0],
      ['prefetch','만료 전 사전 갱신','인기 레코드를 만료 전 미리 갱신','prefetch'],
      ['serveStale','만료된 캐시 응답 제공','업스트림 DNS 서버 장애 시 만료된 캐시 응답 제공','serve_stale_secs',en=>en?86400:0],
      ['serveStaleRefresh','만료 응답 제공 후 즉시 갱신','만료 응답을 먼저 제공하고 별도 작업으로 갱신','serve_stale_refresh'],
      ['shardedCache','분할 캐시','응답 캐시를 여러 구역으로 나눠 동시 처리 성능 향상','sharded_cache'],
      ['rrsetRoundrobin','RRSet 순환 분배','응답 레코드 순서 회전','rrset_roundrobin'],
      ['aggressiveNsec','NSEC 기반 부재 응답 재사용','검증한 NSEC 범위를 이용해 존재하지 않는 이름에 즉시 응답','aggressive_nsec'],
      ['dnssecStrict','엄격한 DNSSEC 검증','서명 검증에 실패한 응답을 SERVFAIL로 거부','dnssec_strict'],
      ['denyAny','ANY 질의 거부','ANY 타입 질의 차단','deny_any'],
      ['minimalResponses','최소 응답','부가 섹션 최소화','minimal_responses'],
      ['hardenBelowNx','존재하지 않는 이름의 하위 질의 차단','존재하지 않는 것으로 확인된 이름 아래의 질의를 업스트림 서버로 보내지 않음','harden_below_nxdomain'],
      ['rebindProtection','DNS 리바인딩 보호','공개 도메인의 응답에 포함된 사설·루프백 주소 제거','rebind_protection'],
      ['hideIdentity','신원 숨김','CHAOS id.server 차단','hide_identity'],
      ['hideVersion','버전 숨김','CHAOS version.bind 차단','hide_version'],
      ['trackRuleHits','규칙별 적중 횟수 기록','규칙별 적중 횟수','track_rule_hits']
    ];
    const cfgToggles=boolSpec.map(([sk,label,desc,ck,toCfg])=>{const on=!!c[sk];const sw=mkSw(on);return {label:this.t(label),desc:this.t(desc),on,toggleLabel:this.tr(on?'{label} 끄기':'{label} 켜기',{label:this.t(label)}),onToggle:this.toggleCfgKey(sk,ck,toCfg),track:sw.track,knob:sw.knob};});

    const cfgRaw=s.cfgRaw||{};
    const NL=String.fromCharCode(10);
    const splitDef=String(cfgRaw.split_default||'forward').toLowerCase();
    const sdBtn=(val,label)=>({label,onClick:this.setSplitDefault(val),style:`flex:1;padding:9px 12px;border-radius:3px;cursor:pointer;font:inherit;font-size:12.5px;font-weight:600;border:1px solid ${splitDef===val?'var(--accent)':'var(--border)'};background:${splitDef===val?'var(--accent-bg)':'var(--surface)'};color:${splitDef===val?'var(--accent)':'var(--fg2)'}`});
    const splitDefaultBtns=[sdBtn('forward','업스트림 서버로 전달'),sdBtn('recurse','재귀')];
    const splitRecurseValue=Array.isArray(cfgRaw.split_recurse)?cfgRaw.split_recurse.join(NL):'';
    const splitForwardValue=Array.isArray(cfgRaw.split_forward)?cfgRaw.split_forward.join(NL):'';
    const _built=this.buildSchemaGroups();
    const _sg=_built.groups;
    const schemaElsewhere=_built.elsewhere;
    const _searching=(s.forms.cfgSearch||'').trim().length>0;
    const _cats=_sg.map(g=>g.name);
    let _activeCat=s.cfgCat; if(_cats.indexOf(_activeCat)<0)_activeCat=_cats[0]||'';
    const schemaCats=_sg.map(g=>({name:g.name,optLabel:this.tr('{name} · {count}개',{name:g.name,count:g.fields.length.toLocaleString(this.locale())})}));
    const schemaShown=(_searching?_sg:_sg.filter(g=>g.name===_activeCat)).map(g=>({name:g.name,fields:g.fields,showHeader:_searching}));
    const schemaCount=_sg.reduce((a,g)=>a+g.fields.length,0);
    const schemaHasElsewhere=schemaElsewhere.length>0;
    const schemaNoMatch=_searching&&schemaCount===0&&!schemaHasElsewhere;
    const auditRows=(s.audit||[]).slice(0,100);
    const report=s.filterReport||{};
    const rewriteRows=(Array.isArray(s.rewrites)?s.rewrites:[]).map(row=>({...row,applying:!!(s.pendingItems||{})['rewrites:'+row.domain],onRemove:this.removeRewrite(row.domain),removeLabel:this.tr('{name} 재작성 규칙 삭제',{name:row.domain})}));
    const pluginRows=(Array.isArray(s.filterPlugins)?s.filterPlugins:[]).map(row=>({name:String(row.name||''),eval:Number(row.eval)||0,evalLabel:(Number(row.eval)||0).toLocaleString(this.locale()),error:Number(row.error)||0,errorLabel:(Number(row.error)||0).toLocaleString(this.locale()),block:Number(row.block)||0,blockLabel:(Number(row.block)||0).toLocaleString(this.locale()),latency:(Number(row.latency_us)||0).toLocaleString(this.locale())+'µs',healthColor:(Number(row.error)||0)>0?'var(--warn)':'var(--ok)'}));
    const skipNames={unsupported_modifier:'지원하지 않는 수식어',invalid_regex:'잘못된 정규식',invalid_pattern:'잘못된 패턴',not_applicable:'DNS와 관계없는 규칙'};
    const skipCount=v=>v&&typeof v==='object'?Object.values(v).reduce((a,n)=>a+(Number(n)||0),0):Number(v)||0;
    const skipReasons=Object.entries(report.skip_reasons&&typeof report.skip_reasons==='object'?report.skip_reasons:{}).filter(([,v])=>skipCount(v)>0).map(([k,v])=>this.t(skipNames[k]||k)+' '+skipCount(v).toLocaleString(this.locale())).join(', ');
    const skippedN=Number(report.rules_skipped)||0;
    const skipText=skippedN?this.tr('규칙 {n}개를 적용하지 못했습니다',{n:skippedN.toLocaleString(this.locale())})+(skipReasons?': '+skipReasons:''):'';
    const access=s.access&&typeof s.access==='object'?s.access:{};
    const accessAllowedRows=(Array.isArray(access.allowed)?access.allowed:[]).map(value=>({value:String(value)}));
    const accessBlockedRows=(Array.isArray(access.blocked)?access.blocked:[]).map(value=>({value:String(value)}));
    const accessDroppedRows=(Array.isArray(access.dropped)?access.dropped:[]).map(value=>({value:String(value)}));
    const accessHostRows=(Array.isArray(access.refused_domains)?access.refused_domains:[]).map(value=>({value:String(value)}));
    const accessUnlisted=['allow','deny','drop'].includes(access.unlisted)?access.unlisted:'';
    const accessUnlistedLabel=accessUnlisted==='drop'?this.t('응답하지 않음'):accessUnlisted==='deny'?this.t('거부로 응답 (REFUSED)'):accessUnlisted==='allow'?this.t('허용됨'):'';
    const accessUnlistedColor=accessUnlisted==='drop'?'var(--block)':accessUnlisted==='deny'?'var(--warn)':'var(--ok)';
    const revocation=s.revocation&&typeof s.revocation==='object'?s.revocation:null;
    const revocationError=!!(revocation&&revocation.error),revocationChecked=!!revocation&&!revocationError;
    const revocationRevoked=!!(revocationChecked&&revocation.revoked===true);
    const revocationLabel=!revocation?this.t('확인 전'):revocationError?this.t('확인 실패'):revocationRevoked?this.t('폐기됨'):this.t('폐기되지 않음');
    const revocationColor=revocationError||revocationRevoked?'var(--block)':revocationChecked?'var(--ok)':'var(--muted)';
    const revocationDetail=!revocation?this.t('인증서 체인 PEM을 선택해 OCSP와 CRL 상태를 확인하세요.'):revocationError?String(revocation.error):this.tr('OCSP 주소 {ocsp}개 · CRL 주소 {crl}개',{ocsp:Array.isArray(revocation.ocsp_urls)?revocation.ocsp_urls.length:0,crl:Array.isArray(revocation.crl_urls)?revocation.crl_urls.length:0});

    return {
      isLists:v==='lists', isServices:v==='services', isClients:v==='clients',
      isUpstreams:v==='upstreams', isEncryption:v==='encryption', isZones:v==='zones',
      isDhcp:v==='dhcp', isExplain:v==='explain', isCluster:v==='cluster', isOperations:v==='operations', isSettings:v==='settings',quickSettingsOpen:s.quickSettingsOpen,quickSettingsRotation:s.quickSettingsOpen?180:0,toggleQuickSettings:this.toggleQuickSettings,
      isAccount:v==='account', isTokens:v==='tokens', readOnly:s.authRole==='readonly', mutationBusy:Object.keys(s.mutationPending||{}).length>0,activityShown:s.filterApplying||Object.keys(s.mutationPending||{}).length>0,activityLabel:this.t(s.filterApplying?'필터 적용 중…':'처리 중…'),
      dd:this.ddSet(), ddPopStyle:`position:fixed;top:${s.ddRect.y+6}px;left:${Math.max(8,Math.min(s.ddRect.x,(s.vw||1280)-Math.max(s.ddRect.w,160)-8))}px;min-width:${Math.max(s.ddRect.w,160)}px;max-height:260px;overflow:auto;z-index:71;background:var(--surface2);border:1px solid var(--border);border-radius:4px;box-shadow:0 16px 40px rgba(40,33,20,.22);padding:6px;animation:odSlideIn .12s ease`, ddOptions:s.ddOptions||[], dropdownOpen:!!s.dropdown, closeDropdown:this.closeDropdown,

      blocklists, fileLists, customRules, totalRules,
      listsEmpty:!blocklists.length&&!fileLists.length&&!pluginRows.length, hasCustomRules:customRules.length>0,
      hasClients:clients.length>0,  hasPeers:peers.length>0, hasTokens:tokens.length>0,
      hasLeasesV4:leasesV4.length>0, hasLeasesV6:leasesV6.length>0, reservationsAvailable:s.reservationsAvailable===true, reservationsUnavailable:s.reservationsAvailable===false, reservationsEmpty:s.reservationsAvailable===true&&s.reservations.length===0,
      leaseV4Empty:dhcpOff?this.t('이 서버의 DHCP가 꺼져 있습니다.'):this.t('임대 중인 IPv4 주소가 없습니다.'),
      leaseV6Empty:dhcpOff?this.t('이 서버의 DHCP가 꺼져 있습니다.'):this.t('임대 중인 IPv6 주소가 없습니다.'),
      addSub:this.addSub, addBlockRule:this.addBlockRule, addAllowRule:this.addAllowRule,
      addCustomRule:this.addCustomRule,
      ruleSegBlock:`padding:8px 14px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:12.5px;font-weight:${s.forms.ruleType==='block'?'700':'500'};background:${s.forms.ruleType==='block'?'var(--block)':'transparent'};color:${s.forms.ruleType==='block'?'var(--on-accent)':'var(--muted)'}`,
      ruleSegAllow:`padding:8px 14px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:12.5px;font-weight:${s.forms.ruleType==='allow'?'700':'500'};background:${s.forms.ruleType==='allow'?'var(--ok)':'transparent'};color:${s.forms.ruleType==='allow'?'var(--on-accent)':'var(--muted)'}`,
      setRuleBlock:this.setRuleType('block'), setRuleAllow:this.setRuleType('allow'),
      rulePlaceholder:s.forms.ruleType==='allow'?'@@||cdn.example.com^':'||ads.example.com^',
      refreshLists:this.refreshLists,
      listRefreshOpts, listRefreshSel:String(lrSecs), setListRefresh:this.schemaSetNum('list_refresh_secs'),
      listRefreshDD:this.mkDropdown('listRefresh',String(lrSecs),lrPresets.map(([v,t])=>[String(v),t]),(v)=>{this.setCfgRaw('list_refresh_secs',Number(v));this.cfgQueue({list_refresh_secs:Number(v)});}),
      tokRoleDD:this.mkDropdown('tokRole',s.forms.tokRole||'readonly',[['readonly','읽기 전용'],['admin','관리자']],(v)=>this.setForm('tokRole',v)),
      listBtnLabel:this.t(s.listsUpdating?'업데이트 중…':'전체 업데이트'),
      listBtnIcon:React.createElement('svg',{width:14,height:14,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.8,'strokeLinecap':'round','strokeLinejoin':'round',style:s.listsUpdating?{animation:'odSpin .8s linear infinite'}:null},React.createElement('path',{d:'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5'})),

      serviceGroupRows, safeToggles,

      clients, addClient:this.addClient,

      upstreams, strategies, backends, dnssec:s.dnssec, dnssecTrack, dnssecKnob, toggleDnssec:this.toggleDnssec, authEnc:s.authEnc, authEncTrack, authEncKnob, toggleAuthEnc:this.toggleAuthEnc, addUpstream:this.addUpstream,testUpstreams:this.testUpstreams,

      rootServers:s.rootServers.map(r=>{const sw=mkRootSw(r.enabled);return {...r,enc:encByIp[r.ip]||'',onToggle:this.toggleRoot(r.id),toggleLabel:this.tr(r.enabled?'{name} 비활성화':'{name} 활성화',{name:r.name}),track:sw.track,knob:sw.knob,canRemove:!r.canonical,onRemove:this.removeRoot(r.id),removeLabel:this.tr('{addr} 주소 지우기',{addr:r.ip})};}),
      rootActiveLabel:this.tr('{count}개 활성',{count:s.rootServers.filter(r=>r.enabled).length}), addRoot:this.addRoot, isRecursive:s.backend==='recursive'||s.backend==='split', isForwarding:s.backend==='forwarding'||s.backend==='split',
      isSplit:s.backend==='split', splitDefaultBtns, splitRecurseValue, splitForwardValue, onSplitRecurse:this.schemaSetArr('split_recurse'), onSplitForward:this.schemaSetArr('split_forward'), onSplitRecurseBlur:this.schemaCommitArr('split_recurse'), onSplitForwardBlur:this.schemaCommitArr('split_forward'),

      listeners, lnAddDd, addListener:this.addListener, onListenerHost, onListenerPort, saveListenerEdit:this.saveListenerEdit, cancelListenerEdit:this.cancelListenerEdit,
      sysAdapters, bootSvc, sysPlatform:String(s.sysPlatform||''), refreshAdapters:()=>{this.loadAdapters();this.loadBootService();}, fwAllowPort:this.fwAllowPort, fwRemovePort:this.fwRemovePort,
      upd:updateView.upd,updateBanner:updateView.banner,updateBannerAction:updateView.bannerAction,goUpdate:this.goUpdate,
      flushCache:this.flushCache,downloadBackup:this.downloadBackup,onRestoreFile:this.onRestoreFile,restoreBackup:this.restoreBackup,restoreReady:!!this._restoreBackup,restoreFileName:localizedForms.restoreFileName,
      rewriteRows,hasRewrites:rewriteRows.length>0,addRewrite:this.addRewrite,skipText,
      pluginRows,
      accessAllowedRows,accessBlockedRows,accessDroppedRows,accessHostRows,hasAccessAllowed:accessAllowedRows.length>0,hasAccessBlocked:accessBlockedRows.length>0,hasAccessDropped:accessDroppedRows.length>0,hasAccessHosts:accessHostRows.length>0,hasAccessUnlisted:accessUnlisted!=='',accessUnlistedLabel,accessUnlistedColor,revocationLabel,revocationColor,revocationDetail,checkTlsRevocation:this.checkTlsRevocation,
      cert:{...s.cert,domain:this.t(s.cert.domain),daysLeftLabel:this.t(s.cert.daysLeftLabel)}, uploadCert:this.uploadCert, requestAcme:this.requestAcme, onCertFile:this.onCertFile,
      clientSetup:this.clientSetupView(s.clientSetup),makeStamps:this.makeStamps,appleProfileDoh:this.appleProfileDoh,appleProfileDot:this.appleProfileDot,

      zones, addRecord:this.addRecord,createZone:this.createZone,

      leasesV4, leasesV6,
      reservations: s.reservations.map(r=>({...r, hostLabel:(r.hostname||'—'), onRemove:this.removeReservation(r.identity),removeLabel:this.tr('{name} DHCP 예약 삭제',{name:r.identity})})), addReservation:this.addReservation,

      runExplain:this.runExplain, exPanel, hasExPanel,

      cself, peers, clusterPropose:this.clusterPropose,hasRaftKey:!!(s.cluster.identity&&s.cluster.identity.public_key),raftKey:(s.cluster.identity&&s.cluster.identity.public_key)||'',hasRaftPeerEntry:!!(s.cluster.identity&&s.cluster.identity.peer_entry),raftPeerEntry:(s.cluster.identity&&s.cluster.identity.peer_entry)||'',copyRaftPeerEntry:this.copyRaftPeerEntry,clusterSelfDetail,clusterHealthy,clusterHealthLabel:this.t(clusterHealthy?'정상':'상태 불명'),clusterHealthColor:clusterHealthy?'var(--ok)':'var(--muted)',clusterCanPropose,clusterProposeStyle:`padding:8px 15px;border-radius:3px;border:0;background:${clusterCanPropose?'var(--violet)':'var(--surface3)'};color:${clusterCanPropose?'var(--on-accent)':'var(--muted)'};font:inherit;font-size:12.5px;font-weight:700;cursor:${clusterCanPropose?'pointer':'not-allowed'}`,

      cfgNums, blockModes, cfgToggles,hasConfigDraft:Object.keys(s.configDraft||{}).length>0,configDraftCount:Object.keys(s.configDraft||{}).length.toLocaleString(this.locale()),configDraftNames:this.configLabels(Object.keys(s.configDraft||{})).join(', '),applyConfigDraft:this.applyConfigDraft,discardConfigDraft:this.discardConfigDraft,
      schemaShown, schemaCount, schemaElsewhere, schemaHasElsewhere, schemaNoMatch,
      cfgCatDD:this.mkDropdown('cfgCat',_activeCat,_cats.map(c=>[c,c]),(v)=>this.setState({cfgCat:v})),
      revealToken:this.revealToken, tokenReveal:s.account.tokenReveal,
      tokenValue:this.maskToken(),
      copyToken:this.copyToken, changePw:this.changePw, accountUser:s.account.user,
      tokens,addToken:this.addToken,jobs,hasTokenSecret:!!s.tokenSecret,tokenSecret:s.tokenSecret||'',copyNewToken:this.copyNewToken,
      auditRows,hasAudit:auditRows.length>0,refreshAudit:()=>this.loadAudit(),
      validateConfig:this.validateConfig, diffConfig:this.diffConfig, applyConfig:this.applyConfig, rollbackConfig:this.rollbackConfig,
      configValid:s.configValid,diff,sec,secRate:String(sec.rateLimit),secAclAllow:String(sec.aclAllow),secAclDeny:String(sec.aclDeny),
      setSecRate:this.setSecurity('rateLimit'), setAclAllow:this.setSecurity('aclAllow'), setAclDeny:this.setSecurity('aclDeny'),
      commitSecRate:this.commitSecurity('rateLimit'), commitAclAllow:this.commitSecurity('aclAllow'), commitAclDeny:this.commitSecurity('aclDeny'),
      toggleAnon:this.toggleSecBool('anonymize'), toggleQl:this.toggleSecBool('querylog'),
      secAnon:!!sec.anonymize,secQl:!!sec.querylog,anonTrack:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${sec.anonymize?'var(--accent)':SW3}`,
      anonKnob:`position:absolute;top:2px;left:${sec.anonymize?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`,
      qlTrack:`width:38px;height:22px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 38px;background:${sec.querylog?'var(--accent)':SW3}`,
      qlKnob:`position:absolute;top:2px;left:${sec.querylog?'18px':'2px'};width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`
    };
  }
  drawerBodyEl(){ return this.explainEl(this.state.drawer); }
  // 진단 값은 고정 문구('활성' 등)와 서버가 만든 문장이 섞여 온다. 서버가 답 목록 끝에
  // 붙이는 "외 N개" 태그는 사전 키로 그대로 잡히지 않으므로 갯수를 떼어 옮긴다.
  explainValue(v){
    const s=String(v==null?'':v),m=s.match(/^(.*)외 (\d+)개$/);
    return m?m[1]+this.tr('외 {count}개',{count:m[2]}):this.t(s);
  }
  explainEl(d){
    if(!d) return null;
    const R=React.createElement;
    const mono='var(--font-mono)';
    const sec=(label,...extra)=>R('div',{style:{display:'flex',alignItems:'baseline',gap:8,margin:'22px 0 4px',fontSize:12,fontWeight:600,color:'var(--muted)'}},label,...extra);
    const row=(key,...cells)=>R('div',{key,style:{display:'flex',alignItems:'baseline',gap:12,padding:'9px 0',borderBottom:'1px solid var(--border)'}},...cells);
    const head=R('div',{},
      R('div',{style:{fontFamily:mono,fontSize:15,fontWeight:600,color:'var(--fg)',wordBreak:'break-all'}},d.qname),
      R('div',{style:{marginTop:4,fontSize:12,color:'var(--muted)'}},R('span',{style:{fontFamily:mono}},d.qtype),' · ',d.client)
    );
    const da=this.domainAction(d.qname,d.decision),cBlocked=this.clientBlocked(d.client);
    const actBtn=(label,color,onClick)=>R('button',{className:'od-btn',onClick,style:{color}},label);
    const verdict=R('div',{style:{display:'flex',flexWrap:'wrap',alignItems:'center',gap:'8px 12px',marginTop:16,padding:'10px 0',borderTop:'1px solid var(--border)',borderBottom:'1px solid var(--border)'}},
      R('div',{'data-mkv':'',style:{display:'flex',alignItems:'baseline',gap:12,flex:'1 1 auto'}},
        R('span',{style:{fontSize:12,fontWeight:600,color:'var(--muted)'}},this.t('상태')),
        R('span',{style:{display:'flex',alignItems:'baseline',gap:12}},
          R('span',{style:{fontSize:15,fontWeight:600,color:d.decisionColor}},this.t(d.decisionLabel)),
          R('span',{style:{fontFamily:mono,fontSize:12.5,color:'var(--fg2)'}},d.rcode))),
      R('div',{className:'od-actions'},
        actBtn(da.label, da.lift?'var(--ok)':'var(--block)', this.runDomainAction(d.qname, d.decision)),
        // An anonymized address names no client, so a rule on it would block nobody.
        this.state.security.anonymize
          ? R('button',{className:'od-btn',disabled:true,title:this.t('익명화된 주소')},this.t('클라이언트 차단'))
          : actBtn(this.t(cBlocked?'클라이언트 차단 해제':'클라이언트 차단'), cBlocked?'var(--ok)':'var(--warn)', this.toggleBlockClient(d.client)))
    );
    const stages=R('div',{},sec(this.t('상세')),
      ...d.stages.map((st,i)=>row(i,
        R('span',{style:{flex:'1 0 auto',fontSize:13,color:'var(--fg)'}},this.t(st.label)),
        R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--fg2)',textAlign:'right',minWidth:0,maxWidth:240,wordBreak:'break-word'}},this.explainValue(st.val))
      ))
    );
    // Only the query diagnostics panel asks for a live answer; a log entry shows what was recorded.
    const rv=d.resolved;
    const rvRows=rv&&Array.isArray(rv.answers)?rv.answers:[];
    const answers=rv&&R('div',{},
      sec(this.t('실제 응답'),
        rv.elapsed_ms!=null?R('span',{style:{fontWeight:400}},rv.elapsed_ms+'ms'):null,
        R('span',{style:{flex:1}}),
        rv.authentic_data?R('span',{style:{color:'var(--ok)'}},'AD'):null,
        rv.rcode?R('span',{style:{fontFamily:mono,fontWeight:400,color:'var(--fg2)'}},rv.rcode):null
      ),
      rv.error?R('div',{style:{fontSize:12.5,color:'var(--block)'}},String(rv.error))
      :rvRows.length===0?R('div',{style:{fontSize:12.5,color:'var(--muted)'}},this.t('응답 레코드가 없습니다'))
      :R('div',{},...rvRows.map((a,i)=>row(i,
          R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--muted)',minWidth:52}},String(a.type||'')),
          R('span',{style:{flex:1,fontFamily:mono,fontSize:12.5,color:'var(--fg)',wordBreak:'break-all'}},String(a.data||'')),
          R('span',{style:{fontFamily:mono,fontSize:12,color:'var(--muted)'}},a.ttl!=null?a.ttl+'s':'')
        )))
    );
    return R('div',{},head,verdict,stages,answers||null);
  }
}
return Component;
}
