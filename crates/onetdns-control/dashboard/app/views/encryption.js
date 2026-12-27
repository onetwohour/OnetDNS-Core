// 대시보드를 IP 로 열었으면 그 주소를 클라이언트 접속 주소의 기본값으로 쓴다. 루프백은 다른 기기가 쓸 수 없다.
function pageAddress(){
  try{const host=window.location.hostname.replace(/^\[|\]$/g,'');
    if(host==='::1'||host.startsWith('127.'))return '';
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)||host.includes(':')?host:'';}catch(e){return '';}
}
// The client setup inputs last used in this browser, so the stamps can be made again after a reload.
const CLIENT_SETUP_KEY = 'onetdns_client_setup';
function clientSetupForms(){
  let saved=null;
  try{saved=JSON.parse(localStorage.getItem(CLIENT_SETUP_KEY)||'null');}catch(e){}
  const text=v=>typeof v==='string'?v:'';
  if(!saved||typeof saved!=='object')return {setupAddress:pageAddress(),setupHost:'',setupSsids:''};
  return {setupAddress:text(saved.address),setupHost:text(saved.hostname),setupSsids:text(saved.ssids)};
}

class EncryptionView extends View {
  icon='lock';
  reads=['/v1/tls'];
  title(){ return this.t('암호화 전송'); }
  subtitle(){ return this.t('암호화 DNS'); }
  help(){ return this.t('암호화 DNS와 인증서'); }
  initial(){
    return {
      listeners:[],listenerStatus:[],cert:{configured:false,domain:'미설정',daysLeft:null,daysLeftLabel:'—',valid:null},clientSetup:null,
      revocation:null,lnEdit:null,
      forms:{acmeMethod:'DNS-01',acmeDomain:'',certPem:'',keyPem:'',certFileName:'fullchain.pem 선택…',keyFileName:'privkey.pem 선택…',revocationPem:'',revocationFileName:'fullchain.pem 선택…',...clientSetupForms(),setupToken:''}
    };
  }
  load(){ return [this.loadTls()]; }
  // A path token in the form means a device is being set up, so a failure is shown.
  loadOpen(){ this.loadListenerStatus();if(this.state.authRole==='admin')this.loadClientSetup(!this.clientSetupBody().token); }
  // A saved certificate is served once the listeners reload, which the config read follows.
  configRead(){ this.loadListenerStatus();this.loadTls(); }
  fromConfig(c){
    const kinds=[['listen','Do53'],['listen_dot','DoT'],['listen_doh','DoH'],['listen_doq','DoQ'],['listen_doh3','DoH3'],['listen_dnscrypt','DNSCrypt']];
    return {listeners:kinds.flatMap(([key,proto])=>settingList(c[key]).map(value=>({id:`${key}-${String(value)}`,proto,key,addr:String(value),savedAddr:String(value),enabled:true,conns:null})))};
  }
  async loadTls(){const r=await this.apiGet('/v1/tls');if(!(r.ok&&r.body))return false;const configured=!!r.body.configured;const admin=this.state.authRole==='admin';this.setState({cert:{configured,domain:!configured?'미설정':admin?'검증 대기':'설정됨',daysLeft:null,daysLeftLabel:'—',valid:null}});if(configured&&admin)this.validateTls();return true;}
  checkTlsRevocation=async()=>{const pem=String(this.state.forms.revocationPem||'').trim();if(!pem)return this.toastMsg('폐기 상태를 확인할 인증서 체인 PEM을 먼저 선택하세요',true);const r=await this.apiSend('/v1/tls/revocation-check','POST',{certificate_chain:pem});this.setState({revocation:r.ok?r.body:{error:this.errorText(r)}});this.toastMsg(r.ok?'인증서 폐기 상태를 확인했습니다':'인증서 폐기 상태 확인 실패',!r.ok);};
  validateTls=async()=>{
    const r=await this.apiSend('/v1/tls/validate','POST');
    if(r.ok&&r.body){
      const x=r.body;
      const names=Array.isArray(x.sans)&&x.sans.length?x.sans.join(', '):(x.subject||'SAN 없음');
      this.setState({cert:{configured:true,valid:x.material_valid===true,domain:names,daysLeft:x.days_left==null?null:Number(x.days_left),daysLeftLabel:x.days_left==null?'—':this.tr('{count}일',{count:Number(x.days_left).toLocaleString(this.app.language.locale())})}});
      // 카드에는 이름과 남은 날만 들어간다. 판정과 그 이유는 알림으로 알려야 사라지지 않는다.
      if(x.material_valid!==true){const problems=[x.all_times_valid===false&&this.t('유효 기간 밖'),x.chain_links_valid===false&&this.t('체인 연결 불일치'),x.chain_constraints_valid===false&&this.t('체인 제약 위반')].filter(Boolean).join(', ');this.toastMsg(this.tr('인증서 문제: {problems}',{problems}),true);}
    }else{this.setState(s=>({cert:{...s.cert,valid:false,domain:'검증 실패',daysLeft:null,daysLeftLabel:'—'}}));this.toastMsg(this.tr('인증서 검증 실패: {error}',{error:this.errorText(r)}),true);}
  };
  // The path token is sent when given, and rememberClientSetup never keeps it.
  clientSetupBody(){const f=this.state.forms,token=String(f.setupToken||'').trim();return {address:String(f.setupAddress||'').trim(),hostname:String(f.setupHost||'').trim(),...(token?{token}:{})};}
  /** Client setup for the device a path token is issued to. */
  setUpWithToken(token){this._focusToken=true;this.app.setForm('setupToken',token);this.app.go('encryption')();}
  updated(){if(!this._focusToken)return;this._focusToken=false;const input=document.querySelector('[data-k="setupToken"]');if(input)input.focus();}
  rememberClientSetup(){
    const f=this.state.forms;
    try{localStorage.setItem(CLIENT_SETUP_KEY,JSON.stringify({address:String(f.setupAddress||''),hostname:String(f.setupHost||''),ssids:String(f.setupSsids||'')}));}catch(e){}
  }
  // `quiet` is for opening the page: a failure then leaves the section empty instead of raising a toast.
  // A result is shown only for the inputs it was made from, and only the latest request's.
  async loadClientSetup(quiet){
    const body=this.clientSetupBody(),run=this._setupRun=(this._setupRun||0)+1;
    // A token just issued is listed once its change reaches the filter.
    if(body.token)await this.app.api.filterSettled();
    const r=await this.apiSend('/v1/client-setup/stamps','POST',body);
    if(r.stale||run!==this._setupRun)return;
    if(!(r.ok&&r.body&&typeof r.body==='object')){if(!quiet){this.setState({clientSetup:null});this.toastMsg(this.tr('스탬프를 만들지 못했습니다: {error}',{error:this.errorText(r)}),true);}return;}
    if(quiet&&!(Array.isArray(r.body.stamps)&&r.body.stamps.length))return;
    if(!quiet)this.rememberClientSetup();
    this.setState({clientSetup:{body:JSON.stringify(body),result:r.body}});
  }
  makeStamps=()=>this.loadClientSetup(false);
  copyStamp=async(stamp)=>{if(await this.copy(stamp))this.toastMsg('스탬프를 복사했습니다');};
  copyUrl=async(url)=>{if(await this.copy(url))this.toastMsg('주소를 복사했습니다');};
  appleProfile=async(protocol)=>{
    const ssids=String(this.state.forms.setupSsids||'').split(',').map(name=>name.trim()).filter(Boolean);
    const r=await this.apiSend('/v1/client-setup/apple-profile','POST',{...this.clientSetupBody(),protocol,ssids},{binary:true});
    if(!(r.ok&&r.body instanceof Uint8Array))return this.toastMsg(this.tr('프로필을 만들지 못했습니다: {error}',{error:this.errorText(r)}),true);
    this.rememberClientSetup();
    try{const blob=new Blob([r.body],{type:'application/x-apple-aspen-config'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='onetdns-'+protocol+'.mobileconfig';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
    catch(e){return this.toastMsg('프로필 파일을 저장하지 못했습니다',true);}
    // 이 컴퓨터가 믿지 않는 인증서면 프로필에 루트 인증서가 들어가고, 기기에서 따로 신뢰를 켜야 한다.
    // A signed profile carries the plist as is, so the same search reads both forms.
    this.toastMsg(new TextDecoder().decode(r.body).includes('com.apple.security.root')
      ?'프로필을 내려받았습니다. 설치한 뒤 인증서 신뢰 설정도 켜세요'
      :'프로필을 내려받았습니다');
  };
  appleProfileDoh=()=>this.appleProfile('doh');
  appleProfileDot=()=>this.appleProfile('dot');
  clientSetupView(c){
    if(!c)return {notice:'',rows:[]};
    const names={dns:'DNS',dnscrypt:'DNSCrypt','dnscrypt-relay':this.t('DNSCrypt 릴레이'),doh:'DoH',dot:'DoT',doq:'DoQ'};
    const entries=Array.isArray(c.stamps)?c.stamps:[];
    const urls=[...new Set(entries.map(x=>x.url).filter(url=>typeof url==='string'&&url))];
    const rows=[...urls.map(url=>({label:'DoH URL',value:url,onCopy:()=>this.copyUrl(url),copyLabel:this.t('DoH URL 복사')})),...entries.map(x=>{
      const name=names[x.protocol]||String(x.protocol),address=typeof x.address==='string'?x.address:'';
      const at=address?(address.includes(':')?'['+address+']':address)+':'+x.port:':'+x.port;
      return {label:name+' '+at,value:x.stamp,onCopy:()=>this.copyStamp(x.stamp),copyLabel:this.tr('{name} 스탬프 복사',{name})};
    })];
    const cert=c.certificate;
    const notice=!rows.length?this.t('만들 수 있는 스탬프가 없습니다')
      :cert&&cert.changes_on_restart?this.t('다시 시작한 뒤에는 DoH, DoT, DoQ 스탬프를 새로 만들어야 합니다.'):'';
    return {notice,rows};
  }
  onCertFile=(e)=>{ const inp=e.target; const pem=inp.dataset.k, lab=inp.dataset.label; const file=inp.files&&inp.files[0]; if(!file) return;
    const fr=new FileReader(); fr.onload=()=>{ this.setState(s=>({forms:{...s.forms,[pem]:String(fr.result||''),[lab]:file.name}})); }; fr.onerror=()=>this.toastMsg('파일을 읽지 못했습니다',true); fr.readAsText(file); };
  uploadCert=()=>{ const f=this.state.forms; if(!f.certPem.trim()||!f.keyPem.trim()) return this.toastMsg('인증서와 개인키 파일을 선택하세요',true);
    this.toastMsg('인증서 적용 중…');
    this.apiSend('/v1/tls/configure','POST',{certificate_chain:f.certPem,private_key:f.keyPem}).then(r=>{if(r.ok)this.setState(s=>({cert:{...s.cert,domain:'적용 중…',daysLeft:null,daysLeftLabel:'—',valid:null}}));this.toastMsg(r.ok?'인증서를 저장했습니다':(this.t('적용 실패: ')+this.errorText(r)),!r.ok);}); };
  requestAcme=()=>{ const f=this.state.forms; const dom=(f.acmeDomain||'').trim(),wildcard=dom.startsWith('*.'); if(!validDomain(dom,true)) return this.toastMsg('유효한 도메인을 입력하세요',true);
    if(wildcard&&f.acmeMethod!=='DNS-01')return this.toastMsg('와일드카드 인증서는 DNS-01 방식으로만 발급할 수 있습니다',true);
    const ch=({'HTTP-01':'http01','DNS-01':'dns01'})[f.acmeMethod]||'http01';
    this.toastMsg('ACME 발급 요청 중…');
    this.apiSend('/v1/acme/issue','POST',{domains:[dom],challenge:ch}).then(r=>{
      if(r.ok&&r.body&&r.body.issued){this.loadTls();return this.toastMsg(this.t('인증서 발급 완료: ')+dom);}
      if(r.ok&&r.body&&r.body.account)return this.toastMsg('ACME 계정을 등록했습니다');
      this.toastMsg(this.t('인증서 발급 실패: ')+this.errorText(r),true);
    }); };
  // 수신 주소는 설정 배열 그 자체다. 켜고 끄는 상태가 따로 없으므로 고치거나 지운다.
  listenerRow(id){ return (this.state.listeners||[]).find(x=>x.id===id); }
  listenerArray(key){ return settingList(this.app.config.setting(key)).map(String); }
  beginListenerEdit=(id)=>()=>{
    const l=this.listenerRow(id); if(!l||!l.key) return;
    const parts=splitSocketAddress(l.savedAddr);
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
    const was=String(l.savedAddr||''),addr=joinSocketAddress(edit.host,edit.port);
    if(!validSocketAddress(addr)) return this.toastMsg('주소와 포트를 확인하세요 (예: 0.0.0.0 / 53)',true);
    if(addr===was&&edit.key===l.key) return this.setState({lnEdit:null});
    const patch={};
    if(edit.key===l.key){
      const cur=this.listenerArray(l.key),at=cur.indexOf(was);
      if(at<0) {this.setState({lnEdit:null});return this.app.config.loadConfigState();}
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
    await this.app.config.cset(patch,{successMessage:'서비스 주소를 바꿨습니다',errorPrefix:'서비스 주소 변경 실패'});
  };
  removeListenerRow=(id)=>async()=>{
    const l=this.listenerRow(id); if(!l||!l.key) return;
    const addr=String(l.savedAddr||'');
    if(!await this.askConfirm(this.tr('{addr} 주소를 지울까요?',{addr}))) return;
    await this.app.config.cset({[l.key]:this.listenerArray(l.key).filter(x=>x!==addr)},{successMessage:'서비스 주소를 지웠습니다',errorPrefix:'서비스 주소 삭제 실패'});
  };
  async loadListenerStatus(){ const r=await this.apiGet('/v1/listeners'); if(r.ok&&Array.isArray(r.body)) this.setState({listenerStatus:r.body}); }
  addListenerRow=(key)=>async()=>{ const f=this.state.forms,addr=joinSocketAddress(f.lnHost,f.lnPort); if(!validSocketAddress(addr)) return this.toastMsg('주소와 포트를 확인하세요 (예: 0.0.0.0 / 53)',true); const cur=this.listenerArray(key); if(cur.includes(addr)) return this.toastMsg('이미 등록된 서비스 주소입니다',true); cur.push(addr); const ok=await this.app.config.cset({[key]:cur},{successMessage:'서비스 주소를 추가하고 네트워크 서비스를 다시 시작했습니다',errorPrefix:'서비스 주소 추가 실패'}); if(ok)this.setState(s=>({forms:{...s.forms,lnHost:'',lnPort:''}})); };
  vals(){
    const s=this.state;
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
      editKindDd:lnEdit&&lnEdit.id===l.id?this.picker('lnkind_'+l.id,this.t('전송'),lnEdit.key,lnKinds,this.setListenerEditKind):null,
      editHost:lnEdit&&lnEdit.id===l.id?lnEdit.host:'',
      editPort:lnEdit&&lnEdit.id===l.id?lnEdit.port:'',
      editLabel:this.tr('{addr} 고치기',{addr:l.savedAddr}),
      deleteLabel:this.tr('{addr} 주소 지우기',{addr:l.savedAddr}),
      onEdit:this.beginListenerEdit(l.id),
      onDelete:this.removeListenerRow(l.id)}));
    const onListenerHost=this.setListenerEditField('host'),onListenerPort=this.setListenerEditField('port');
    const lnAddDd=this.picker('lnadd',this.t('전송'),s.forms.lnKind||'listen_dot',lnKinds,this.setListenerKind);
    const revocation=s.revocation&&typeof s.revocation==='object'?s.revocation:null;
    const revocationError=!!(revocation&&revocation.error),revocationChecked=!!revocation&&!revocationError;
    const revocationRevoked=!!(revocationChecked&&revocation.revoked===true);
    const revocationLabel=!revocation?this.t('확인 전'):revocationError?this.t('확인 실패'):revocationRevoked?this.t('폐기됨'):this.t('폐기되지 않음');
    const revocationColor=revocationError||revocationRevoked?'var(--block)':revocationChecked?'var(--ok)':'var(--muted)';
    const revocationDetail=!revocation?this.t('인증서 체인 PEM을 선택해 OCSP와 CRL 상태를 확인하세요.'):revocationError?String(revocation.error):this.tr('OCSP 주소 {ocsp}개 · CRL 주소 {crl}개',{ocsp:Array.isArray(revocation.ocsp_urls)?revocation.ocsp_urls.length:0,crl:Array.isArray(revocation.crl_urls)?revocation.crl_urls.length:0});
    return {
      isEncryption:true,
      acmeMethodDD:this.picker('acmeMethod',this.t('도메인 확인 방식'),s.forms.acmeMethod,[['HTTP-01','HTTP-01'],['DNS-01','DNS-01']],v=>this.app.setForm('acmeMethod',v)),
      listeners, lnAddDd, addListener:this.addListener, onListenerHost, onListenerPort, saveListenerEdit:this.saveListenerEdit, cancelListenerEdit:this.cancelListenerEdit,
      revocationLabel, revocationColor, revocationDetail, checkTlsRevocation:this.checkTlsRevocation,
      certFileName:this.t(s.forms.certFileName), keyFileName:this.t(s.forms.keyFileName), revocationFileName:this.t(s.forms.revocationFileName),
      cert:{...s.cert,domain:this.t(s.cert.domain),daysLeftLabel:this.t(s.cert.daysLeftLabel)}, uploadCert:this.uploadCert, requestAcme:this.requestAcme, onCertFile:this.onCertFile,
      clientSetup:this.clientSetupView(s.clientSetup&&s.clientSetup.body===JSON.stringify(this.clientSetupBody())?s.clientSetup.result:null), makeStamps:this.makeStamps, appleProfileDoh:this.appleProfileDoh, appleProfileDot:this.appleProfileDot
    };
  }
}
