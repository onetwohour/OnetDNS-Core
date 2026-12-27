// What every part of the dashboard builds on. index.html holds the template, i18n/*.js the text.

/** Text by language; each i18n/<lang>.js adds its own. */
const I18N = {};

const ACT = {
  resolved:{label:'정상 응답',c:'var(--ok)',bg:'var(--ok-bg)'},
  blocked:{label:'차단',c:'var(--block)',bg:'var(--block-bg)'},
  rewritten:{label:'응답 변경',c:'var(--violet)',bg:'var(--violet-bg)'},
  denied:{label:'거부',c:'var(--warn)',bg:'var(--warn-bg)'},
  throttled:{label:'속도 제한',c:'var(--muted)',bg:'var(--surface2)'},
  servfail:{label:'실패',c:'var(--block)',bg:'var(--block-bg)'},
  refused:{label:'거절',c:'var(--warn)',bg:'var(--warn-bg)'}
};
const TRANSPORT = {
  'do53-udp':{label:'UDP',desc:'암호화하지 않은 DNS(포트 53)',color:'var(--tr-udp)'},
  'do53-tcp':{label:'TCP',desc:'암호화하지 않은 DNS(포트 53)',color:'var(--tr-tcp)'},
  'doh':{label:'DoH',desc:'HTTPS / 포트 443',color:'var(--tr-doh)'},
  'doh3':{label:'DoH3',desc:'HTTP/3 / QUIC',color:'var(--tr-doh3)'},
  'dot':{label:'DoT',desc:'TLS / 포트 853',color:'var(--tr-dot)'},
  'doq':{label:'DoQ',desc:'QUIC / 포트 853',color:'var(--tr-doq)'},
  'dnscrypt':{label:'DNSCrypt',desc:'UDP · TCP',color:'var(--tr-dnscrypt)'}
};
// DNS flags by their name in the query log, with how the dashboard shows them.
const DNS_FLAGS = [['secure','AD'],['authoritative','AA'],['truncated','TC'],['rd','RD'],['cd','CD'],['do','DO'],['edns','EDNS']];

// The values of /v1/config as the state holds them.
function settingNumber(value,fallback){const n=Number(value);return Number.isFinite(n)?n:fallback;}
function settingBool(value){return value===true||String(value).toLowerCase()==='true';}
function settingList(value){return Array.isArray(value)?value:[];}

/** The track and knob of a switch `width` by `height`, with `inset` around the knob. */
function switchStyle(on,[width,height,inset],color='var(--accent)',off='var(--surface3,#d8dee9)'){
  const size=height-2*inset;
  return {track:`width:${width}px;height:${height}px;border-radius:999px;border:0;cursor:pointer;padding:0;position:relative;flex:0 0 ${width}px;background:${on?color:off}`,
    knob:`position:absolute;top:${inset}px;left:${on?width-size-inset:inset}px;width:${size}px;height:${size}px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25)`};
}
const SWITCH_SMALL = [36,21,2], SWITCH = [38,22,2], SWITCH_LARGE = [44,26,3];

// The sidebar stays beside the page from this width up; on a narrower window it opens over it.
const SIDEBAR_WIDTH = 820;

/** One responsibility of the page. `app` is the component, which holds the state and the other parts. */
class Part {
  constructor(app){ this.app=app; }
  get state(){ return this.app.state; }
  setState(patch,done){ this.app.setState(patch,done); }
  get mobile(){ return this.state.vw<SIDEBAR_WIDTH; }
  t(s){ return this.app.language.t(s); }
  tr(s,vars){ return this.app.language.tr(s,vars); }
  toastMsg(msg,bad,action){ this.app.toasts.show(msg,bad,action); }
  /** Whether the user agrees. `detail` goes under the question as it is. */
  askConfirm(message,detail){ return this.app.overlays.ask(message,detail); }
  picker(id,name,value,pairs,onPick){ return this.app.overlays.picker(id,name,value,pairs,onPick); }
  /** Empties the inputs that still hold what was sent; what was typed meanwhile stays. */
  clearSent(sent){ this.setState(s=>({forms:{...s.forms,...Object.fromEntries(Object.keys(sent).filter(k=>s.forms[k]===sent[k]).map(k=>[k,'']))}})); }
  /**
   * Says with `message` that what was sent did not work out after its inputs were emptied, and puts
   * it back. The notification offers that instead while something else is typed there.
   */
  returnSent(message,sent){
    const restore=()=>this.setState(s=>({forms:{...s.forms,...sent}}));
    const typed=Object.keys(sent).some(k=>this.state.forms[k]);
    if(!typed)restore();
    this.toastMsg(message,true,typed?{label:this.t('입력란에 되돌리기'),run:restore}:null);
  }
  apiGet(path,background){ return this.app.api.apiGet(path,background); }
  apiSend(path,method,body,options){ return this.app.api.apiSend(path,method,body,options); }
  errorText(r){ return this.app.api.errorText(r); }
  /** Its share of the state, before login and after logout. */
  initial(){ return {}; }
  /** Its share of the state that follows the settings. */
  fromConfig(config,state){ return {}; }
  start(){}
  stop(){}
  /** Reads what it needs right after login. */
  load(){ return []; }
  /** Drops what a session left outside the state. */
  reset(){}
}

/** A part with a screen of its own. */
class View extends Part {
  /** The paths `load` reads, to name the view when one fails. */
  reads=[];
  /** How often `refresh` runs while the view is open, in milliseconds. */
  refreshMs=0;
  refresh(){}
  /** Reads what only the open view shows. */
  loadOpen(){}
  /** Reads again on every visit: another session, the config file or the server may have changed it. */
  opened(){ this.load(); this.loadOpen(); }
  /** Called after the settings were read while the view is open. */
  configRead(){}
  /** Called when the server has a new filter in use; `open` says whether the view is shown. */
  filterBuilt(open){}
  /** Called after each render of the open view. */
  updated(prevState){}
  /** What the template shows of it. */
  vals(){ return {}; }
  /** Whether `text` was copied. A page served over plain HTTP has no clipboard. */
  async copy(text){try{await navigator.clipboard.writeText(text);return true;}catch(e){this.toastMsg('클립보드 복사 권한이 없습니다',true);return false;}}
}
