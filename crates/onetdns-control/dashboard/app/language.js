const LANGUAGES = [['ko','한국어'],['en','English'],['ja','日本語'],['zh','中文']];

class Language extends Part {
  initial(){
    let saved='';
    try{saved=localStorage.getItem('onetdns_lang');}catch(e){}
    return {lang:this.normalizeLang(saved||(typeof navigator!=='undefined'?navigator.language:'ko'))};
  }
  t(s){
    const key=String(s==null?'':s),lang=this.state&&this.state.lang,d=I18N[lang];
    if(!d)return key;
    if(Object.prototype.hasOwnProperty.call(d,key))return d[key];
    // A key that ends with a space translates the start of a text.
    this._i18nPrefixes=this._i18nPrefixes||{};
    const prefixes=this._i18nPrefixes[lang]||(this._i18nPrefixes[lang]=Object.keys(d).filter(k=>k.endsWith(' ')).sort((a,b)=>b.length-a.length));
    for(const source of prefixes)if(key.startsWith(source))return d[source]+key.slice(source.length);
    return key;
  }
  // `{name}` is the value. `{name|one|other}` picks the form that goes with it.
  tr(s,vars){return this.t(s).replace(/\{(\w+)(?:\|([^|}]*)\|([^}]*))?\}/g,(hole,name,one,other)=>!(name in (vars||{}))?hole:one===undefined?String(vars[name]):String(vars[name])==='1'?one:other);}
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
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);let node;
    while((node=walker.nextNode())){
      const owner=node.parentElement;
      if(!owner||!owner.hasAttribute('data-dc-tpl'))continue;
      const current=node.nodeValue||'';
      // React updates the same Text node, so the source kept for it can be stale.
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
  stripDot(n){ const name=String(n==null?'':n); return name==='.'?name:name.replace(/\.$/,''); }
  fmtLatency(us){
    if(us==null||!Number.isFinite(Number(us)))return '—';
    const n=Math.max(0,Number(us));
    if(n<999.5)return Math.round(n)+' µs';
    const ms=n/1000;
    return (ms<9.95?ms.toFixed(1):String(Math.round(ms)))+' ms';
  }
  latColorFor(us){ const ms=(Number(us)||0)/1000; if(ms<=0) return 'var(--muted)'; if(ms<30) return 'var(--ok)'; if(ms<120) return 'var(--warn)'; return 'var(--block)'; }
  timeUnit(sec){ return sec>=86400?['day',86400]:sec>=3600?['hour',3600]:sec>=60?['minute',60]:['second',1]; }
  duration(sec){
    const n=Math.max(0,Number(sec)||0),[unit,size]=this.timeUnit(n);
    return new Intl.NumberFormat(this.locale(),{style:'unit',unit,unitDisplay:'long'}).format(Math.round(n/size));
  }
  relTime(unix){
    const u=Number(unix)||0;if(!u)return '—';const d=Math.floor(Date.now()/1000-u);
    // The server's clock is ahead of this one by more than "just now" covers.
    if(d<=-60)return new Date(u*1000).toLocaleString(this.locale());
    if(d<60)return this.t('방금');
    const [unit,size]=this.timeUnit(d);return new Intl.RelativeTimeFormat(this.locale()).format(-Math.floor(d/size),unit);
  }
  fmt(n){ return Math.round(n).toLocaleString(this.locale()); }
  fmtDay(ms){ return new Date(ms).toLocaleDateString(this.locale(),{dateStyle:'full'}); }
  utcOffset(ms){ return new Intl.DateTimeFormat('en',{timeZoneName:'shortOffset'}).formatToParts(new Date(ms)).find(part=>part.type==='timeZoneName').value; }
  // With the offset from UTC: a clock set back goes through the same hour twice.
  fmtMoment(ms){ return `${new Date(ms).toLocaleDateString(this.locale())} ${this.fmtClock(ms)} ${this.utcOffset(ms)}`; }
  fmtSpan(from,to,more){ return new Intl.DateTimeFormat(this.locale(),{hourCycle:'h23',hour:'2-digit',minute:'2-digit',...more}).formatRange(from,to); }
  fmtClock(ms){ const d=new Date(ms),p=n=>String(n).padStart(2,'0'); return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds()); }
}
