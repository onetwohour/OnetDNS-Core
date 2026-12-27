class ServicesView extends View {
  icon='services';
  reads=['/v1/services'];
  title(){ return this.t('차단 서비스'); }
  subtitle(){ return this.t('서비스별 접속 차단'); }
  help(){ return this.t('서비스별 접속 차단'); }
  initial(){ return {services:[],safeSearch:false,safeBrowsing:false,parental:false}; }
  load(){ return [this.loadServices()]; }
  fromConfig(c){ return {safeSearch:settingBool(c.safe_search),safeBrowsing:settingBool(c.safe_browsing),parental:settingBool(c.parental_control)}; }
  async loadServices(){const fresh=this.app.api.writeGuard('services');const r=await this.apiGet('/v1/services');if(!(r.ok&&r.body&&Array.isArray(r.body.services))||!fresh())return false;this.setState({services:r.body.services.map(x=>({id:x.id,name:x.name,group:x.group||'other',ruleCount:Number(x.rule_count)||0,blocked:!!x.blocked}))});return true;}
  toggleService=(id)=>async()=>{const cur=this.state.services.find(x=>x.id===id),en=!(cur&&cur.blocked),set=v=>s=>({services:s.services.map(x=>x.id===id?{...x,blocked:v}:x)});if(await this.app.api.optimistic('services',{item:id,background:true,apply:set(en),revert:set(!en),send:()=>this.apiSend('/v1/services','POST',{service:id,enable:en},{background:true}),reload:()=>this.loadServices(),failure:'적용 실패: '}))this.toastMsg(en?'서비스 차단':'서비스 허용');};
  toggleSafe=(k)=>async()=>{const en=!this.state[k],set=v=>()=>({[k]:v});if(k==='safeSearch'){await this.app.api.optimistic('config',{apply:set(en),revert:set(!en),send:()=>this.apiSend('/v1/safesearch','POST',{enable:en}),failure:'적용 실패: '});return;}this.setState(set(en));const patch=k==='safeBrowsing'?{safe_browsing:en}:{parental_control:en};const ok=await this.app.config.cset(patch,{successMessage:en?'보호 기능을 켰습니다':'보호 기능을 껐습니다'});if(!ok)this.setState(set(!en));};
  vals(){
    const s=this.state;
    const mobile = this.mobile;
    const pendingItems=s.pendingItems||{};
    const serviceGroups={ai:'AI',cdn:'CDN',dating:'데이트',gambling:'도박',gaming:'게임',hosting:'호스팅',messenger:'메신저',privacy:'개인정보',shopping:'쇼핑',social_network:'소셜 네트워크',software:'소프트웨어',streaming:'스트리밍',other:'기타'};
    const services=s.services.map(x=>({...x,applying:!!pendingItems['services:'+x.id],
      groupLabel:this.t(serviceGroups[x.group]||x.group||'기타'),
      onToggle:this.toggleService(x.id), toggleLabel:this.tr('{name} 차단',{name:x.name}),
      ...switchStyle(x.blocked,SWITCH,'var(--block)'),
      rulesText:this.tr('{count}개 규칙',{count:(x.ruleCount||0).toLocaleString(this.app.language.locale())})}));
    const groupOrder=Object.keys(serviceGroups),groupRank=g=>{const i=groupOrder.indexOf(g);return i<0?groupOrder.length-1:i;};
    const serviceGroupRows=[...new Set(services.map(x=>groupOrder.includes(x.group)?x.group:'other'))].sort((a,b)=>groupRank(a)-groupRank(b)).map(g=>{
      const items=services.filter(x=>(groupOrder.includes(x.group)?x.group:'other')===g),n=items.filter(x=>x.blocked).length;
      return {key:g,label:this.t(serviceGroups[g]),items,blockedText:n?this.tr('{n}개 차단 중',{n}):'',titleId:'svc-group-'+g,countId:'svc-group-'+g+'-count',describedBy:n?'svc-group-'+g+'-count':null};
    });
    const safeToggles=[['safeSearch','안전 검색','Google·Bing·YouTube 강제 SafeSearch'],['safeBrowsing','세이프 브라우징','악성·피싱 도메인 보호'],['parental','자녀 보호','성인 콘텐츠 전역 차단']].map(([k,label,desc])=>({k,label:this.t(label),desc:this.t(desc),on:s[k],
      onToggle:this.toggleSafe(k),toggleLabel:this.t(label),
      ...switchStyle(s[k],SWITCH_LARGE)}));
    return {
      isServices:true,
      g2cat: mobile?'1fr':'repeat(2,1fr)',
      serviceGroupRows, safeToggles
    };
  }
}
