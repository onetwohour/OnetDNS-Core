// Block and allow rules, reached from every place that shows a domain or a client.

class Rules extends Part {
  initial(){ return {blocklists:[],blockRules:[],allowRules:[]}; }
  load(){ return [this.reloadSubs(),this.loadRuleState()]; }
  async loadRuleState(){
    const fresh=this.app.api.writeGuard('rules');const r=await this.apiGet('/v1/filter/rules');
    // 실패했다고 목록을 비우면 규칙이 지워진 것처럼 보인다. 마지막으로 읽은 값을 남긴다.
    if(!(r.ok&&r.body)||!fresh())return false;
    this.setState({blockRules:Array.isArray(r.body.block)?r.body.block:[],allowRules:Array.isArray(r.body.allow)?r.body.allow:[]});
    return true;
  }
  applySubs(body){
    const lists=Array.isArray(body&&body.lists)?body.lists:[];
    this.setState(state=>{const updating=new Set(state.blocklists.filter(x=>x.updating).map(x=>x.url));return {blocklists:lists.map((l,i)=>({id:l.id||i+1,name:String(l.title||l.url||''),url:String(l.url||''),preset:String(l.preset||''),enabled:l.enabled!==false,rules:Number(l.rules)||0,updated:this.app.language.relTime(l.updated_unix),updating:updating.has(String(l.url||''))}))};});
  }
  async reloadSubs(){ const fresh=this.app.api.writeGuard('subs');const r=await this.apiGet('/v1/filter/subscriptions');if(r.ok&&fresh())this.applySubs(r.body||{});return r; }
  mutateRule=(action,kind,rule)=>{const add=action==='POST',target=kind==='allow'||rule.startsWith('@@')?'allowRules':'blockRules';let had={};return this.app.api.optimistic('rules',{item:rule,background:true,
    apply:s=>{had={blockRules:s.blockRules.includes(rule),allowRules:s.allowRules.includes(rule)};if(add)return had[target]?null:{[target]:[...s[target],rule]};return {blockRules:s.blockRules.filter(x=>x!==rule),allowRules:s.allowRules.filter(x=>x!==rule)};},
    revert:s=>{if(add)return had[target]?null:{[target]:s[target].filter(x=>x!==rule)};const back=name=>had[name]&&!s[name].includes(rule)?[...s[name],rule]:s[name];return {blockRules:back('blockRules'),allowRules:back('allowRules')};},
    send:()=>this.apiSend('/v1/filter/rules',action,{kind,rule},{background:true}),reload:()=>this.loadRuleState(),failure:'규칙 변경 실패: '});};
  // 규칙은 목록을 정리하며 여러 개를 연달아 지우는 일이 많아 확인창 대신 되돌리기를 준다.
  removeRuleWithUndo=async(kind,rule)=>{if(!await this.mutateRule('DELETE',kind,rule))return;
    this.toastMsg(this.tr(kind==='allow'?'허용 규칙을 삭제했습니다: {rule}':'차단 규칙을 삭제했습니다: {rule}',{rule}),false,
      {label:this.t('실행 취소'),run:async()=>{if(await this.mutateRule('POST',kind,rule))this.toastMsg('규칙을 되돌렸습니다');}});};
  toggleBlockDomain=(d,action)=>()=>this.domainAction(d,action).run();
  // 클라이언트 차단은 '*$client=<주소>' 차단 규칙으로 건다. refused_domain 종류는 REFUSED로
  // 답할 도메인 접미사라, 거기에 주소를 넣으면 어떤 질의 이름과도 맞지 않아 아무 일도 하지 않는다.
  clientRule(ip){return '*$client='+ip;}
  toggleBlockClient=(ip)=>async()=>{const rule=this.clientRule(ip);if(await this.mutateRule(this.clientBlocked(ip)?'DELETE':'POST','block',rule)){await this.app.api.filterSettled();await this.app.detail.refreshExplainPanel();}};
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
}
