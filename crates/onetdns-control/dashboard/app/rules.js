const PRESET_NAMES = {safe_browsing:'위험 사이트 차단 (내장 목록)',parental_control:'자녀 보호 (내장 목록)'};
const PRESET_NOTES = {safe_browsing:'설정의 위험 사이트 차단으로 켜고 끕니다',parental_control:'설정의 자녀 보호로 켜고 끕니다'};

class Rules extends Part {
  // null and false mean not read yet, unlike an empty list.
  initial(){ return {blocklists:null,blockRules:[],allowRules:[],rulesRead:false}; }
  load(){ return [this.reloadSubs(),this.loadRuleState()]; }
  async loadRuleState(){
    const fresh=this.app.api.writeGuard('rules');const r=await this.apiGet('/v1/filter/rules');
    // A failed read must not look as if the rules were removed.
    if(!(r.ok&&r.body)||!fresh())return false;
    // A rule the config file repeats is removed as one.
    const rules=listed=>[...new Set(Array.isArray(listed)?listed:[])];
    this.setState({blockRules:rules(r.body.block),allowRules:rules(r.body.allow),rulesRead:true});
    return true;
  }
  async reloadSubs(){
    const fresh=this.app.api.writeGuard('subs');const r=await this.apiGet('/v1/filter/subscriptions');
    if(!(r.ok&&r.body&&Array.isArray(r.body.lists)))return null;
    // A preset can have the URL of a subscription that is turned off.
    const blocklists=r.body.lists.map(l=>({id:(l.preset||'own')+' '+l.url,name:l.title||l.url,url:l.url,preset:l.preset||'',enabled:l.enabled!==false,rules:Number(l.rules)||0,updatedUnix:Number(l.updated_unix)||0,error:l.error||''}));
    if(fresh())this.setState({blocklists});
    return blocklists;
  }
  filterBuilt(){ this.reloadSubs(); for(const view of Object.values(this.app.views))view.filterBuilt(view===this.app.openView()); }
  mutateRule=(action,kind,rule)=>{const add=action==='POST',target=kind==='allow'||rule.startsWith('@@')?'allowRules':'blockRules';let had={};return this.app.api.optimistic('rules',{item:rule,background:true,
    apply:s=>{had={blockRules:s.blockRules.includes(rule),allowRules:s.allowRules.includes(rule)};if(add)return had[target]?null:{[target]:[...s[target],rule]};return {blockRules:s.blockRules.filter(x=>x!==rule),allowRules:s.allowRules.filter(x=>x!==rule)};},
    revert:s=>{if(add)return had[target]?null:{[target]:s[target].filter(x=>x!==rule)};const back=name=>had[name]&&!s[name].includes(rule)?[...s[name],rule]:s[name];return {blockRules:back('blockRules'),allowRules:back('allowRules')};},
    send:()=>this.apiSend('/v1/filter/rules',action,{kind,rule},{background:true}),reload:()=>this.loadRuleState(),failure:'규칙 변경 실패: '});};
  removeRuleWithUndo=async(kind,rule)=>{if(!await this.mutateRule('DELETE',kind,rule))return;
    this.toastMsg(this.tr(kind==='allow'?'허용 규칙을 삭제했습니다: {rule}':'차단 규칙을 삭제했습니다: {rule}',{rule}),false,
      {label:this.t('실행 취소'),run:async()=>{if(await this.mutateRule('POST',kind,rule))this.toastMsg('규칙을 되돌렸습니다');}});};
  // refused_domain takes domain suffixes, so a client is blocked by a `$client` rule.
  clientRule(ip){return '*$client='+ip;}
  toggleBlockClient=(ip)=>()=>this.mutateRule(this.clientBlocked(ip)?'DELETE':'POST','block',this.clientRule(ip));
  // A name that a list blocks needs an allow rule, not another block.
  domainAction(name,action){
    const blockRule='||'+name+'^',allowRule='@@||'+name+'^';
    if(this.state.blockRules.includes(blockRule))return {lift:true,label:this.t('도메인 차단 해제'),title:this.tr('{name} 차단 해제',{name}),run:()=>this.mutateRule('DELETE','block',blockRule)};
    if(this.state.allowRules.includes(allowRule))return {lift:false,label:this.t('도메인 허용 해제'),title:this.tr('{name} 허용 해제',{name}),run:()=>this.mutateRule('DELETE','allow',allowRule)};
    if(action==='blocked')return {lift:true,label:this.t('도메인 허용'),title:this.tr('{name} 허용',{name}),run:()=>this.mutateRule('POST','allow',allowRule)};
    return {lift:false,label:this.t('도메인 차단'),title:this.tr('{name} 차단',{name}),run:()=>this.mutateRule('POST','block',blockRule)};
  }
  // Built-in lists share a name, so the file name tells them apart.
  listLabel(url){
    const lists=(this.state.blocklists||[]).filter(x=>x.url===url),b=lists.find(x=>x.enabled)||lists[0];
    if(!b)return String(url||'');
    return b.preset?this.t(PRESET_NAMES[b.preset]||b.name)+' · '+url.split('/').pop():b.name;
  }
  clientBlocked(ip){return this.state.blockRules.includes(this.clientRule(ip));}
}
