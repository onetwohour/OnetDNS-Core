class ClientsView extends View {
  icon='clients';
  reads=['/v1/clients','/v1/access'];
  title(){ return this.t('클라이언트'); }
  subtitle(){ return this.t('클라이언트 정책'); }
  help(){ return this.t('클라이언트별 설정'); }
  initial(){ return {clients:[],access:null,forms:{clName:'',clId:''}}; }
  load(){ return [this.loadClients(),this.loadAccess()]; }
  opened(){ this.loadAccess(); }
  async loadClients(){
    const fresh=this.app.api.writeGuard('clients');const r=await this.apiGet('/v1/clients');if(!(r.ok&&Array.isArray(r.body))||!fresh())return false;
    this.setState({clients:r.body.map((c,i)=>({id:i+1,name:c.name,nets:c.nets||[],clientIds:c.client_ids||[],ids:[...(c.nets||[]),...(c.client_ids||[]),...(c.mac||[])],tags:c.tags||[],blockCount:Number(c.block_rules)||0,block:[],disable:!!c.disable_filtering}))});return true;
  }
  async loadAccess(){
    const r=await this.apiGet('/v1/access');
    if(r.ok&&r.body&&typeof r.body==='object')this.setState({access:r.body});
  }
  addClient=async()=>{const f=this.state.forms,name=(f.clName||'').trim(),ids=(f.clId||'').split(',').map(x=>x.trim()).filter(Boolean);if(!name||!ids.length)return this.toastMsg('이름과 식별자를 입력하세요',true);if(name.length>64)return this.toastMsg('클라이언트 이름은 64자 이하여야 합니다',true);for(const id of ids){if(id.includes('/')){const parts=id.split('/'),ip=parts[0],prefix=parts[1],max=ip.includes(':')?128:32;if(parts.length!==2||!validIp(ip)||!/^\d+$/.test(prefix)||Number(prefix)<0||Number(prefix)>max)return this.toastMsg('CIDR 형식이 올바르지 않습니다: '+id,true);}else if(/[.:]/.test(id)&&!validIp(id))return this.toastMsg('IP 형식이 올바르지 않습니다: '+id,true);}const typed={clName:f.clName,clId:f.clId},row={id:'pending:'+name,name,nets:[],clientIds:[],ids,tags:[],blockCount:0,block:[],disable:false};this.setState(s=>({forms:{...s.forms,clName:'',clId:''}}));if(await this.app.api.optimistic('clients',{item:name,background:true,apply:s=>({clients:[...s.clients,row]}),revert:s=>({clients:s.clients.filter(x=>x.id!==row.id)}),send:()=>this.apiSend('/v1/clients','POST',{name,ids},{background:true}),reload:()=>this.loadClients(),failure:'추가 실패: '}))this.toastMsg('클라이언트를 추가했습니다');else this.setState(s=>s.forms.clName||s.forms.clId?null:{forms:{...s.forms,...typed}});};
  removeClient=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c||!await this.app.confirmDestructive(this.tr('{name} 클라이언트를 삭제하시겠습니까?',{name:c.name})))return;let index=-1;if(await this.app.api.optimistic('clients',{item:c.name,background:true,apply:s=>{index=s.clients.findIndex(x=>x.name===c.name);return {clients:s.clients.filter(x=>x.name!==c.name)};},revert:s=>({clients:this.app.api.listInsert(s.clients,index,c)}),send:()=>this.apiSend('/v1/clients','DELETE',{name:c.name},{background:true}),reload:()=>this.loadClients(),failure:'삭제 실패: '}))this.toastMsg('클라이언트를 삭제했습니다');};
  toggleClientDisable=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c)return;const set=v=>s=>({clients:s.clients.map(x=>x.name===c.name?{...x,disable:v}:x)});if(await this.app.api.optimistic('clients',{item:c.name,background:true,apply:set(!c.disable),revert:set(c.disable),send:()=>this.apiSend('/v1/clients','PATCH',{name:c.name,disable_filtering:!c.disable},{background:true}),reload:()=>this.loadClients(),failure:'변경 실패: '}))this.toastMsg(c.disable?'클라이언트 필터링을 활성화했습니다':'클라이언트 필터링을 비활성화했습니다');};
  vals(){
    const s=this.state;
    const pendingItems=s.pendingItems||{};
    const clients=s.clients.map(c=>({...c, applying:!!pendingItems['clients:'+c.name], idsStr:c.ids.join(', '),
      tagsArr:c.tags,blockStr:c.blockCount?this.tr('{count}개 규칙',{count:c.blockCount}):this.t('없음'),
      onRemove:this.removeClient(c.id), onToggle:this.toggleClientDisable(c.id),
      filteringEnabled:!c.disable,toggleLabel:this.tr(c.disable?'{name} 필터링 켜기':'{name} 필터링 끄기',{name:c.name}),removeLabel:this.tr('{name} 클라이언트 삭제',{name:c.name}),
      statusLabel:this.t(c.disable?'필터 꺼짐':'필터 켜짐'), statusColor:c.disable?'var(--muted)':'var(--ok)',
      ...switchStyle(!c.disable,SWITCH)}));
    const access=s.access&&typeof s.access==='object'?s.access:{};
    const accessAllowedRows=(Array.isArray(access.allowed)?access.allowed:[]).map(value=>({value:String(value)}));
    const accessBlockedRows=(Array.isArray(access.blocked)?access.blocked:[]).map(value=>({value:String(value)}));
    const accessDroppedRows=(Array.isArray(access.dropped)?access.dropped:[]).map(value=>({value:String(value)}));
    const accessHostRows=(Array.isArray(access.refused_domains)?access.refused_domains:[]).map(value=>({value:String(value)}));
    const accessUnlisted=['allow','deny','drop'].includes(access.unlisted)?access.unlisted:'';
    const accessUnlistedLabel=accessUnlisted==='drop'?this.t('응답하지 않음'):accessUnlisted==='deny'?this.t('거부로 응답 (REFUSED)'):accessUnlisted==='allow'?this.t('허용됨'):'';
    const accessUnlistedColor=accessUnlisted==='drop'?'var(--block)':accessUnlisted==='deny'?'var(--warn)':'var(--ok)';
    return {
      isClients:true,
      hasClients:clients.length>0,
      clients, addClient:this.addClient,
      accessAllowedRows, accessBlockedRows, accessDroppedRows, accessHostRows, hasAccessAllowed:accessAllowedRows.length>0, hasAccessBlocked:accessBlockedRows.length>0, hasAccessDropped:accessDroppedRows.length>0, hasAccessHosts:accessHostRows.length>0, hasAccessUnlisted:accessUnlisted!=='', accessUnlistedLabel, accessUnlistedColor
    };
  }
}
