// A client entry lists a path token by this identity, the token's SHA-256.
const TOKEN_ID = /^token:[0-9a-f]{64}$/i;
const MAC_ADDRESS = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;
function tokenLabel(id){ return 'token:'+String(id).slice(6,14).toLowerCase()+'…'; }
// Sorts the identifiers typed into the fields the server reads. Text shaped like an address that is
// not one is refused rather than kept as a client ID no query would carry.
function clientIdentifiers(ids){
  const nets=[],mac=[],clientIds=[];
  for(const id of ids){
    if(id.includes('/')){
      const parts=id.split('/'),ip=parts[0],prefix=parts[1],max=ip.includes(':')?128:32;
      if(parts.length!==2||!validIp(ip)||!/^\d+$/.test(prefix)||Number(prefix)>max)return {error:'CIDR 형식이 올바르지 않습니다: '+id};
      nets.push(id);
    }else if(validIp(id))nets.push(id);
    else if(MAC_ADDRESS.test(id))mac.push(id);
    else if(/^[\d.]+$/.test(id)||/^[0-9a-f.]*:[0-9a-f:.]*$/i.test(id))return {error:'IP 형식이 올바르지 않습니다: '+id};
    else clientIds.push(id);
  }
  return {nets,mac,clientIds};
}

class ClientsView extends View {
  icon='clients';
  reads=['/v1/clients','/v1/access'];
  title(){ return this.t('클라이언트'); }
  subtitle(){ return this.t('클라이언트 정책'); }
  help(){ return this.t('클라이언트별 설정'); }
  initial(){ return {clients:[],access:null,clientToken:null,forms:{clName:'',clId:''}}; }
  load(){ return [this.loadClients(),this.loadAccess()]; }
  async loadClients(){
    const fresh=this.app.api.writeGuard('clients');const r=await this.apiGet('/v1/clients');if(!(r.ok&&Array.isArray(r.body))||!fresh())return false;
    this.setState({clients:r.body.map((c,i)=>{const listed=c.client_ids||[];return {id:i+1,name:c.name,nets:c.nets||[],clientIds:listed,ids:[...(c.nets||[]),...listed.filter(id=>!TOKEN_ID.test(id)),...(c.mac||[])],tokens:listed.filter(id=>TOKEN_ID.test(id)),candidates:(Array.isArray(c.mac_candidates)?c.mac_candidates:[]).map(x=>({mac:String(x.mac||''),newMac:String(x.new_mac||''),hostname:String(x.hostname||''),leftAt:Number(x.left_at)||0})),tags:c.tags||[],blockCount:Number(c.block_rules)||0,block:[],disable:!!c.disable_filtering,routing:c.routing===true};})});return true;
  }
  async loadAccess(){
    const r=await this.apiGet('/v1/access');
    if(r.ok&&r.body&&typeof r.body==='object')this.setState({access:r.body});
  }
  addClient=async()=>{const f=this.state.forms,name=(f.clName||'').trim(),ids=(f.clId||'').split(',').map(x=>x.trim()).filter(Boolean);if(!name||!ids.length)return this.toastMsg('이름과 식별자를 입력하세요',true);const sorted=clientIdentifiers(ids);if(sorted.error)return this.toastMsg(sorted.error,true);const typed={clName:f.clName,clId:f.clId},row={id:'pending:'+name,name,nets:[],clientIds:[],ids,tokens:[],candidates:[],tags:[],blockCount:0,block:[],disable:false,routing:false};this.setState(s=>({forms:{...s.forms,clName:'',clId:''}}));if(await this.app.api.optimistic('clients',{item:name,background:true,apply:s=>({clients:[...s.clients,row]}),revert:s=>({clients:s.clients.filter(x=>x.id!==row.id)}),send:()=>this.apiSend('/v1/clients','POST',{name,ids:sorted.nets,client_ids:sorted.clientIds,mac:sorted.mac},{background:true}),reload:()=>this.loadClients(),failure:'추가 실패: '}))this.toastMsg('클라이언트를 추가했습니다');else this.setState(s=>s.forms.clName||s.forms.clId?null:{forms:{...s.forms,...typed}});};
  // A change to an entry that routes queries starts the DNS service again, so it is said first.
  restartNote(rows){ return rows.some(x=>x.routing)?this.t('DNS 서비스를 다시 시작합니다.'):''; }
  // The server removes every entry of the name, so each is named.
  removeClient=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c)return;const rows=this.state.clients.filter(x=>x.name===c.name);const question=rows.length>1?this.tr('{name} 이름의 클라이언트 {count}개를 모두 삭제하시겠습니까?',{name:c.name,count:rows.length}):this.tr('{name} 클라이언트를 삭제하시겠습니까?',{name:c.name});const detail=[rows.length>1?rows.map(x=>x.ids.join(', ')).filter(Boolean).join(' · '):'',this.restartNote(rows)].filter(Boolean).join(' ');if(!await this.askConfirm(question,detail))return;let index=-1;if(await this.app.api.optimistic('clients',{item:c.name,background:true,apply:s=>{index=s.clients.findIndex(x=>x.name===c.name);return {clients:s.clients.filter(x=>x.name!==c.name)};},revert:s=>({clients:this.app.api.listInsert(s.clients,index,c)}),send:()=>this.apiSend('/v1/clients','DELETE',{name:c.name},{background:true}),reload:()=>this.loadClients(),failure:'삭제 실패: '}))this.toastMsg('클라이언트를 삭제했습니다');};
  toggleClientDisable=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c)return;const set=v=>s=>({clients:s.clients.map(x=>x.name===c.name?{...x,disable:v}:x)});if(await this.app.api.optimistic('clients',{item:c.name,background:true,apply:set(!c.disable),revert:set(c.disable),send:()=>this.apiSend('/v1/clients','PATCH',{name:c.name,disable_filtering:!c.disable},{background:true}),reload:()=>this.loadClients(),failure:'변경 실패: '}))this.toastMsg(c.disable?'클라이언트 필터링을 활성화했습니다':'클라이언트 필터링을 비활성화했습니다');};
  // The token is in this answer only, so it stays on screen until closed.
  issueToken=(id)=>async()=>{const c=this.state.clients.find(x=>x.id===id);if(!c)return;if(this.restartNote(this.state.clients.filter(x=>x.name===c.name))&&!await this.askConfirm('이 설정을 적용하면 DNS 서비스를 다시 시작합니다. 계속하시겠습니까?'))return;let issued=null;if(!await this.app.api.optimistic('clients',{item:c.name,background:true,send:async()=>{const r=await this.apiSend('/v1/clients/tokens','POST',{name:c.name},{background:true});if(r.ok&&r.body&&typeof r.body.token==='string')issued=r.body;return r;},reload:()=>this.loadClients(),failure:'발급 실패: '})||!issued)return;this.setState({clientToken:{name:c.name,token:issued.token,id:String(issued.id||'')}});this.toastMsg('토큰을 발급했습니다');};
  copyClientToken=async()=>{const issued=this.state.clientToken;if(issued&&await this.copy(issued.token))this.toastMsg('새 토큰을 복사했습니다');};
  closeClientToken=()=>this.setState({clientToken:null});
  setUpDevice=()=>{const issued=this.state.clientToken;if(issued)this.app.views.encryption.setUpWithToken(issued.token);};
  // The server takes the identity out of every client entry that lists it.
  revokeToken=(name,tokenId)=>async()=>{const listing=this.state.clients.filter(x=>x.tokens.includes(tokenId));if(!await this.askConfirm(this.tr('{id} 토큰을 회수하시겠습니까? 이 토큰으로 설정한 기기는 더 이상 접속하지 못합니다',{id:tokenLabel(tokenId)}),this.restartNote(listing)))return;const holders=new Set(listing.map(x=>x.name));const set=listed=>s=>({clients:s.clients.map(x=>holders.has(x.name)?{...x,tokens:listed?[...new Set([...x.tokens,tokenId])]:x.tokens.filter(t=>t!==tokenId)}:x)});if(!await this.app.api.optimistic('clients',{item:name,background:true,apply:set(false),revert:set(true),send:()=>this.apiSend('/v1/clients/tokens','DELETE',{id:tokenId},{background:true}),reload:()=>this.loadClients(),failure:'회수 실패: '}))return;this.setState(s=>s.clientToken&&s.clientToken.id.toLowerCase()===tokenId.toLowerCase()?{clientToken:null}:null);this.toastMsg('토큰을 회수했습니다');};
  // Any device can ask for a host name, so a device that took a departed one is only a candidate.
  replaceMac=(name,x)=>async()=>{if(!await this.askConfirm(this.tr('{name} 클라이언트의 {mac} 주소를 {newMac} 주소로 바꾸시겠습니까?',{name,mac:x.mac,newMac:x.newMac}),[this.tr('두 주소의 호스트 이름({hostname})이 같습니다. 호스트 이름은 어느 기기든 정할 수 있으므로, 같은 기기가 맞을 때만 바꾸십시오.',{hostname:x.hostname}),this.restartNote(this.state.clients.filter(c=>c.name===name))].filter(Boolean).join(' ')))return;if(await this.app.api.optimistic('clients',{item:name,background:true,send:()=>this.apiSend('/v1/clients','PATCH',{name,mac:x.mac,new_mac:x.newMac},{background:true}),reload:()=>this.loadClients(),failure:'변경 실패: '}))this.toastMsg('MAC 주소를 바꿨습니다');};
  vals(){
    const s=this.state;
    const pendingItems=s.pendingItems||{};
    const clients=s.clients.map(c=>({...c, applying:!!pendingItems['clients:'+c.name], idsStr:c.ids.join(', '),
      tokens:c.tokens.map(id=>{const label=tokenLabel(id);return {id,label,onRevoke:this.revokeToken(c.name,id),revokeLabel:this.tr('{id} 토큰 회수',{id:label})};}),
      onIssue:this.issueToken(c.id),issueLabel:this.tr('{name} 클라이언트에 토큰 발급',{name:c.name}),
      candidates:c.candidates.map(x=>({key:x.mac+'>'+x.newMac,pair:x.mac+' → '+x.newMac,detail:this.tr('호스트 이름 {hostname} · 이전 주소 임대 종료 {when}',{hostname:x.hostname,when:this.app.language.relTime(x.leftAt)}),onReplace:this.replaceMac(c.name,x),replaceLabel:this.tr('{name} 클라이언트의 {mac} 주소를 {newMac} 주소로 바꾸기',{name:c.name,mac:x.mac,newMac:x.newMac})})),
      tagsLabel:c.tags.length?this.tr('태그 {tags}',{tags:c.tags.join(', ')}):'',blockStr:c.blockCount?this.tr('{count}개 규칙',{count:c.blockCount}):this.t('없음'),
      onRemove:this.removeClient(c.id), onToggle:this.toggleClientDisable(c.id),
      filteringEnabled:!c.disable,toggleLabel:this.tr('{name} 필터링',{name:c.name}),removeLabel:this.tr('{name} 클라이언트 삭제',{name:c.name}),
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
    const issued=s.clientToken;
    return {
      isClients:true,
      hasClients:clients.length>0,
      clients, addClient:this.addClient,
      hasClientToken:!!issued, clientTokenTitle:issued?this.tr('{name} 클라이언트의 새 토큰은 지금 한 번만 표시됩니다',{name:issued.name}):'',
      clientTokenValue:issued?issued.token:'', clientTokenId:issued?issued.id:'',
      copyClientToken:this.copyClientToken, closeClientToken:this.closeClientToken, setUpDevice:this.setUpDevice,
      accessAllowedRows, accessBlockedRows, accessDroppedRows, accessHostRows, hasAccessAllowed:accessAllowedRows.length>0, hasAccessBlocked:accessBlockedRows.length>0, hasAccessDropped:accessDroppedRows.length>0, hasAccessHosts:accessHostRows.length>0, hasAccessUnlisted:accessUnlisted!=='', accessUnlistedLabel, accessUnlistedColor
    };
  }
}
