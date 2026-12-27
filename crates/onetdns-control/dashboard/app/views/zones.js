// Where GET /v1/zones says a zone is kept, and what can be changed of such a zone here.
const ZONE_SOURCES = {
  config:{label:'설정 파일',editable:true},
  directory:{label:'영역 디렉터리',editable:true,removable:true},
  memory:{label:'저장되지 않음',editable:true,removable:true,color:'var(--warn)'},
  transfer:{label:'주 서버에서 전송'},
  catalog:{label:'카탈로그'},
  external:{label:'외부 저장소'}
};
const RECORD_TYPES = ['A','AAAA','CNAME','MX','TXT','NS'].map(type=>[type,type]);
const RECORD_COLORS = {SOA:'var(--violet)',A:'var(--accent)',AAAA:'var(--accent)',CNAME:'var(--warn)',MX:'var(--ok)',TXT:'var(--muted)',NS:'var(--violet)'};

const zonePath = origin=>'/v1/zones/'+encodeURIComponent(origin);
/** The form keys of the record typed on the card of the zone at `origin`. */
const recordDraft = origin=>({name:'recName:'+origin,type:'recType:'+origin,value:'recValue:'+origin});

class ZonesView extends View {
  icon='globe';
  reads=['/v1/zones'];
  title(){ return this.t('DNS 영역'); }
  subtitle(){ return this.t('로컬 DNS 레코드'); }
  help(){ return this.t('로컬 DNS 영역과 레코드'); }
  initial(){ return {zones:[],zoneDnssec:null,forms:{zoneOrigin:'',zoneText:''}}; }
  load(){ return [this.loadZones()]; }
  async loadZones(){
    const fresh=this.app.api.writeGuard('zones'),r=await this.apiGet('/v1/zones');
    if(!(r.ok&&Array.isArray(r.body))||!fresh())return false;
    this.setState({zones:r.body.map(({origin,source,serial,record_items})=>({origin,source,serial,records:record_items}))});
    return true;
  }
  checkDnssec=(origin)=>async()=>{
    const r=await this.apiGet(zonePath(origin)+'/dnssec');
    if(r.stale)return;
    this.setState({zoneDnssec:r.ok?{...r.body,origin}:{origin,error:this.errorText(r)}});
    if(!r.ok)this.toastMsg('DNSSEC 상태 조회 실패',true);
  };

  /** Says what a change came to. A zone without a file is gone after a restart. */
  toastChange(r,done){
    if(r.body.persisted===false)this.toastMsg(this.tr('{done}. 저장되지 않아 다시 시작하면 사라집니다',{done:this.t(done)}),true);
    else this.toastMsg(done);
  }
  createZone=async()=>{
    const {zoneOrigin,zoneText}=this.state.forms,origin=zoneOrigin.trim();
    if(!validDnsName(origin)||!zoneText.trim())return this.toastMsg('유효한 DNS 영역 이름과 영역 파일 내용을 입력하세요',true);
    const put=onlyNew=>this.app.api.serialWrite('zones',()=>this.apiSend(zonePath(origin),'PUT',zoneText,{onlyNew}));
    let r=await put(true);
    const exists=r.status===412;
    if(exists){
      if(!await this.askConfirm(this.tr('{name} DNS 영역이 이미 있습니다. 새 내용으로 바꾸시겠습니까?',{name:origin})))return;
      r=await put(false);
    }
    if(r.stale)return;
    if(!r.ok)return this.toastMsg('DNS 영역 만들기 실패: '+this.errorText(r),true);
    this.clearSent({zoneOrigin,zoneText});
    if(r.body.served)this.toastChange(r,exists?'DNS 영역을 바꿨습니다':'DNS 영역을 생성했습니다');
    else this.toastMsg('DNS 영역을 만들었지만 이 서버는 DNS 영역으로 응답하지 않습니다. 설정에서 영역 원본(zones_dir 등)을 지정하세요',true);
    await this.loadZones();
  };
  removeZone=(origin)=>async()=>{
    if(!await this.askConfirm(this.tr('{name} DNS 영역과 모든 레코드를 삭제하시겠습니까?',{name:origin})))return;
    let index=-1,zone=null;
    if(await this.app.api.optimistic('zones',{
      apply:s=>{index=s.zones.findIndex(z=>z.origin===origin);zone=s.zones[index]||null;return {zones:s.zones.filter(z=>z.origin!==origin)};},
      revert:s=>zone?{zones:this.app.api.listInsert(s.zones,index,zone)}:null,
      send:()=>this.apiSend(zonePath(origin),'DELETE'),
      reload:()=>this.loadZones(),failure:'DNS 영역 삭제 실패: '}))this.toastMsg('DNS 영역을 삭제했습니다');
  };

  addRecord=(origin)=>async()=>{
    const {forms}=this.state,draft=recordDraft(origin),sent={[draft.name]:forms[draft.name]||'',[draft.value]:forms[draft.value]||''};
    const name=sent[draft.name].trim(),type=forms[draft.type]||'A',data=recordData(type,sent[draft.value]);
    if(!validRecordName(name))return this.toastMsg('유효한 레코드 이름을 입력하세요',true);
    if(data===null)return this.toastMsg('레코드 유형에 맞는 값을 입력하세요',true);
    // The TTL is for the first record of its name and type; another takes the TTL they have.
    const text=`$TTL 300\n${name} IN ${type} ${data}`;
    const r=await this.app.api.serialWrite('zones',()=>this.apiSend(zonePath(origin)+'/records','POST',text));
    if(r.stale)return;
    if(!r.ok)return this.toastMsg('추가 실패: '+this.errorText(r),true);
    this.clearSent(sent);
    if(r.body.changed)this.toastChange(r,'레코드를 추가했습니다');
    else this.toastMsg('이미 있는 레코드입니다');
    await this.loadZones();
  };
  removeRecord=(origin,{name,type,value})=>async()=>{
    if(!await this.askConfirm(this.tr('{name} {type} 레코드를 삭제하시겠습니까?',{name,type}),value))return;
    const edit=(zones,change)=>zones.map(z=>z.origin===origin?{...z,records:change(z.records)}:z);
    let index=-1,record=null,answer=null;
    if(await this.app.api.optimistic('zones',{
      apply:s=>{
        const {records}=s.zones.find(z=>z.origin===origin)||{records:[]};
        index=records.findIndex(x=>x.name===name&&x.type===type&&x.value===value);record=records[index]||null;
        return {zones:edit(s.zones,records=>records.filter(x=>x!==record))};
      },
      revert:s=>record?{zones:edit(s.zones,records=>this.app.api.listInsert(records,index,record))}:null,
      send:async()=>answer=await this.apiSend(zonePath(origin)+'/records','DELETE',{name,type,value}),
      reload:()=>this.loadZones(),failure:'삭제 실패: '}))this.toastChange(answer,'레코드를 삭제했습니다');
  };

  /** The last DNSSEC check shows on the card of the zone it was run for. */
  dnssecOf(origin){
    const d=this.state.zoneDnssec;
    if(!d||d.origin!==origin)return {dnssecShown:false};
    if(d.error)return {dnssecShown:true,dnssecLabel:this.t('조회 실패'),dnssecColor:'var(--block)',dnssecDetail:d.error};
    const [label,color]=!d.signed?['서명되지 않음','var(--warn)']:!d.valid?['서명 검증 실패','var(--block)']:[d.managed?'서명됨':'외부에서 서명됨','var(--ok)'];
    return {dnssecShown:true,dnssecLabel:this.t(label),dnssecColor:color,
      dnssecDetail:this.tr('DNSKEY {keys}개 · DS {ds}',{keys:d.dnskeys.length,ds:this.t(d.ds?'있음':'없음')})};
  }
  card({origin,source,serial,records}){
    const {forms}=this.state,draft=recordDraft(origin),kept=ZONE_SOURCES[source]||{};
    const named=text=>this.t(text)+': '+(origin||'.');
    return {origin:origin||'.',serial,count:records.length,dot:kept.color||'var(--ok)',source:this.t(kept.label),sourceColor:kept.color||'var(--muted)',
      editable:!!kept.editable,removable:!!kept.removable,
      onDnssec:this.checkDnssec(origin),dnssecName:named('DNSSEC 확인'),...this.dnssecOf(origin),
      onRemove:this.removeZone(origin),removeName:named('DNS 영역 삭제'),
      nameKey:draft.name,name:forms[draft.name]||'',nameName:named('DNS 레코드 이름'),
      type:this.picker(draft.type,named('유형'),forms[draft.type]||'A',RECORD_TYPES,v=>this.app.setForm(draft.type,v)),
      valueKey:draft.value,value:forms[draft.value]||'',valueName:named('DNS 레코드 값'),
      onAdd:this.addRecord(origin),addName:named('레코드 추가'),
      records:records.map(r=>({...r,key:[r.name,r.type,r.value].join(' '),color:RECORD_COLORS[r.type]||'var(--muted)',
        removable:!!kept.editable&&r.type!=='SOA',onRemove:this.removeRecord(origin,r),removeName:this.tr('{name} {type} {value} 레코드 삭제',r)}))};
  }
  vals(){
    return {
      isZones:true,
      zones:this.state.zones.map(zone=>this.card(zone)),
      createZone:this.createZone
    };
  }
}
