class ZonesView extends View {
  icon='globe';
  reads=['/v1/zones'];
  title(){ return this.t('DNS 영역'); }
  subtitle(){ return this.t('로컬 DNS 레코드'); }
  help(){ return this.t('로컬 DNS 영역과 레코드'); }
  initial(){ return {zones:[],zoneDnssec:null,forms:{zoneName:'',zoneOrigin:'',zoneText:'',recName:'',recType:'A',recVal:''}}; }
  load(){ return [this.loadZones()]; }
  async loadZones(){
    const fresh=this.app.api.writeGuard('zones');const r=await this.apiGet('/v1/zones');if(!(r.ok&&Array.isArray(r.body)))return false;
    const zones=await Promise.all(r.body.map(async z=>{
      if(Array.isArray(z.record_items))return {origin:z.origin,serial:z.serial,records:z.record_items.map(x=>({name:x.name,type:x.type,ttl:Number(x.ttl),value:x.value}))};
      const d=await this.apiGet('/v1/zones/'+encodeURIComponent(z.origin));
      return {origin:z.origin,serial:z.serial,records:d.ok&&d.body&&Array.isArray(d.body.records)?d.body.records.map(x=>({name:x.name,type:x.type,ttl:Number(x.ttl),value:x.value})):[]};
    }));if(!fresh())return false;this.setState({zones});return true;
  }
  checkZoneDnssec=(origin)=>async()=>{const r=await this.apiGet('/v1/zones/'+encodeURIComponent(origin)+'/dnssec');this.setState({zoneDnssec:r.ok?{origin,...r.body}:{origin,error:this.errorText(r)}});if(!r.ok)this.toastMsg('DNSSEC 상태 조회 실패',true);};
  createZone=async()=>{const f=this.state.forms,origin=(f.zoneOrigin||'').trim(),text=(f.zoneText||'').trim();if(!validDomain(origin)||!text)return this.toastMsg('유효한 DNS 영역 이름과 영역 파일 내용을 입력하세요',true);const r=await this.app.api.serialWrite('zones',()=>this.apiSend('/v1/zones/'+encodeURIComponent(origin),'PUT',text));if(r.ok){this.setState(st=>({forms:{...st.forms,zoneOrigin:'',zoneText:''}}));await this.loadZones();const served=!(r.body&&typeof r.body==='object'&&r.body.served===false);const kept=!(r.body&&typeof r.body==='object'&&r.body.persisted===false);if(!served)this.toastMsg('DNS 영역을 만들었지만 이 서버는 DNS 영역으로 응답하지 않습니다. 설정에서 영역 원본(zones_dir 등)을 지정하세요',true);else if(!kept)this.toastMsg('DNS 영역을 만들었지만 저장되지 않아 다시 시작하면 사라집니다',true);else this.toastMsg('DNS 영역을 생성했습니다');}else this.toastMsg('DNS 영역 만들기 실패: '+this.errorText(r),true);};
  removeZone=(origin)=>async()=>{if(!origin||!await this.askConfirm(this.tr('{name} DNS 영역과 모든 레코드를 삭제하시겠습니까?',{name:origin})))return;let index=-1,row=null;if(await this.app.api.optimistic('zones',{apply:s=>{index=s.zones.findIndex(z=>z.origin===origin);row=s.zones[index]||null;return {zones:s.zones.filter(z=>z.origin!==origin)};},revert:s=>row?{zones:this.app.api.listInsert(s.zones,index,row)}:null,send:()=>this.apiSend('/v1/zones/'+encodeURIComponent(origin),'DELETE'),reload:()=>this.loadZones(),failure:'DNS 영역 삭제 실패: '}))this.toastMsg('DNS 영역을 삭제했습니다');};
  addRecord=async()=>{ const f=this.state.forms,name=f.recName.trim(),type=f.recType,val=f.recVal.trim(); if(!validRecordName(name)) return this.toastMsg('유효한 레코드 이름을 입력하세요',true);if(!validRecordValue(type,val))return this.toastMsg('레코드 유형에 맞는 값을 입력하세요',true);
    const z0=this.state.zones.find(z=>z.origin===f.zoneName)||(this.state.zones.length===1?this.state.zones[0]:null);if(!z0)return this.toastMsg('레코드를 추가할 DNS 영역을 선택하세요',true);
    const r=await this.app.api.serialWrite('zones',()=>this.apiSend('/v1/zones/'+encodeURIComponent(z0.origin)+'/records','POST',name+' 300 IN '+type+' '+val));
    if(r.ok){this.setState(s=>({forms:{...s.forms,recName:'',recVal:''}}));await this.loadZones();this.toastMsg('레코드를 추가했습니다');}else this.toastMsg('추가 실패: '+this.errorText(r),true); };
  removeRecord=(zi,ri)=>async()=>{const z=this.state.zones[zi],rec=z&&z.records[ri];if(!z||!rec||!await this.askConfirm(this.tr('{name} {type} 레코드를 삭제하시겠습니까?',{name:rec.name,type:rec.type})))return;const origin=z.origin,setRecords=edit=>s=>({zones:s.zones.map(x=>x.origin===origin?{...x,records:edit(x.records)}:x)});if(await this.app.api.optimistic('zones',{apply:setRecords(records=>records.filter(x=>x!==rec)),revert:setRecords(records=>this.app.api.listInsert(records,ri,rec)),send:()=>this.apiSend('/v1/zones/'+encodeURIComponent(origin)+'/records','DELETE',{name:rec.name,type:rec.type,value:rec.value}),reload:()=>this.loadZones(),failure:'삭제 실패: '}))this.toastMsg('레코드를 삭제했습니다');};
  vals(){
    const s=this.state;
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
    return {
      isZones:true,
      recTypeDD:this.picker('recType',this.t('유형'),s.forms.recType,[['A','A'],['AAAA','AAAA'],['CNAME','CNAME'],['MX','MX'],['TXT','TXT'],['NS','NS']],v=>this.app.setForm('recType',v)),
      zones, createZone:this.createZone
    };
  }
}
