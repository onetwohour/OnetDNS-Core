class DhcpView extends View {
  icon='dhcp';
  reads=['/v1/dhcp'];
  refreshMs=10000;
  title(){ return this.t('DHCP'); }
  subtitle(){ return this.t('임대 현황'); }
  help(){ return this.t('임대 현황과 고정 할당'); }
  initial(){ return {leases:null,reservations:[],reservationsAvailable:null,forms:{resIdentity:'',resIp:'',resHost:''}}; }
  load(){ return [this.loadLeases(),this.loadReservations()]; }
  refresh(){ this.loadLeases(true); }
  async loadLeases(background){
    const r=await this.apiGet('/v1/dhcp/leases',background);if(!(r.ok&&r.body))return false;const rem=l=>l.infinite===true?this.t('무기한'):(l.remaining==null?'—':this.app.language.duration(l.remaining));
    this.setState({leases:{v4Running:r.body.v4_running===true,v6Running:r.body.v6_running===true,v4:(Array.isArray(r.body.v4)?r.body.v4:[]).map(l=>({ip:l.ip,identity:l.identity||'',mac:l.mac||'',vendor:l.vendor||(l.random===true?this.t('무작위 MAC'):''),hostname:l.hostname||'',remaining:rem(l)})),v6:(Array.isArray(r.body.v6)?r.body.v6:[]).map(l=>({ip:l.ip,duid:l.duid||'',iaid:l.iaid||'',remaining:rem(l)}))}});return true;
  }
  async loadReservations(){const fresh=this.app.api.writeGuard('reservations');const r=await this.apiGet('/v1/dhcp/static');if(!(r.ok&&r.body&&Array.isArray(r.body.reservations))||!fresh())return false;this.setState({reservationsAvailable:r.body.available===true,reservations:r.body.reservations.map(x=>({identity:x.identity||'',ip:x.ip||'',hostname:x.hostname||''}))});return true;}
  addReservation=()=>{ const f=this.state.forms; const identity=(f.resIdentity||'').trim().toLowerCase(), ip=(f.resIp||'').trim(); if(!(/^(?:mac:[0-9a-f]{12}|id:(?:[0-9a-f]{2}){2,255})$/.test(identity))||!validIp(ip)) return this.toastMsg('유효한 클라이언트 식별자와 IP를 입력하세요',true);
    const host=(f.resHost||'').trim();if(host&&!validHostLabel(host))return this.toastMsg('유효한 호스트 이름을 입력하세요',true); const body={identity,ip}; if(host) body.hostname=host;
    const sent={resIdentity:f.resIdentity,resIp:f.resIp,resHost:f.resHost};
    this.app.api.serialWrite('reservations',()=>this.apiSend('/v1/dhcp/static','POST',body)).then(r=>{ if(r.ok){ this.setState(s=>({reservations:[...s.reservations.filter(x=>x.identity!==identity),{identity,ip,hostname:host}]})); this.clearSent(sent); this.toastMsg('고정 할당을 추가했습니다'); this.loadLeases(); } else this.toastMsg(this.t('추가 실패: ')+this.errorText(r),true); }); };
  removeReservation=(identity)=>async()=>{if(!await this.askConfirm(this.tr('{name} 예약을 삭제하시겠습니까?',{name:identity})))return;let index=-1,row=null;if(await this.app.api.optimistic('reservations',{apply:s=>{index=s.reservations.findIndex(x=>x.identity===identity);row=s.reservations[index]||null;return {reservations:s.reservations.filter(x=>x.identity!==identity)};},revert:s=>row?{reservations:this.app.api.listInsert(s.reservations,index,row)}:null,send:()=>this.apiSend('/v1/dhcp/static','DELETE',{identity}),failure:'삭제 실패: '}))this.toastMsg('예약을 삭제했습니다');};
  vals(){
    const s=this.state;
    const leases=s.leases,leasesV4=leases?leases.v4:[],leasesV6=leases?leases.v6:[];
    const empty=(running,off,none)=>this.t(!leases?'아직 읽지 못했습니다':running?none:off);
    return {
      isDhcp:true,
      hasLeasesV4:leasesV4.length>0, hasLeasesV6:leasesV6.length>0, reservationsAvailable:s.reservationsAvailable===true, reservationsUnavailable:s.reservationsAvailable===false, reservationsEmpty:s.reservationsAvailable===true&&s.reservations.length===0,
      leaseV4Empty:empty(leases&&leases.v4Running,'DHCPv4 서버가 꺼져 있습니다.','임대 중인 IPv4 주소가 없습니다.'),
      leaseV6Empty:empty(leases&&leases.v6Running,'DHCPv6 서버가 꺼져 있습니다.','임대 중인 IPv6 주소가 없습니다.'),
      leasesV4, leasesV6,
      reservations: s.reservations.map(r=>({...r, hostLabel:(r.hostname||'—'), onRemove:this.removeReservation(r.identity),removeLabel:this.tr('{name} DHCP 예약 삭제',{name:r.identity})})), addReservation:this.addReservation
    };
  }
}
