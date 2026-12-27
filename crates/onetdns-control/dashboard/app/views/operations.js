class OperationsView extends View {
  icon='cache';
  refreshMs=10000;
  title(){ return this.t('유지보수'); }
  subtitle(){ return this.t('업데이트, 백업, 운영체제, 작업 기록'); }
  help(){ return this.t('업데이트, 백업, 운영체제, 작업 기록'); }
  initial(){ return {audit:null,sysAdapters:[],sysPlatform:'',bootService:{supported:false,installed:false,running:false},forms:{restoreFileName:'백업 파일 선택…'}}; }
  loadOpen(){ this.loadAudit();this.loadAdapters();this.loadBootService();this.app.stream.loadJobs(); }
  opened(){ super.opened();if(!this.app.updates._updateWatch)this.app.updates.loadUpdate(); }
  refresh(){ this.loadAudit(true); }
  reset(){ this._restoreBackup=null; }
  auditDetailText(raw){
    const text=String(raw||'').trim();
    if(!text)return this.t('상세 정보 없음');
    const labels={changed_keys:'변경 항목',request_keys:'요청 항목',name:'이름',id:'식별자',service:'서비스',kind:'종류',mac:'MAC 주소',adapter:'네트워크 어댑터',port:'포트',body_bytes:'요청 크기'};
    const matches=[];
    const re=/(?:^|\s)(changed_keys|request_keys|name|id|service|kind|mac|adapter|port|body_bytes)=/g;
    let match;
    while((match=re.exec(text))!==null)matches.push({key:match[1],start:match.index+(match[0].startsWith(' ')?1:0),valueStart:re.lastIndex});
    if(!matches.length)return text;
    return matches.map((item,index)=>{
      const end=index+1<matches.length?matches[index+1].start:text.length;
      let value=text.slice(item.valueStart,end).trim();
      if(item.key==='changed_keys'||item.key==='request_keys'){
        value=value.split(',').filter(Boolean).map(key=>{
          const field=this.app.config.field(key);
          return field?(this.app.config.fieldText(field,'label')||key):key;
        }).join(', ');
      }else if(item.key==='body_bytes'){
        const number=Number(value);
        if(Number.isFinite(number))value=number.toLocaleString(this.app.language.locale())+' '+this.t('바이트');
      }
      return this.t(labels[item.key]||item.key)+': '+value;
    }).join(' · ');
  }
  async loadAudit(background){
    // Reads overlap, so only the latest one sets the list.
    const seq=this._auditSeq=(this._auditSeq||0)+1;
    const r=await this.apiGet('/v1/audit',background);
    if(seq!==this._auditSeq)return;
    if(!(r.ok&&r.body&&Array.isArray(r.body.entries))){ if(!background&&!r.stale)this.toastMsg('관리 작업 기록 조회 실패: '+this.errorText(r),true); return; }
    const entries=r.body.entries.slice().reverse().map((e,index)=>({
      id:String(e.ts_ms||0)+'-'+index,
      ts_ms:Number(e.ts_ms)||0,
      time:e.ts_ms?this.app.language.fmtMoment(Number(e.ts_ms)):'—',
      actor:String(e.actor||'system')||'system',
      actorTitle:(String(e.actor||'system')||'system')+' · '+(String(e.peer||'—')||'—'),
      role:String(e.role||'none'),
      roleLabel:this.t(String(e.role||'none')==='admin'?'관리자':String(e.role||'none')==='readonly'?'읽기 전용':'인증되지 않음'),
      method:String(e.method||'GET').toUpperCase(),
      action:String(e.action||'read'),
      actionLabel:this.t(({create_or_run:'요청 실행',replace:'전체 변경',update:'일부 변경',delete:'삭제',read:'읽기'}[String(e.action||'read')])||'읽기'),
      path:String(e.path||''),
      peer:String(e.peer||'—')||'—',
      detail:this.auditDetailText(e.detail),
      status:Number(e.status)||0,
      ok:Number(e.status)>=200&&Number(e.status)<400,
      statusColor:Number(e.status)>=400?'var(--block)':'var(--ok)',
      statusBg:Number(e.status)>=400?'var(--block-bg)':'var(--ok-bg)'
    }));
    this.setState({audit:entries});
  }
  flushCache=async()=>{if(!await this.askConfirm('응답 캐시를 모두 비우시겠습니까?'))return;const r=await this.apiSend('/v1/cache/flush','POST',{});if(r.ok)this.toastMsg(this.tr('캐시 항목 {count}개를 비웠습니다',{count:Number(r.body&&r.body.flushed||0).toLocaleString(this.app.language.locale())}));else this.toastMsg(this.t('캐시 비우기 실패')+': '+this.errorText(r),true);};
  downloadBackup=async()=>{const r=await this.apiGet('/v1/backup');if(!r.ok)return this.toastMsg(this.t('백업 생성 실패')+': '+this.errorText(r),true);try{const blob=new Blob([JSON.stringify(r.body,null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='onetdns-backup-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);this.toastMsg('백업 파일을 생성했습니다');}catch(e){this.toastMsg('백업 파일을 만들지 못했습니다',true);}};
  // Picking a file drops the one picked before, so only a file read in full can be restored, and
  // a reader overtaken by a later pick is ignored.
  setRestoreBackup(value,name){this._restoreBackup=value;this.setState(state=>({forms:{...state.forms,restoreFileName:name}}));}
  onRestoreFile=(e)=>{const input=e.target,file=input.files&&input.files[0];if(!file)return;const pick=this._restorePick=(this._restorePick||0)+1;this.setRestoreBackup(null,'백업 파일 선택…');const fail=message=>{input.value='';this.toastMsg(message,true);};if(file.size>1024*1024)return fail('백업 파일은 1MB 이하여야 합니다');const reader=new FileReader();reader.onload=()=>{if(pick!==this._restorePick)return;try{const value=JSON.parse(String(reader.result||''));if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('shape');this.setRestoreBackup(value,file.name);}catch(err){fail('올바른 OnetDNS JSON 백업 파일을 선택하세요');}};reader.onerror=()=>{if(pick===this._restorePick)fail('백업 파일을 읽지 못했습니다');};reader.readAsText(file);};
  restoreBackup=async()=>{const backup=this._restoreBackup;if(!backup)return this.toastMsg('복원할 백업 파일을 먼저 선택하세요',true);if(!await this.askConfirm('차단·허용 규칙, 차단 서비스, 거절 도메인, 세이프서치를 선택한 백업으로 전체 교체하시겠습니까?')||backup!==this._restoreBackup)return;const r=await this.apiSend('/v1/restore','POST',backup);if(!r.ok)return this.toastMsg(this.t('백업 복원 실패')+': '+this.errorText(r),true);if(backup===this._restoreBackup)this.setRestoreBackup(null,'백업 파일 선택…');await this.app.session.loadCollections();this.toastMsg('백업을 복원했습니다');};
  async loadBootService(){ const r=await this.apiGet('/v1/system/service'); if(r.ok&&r.body) this.setState({bootService:{supported:!!r.body.supported,installed:!!r.body.installed,running:!!r.body.running}}); }
  setBootService=(action)=>async()=>{ const r=await this.apiSend('/v1/system/service','POST',{action}); if(r.ok){ this.toastMsg(String((r.body&&r.body.message)||this.t('부팅 서비스 등록을 바꿨습니다'))); await this.loadBootService(); } else this.toastMsg(this.t('부팅 서비스 변경 실패: ')+this.errorText(r),true); };
  async loadAdapters(){ const r=await this.apiGet('/v1/system/network-adapters'); if(r.ok&&r.body&&Array.isArray(r.body.adapters)){ this.setState({sysAdapters:r.body.adapters,sysPlatform:String(r.body.platform||'')}); } else if(!r.stale)this.toastMsg('어댑터 조회 실패: '+this.errorText(r),true); }
  fwPortNum(){ const p=Number(String(this.state.forms.fwPort||'').trim()); return Number.isInteger(p)&&p>=1&&p<=65535?p:null; }
  fwAllowPort=async()=>{ const p=this.fwPortNum(); if(p==null)return this.toastMsg('1–65535 사이 포트를 입력하세요',true); const r=await this.apiSend('/v1/system/firewall','POST',{port:p,udp:true,tcp:true,action:'allow'}); this.toastMsg(r.ok?this.tr('{port}번 포트의 수신을 허용했습니다',{port:p.toLocaleString(this.app.language.locale())}):'방화벽 설정 실패: '+this.errorText(r),!r.ok); };
  fwRemovePort=async()=>{ const p=this.fwPortNum(); if(p==null)return this.toastMsg('1–65535 사이 포트를 입력하세요',true); const r=await this.apiSend('/v1/system/firewall','POST',{port:p,udp:true,tcp:true,action:'remove'}); this.toastMsg(r.ok?this.tr('{port}번 포트의 방화벽 규칙을 삭제했습니다',{port:p.toLocaleString(this.app.language.locale())}):'방화벽 설정 실패: '+this.errorText(r),!r.ok); };
  setAdapterDns=(adapter)=>async()=>{ const r=await this.apiSend('/v1/system/dns-client','POST',{adapter,servers:['127.0.0.1']}); if(r.ok){ this.toastMsg(this.tr('{name} DNS를 127.0.0.1로 설정(이전 값 백업)',{name:'"'+adapter+'"'})); await this.loadAdapters(); } else this.toastMsg(this.t('DNS 설정 실패: ')+this.errorText(r),true); };
  restoreAdapterDns=(adapter)=>async()=>{ const r=await this.apiSend('/v1/system/dns-client/restore','POST',{adapter}); if(r.ok){ this.toastMsg(this.tr('{name} DNS를 이전 값으로 복원',{name:'"'+adapter+'"'})); await this.loadAdapters(); } else this.toastMsg(this.t('DNS 복원 실패: ')+this.errorText(r),true); };
  vals(){
    const s=this.state;
    const bs=s.bootService||{};
    const bootSvc={supported:!!bs.supported,
      label:bs.installed?(bs.running?this.t('등록됨 · 실행 중'):this.t('등록됨 · 멈춤')):this.t('등록되지 않음'),
      installed:!!bs.installed,
      onInstall:this.setBootService('install'),onUninstall:this.setBootService('uninstall')};
    const sysAdapters=(Array.isArray(s.sysAdapters)?s.sysAdapters:[]).map(a=>({name:String(a.name||''),dnsLabel:(Array.isArray(a.dns)&&a.dns.length?a.dns.join(', '):this.t('(자동/DHCP)')),onSetLocal:this.setAdapterDns(String(a.name||'')),onRestore:this.restoreAdapterDns(String(a.name||''))}));
    const jobStatus={done:[this.t('완료'),'var(--ok)','var(--ok-bg)'],running:[this.t('진행 중'),'var(--accent)','var(--accent-bg)'],failed:[this.t('실패'),'var(--block)','var(--block-bg)']};
    const jobKinds={'refresh-lists':this.t('필터 목록 전체 갱신'),'refresh-list':this.t('필터 목록 개별 갱신'),'add-list':this.t('필터 목록 추가'),'update-check':this.t('업데이트 확인'),'update-apply':this.t('업데이트 설치'),'update-rollback':this.t('이전 버전으로 되돌리기')};
    const updateView=this.app.updates.updateModel();
    const jobs=s.jobs.map(j=>{const st=jobStatus[j.status]||[j.status||this.t('알 수 없음'),'var(--muted)','var(--surface2)'];return {...j,kindLabel:jobKinds[j.kind]||j.kind,createdLabel:this.app.language.relTime(j.created),stLabel:st[0],stColor:st[1],stBg:st[2]};});
    const auditRows=(s.audit||[]).slice(0,100);
    return {
      isOperations:true,
      sysAdapters, bootSvc, sysPlatform:String(s.sysPlatform||''), refreshAdapters:()=>{this.loadAdapters();this.loadBootService();}, fwAllowPort:this.fwAllowPort, fwRemovePort:this.fwRemovePort,
      upd:updateView.upd,
      flushCache:this.flushCache, downloadBackup:this.downloadBackup, onRestoreFile:this.onRestoreFile, restoreBackup:this.restoreBackup, restoreReady:!!this._restoreBackup, restoreFileName:this.t(s.forms.restoreFileName),
      jobs,
      auditRows, hasAudit:auditRows.length>0, auditEmpty:this.t(s.audit?'기록된 관리 작업이 없습니다.':'아직 읽지 못했습니다'), refreshAudit:()=>this.loadAudit()
    };
  }
}
