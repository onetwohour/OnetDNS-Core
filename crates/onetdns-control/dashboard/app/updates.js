// Update checks and installs.

const UPDATE_CHANNELS = [['stable','정식판'],['alpha','알파']];
// 접속할 때 새 릴리스를 다시 확인하려면 마지막 확인에서 이만큼(초) 지나야 한다. 새로고침할 때마다
// 확인하면 출발 주소당 요청 수가 제한된 GitHub API 를 그 한도까지 부를 수 있다.
const UPDATE_VISIT_CHECK_AGE = 60*60;

class Updates extends Part {
  initial(){ return {update:null,updateBusy:null}; }
  start(){ this.app.every(60000,()=>{if(this.state.loggedIn&&!this._updateWatch)this.loadUpdate(true);}); }
  reset(){ this._updateWatch=null; }
  async loadUpdate(background){const r=await this.apiGet('/v1/system/update',background);if(!(r.ok&&r.body&&typeof r.body==='object'))return null;this.setState({update:r.body});return r.body;}
  // 접속할 때 마지막 확인이 없거나 오래됐으면 새 릴리스를 확인한다. 확인은 관리자만 시작할 수 있다.
  // 주기 확인을 끈 노드는 운영자가 시키지 않은 바깥 연결을 원하지 않으므로 여기서도 확인하지 않는다.
  // 결과는 버튼으로 확인할 때와 달리 알림 없이 화면에만 반영한다.
  async checkUpdateOnVisit(u){
    if(!u||this.state.authRole!=='admin'||u.participating!==true||u.release_check===false||u.task||this._updateWatch)return;
    const checkedAt=Number(u.checked_at);
    if(checkedAt>0&&Date.now()/1000-checkedAt<UPDATE_VISIT_CHECK_AGE)return;
    const r=await this.apiSend('/v1/system/update/check','POST');
    const id=r.ok&&r.body?r.body.id:null;
    if(id==null||this._updateWatch)return;
    const watch={kind:'check',quiet:true};
    this._updateWatch=watch;
    this.setState({updateBusy:'check'});
    await this.followUpdate(watch,id);
  }
  goUpdate=()=>this.app.go('operations')();
  // A result from the old channel no longer shows, so the new one is checked right away.
  setUpdateChannel=async(next)=>{
    const u=this.state.update||{};
    if(next===(u.channel==='alpha'?'alpha':'stable'))return;
    if(!await this.app.config.cset({update_channel:next}))return;
    await this.loadUpdate();
    if(u.participating===true)await this.updateTask('check')();
  };
  updateFailure(kind){return {check:this.t('업데이트를 확인하지 못했습니다'),apply:this.t('업데이트를 설치하지 못했습니다'),rollback:this.t('이전 버전으로 되돌리지 못했습니다')}[kind];}
  updateTask=(kind)=>async()=>{
    if(this._updateWatch)return;
    const u=this.state.update||{};
    const version=String(u.new_version||''),previous=String(u.rollback||'');
    const ask=kind==='apply'?this.tr('{version} 버전으로 업데이트할까요?',{version})
      :kind==='rollback'?this.tr('{version} 버전으로 되돌릴까요?',{version:previous}):'';
    const cluster=u.clustered!==true?'':this.t('이 노드는 클러스터에 속해 있습니다. 버전이 다른 노드끼리는 묶이지 않으므로, 모든 노드가 같은 버전이 될 때까지는 같은 버전의 노드가 과반인 쪽에서만 공유 설정을 바꿀 수 있습니다. 노드의 버전은 한 번에 하나씩 바꾸십시오.');
    if(ask&&!await this.askConfirm(ask,cluster))return;
    const r=await this.apiSend('/v1/system/update/'+kind,'POST',kind==='apply'?{version}:undefined);
    if(!r.ok){this.loadUpdate();return this.toastMsg(this.updateFailure(kind)+': '+this.errorText(r),true);}
    const id=r.body&&r.body.id;
    if(id==null)return this.loadUpdate();
    const watch={kind,from:String(u.version||''),handoff:u.handoff===true};
    this._updateWatch=watch;
    this.setState({updateBusy:kind});
    await this.followUpdate(watch,id);
  };
  // 설치와 되돌리기가 끝나면 서버가 다시 시작해 작업 결과를 못 받은 채 연결이 끊길 수 있다.
  // 끊김은 다시 시작하는 중으로 보고, 다시 붙었을 때의 401에서 페이지를 다시 읽는다(authExpired).
  // 인계로 바뀌면 세션이 이어지므로, 실행 중인 버전이 바뀐 것을 보고 페이지를 다시 읽는다.
  async followUpdate(watch,id){
    const finish=()=>{if(this._updateWatch===watch){this._updateWatch=null;this.setState({updateBusy:null});}};
    const restarting=()=>{const busy=watch.handoff?'handoff':'restart';if(this.state.updateBusy!==busy)this.setState({updateBusy:busy});};
    for(;;){
      await new Promise(resolve=>setTimeout(resolve,1500));
      if(this._updateWatch!==watch)return;
      const r=await this.apiGet('/v1/jobs/'+encodeURIComponent(String(id)),true);
      if(this._updateWatch!==watch||r.stale)return;
      const job=r.ok&&r.body&&typeof r.body==='object'?r.body:null;
      if(job&&job.status==='running')continue;
      if(!job&&(r.status===0||r.status===408||r.status>=500)){if(watch.kind!=='check')restarting();continue;}
      if(!job||job.status!=='done'){finish();this.loadUpdate();if(watch.quiet)return;return this.toastMsg(this.updateFailure(watch.kind)+': '+(job?this.t(String(job.result||'')):this.errorText(r)),true);}
      const after=await this.loadUpdate();
      if(this._updateWatch!==watch)return;
      if(watch.kind==='check'){finish();if(watch.quiet)return;return after?this.toastUpdateCheck(after):this.toastMsg(String(job.result||''));}
      if(!after)continue;
      const record=after.record&&typeof after.record==='object'?after.record:{};
      if(after.launch==='manual'){finish();return this.toastMsg(this.tr('{version} 설치됨. 다시 시작하면 적용됩니다',{version:String(record.to||'')}));}
      if(watch.from&&typeof after.version==='string'&&after.version!==watch.from)return this.app.session.reloadAfterHandoff(after.version);
      if(record.state==='reverted'){finish();return;}
      restarting();
    }
  }
  toastUpdateCheck(u){
    const version=String(u.new_version||'');
    if(u.result==='available')return this.toastMsg(this.tr('{version} 업데이트가 있습니다',{version}));
    if(u.result==='manual')return this.toastMsg(this.tr('{version} 버전은 직접 설치해야 합니다',{version}),true);
    if(u.result==='failed')return this.toastMsg(this.t('업데이트를 확인하지 못했습니다')+': '+this.t(String(u.detail||'')),true);
    this.toastMsg(this.t('최신 버전입니다'));
  }
  updateModel(){
    const s=this.state,u=s.update&&typeof s.update==='object'?s.update:null;
    const channelDD=this.picker('updateChannel',this.t('업데이트 채널'),u&&u.channel==='alpha'?'alpha':'stable',UPDATE_CHANNELS,this.setUpdateChannel);
    const empty={channelDD,canCheck:false,canApply:false,canRollback:false,busy:true,notice:'',noticeColor:'var(--accent)',noticeBg:'var(--accent-bg)',version:'—',checkLabel:'—',checkColor:'var(--fg2)',checkedAt:'',releaseUrl:'',applyLabel:'',rollbackLabel:''};
    if(!u)return {upd:empty,banner:'',bannerAction:false};
    const record=u.record&&typeof u.record==='object'?u.record:null;
    const task=s.updateBusy||(typeof u.task==='string'?u.task:'');
    const busyText={check:this.t('업데이트 확인 중…'),apply:this.t('업데이트 설치 중…'),rollback:this.t('이전 버전으로 되돌리는 중…'),restart:this.t('다시 시작하는 중…'),handoff:this.t('새 버전으로 전환하는 중…')}[task]||'';
    const participating=u.participating===true;
    const result=typeof u.result==='string'?u.result:'';
    const newVersion=typeof u.new_version==='string'?u.new_version:'';
    const detail=typeof u.detail==='string'&&u.detail?': '+this.t(u.detail):'';
    const pending=!!record&&record.state==='pending';
    const pendingText=pending?this.tr('{version} 설치됨. 다시 시작하면 적용됩니다',{version:String(record.to||'')}):'';
    const tones={accent:['var(--accent)','var(--accent-bg)'],warn:['var(--warn)','var(--warn-bg)'],block:['var(--block)','var(--block-bg)'],muted:['var(--border)','var(--surface2)']};
    let notice=busyText,tone='accent';
    if(!notice&&!participating){notice=this.t(String(u.reason||''));tone='muted';}
    else if(!notice&&pending){notice=pendingText;tone='warn';}
    else if(!notice&&record&&record.state==='reverted'){notice=this.tr('{to} 업데이트 실패, {from} 버전으로 되돌림',{to:String(record.to||''),from:String(record.from||'')})+(record.reason?': '+this.t(String(record.reason)):'');tone='block';}
    const checkLabel=!participating?'—':!result?this.t('아직 확인하지 않았습니다')
      :result==='up_to_date'?this.t('최신 버전입니다')
      :result==='available'?this.tr('{version} 업데이트가 있습니다',{version:newVersion})
      :result==='manual'?this.tr('{version} 버전은 직접 설치해야 합니다',{version:newVersion})+detail
      :this.t('확인하지 못했습니다')+detail;
    const rollbackTo=typeof u.rollback==='string'?u.rollback:'';
    const canApply=participating&&result==='available'&&!!newVersion&&!pending;
    const releaseUrl=(result==='available'||result==='manual')&&typeof u.release_url==='string'&&/^https:\/\//.test(u.release_url)?u.release_url:'';
    const upd={channelDD,canCheck:participating,canApply,canRollback:!!rollbackTo&&!pending,busy:!!task,
      notice,noticeColor:tones[tone][0],noticeBg:tones[tone][1],
      version:String(u.version||'—'),checkLabel,checkColor:result==='available'?'var(--accent)':(result==='manual'||result==='failed')?'var(--warn)':'var(--fg2)',
      checkedAt:u.checked_at?this.app.language.relTime(u.checked_at):'',
      releaseUrl,applyLabel:this.tr('{version} 버전 설치',{version:newVersion}),rollbackLabel:this.tr('{version} 버전으로 되돌리기',{version:rollbackTo}),
      onCheck:this.updateTask('check'),onApply:this.updateTask('apply'),onRollback:this.updateTask('rollback')};
    // 운영 화면에서는 바로 아래 업데이트 절이 같은 상태를 보인다.
    let banner='',bannerAction=false;
    if(s.view!=='operations'){
      if(task==='apply'||task==='rollback'||task==='restart')banner=busyText;
      else if(pending)banner=pendingText;
      else if(canApply){banner=this.tr('{version} 업데이트가 있습니다',{version:newVersion});bannerAction=true;}
    }
    return {upd,banner,bannerAction};
  }
}
