const UPDATE_CHANNELS = [['stable','정식판'],['alpha','알파']];
// Seconds. GitHub limits API requests per source address.
const UPDATE_VISIT_CHECK_AGE = 60*60;

class Updates extends Part {
  initial(){ return {update:null,updateBusy:null}; }
  start(){ this.app.every(60000,()=>{if(this.state.loggedIn&&!this._updateWatch)this.loadUpdate(true);}); }
  reset(){ this._updateWatch=null; }
  async loadUpdate(background){
    const fresh=this.app.api.writeGuard('update');const r=await this.apiGet('/v1/system/update',background);
    if(!(r.ok&&r.body&&typeof r.body==='object'))return null;
    if(fresh())this.setState({update:r.body});
    return r.body;
  }
  // With periodic checks off, the operator wants no outside connection unasked.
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
  setUpdateChannel=async(next)=>{
    const u=this.state.update;
    if(next===u.channel||!await this.app.config.cset({update_channel:next}))return;
    await this.loadUpdate();
    if(u.participating===true)await this.updateTask('check')();
  };
  updateFailure(kind){return {check:this.t('업데이트를 확인하지 못했습니다'),apply:this.t('업데이트를 설치하지 못했습니다'),rollback:this.t('이전 버전으로 되돌리지 못했습니다')}[kind];}
  updateTask=(kind)=>async()=>{
    if(this._updateWatch)return;
    const u=this.state.update,to={apply:u.new_version,rollback:u.rollback}[kind];
    const ask=kind==='apply'?this.tr('{version} 버전으로 업데이트할까요?',{version:to})
      :kind==='rollback'?this.tr('{version} 버전으로 되돌릴까요?',{version:to}):'';
    const cluster=u.clustered!==true?'':this.t('이 노드는 클러스터에 속해 있습니다. 버전이 다른 노드끼리는 묶이지 않으므로, 모든 노드가 같은 버전이 될 때까지는 같은 버전의 노드가 과반인 쪽에서만 공유 설정을 바꿀 수 있습니다. 노드의 버전은 한 번에 하나씩 바꾸십시오.');
    if(ask&&!await this.askConfirm(ask,cluster))return;
    const r=await this.apiSend('/v1/system/update/'+kind,'POST',kind==='apply'?{version:to}:undefined);
    if(!r.ok){this.loadUpdate();return this.toastMsg(this.updateFailure(kind)+': '+this.errorText(r),true);}
    const watch={kind,from:u.version,to,handoff:u.handoff===true};
    this._updateWatch=watch;
    this.setState({updateBusy:kind});
    await this.followUpdate(watch,r.body.id);
  };
  // The restart can cut the connection before the result arrives.
  async followUpdate(watch,id){
    const current=()=>this._updateWatch===watch;
    const finish=()=>{this._updateWatch=null;this.setState({updateBusy:null});};
    const switching=()=>{const busy=watch.handoff?'handoff':'restart';if(current()&&this.state.updateBusy!==busy)this.setState({updateBusy:busy});};
    const job=await this.app.api.waitForJob(id,watch.kind==='check'?null:switching);
    if(job.abandoned||!current())return;
    if(watch.kind==='check'){
      const after=await this.loadUpdate();
      if(!current())return;
      finish();
      // The channel changed during the check, so its result does not count.
      if(after&&after.participating===true&&!after.result)return this.updateTask('check')();
      if(!watch.quiet)this.toastUpdateCheck(after);
      return;
    }
    for(;;){
      const after=await this.loadUpdate(true);
      if(!current())return;
      if(after&&after.version!==watch.from)return this.app.session.reloadAfterHandoff(after.version);
      // The record is written once the other version is in place.
      const record=after&&after.record||{},installed=record.to===watch.to;
      if(job.failure||after&&!installed){finish();return this.toastMsg([this.updateFailure(watch.kind),...(job.failure?[job.failure]:[])].join(': '),true);}
      if(installed&&record.state==='reverted')return finish();
      if(installed&&after.launch==='manual'){finish();return this.toastMsg(this.tr('{version} 설치됨. 다시 시작하면 적용됩니다',{version:watch.to}));}
      switching();
      await new Promise(resolve=>setTimeout(resolve,1500));
      if(!current())return;
    }
  }
  toastUpdateCheck(u){
    const {result,new_version:version,detail}=u||{};
    if(result==='up_to_date')return this.toastMsg('최신 버전입니다');
    if(result==='available')return this.toastMsg(this.tr('{version} 업데이트가 있습니다',{version}));
    if(result==='manual')return this.toastMsg(this.tr('{version} 버전은 직접 설치해야 합니다',{version}),true);
    this.toastMsg([this.updateFailure('check'),...(detail?[this.t(detail)]:[])].join(': '),true);
  }
  updateModel(){
    const s=this.state,u=s.update&&typeof s.update==='object'?s.update:null;
    const empty={channelDD:null,canCheck:false,canApply:false,canRollback:false,busy:true,notice:'',noticeColor:'var(--accent)',noticeBg:'var(--accent-bg)',version:'—',checkLabel:'—',checkColor:'var(--fg2)',checkedAt:'',releaseUrl:'',applyLabel:'',rollbackLabel:''};
    if(!u)return {upd:empty,banner:'',bannerAction:false};
    const channelDD=this.picker('updateChannel',this.t('업데이트 채널'),u.channel,UPDATE_CHANNELS,this.setUpdateChannel);
    const record=u.record&&typeof u.record==='object'?u.record:null,pending=!!record&&record.state==='pending';
    // Only a server started by hand waits for someone to start the installed version.
    const task=s.updateBusy||u.task||(pending&&u.launch!=='manual'?u.handoff===true?'handoff':'restart':'');
    const busyText={check:this.t('업데이트 확인 중…'),apply:this.t('업데이트 설치 중…'),rollback:this.t('이전 버전으로 되돌리는 중…'),restart:this.t('다시 시작하는 중…'),handoff:this.t('새 버전으로 전환하는 중…')}[task]||'';
    const participating=u.participating===true;
    const result=typeof u.result==='string'?u.result:'';
    const newVersion=typeof u.new_version==='string'?u.new_version:'';
    const detail=typeof u.detail==='string'&&u.detail?': '+this.t(u.detail):'';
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
    let banner='',bannerAction=false;
    if(s.view!=='operations'){
      if(task&&task!=='check')banner=busyText;
      else if(pending)banner=pendingText;
      else if(canApply){banner=this.tr('{version} 업데이트가 있습니다',{version:newVersion});bannerAction=true;}
    }
    return {upd,banner,bannerAction};
  }
}
