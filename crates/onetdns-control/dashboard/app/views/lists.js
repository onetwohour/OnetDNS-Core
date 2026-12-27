// How often the lists can be fetched again, in seconds; 0 leaves it to the buttons.
const LIST_REFRESH_PERIODS = [0,3600,6*3600,12*3600,24*3600];
const LIST_COLORS = ['var(--accent)','var(--block)','var(--ok)','var(--violet)','var(--warn)'];
// Why the filter left rules out, by the server's word for it.
const SKIP_REASONS = {unsupported_modifier:'지원하지 않는 수식어',invalid_regex:'잘못된 정규식',invalid_pattern:'잘못된 패턴',not_applicable:'DNS와 관계없는 규칙'};

/** Rewrites with the same key are one rule, of which the server applies the last. */
function rewriteKey(domain){ return String(domain).trim().replace(/\.+$/,'').toLowerCase(); }

class ListsView extends View {
  icon='filter';
  reads=['/v1/rewrites','/v1/filter'];
  title(){ return this.t('필터 목록'); }
  subtitle(){ return this.t('차단 및 허용 규칙'); }
  help(){ return this.t('차단 및 허용 규칙'); }
  /**
   * `pendingSubs` are the lists being added and `refreshing` the URLs of the ones being updated.
   * `rewrites` and `filterSources` are null until they were read.
   */
  initial(){
    return {
      pendingSubs:[],refreshing:[],listsUpdating:false,rewrites:null,filterPlugins:[],filterReport:null,filterSources:null,
      forms:{ruleText:'',ruleType:'block',subName:'',subUrl:'',rewriteDomain:'',rewriteAnswer:''}
    };
  }
  load(){ return [this.loadRewrites()]; }
  loadOpen(){ return this.loadFilterDiagnostics(); }
  filterBuilt(open){ if(open)this.loadFilterDiagnostics(); }
  opened(){ this.app.rules.load();super.opened(); }
  async loadRewrites(){
    const fresh=this.app.api.writeGuard('rewrites');const r=await this.apiGet('/v1/rewrites');
    if(!(r.ok&&r.body&&Array.isArray(r.body.rewrites))||!fresh())return false;
    const rows=new Map();
    for(const {domain,answer} of r.body.rewrites){
      const key=rewriteKey(domain);
      if(!rows.has(key))rows.set(key,{key,domain,answers:[]});
      rows.get(key).answers.push(answer);
    }
    this.setState({rewrites:[...rows.values()]});
    return true;
  }
  async loadFilterDiagnostics(){
    const fresh=this.app.api.writeGuard('filterDiagnostics');
    const [plugins,report,sources]=await Promise.all([this.apiGet('/v1/plugins'),this.apiGet('/v1/filter/report'),this.apiGet('/v1/filter/sources')]);
    if(!fresh())return;
    this.setState(s=>({
      filterPlugins:plugins.ok&&Array.isArray(plugins.body)?plugins.body:s.filterPlugins,
      filterReport:report.ok&&report.body?report.body:s.filterReport,
      filterSources:sources.ok&&sources.body&&Array.isArray(sources.body.sources)?sources.body:s.filterSources
    }));
  }

  saveRewrite=async()=>{
    const {rewriteDomain,rewriteAnswer}=this.state.forms,domain=rewriteDomain.trim(),answer=rewriteAnswer.trim(),key=rewriteKey(domain);
    if(!validDnsName(domain.replace(/^\*\./,'')))return this.toastMsg('유효한 재작성 도메인을 입력하세요',true);
    if(!validIp(answer)&&!validDnsName(answer))return this.toastMsg('재작성 응답에 유효한 IP 또는 도메인을 입력하세요',true);
    const known=(this.state.rewrites||[]).find(x=>x.key===key);
    if(known&&known.answers.some(x=>x!==answer)&&!await this.askConfirm(this.tr('{name} 재작성 응답을 바꾸시겠습니까?',{name:known.domain}),known.answers.join(', ')+' → '+answer))return;
    const put=(rows,row)=>rows.some(x=>x.key===key)?rows.map(x=>x.key===key?row:x):[...rows,row];
    let previous=null;
    if(!await this.app.api.optimistic('rewrites',{item:key,background:true,
      apply:s=>{const rows=s.rewrites||[];previous=rows.find(x=>x.key===key);return {rewrites:put(rows,{key,domain,answers:[answer]})};},
      revert:s=>({rewrites:previous?put(s.rewrites,previous):s.rewrites.filter(x=>x.key!==key)}),
      send:()=>this.apiSend('/v1/rewrites','POST',{domain,answer},{background:true}),
      reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 추가 실패')+': '}))return;
    this.clearSent({rewriteDomain,rewriteAnswer});
    this.toastMsg('재작성 규칙을 저장했습니다');
  };
  removeRewrite=({key,domain,answers})=>async()=>{
    if(!await this.askConfirm(this.tr('{name} 재작성 규칙을 삭제하시겠습니까?',{name:domain}),[...new Set(answers)].join('\n')))return;
    let index=-1,row=null;
    if(await this.app.api.optimistic('rewrites',{item:key,background:true,
      apply:s=>{index=s.rewrites.findIndex(x=>x.key===key);row=s.rewrites[index]||null;return {rewrites:s.rewrites.filter(x=>x.key!==key)};},
      revert:s=>row?{rewrites:this.app.api.listInsert(s.rewrites,index,row)}:null,
      send:()=>this.apiSend('/v1/rewrites','DELETE',{domain},{background:true}),
      reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 삭제 실패')+': '}))this.toastMsg('재작성 규칙을 삭제했습니다');
  };

  addCustomRule=async()=>{
    const {ruleText,ruleType}=this.state.forms,rule=ruleText.trim();
    if(!rule)return this.toastMsg('규칙을 입력하세요',true);
    if(await this.app.rules.mutateRule('POST',ruleType,rule))this.clearSent({ruleText});
  };

  setRefreshing(url,on){ this.setState(s=>({refreshing:[...s.refreshing.filter(x=>x!==url),...(on?[url]:[])]})); }
  /** Shows the list at `url` as being updated until job `id`, which fetches it, has ended. */
  async followDownload(url,id){
    this.setRefreshing(url,true);
    const job=await this.app.api.waitForJob(id);
    if(job.abandoned)return;
    this.setRefreshing(url,false);
    if(job.failure)this.toastMsg('갱신 실패: '+job.failure,true);
    this.app.rules.filterBuilt();
  }
  refreshList=(url)=>async()=>{
    if(this.state.refreshing.includes(url))return;
    this.setRefreshing(url,true);
    const r=await this.apiSend('/v1/filter/subscriptions/refresh','POST',{url},{background:true});
    if(r.stale)return;
    if(!r.ok){this.setRefreshing(url,false);return this.toastMsg('갱신 실패: '+this.errorText(r),true);}
    this.toastMsg('필터 목록 갱신 작업을 시작했습니다');
    await this.followDownload(url,r.body.id);
  };
  refreshLists=async()=>{
    if(this.state.listsUpdating)return;
    this.setState({listsUpdating:true});
    const r=await this.apiSend('/v1/jobs/refresh','POST');
    if(r.stale)return;
    if(!r.ok){this.setState({listsUpdating:false});return this.toastMsg('갱신 실패: '+this.errorText(r),true);}
    this.toastMsg('필터 목록 갱신을 시작했습니다');
    const job=await this.app.api.waitForJob(r.body.id);
    if(job.abandoned)return;
    this.setState({listsUpdating:false});
    if(job.failure)this.toastMsg('갱신 실패: '+job.failure,true);
    this.app.rules.filterBuilt();
  };
  addSub=async()=>{
    const {subName,subUrl}=this.state.forms,url=subUrl.trim(),title=subName.trim();
    if(!/^https?:\/\//i.test(url))return this.toastMsg('HTTP 또는 HTTPS URL을 입력하세요',true);
    if(this.state.pendingSubs.some(p=>p.url===url))return this.toastMsg('이 목록을 이미 받고 있습니다',true);
    const drop=()=>this.setState(s=>({pendingSubs:s.pendingSubs.filter(p=>p.url!==url)}));
    this.setState(s=>({pendingSubs:[...s.pendingSubs,{url,name:title||url}]}));
    const r=await this.apiSend('/v1/filter/subscriptions','POST',{url,title,enabled:true,background:true});
    if(r.stale)return;
    if(!r.ok){drop();return this.toastMsg('추가 실패: '+this.errorText(r),true);}
    this.clearSent({subName,subUrl});
    const job=await this.app.api.waitForJob(r.body.id);
    if(job.abandoned)return;
    const lists=await this.app.rules.reloadSubs();
    drop();
    if(job.unknown&&!lists)return this.toastMsg('목록을 추가했는지 확인하지 못했습니다',true);
    if(job.done||job.unknown&&lists.some(l=>l.url===url&&!l.preset)){this.app.api.watchFilterApply();return this.toastMsg('차단 목록을 추가했습니다');}
    this.returnSent('추가 실패: '+(job.failure||this.t('알 수 없는 오류')),{subName,subUrl});
  };
  removeSub=({url,name})=>async()=>{
    if(!await this.askConfirm(this.tr('{name} 차단 목록을 삭제하시겠습니까?',{name}),name===url?'':url))return;
    let index=-1,row=null;
    if(await this.app.api.optimistic('subs',{item:url,background:true,
      apply:s=>{index=s.blocklists.findIndex(x=>x.url===url&&!x.preset);row=s.blocklists[index]||null;return {blocklists:s.blocklists.filter(x=>x!==row)};},
      revert:s=>row?{blocklists:this.app.api.listInsert(s.blocklists,index,row)}:null,
      send:()=>this.apiSend('/v1/filter/subscriptions','DELETE',{url},{background:true}),
      reload:()=>this.app.rules.reloadSubs(),failure:'삭제 실패: '}))this.toastMsg('차단 목록을 삭제했습니다');
  };
  toggleSub=({url,enabled})=>async()=>{
    const set=on=>s=>({blocklists:s.blocklists.map(x=>x.url===url&&!x.preset?{...x,enabled:on}:x)});
    // The server starts a job for a list that it has no copy of.
    let job=null;
    const saved=await this.app.api.optimistic('subs',{item:url,background:true,apply:set(!enabled),revert:set(enabled),
      send:async()=>{const r=await this.apiSend('/v1/filter/subscriptions','PATCH',{url,enabled:!enabled},{background:true});if(r.ok&&r.body)job=r.body.job;return r;},
      reload:()=>this.app.rules.reloadSubs(),failure:'상태 변경 실패: '});
    if(saved&&job)await this.followDownload(url,job);
  };

  count(n){ return this.app.language.fmt(Number(n)||0); }
  /** How often `source` matched, after the other figures of its row. */
  hits(source){ return source&&this.state.filterSources.hits_enabled===true?' · '+this.tr('{hits} 적중',{hits:this.count(source.hits)}):''; }
  listRows(sources){
    const s=this.state,language=this.app.language,bySource=new Map(sources.map(x=>[x.source,x]));
    const adding=s.pendingSubs.map(p=>({id:'adding '+p.url,name:p.name,url:p.url,preset:'',enabled:true,rules:0,updatedUnix:0,error:'',adding:true}));
    const rows=[...(s.blocklists||[]),...adding].map(b=>({...b,name:b.preset?this.t(PRESET_NAMES[b.preset]||b.name):b.name,editable:!b.preset&&!b.adding}));
    const names=this.rowNames(rows);
    return rows.map((b,i)=>{
      const updating=b.enabled&&s.refreshing.includes(b.url),name=names[i];
      return {id:b.id,name:b.name,url:b.name===b.url?'':b.url,editable:b.editable,enabled:b.enabled,...switchStyle(b.enabled,SWITCH),
        busy:updating?this.t('업데이트 중…'):b.editable&&s.pendingItems['subs:'+b.url]?this.t('적용 중…'):'',
        note:b.preset?this.t(PRESET_NOTES[b.preset]||''):b.adding?this.t('목록을 받고 있습니다'):'',
        failure:b.error&&!updating?this.t('갱신 실패: '+this.t(b.error)):'',
        rules:this.count(b.rules),updated:language.relTime(b.updatedUnix),hits:b.enabled?this.hits(bySource.get(b.url)):'',
        onToggle:this.toggleSub(b),switchLabel:this.tr('{name} 목록 사용',{name}),
        onRemove:this.removeSub(b),removeLabel:this.tr('{name} 목록 삭제',{name}),
        onUpdate:this.refreshList(b.url),updateLabel:this.tr('{name} 목록 업데이트',{name}),updateOff:b.adding||!b.enabled,updating,
        updateTitle:this.t(b.adding?'목록을 받고 있습니다':!b.enabled?'목록을 켜면 업데이트할 수 있습니다':updating?'업데이트 중…':'이 목록만 업데이트'),
        updateIcon:this.refreshIcon(updating),iconColor:LIST_COLORS[i%LIST_COLORS.length]};
    });
  }
  /** Names for the rows' controls, distinct as read aloud: a shared name gains its URL, then its place. */
  rowNames(rows){
    const key=name=>name.replace(/[ \t\n\r\f]+/g,' ').trim(),names=rows.map(b=>b.name);
    let mark=i=>`${rows[i].name} (${rows[i].url})`;
    for(;;){
      const groups=new Map();
      names.forEach((name,i)=>{const k=key(name);if(groups.has(k))groups.get(k).push(i);else groups.set(k,[i]);});
      const clash=[...groups.values()].filter(group=>group.length>1).flat();
      if(!clash.length)return names;
      for(const i of clash)names[i]=mark(i);
      mark=i=>`${names[i]} #${i+1}`;
    }
  }
  refreshIcon(spinning){ return React.createElement('svg',{width:14,height:14,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',strokeWidth:1.7,strokeLinecap:'round',strokeLinejoin:'round',style:spinning?{animation:'odSpin .8s linear infinite'}:null},React.createElement('path',{d:'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5'})); }
  pluginRows(){
    return this.state.filterPlugins.map(p=>{
      const evals=Number(p.eval)||0,errors=Number(p.error)||0;
      return {name:String(p.name||''),color:errors?'var(--warn)':'var(--fg2)',counts:this.tr('평가 {n}건 · 오류 {m}건',{n:this.count(evals),m:this.count(errors)}),
        latency:this.tr('평균 지연 {latency}',{latency:this.app.language.fmtLatency(evals?(Number(p.latency_us)||0)/evals:null)})};
    });
  }
  ruleRows(kind,rules){
    const block=kind==='block';
    return rules.map(rule=>({id:kind+' '+rule,rule,applying:!!this.state.pendingItems['rules:'+rule],
      kind:this.t(block?'Block':'Allow'),color:block?'var(--block)':'var(--ok)',
      onRemove:()=>this.app.rules.removeRuleWithUndo(kind,rule),removeLabel:this.tr(block?'차단 규칙 {rule} 삭제':'허용 규칙 {rule} 삭제',{rule})}));
  }
  rewriteRows(){
    return (this.state.rewrites||[]).map(row=>{
      const answer=row.answers[row.answers.length-1],unused=[...new Set(row.answers)].filter(x=>x!==answer);
      return {id:row.key,domain:row.domain,answer,unused:unused.length?this.tr('적용되지 않음: {answers}',{answers:unused.join(', ')}):'',
        applying:!!this.state.pendingItems['rewrites:'+row.key],onRemove:this.removeRewrite(row),removeLabel:this.tr('{name} 재작성 규칙 삭제',{name:row.domain})};
    });
  }
  refreshPeriod(){
    const secs=Number(this.app.config.setting('list_refresh_secs'))||0;
    const label=n=>{
      if(!n)return this.t('자동 갱신 끔');
      const [text,unit]=n%3600===0?['{n}시간마다',3600]:n%60===0?['{n}분마다',60]:['{n}초마다',1];
      return this.tr(text,{n:this.count(n/unit)});
    };
    const periods=LIST_REFRESH_PERIODS.includes(secs)?LIST_REFRESH_PERIODS:[...LIST_REFRESH_PERIODS,secs];
    return this.picker('listRefresh',this.t('자동 갱신 주기'),String(secs),periods.map(n=>[String(n),label(n)]),n=>this.app.config.stageConfig({list_refresh_secs:Number(n)}));
  }
  /** How many rules the filter left out, and why. */
  skipped(){
    const report=this.state.filterReport||{},total=n=>n&&typeof n==='object'?Object.values(n).reduce((sum,x)=>sum+(Number(x)||0),0):Number(n)||0;
    if(!(Number(report.rules_skipped)>0))return '';
    const reasons=Object.entries(report.skip_reasons||{}).filter(([,n])=>total(n)>0).map(([reason,n])=>this.t(SKIP_REASONS[reason]||reason)+' '+this.count(total(n)));
    return [this.tr('규칙 {n}개를 적용하지 못했습니다',{n:this.count(report.rules_skipped)}),...(reasons.length?[reasons.join(', ')]:[])].join(': ');
  }
  vals(){
    const s=this.state,sources=s.filterSources?s.filterSources.sources:[];
    const blocklists=this.listRows(sources),pluginRows=this.pluginRows(),rewriteRows=this.rewriteRows();
    const fileLists=sources.filter(x=>x.kind==='file').map(x=>({source:x.source,name:x.source.split(/[\\/]/).pop(),rules:this.count(x.rules),hits:this.hits(x)}));
    const customRules=[...this.ruleRows('block',s.blockRules),...this.ruleRows('allow',s.allowRules)];
    const choice=(kind,label,color)=>{
      const on=s.forms.ruleType===kind;
      return {label:this.t(label),on,pick:()=>this.app.setForm('ruleType',kind),style:`padding:8px 14px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:12.5px;font-weight:${on?700:500};background:${on?color:'transparent'};color:${on?'var(--on-accent)':'var(--muted)'}`};
    };
    return {
      isLists:true,
      rulesInUse:s.filterSources?this.tr('사용 중인 규칙 {n}개',{n:this.count(sources.reduce((sum,x)=>sum+(Number(x.rules)||0),0))}):'',
      blocklists, fileLists, pluginRows, listsEmpty:!!s.blocklists&&!blocklists.length&&!fileLists.length&&!pluginRows.length,
      skipText:this.skipped(),
      addSub:this.addSub, refreshLists:this.refreshLists, listsUpdating:!!s.listsUpdating, listRefreshDD:this.refreshPeriod(),
      listBtnLabel:this.t(s.listsUpdating?'업데이트 중…':'전체 업데이트'), listBtnIcon:this.refreshIcon(s.listsUpdating),
      ruleChoices:[choice('block','Block','var(--block)'),choice('allow','Allow','var(--ok)')],
      rulePlaceholder:s.forms.ruleType==='allow'?'@@||cdn.example.com^':'||ads.example.com^',
      addCustomRule:this.addCustomRule, customRules, noCustomRules:s.rulesRead&&!customRules.length,
      saveRewrite:this.saveRewrite, rewriteRows, noRewrites:!!s.rewrites&&!rewriteRows.length
    };
  }
}
