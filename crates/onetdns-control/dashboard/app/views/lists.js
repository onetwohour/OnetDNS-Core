class ListsView extends View {
  icon='filter';
  reads=['/v1/rewrites','/v1/filter'];
  title(){ return this.t('필터 목록'); }
  subtitle(){ return this.t('차단 및 허용 규칙'); }
  help(){ return this.t('차단 및 허용 규칙'); }
  initial(){
    return {
      pendingSubs:[],rewrites:[],filterPlugins:[],filterReport:null,filterSources:null,listsUpdating:false,
      forms:{ruleText:'',ruleType:'block',subName:'',subUrl:'',rewriteDomain:'',rewriteAnswer:''}
    };
  }
  load(){ return [this.loadRewrites()]; }
  loadOpen(){ return this.loadFilterDiagnostics(); }
  opened(){ this.loadRewrites();this.loadFilterDiagnostics(); }
  reset(){ this._filterDiagnosticsLoading=false; }
  async loadRewrites(){
    const fresh=this.app.api.writeGuard('rewrites');const r=await this.apiGet('/v1/rewrites');
    if(!r.ok||!fresh())return false;
    const rows=Array.isArray(r.body)?r.body:Array.isArray(r.body&&r.body.rewrites)?r.body.rewrites:[];
    this.setState({rewrites:rows.map(x=>({domain:String(x.domain||''),answer:String(x.answer||'')}))});
    return true;
  }
  async loadFilterDiagnostics(){
    if(this._filterDiagnosticsLoading)return;this._filterDiagnosticsLoading=true;
    try{
      const [plugins,report,sources]=await Promise.all([
        this.apiGet('/v1/plugins'),this.apiGet('/v1/filter/report'),this.apiGet('/v1/filter/sources')
      ]);
      this.setState(state=>({
        filterPlugins:plugins.ok?(Array.isArray(plugins.body)?plugins.body:Array.isArray(plugins.body&&plugins.body.plugins)?plugins.body.plugins:[]):state.filterPlugins,
        filterReport:report.ok&&report.body?report.body:state.filterReport,
        filterSources:sources.ok&&sources.body?sources.body:state.filterSources
      }));
    }finally{this._filterDiagnosticsLoading=false;}
  }
  addRewrite=async()=>{const f=this.state.forms,domain=String(f.rewriteDomain||'').trim(),answer=String(f.rewriteAnswer||'').trim();if(!validDomain(domain))return this.toastMsg('유효한 재작성 도메인을 입력하세요',true);if(!(validIp(answer)||validDomain(answer)))return this.toastMsg('재작성 응답에 유효한 IP 또는 도메인을 입력하세요',true);let previous=null;const rows=s=>Array.isArray(s.rewrites)?s.rewrites:[];this.setState(state=>({forms:{...state.forms,rewriteDomain:'',rewriteAnswer:''}}));if(await this.app.api.optimistic('rewrites',{item:domain,background:true,apply:s=>{previous=rows(s).find(x=>x.domain===domain)||null;return {rewrites:[...rows(s).filter(x=>x.domain!==domain),{domain,answer}]};},revert:s=>{const kept=rows(s).filter(x=>x.domain!==domain);return {rewrites:previous?[...kept,previous]:kept};},send:()=>this.apiSend('/v1/rewrites','POST',{domain,answer},{background:true}),reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 추가 실패')+': '}))this.toastMsg('재작성 규칙을 저장했습니다');else this.setState(s=>s.forms.rewriteDomain||s.forms.rewriteAnswer?null:{forms:{...s.forms,rewriteDomain:domain,rewriteAnswer:answer}});};
  removeRewrite=(domain)=>async()=>{if(!await this.app.confirmDestructive(this.tr('{name} 재작성 규칙을 삭제하시겠습니까?',{name:domain})))return;let index=-1,row=null;const rows=s=>Array.isArray(s.rewrites)?s.rewrites:[];if(await this.app.api.optimistic('rewrites',{item:domain,background:true,apply:s=>{index=rows(s).findIndex(x=>x.domain===domain);row=rows(s)[index]||null;return {rewrites:rows(s).filter(x=>x.domain!==domain)};},revert:s=>row?{rewrites:this.app.api.listInsert(rows(s),index,row)}:null,send:()=>this.apiSend('/v1/rewrites','DELETE',{domain},{background:true}),reload:()=>this.loadRewrites(),failure:this.t('재작성 규칙 삭제 실패')+': '}))this.toastMsg('재작성 규칙을 삭제했습니다');};
  refreshOneList=(id)=>async()=>{
    const b=this.state.blocklists.find(x=>x.id===id);if(!b||b.updating)return;
    const url=b.url,generation=this.app.api._sessionGeneration,live=()=>generation===this.app.api._sessionGeneration;
    const mark=v=>s=>({blocklists:s.blocklists.map(x=>x.url===url?{...x,updating:v}:x)});
    this.setState(mark(true));
    const r=await this.apiSend('/v1/filter/subscriptions/refresh','POST',{url},{background:true});
    if(!r.ok){if(!r.stale){this.setState(mark(false));this.toastMsg('갱신 실패: '+this.errorText(r),true);}return;}
    this.toastMsg('필터 목록 갱신 작업을 시작했습니다');
    const result=await this.app.api.waitForJob(r.body&&r.body.id,live);
    if(result.abandoned)return;
    this.setState(mark(false));
    if(result.done)this.app.api.watchFilterApply();else this.toastMsg('갱신 실패: '+result.failure,true);
    await this.app.rules.reloadSubs();
  };
  refreshLists=async()=>{
    if(this.state.listsUpdating)return;
    const generation=this.app.api._sessionGeneration,live=()=>generation===this.app.api._sessionGeneration;
    this.setState({listsUpdating:true});
    const r=await this.apiSend('/v1/jobs/refresh','POST');
    const id=r.ok&&r.body&&!r.body.error?r.body.id:null;
    if(id==null){if(!r.stale){this.setState({listsUpdating:false});this.toastMsg('갱신 실패: '+this.errorText(r),true);}return;}
    this.toastMsg('필터 목록 갱신을 시작했습니다');
    const result=await this.app.api.waitForJob(id,live);
    if(result.abandoned)return;
    this.setState({listsUpdating:false});
    if(!result.done)this.toastMsg('갱신 실패: '+result.failure,true);
    await this.app.rules.reloadSubs();
    if(this.state.view==='lists')this.loadFilterDiagnostics();
  };
  addSub=async()=>{
    const f=this.state.forms,url=(f.subUrl||'').trim(),title=(f.subName||'').trim();
    if(!/^https?:\/\//i.test(url))return this.toastMsg('HTTP 또는 HTTPS URL을 입력하세요',true);
    const pending=()=>this.state.pendingSubs.some(p=>p.url===url);
    if(pending())return this.toastMsg('이 목록을 이미 받고 있습니다',true);
    const drop=()=>this.setState(s=>({pendingSubs:s.pendingSubs.filter(p=>p.url!==url)}));
    this.setState(s=>({pendingSubs:[...s.pendingSubs,{url,name:title||url}],forms:{...s.forms,subName:'',subUrl:''}}));
    const r=await this.apiSend('/v1/filter/subscriptions','POST',{url,title,enabled:true,background:true});
    if(!r.ok){drop();return this.toastMsg('추가 실패: '+this.errorText(r),true);}
    const {abandoned,done,failure}=await this.app.api.waitForJob(r.body&&r.body.id,pending);
    if(abandoned)return;
    if(done)this.app.api.watchFilterApply();
    const listed=await this.app.rules.reloadSubs();
    drop();
    const lists=listed.ok&&listed.body&&Array.isArray(listed.body.lists)?listed.body.lists:[];
    if(done||lists.some(l=>l.url===url))return this.toastMsg('차단 목록을 추가했습니다');
    this.toastMsg('추가 실패: '+(failure||this.errorText(listed)),true);
  };
  removeSub=(id)=>async()=>{const b=this.state.blocklists.find(x=>x.id===id);if(!b||!await this.app.confirmDestructive(this.tr('{name} 차단 목록을 삭제하시겠습니까?',{name:b.name})))return;const url=b.url;let index=-1;if(await this.app.api.optimistic('subs',{item:url,background:true,apply:s=>{index=s.blocklists.findIndex(x=>x.url===url);return {blocklists:s.blocklists.filter(x=>x.url!==url)};},revert:s=>({blocklists:this.app.api.listInsert(s.blocklists,index,b)}),send:()=>this.apiSend('/v1/filter/subscriptions','DELETE',{url},{background:true}),reload:()=>this.app.rules.reloadSubs(),failure:'삭제 실패: '}))this.toastMsg('차단 목록을 삭제했습니다');};
  toggleSub=(id)=>()=>{const b=this.state.blocklists.find(x=>x.id===id);if(!b)return;const url=b.url,enabled=!b.enabled,set=v=>s=>({blocklists:s.blocklists.map(x=>x.url===url?{...x,enabled:v}:x)});return this.app.api.optimistic('subs',{item:url,background:true,apply:set(enabled),revert:set(b.enabled),send:()=>this.apiSend('/v1/filter/subscriptions','PATCH',{url,enabled},{background:true}),reload:()=>this.app.rules.reloadSubs(),failure:'상태 변경 실패: '});};
  setRuleType=(t)=>()=>this.setState(s=>({forms:{...s.forms,ruleType:t}}));
  addCustomRule=async()=>{const f=this.state.forms,v=(f.ruleText||'').trim();if(!v)return this.toastMsg('규칙을 입력하세요',true);this.setState(s=>({forms:{...s.forms,ruleText:''}}));if(!await this.app.rules.mutateRule('POST',f.ruleType==='allow'?'allow':'block',v))this.setState(s=>s.forms.ruleText?null:{forms:{...s.forms,ruleText:v}});};
  rmBlockRule=(r)=>()=>this.app.rules.removeRuleWithUndo('block',r);
  rmAllowRule=(r)=>()=>this.app.rules.removeRuleWithUndo('allow',r);
  vals(){
    const s=this.state;
    const listPal=['var(--accent)','var(--block)','var(--ok)','var(--violet)','var(--warn)'];
    // 내장 목록은 위험 사이트 차단과 자녀 보호 설정이 켜고 끈다. 여기서 끄거나 지우는 단추를
    // 보여 주면 누른 뒤에 되살아나 버튼이 고장 난 것처럼 보인다.
    const presetName={safe_browsing:'위험 사이트 차단 (내장 목록)',parental_control:'자녀 보호 (내장 목록)'};
    const presetNote={safe_browsing:'설정의 위험 사이트 차단으로 켜고 끕니다',parental_control:'설정의 자녀 보호로 켜고 끕니다'};
    const pendingLists=s.pendingSubs.map(p=>({id:'pending:'+p.url,name:p.name,url:p.url,preset:'',enabled:true,rules:0,updated:this.app.language.relTime(0),updating:true,pending:true}));
    const pendingItems=s.pendingItems||{};
    const srcData=s.filterSources||{},srcHitsOn=srcData.hits_enabled===true,srcAll=Array.isArray(srcData.sources)?srcData.sources:[];
    const srcHits=new Map(srcAll.map(r=>[String(r.source||''),Number(r.hits)||0]));
    const hitsSuffix=src=>srcHitsOn&&srcHits.has(src)?' · '+this.tr('{hits} 적중',{hits:srcHits.get(src).toLocaleString(this.app.language.locale())}):'';
    const blocklists=[...s.blocklists,...pendingLists].map((b,bi)=>({...b, rulesFmt:this.app.language.fmt(b.rules),hitsSuffix:hitsSuffix(b.url),applying:!!pendingItems['subs:'+b.url],
      name:b.preset?this.t(presetName[b.preset]||presetName.safe_browsing):b.name,
      editable:!b.preset&&!b.pending, presetNote:b.preset?this.t(presetNote[b.preset]||presetNote.safe_browsing):b.pending?this.t('목록을 받고 있습니다'):'',
      iconColor:listPal[bi%listPal.length],
      icon:React.createElement('svg',{width:15,height:15,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round'},React.createElement('path',{d:'M12 2 4 5v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V5l-8-3Z'}),React.createElement('path',{d:'m9 12 2 2 4-4'})),
      onToggle:this.toggleSub(b.id), onRemove:this.removeSub(b.id),
      toggleLabel:this.tr(b.enabled?'{name} 목록 비활성화':'{name} 목록 활성화',{name:b.name}), removeLabel:this.tr('{name} 목록 삭제',{name:b.name}),
      onUpdate:this.refreshOneList(b.id),
      updateIcon:React.createElement('svg',{width:14,height:14,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.7,'strokeLinecap':'round','strokeLinejoin':'round',style:b.updating?{animation:'odSpin .8s linear infinite'}:null},React.createElement('path',{d:'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5'})),
      updateTitle:this.t(b.pending?'목록을 받고 있습니다':b.updating?'업데이트 중…':'이 목록만 업데이트'),
      ...switchStyle(b.enabled,SWITCH)}));
    const blockRules=s.blockRules.map(r=>({rule:r,applying:!!pendingItems['rules:'+r],onRemove:this.rmBlockRule(r),removeLabel:this.tr('차단 규칙 {rule} 삭제',{rule:r})}));
    const allowRules=s.allowRules.map(r=>({rule:r,applying:!!pendingItems['rules:'+r],onRemove:this.rmAllowRule(r),removeLabel:this.tr('허용 규칙 {rule} 삭제',{rule:r})}));
    const ruleBadge=c=>`flex:0 0 auto;font-size:11px;font-weight:600;padding:1px 7px;border-radius:4px;border:1px solid var(--border);color:${c}`;
    const customRules=[...blockRules.map(r=>({...r,kindLabel:this.t('차단'),badge:ruleBadge('var(--block)')})),...allowRules.map(r=>({...r,kindLabel:this.t('허용'),badge:ruleBadge('var(--ok)')}))];
    const listUrls=new Set(blocklists.map(b=>b.url));
    const fileLists=srcAll.filter(r=>r.source!=='inline'&&!listUrls.has(r.source)).map(r=>({source:String(r.source),name:String(r.source).split(/[\\/]/).pop(),rulesLabel:(Number(r.rules)||0).toLocaleString(this.app.language.locale()),hitsSuffix:hitsSuffix(r.source)}));
    const totalRules=this.app.language.fmt(srcAll.length?srcAll.reduce((a,r)=>a+(Number(r.rules)||0),0):s.blocklists.filter(b=>b.enabled).reduce((a,b)=>a+b.rules,0));
    const lrSecs=Number((s.cfgRaw||{}).list_refresh_secs)||0;
    const lrPresets=[[0,'자동 갱신 끔'],[3600,'1시간마다'],[21600,'6시간마다'],[43200,'12시간마다'],[86400,'24시간마다']].map(([v,label])=>[v,this.t(label)]);
    if(!lrPresets.some(([v])=>v===lrSecs)) lrPresets.push([lrSecs,lrSecs%3600===0?this.tr('{n}시간',{n:(lrSecs/3600).toLocaleString(this.app.language.locale())}):lrSecs%60===0?this.tr('{n}분',{n:(lrSecs/60).toLocaleString(this.app.language.locale())}):this.tr('{n}초',{n:lrSecs.toLocaleString(this.app.language.locale())})]);
    const report=s.filterReport||{};
    const rewriteRows=(Array.isArray(s.rewrites)?s.rewrites:[]).map(row=>({...row,applying:!!(s.pendingItems||{})['rewrites:'+row.domain],onRemove:this.removeRewrite(row.domain),removeLabel:this.tr('{name} 재작성 규칙 삭제',{name:row.domain})}));
    const pluginRows=(Array.isArray(s.filterPlugins)?s.filterPlugins:[]).map(row=>({name:String(row.name||''),eval:Number(row.eval)||0,evalLabel:(Number(row.eval)||0).toLocaleString(this.app.language.locale()),error:Number(row.error)||0,errorLabel:(Number(row.error)||0).toLocaleString(this.app.language.locale()),block:Number(row.block)||0,blockLabel:(Number(row.block)||0).toLocaleString(this.app.language.locale()),latency:(Number(row.latency_us)||0).toLocaleString(this.app.language.locale())+'µs',healthColor:(Number(row.error)||0)>0?'var(--warn)':'var(--ok)'}));
    const skipNames={unsupported_modifier:'지원하지 않는 수식어',invalid_regex:'잘못된 정규식',invalid_pattern:'잘못된 패턴',not_applicable:'DNS와 관계없는 규칙'};
    const skipCount=v=>v&&typeof v==='object'?Object.values(v).reduce((a,n)=>a+(Number(n)||0),0):Number(v)||0;
    const skipReasons=Object.entries(report.skip_reasons&&typeof report.skip_reasons==='object'?report.skip_reasons:{}).filter(([,v])=>skipCount(v)>0).map(([k,v])=>this.t(skipNames[k]||k)+' '+skipCount(v).toLocaleString(this.app.language.locale())).join(', ');
    const skippedN=Number(report.rules_skipped)||0;
    const skipText=skippedN?this.tr('규칙 {n}개를 적용하지 못했습니다',{n:skippedN.toLocaleString(this.app.language.locale())})+(skipReasons?': '+skipReasons:''):'';
    return {
      isLists:true,
      blocklists, fileLists, customRules, totalRules,
      listsEmpty:!blocklists.length&&!fileLists.length&&!pluginRows.length, hasCustomRules:customRules.length>0,
      addSub:this.addSub,
      addCustomRule:this.addCustomRule,
      ruleSegBlock:`padding:8px 14px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:12.5px;font-weight:${s.forms.ruleType==='block'?'700':'500'};background:${s.forms.ruleType==='block'?'var(--block)':'transparent'};color:${s.forms.ruleType==='block'?'var(--on-accent)':'var(--muted)'}`,
      ruleSegAllow:`padding:8px 14px;border-radius:3px;border:0;cursor:pointer;font:inherit;font-size:12.5px;font-weight:${s.forms.ruleType==='allow'?'700':'500'};background:${s.forms.ruleType==='allow'?'var(--ok)':'transparent'};color:${s.forms.ruleType==='allow'?'var(--on-accent)':'var(--muted)'}`,
      setRuleBlock:this.setRuleType('block'), setRuleAllow:this.setRuleType('allow'),
      rulePlaceholder:s.forms.ruleType==='allow'?'@@||cdn.example.com^':'||ads.example.com^',
      refreshLists:this.refreshLists,
      listRefreshDD:this.app.mkDropdown('listRefresh',String(lrSecs),lrPresets.map(([v,t])=>[String(v),t]),(v)=>this.app.config.stageConfig({list_refresh_secs:Number(v)})),
      listBtnLabel:this.t(s.listsUpdating?'업데이트 중…':'전체 업데이트'),
      listBtnIcon:React.createElement('svg',{width:14,height:14,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','strokeWidth':1.8,'strokeLinecap':'round','strokeLinejoin':'round',style:s.listsUpdating?{animation:'odSpin .8s linear infinite'}:null},React.createElement('path',{d:'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5'})),
      rewriteRows, hasRewrites:rewriteRows.length>0, addRewrite:this.addRewrite, skipText,
      pluginRows
    };
  }
}
