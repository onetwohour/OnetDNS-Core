class ExplainView extends View {
  // Filters put in use since the page opened. An answer from before the last one may be out of date.
  _built=0;
  icon='explain';
  title(){ return this.t('질의 테스트'); }
  subtitle(){ return this.t('질의 처리 과정 확인'); }
  help(){ return this.t('정책 및 필터 적용 결과'); }
  initial(){ return {pageExplain:null,exAsking:false,forms:{exQname:'',exQtype:'A',exClient:''}}; }
  reset(){ this._exRun=(this._exRun||0)+1;this._exQuery=null; }
  runExplain=()=>{
    const f=this.state.forms,qname=f.exQname.trim();
    if(!qname)return this.toastMsg('유효한 도메인을 입력하세요',true);
    return this.test({qname,qtype:f.exQtype,client:f.exClient.trim()||undefined});
  };
  /** Shows how the server would treat the query of a client, and what it answers itself. */
  async test(query){
    const run=this._exRun=(this._exRun||0)+1,built=this._built;
    this._exQuery=query;
    this.setState({exAsking:true});
    const preview=await this.apiSend('/v1/explain','POST',query);
    if(run!==this._exRun)return;
    if(!preview.ok||!preview.body||preview.body.error){this.setState({exAsking:false});return this.toastMsg('질의 진단 실패: '+this.errorText(preview),true);}
    const answer=await this.apiSend('/v1/resolve','POST',{qname:query.qname,qtype:query.qtype});
    if(run!==this._exRun)return;
    this.setState({exAsking:false,pageExplain:{at:Date.now(),outdated:built!==this._built,preview:preview.body,
      answer:answer.ok&&answer.body&&!answer.body.error?answer.body:{error:this.errorText(answer)}}});
  }
  /** Tests again only on the open screen: each test is a query of its own to the server. */
  filterBuilt(open){
    this._built++;
    if(open&&this._exQuery)this.test(this._exQuery);
    else this.setState(s=>s.pageExplain?{pageExplain:{...s.pageExplain,outdated:true}}:null);
  }
  transportLabel(name){ return (TRANSPORT[name]||{label:String(name||'')}).label; }
  previewEl({preview:x,answer}){
    const decision=String(x.decision||'continue');
    const action=decision.startsWith('rewrite')?'rewritten':decision==='block'?'blocked':decision==='refuse'?'refused':'resolved';
    return this.app.detail.panelEl({name:this.app.language.stripDot(x.qname),asked:[x.qtype,x.client,this.transportLabel(x.transport)],client:x.client,action,rcode:x.rcode,rows:[
      [this.t('정책'),x.policy],
      [this.t('필터'),x.filter_matched||x.filter],
      ...(x.filter_list?[this.app.detail.listName(x.filter==='block'?'blocked':'',x.filter_list)]:[]),
      ['Safe Search',x.client_safe_search==null?this.t('기본값'):String(x.client_safe_search)],
      [this.t('처리 경로'),x.route],
      ['DNSSEC',this.t(x.dnssec?'활성':'비활성')]
    ],extra:this.answerEl(answer)});
  }
  answerEl(x){
    const R=React.createElement,mono={fontFamily:'var(--font-mono)',fontSize:12,color:'var(--muted)'},detail=this.app.detail;
    const section=detail.sectionEl(this.t('실제 응답'),
      x.client&&R('span',null,[x.client,this.transportLabel(x.transport),x.elapsed_ms+'ms'].join(' · ')),
      R('span',{style:{flex:1}}),
      x.authentic_data?R('span',{style:{color:'var(--ok)'}},'AD'):null,
      x.rcode&&R('span',{style:{...mono,color:'var(--fg2)'}},x.rcode));
    if(x.error)return R('div',{},section,R('div',{style:{fontSize:12.5,color:'var(--block)'}},x.error));
    if(!x.answers.length)return R('div',{},section,R('div',{style:{fontSize:12.5,color:'var(--muted)'}},this.t('응답 레코드가 없습니다')));
    return R('div',{},section,...x.answers.map((record,i)=>detail.rowEl(i,
      R('span',{style:{...mono,minWidth:52}},record.type),
      R('span',{style:{...mono,flex:1,minWidth:0,fontSize:12.5,color:'var(--fg)',whiteSpace:'pre-wrap',overflowWrap:'anywhere'}},record.data),
      R('span',{style:mono},record.ttl+'s'))));
  }
  statusText(){
    const {exAsking,pageExplain:shown}=this.state;
    if(exAsking)return this.t('조회 중…');
    if(!shown)return '';
    const asked=this.tr('{time} 조회',{time:this.app.language.fmtClock(shown.at)});
    return shown.outdated?asked+' · '+this.t('그 뒤에 필터가 바뀌었습니다'):asked;
  }
  vals(){
    const s=this.state,shown=s.pageExplain;
    return {
      isExplain:true,
      exQtypeDD:this.picker('exQtype',this.t('유형'),s.forms.exQtype,[['A','A'],['AAAA','AAAA'],['HTTPS','HTTPS'],['MX','MX'],['TXT','TXT']],v=>this.app.setForm('exQtype',v)),
      runExplain:this.runExplain, exStatus:this.statusText(), exPanel:shown&&this.previewEl(shown), hasExPanel:!!shown
    };
  }
}
