class ExplainView extends View {
  icon='explain';
  title(){ return this.t('질의 테스트'); }
  subtitle(){ return this.t('질의 처리 과정 확인'); }
  help(){ return this.t('정책 및 필터 적용 결과'); }
  initial(){ return {pageExplain:null,forms:{exQname:'',exQtype:'A',exClient:''}}; }
  runExplain=async()=>{const f=this.state.forms;const q=(f.exQname||'').trim();if(!validDomain(q))return this.toastMsg('유효한 도메인을 입력하세요',true);const x=await this.app.detail.explainData(q,f.exQtype,(f.exClient||'').trim());if(x)this.setState({pageExplain:x});};
  vals(){
    const s=this.state;
    const mobile = this.mobile;
    const exPanel=this.app.detail.explainEl(s.pageExplain);
    const hasExPanel=!!s.pageExplain;
    return {
      isExplain:true,
      gEx: mobile?'1fr':'minmax(0,1fr) 120px minmax(0,1fr) auto',
      exQtypeDD:this.picker('exQtype',this.t('유형'),s.forms.exQtype,[['A','A'],['AAAA','AAAA'],['HTTPS','HTTPS'],['MX','MX'],['TXT','TXT']],v=>this.app.setForm('exQtype',v)),
      runExplain:this.runExplain, exPanel, hasExPanel
    };
  }
}
