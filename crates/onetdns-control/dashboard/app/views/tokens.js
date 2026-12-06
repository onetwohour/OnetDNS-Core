class TokensView extends View {
  icon='lock';
  reads=['/v1/tokens'];
  title(){ return this.t('접근 토큰'); }
  subtitle(){ return this.t('API 접근 권한'); }
  help(){ return this.t('API 접근 권한'); }
  initial(){ return {tokens:[],tokenSecret:null,forms:{tokRole:'readonly'}}; }
  load(){ return [this.loadTokens()]; }
  async loadTokens(){
    const fresh=this.app.api.writeGuard('tokens');const tk=await this.apiGet('/v1/tokens');
    if(tk.ok&&tk.body&&Array.isArray(tk.body.tokens)&&fresh()) this.setState({tokens:tk.body.tokens.map(t=>({id:t.id,name:t.masked,role:t.role}))});
  }
  copyNewToken=async()=>{if(!this.state.tokenSecret)return;try{await navigator.clipboard.writeText(this.state.tokenSecret);this.toastMsg('새 토큰을 복사했습니다');}catch(e){this.toastMsg('클립보드 복사 권한이 없습니다',true);}};
  addToken=async()=>{const role=this.state.forms.tokRole==='admin'?'admin':'readonly';const r=await this.apiSend('/v1/tokens','POST',{role});if(r.ok&&r.body&&r.body.token){this.setState({tokenSecret:r.body.token});this.toastMsg('토큰을 발급했습니다');await this.loadTokens();}else this.toastMsg('발급 실패: '+this.errorText(r),true);};
  removeToken=(id)=>async()=>{const token=this.state.tokens.find(x=>x.id===id);if(!await this.app.confirmDestructive(this.tr('{name} 토큰을 회수하시겠습니까?',{name:token&&token.name||id})))return;let index=-1,row=null;if(await this.app.api.optimistic('tokens',{apply:s=>{index=s.tokens.findIndex(x=>x.id===id);row=s.tokens[index]||null;return {tokens:s.tokens.filter(x=>x.id!==id)};},revert:s=>row?{tokens:this.app.api.listInsert(s.tokens,index,row)}:null,send:()=>this.apiSend('/v1/tokens','DELETE',{id}),reload:()=>this.loadTokens(),failure:'회수 실패: '}))this.toastMsg('토큰을 회수했습니다');};
  vals(){
    const s=this.state;
    const roleColor={admin:'var(--violet)',readonly:'var(--muted)'};
    const tokens=s.tokens.map(t=>({...t, onRemove:this.removeToken(t.id),removeLabel:this.tr('{name} 삭제',{name:t.name||this.t('접근 토큰')}),
      rc:roleColor[t.role], roleLabel:this.t(t.role==='admin'?'관리자':'읽기 전용')}));
    return {
      isTokens:true,
      hasTokens:tokens.length>0,
      tokRoleDD:this.app.mkDropdown('tokRole',s.forms.tokRole||'readonly',[['readonly','읽기 전용'],['admin','관리자']],(v)=>this.app.setForm('tokRole',v)),
      tokens, addToken:this.addToken, hasTokenSecret:!!s.tokenSecret, tokenSecret:s.tokenSecret||'', copyNewToken:this.copyNewToken
    };
  }
}
