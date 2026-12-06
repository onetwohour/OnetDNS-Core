class AccountView extends View {
  icon='clients';
  title(){ return this.t('계정'); }
  subtitle(){ return this.t('로그인 정보'); }
  help(){ return this.t('로그인 정보'); }
  initial(){ return {forms:{currentPassword:'',newPassword:'',confirmPassword:''}}; }
  changePw=async()=>{const f=this.state.forms;const current=f.currentPassword||'',next=f.newPassword||'',confirm=f.confirmPassword||'';if(!current)return this.toastMsg('현재 비밀번호를 입력하세요',true);if([...next].length<12)return this.toastMsg('비밀번호는 12자 이상이어야 합니다',true);if(next!==confirm)return this.toastMsg('두 비밀번호가 서로 다릅니다',true);const r=await this.apiSend('/v1/password','POST',{current_password:current,new_password:next});if(r.ok){this.setState(s=>({forms:{...s.forms,currentPassword:'',newPassword:'',confirmPassword:''}}));this.app.session.clearSession('password-changed');}else this.toastMsg('변경 실패: '+this.errorText(r),true);};
  vals(){
    const s=this.state;
    return {
      isAccount:true,
      changePw:this.changePw, accountUser:s.account.user
    };
  }
}
