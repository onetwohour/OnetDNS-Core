const FOCUSABLE = 'button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
const PICKER_HEIGHT = 260;

class Overlays extends Part {
  // Front to back: the first open one gets Tab, Escape and the arrow keys.
  layers=[
    {id:'confirm-dialog',open:s=>!!s.confirm,close:()=>this.answer(false)},
    {id:'primary-navigation',open:s=>s.navOpen,close:()=>this.closeNav()},
    {id:'picker-list',open:s=>!!s.picker,close:()=>this.closePicker()},
    {id:'help-dialog',open:s=>s.helpOpen,close:()=>this.closeHelp()},
    {id:'account-menu',open:s=>s.accountOpen,close:()=>this.closeAccount()},
    {id:'query-drawer',open:s=>!!s.drawer,close:()=>this.app.detail.closeDrawer()}
  ];
  // What gets the focus back when a layer closes, by the layer's id.
  _origins={};
  initial(){ return {navOpen:false,helpOpen:false,accountOpen:false,picker:null,pickerAt:null,confirm:null}; }
  start(){ document.addEventListener('keydown',this.onKeyDown,true); this.syncInert(); }
  stop(){ document.removeEventListener('keydown',this.onKeyDown,true); }
  reset(){ this.leaveView(); }
  open(id,patch,event){
    this._origins[id]=event&&event.currentTarget||document.activeElement;
    this.setState(patch);
  }
  close(id,patch){
    const origin=this._origins[id];
    delete this._origins[id];
    if(origin)(origin.isConnected?origin:document.getElementById('view-title')).focus();
    this.setState(patch);
  }
  leaveView(){
    this._origins={};
    this.settle(false);
    return {navOpen:false,helpOpen:false,accountOpen:false,picker:null,confirm:null,drawer:null};
  }
  toggleNav=(event)=>this.state.navOpen?this.closeNav():this.open('primary-navigation',{navOpen:true},event);
  closeNav=()=>this.close('primary-navigation',{navOpen:false});
  toggleHelp=(event)=>this.state.helpOpen?this.closeHelp():this.open('help-dialog',{helpOpen:true},event);
  closeHelp=()=>this.close('help-dialog',{helpOpen:false});
  toggleAccount=(event)=>this.state.accountOpen?this.closeAccount():this.open('account-menu',{accountOpen:true},event);
  closeAccount=()=>this.close('account-menu',{accountOpen:false});
  // Asks in the page: a browser dialog would stop all of its scripts.
  ask(message,detail){
    this.settle(false);
    return new Promise(resolve=>{
      this._settle=resolve;
      this.open('confirm-dialog',{confirm:{message:this.t(message),detail:String(detail||'')}});
    });
  }
  settle(yes){ const settle=this._settle; this._settle=null; if(settle)settle(yes); }
  answer(yes){ this.close('confirm-dialog',{confirm:null}); this.settle(yes); }
  picker(id,name,value,pairs,onPick){
    const current=pairs.find(([v])=>v===value)||pairs[0]||['',''],label=this.t(current[1]),open=this.state.picker===id;
    if(open)this._nextList={name,options:pairs.map(pair=>({label:this.t(pair[1]),check:pair===current,tab:pair===current?0:-1,
      cls:pair===current?'od-option on':'od-option',onSelect:()=>{this.closePicker();onPick(pair[0]);}}))};
    const openList=event=>this.open('picker-list',{picker:id,pickerAt:this.boxOf(event.currentTarget)},event);
    return {open,label,name:name+': '+label,controls:open?'picker-list':undefined,
      toggle:event=>open?this.closePicker():openList(event),
      keyDown:event=>{if(!open&&(event.key==='ArrowDown'||event.key==='ArrowUp')){event.preventDefault();openList(event);}}};
  }
  closePicker=()=>this.close('picker-list',{picker:null});
  boxOf(el){ const r=el.getBoundingClientRect(); return {left:r.left,top:r.top,bottom:r.bottom,width:r.width}; }
  followPicker(){
    if(!this.state.picker)return;
    const button=this._origins['picker-list'];
    if(!this._list||!button||!button.isConnected)return this.closePicker();
    const at=this.boxOf(button),was=this.state.pickerAt;
    if(Object.keys(at).some(key=>at[key]!==was[key]))this.setState({pickerAt:at});
  }
  pickerStyle(){
    const {pickerAt:at,vw,vh}=this.state,gap=6,edge=8;
    const below=vh-at.bottom-gap-edge,above=at.top-gap-edge,up=below<PICKER_HEIGHT&&above>below;
    const width=Math.min(Math.max(at.width,160),vw-2*edge),left=Math.max(edge,Math.min(at.left,vw-width-edge));
    const top=Math.max(edge,at.bottom+gap),bottom=Math.max(edge,vh-at.top+gap),room=up?vh-bottom-edge:vh-top-edge;
    return `${up?`bottom:${bottom}px`:`top:${top}px`};left:${left}px;min-width:${width}px;max-width:${vw-left-edge}px;max-height:${Math.max(0,Math.min(PICKER_HEIGHT,room))}px`;
  }
  onKeyDown=(e)=>{
    const layer=this.layers.find(x=>x.open(this.state)),root=layer&&document.getElementById(layer.id);
    if(!root)return;
    if(e.key==='Escape'){e.preventDefault();return layer.close();}
    if(e.key==='Tab'){
      // As from a native list, the focus moves on from the button that opened it.
      if(layer.id==='picker-list')return layer.close();
      // Toasts show over every layer but the confirmation.
      const toasts=layer.id==='confirm-dialog'?null:document.getElementById('toasts');
      const items=[...this.focusable(root),...(toasts?this.focusable(toasts):[])],at=items.indexOf(document.activeElement),n=items.length;
      e.preventDefault();
      if(!n)return root.focus();
      return items[at<0?(e.shiftKey?n-1:0):(at+(e.shiftKey?n-1:1))%n].focus();
    }
    const items=[...root.querySelectorAll('[role="option"],[role="menuitem"]')],at=items.indexOf(document.activeElement);
    const to={ArrowDown:at+1,ArrowUp:at-1,Home:0,End:-1}[e.key];
    if(at<0||to===undefined)return;
    e.preventDefault();
    items[(to+items.length)%items.length].focus();
  };
  focusable(root){ return [...root.querySelectorAll(FOCUSABLE)].filter(el=>el.getClientRects().length>0); }
  focusInside(id){
    const root=document.getElementById(id);
    if(root)(root.querySelector('[data-first-focus],[aria-current="page"],[aria-selected="true"]')||this.focusable(root)[0]||root).focus();
  }
  // `inert` takes what is behind out of the tab order and the accessibility tree.
  syncInert(){
    const locked=!this.state.loggedIn;
    for(const [id,away] of [['app-content',locked],['primary-navigation',locked||this.mobile&&!this.state.navOpen]]){
      const el=document.getElementById(id);
      if(el){el.inert=away;el.setAttribute('aria-hidden',String(away));}
    }
    if(locked&&!this._loginFocused)this.focusInside('login-gate');
    this._loginFocused=locked;
  }
  updated(prev){
    this.syncInert();
    this.followPicker();
    const opened=prev&&this.layers.find(x=>x.open(this.state)&&!x.open(prev));
    if(opened)this.focusInside(opened.id);
  }
  vals(){
    const s=this.state,list=this._list=this._nextList;
    this._nextList=null;
    return {
      navOpen:s.navOpen,toggleNav:this.toggleNav,closeNav:this.closeNav,
      helpOpen:s.helpOpen,helpControls:s.helpOpen?'help-dialog':undefined,toggleHelp:this.toggleHelp,closeHelp:this.closeHelp,
      accountOpen:s.accountOpen,accountControls:s.accountOpen?'account-menu':undefined,toggleAccount:this.toggleAccount,closeAccount:this.closeAccount,
      pickerOpen:!!list,closePicker:this.closePicker,pickerName:list?list.name:'',pickerOptions:list?list.options:[],pickerStyle:list?this.pickerStyle():'',
      confirmOpen:!!s.confirm,confirmMessage:s.confirm?s.confirm.message:'',confirmDetail:s.confirm?s.confirm.detail:'',
      onConfirmOk:()=>this.answer(true),onConfirmCancel:()=>this.answer(false)
    };
  }
}
