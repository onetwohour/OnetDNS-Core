// Notifications. An error stays until it is closed; the others leave once they were up for a while.

// Up at a time, the newest last. Older errors and undo offers wait and come back as these go.
const TOASTS_SHOWN = 4;

/** Runs `done` after `ms` of running time. */
class Countdown {
  constructor(ms,done){ this.left=ms; this.done=done; this.holds=new Set(); this.timer=null; }
  run(on){
    if(on===(this.timer!==null))return;
    if(on){this.since=performance.now();this.timer=setTimeout(this.done,this.left);return;}
    clearTimeout(this.timer);this.timer=null;this.left-=performance.now()-this.since;
  }
}

class Toasts extends Part {
  _seq=0;
  _countdowns=new Map();
  initial(){ return {toasts:[]}; }
  stop(){ for(const countdown of this._countdowns.values())countdown.run(false); this._countdowns.clear(); }
  /** A message already up moves to the bottom instead of piling up. */
  show(msg,bad,action){
    const toast={id:++this._seq,text:this.t(String(msg==null?'':msg)),bad:!!bad,action:action||null};
    if(!bad)this._countdowns.set(toast.id,new Countdown(action?8000:2600,()=>this.dismiss(toast.id)));
    this.setState(s=>{
      const toasts=[...s.toasts.filter(x=>x.text!==toast.text||x.bad!==toast.bad),toast],first=toasts.length-TOASTS_SHOWN;
      return {toasts:toasts.filter((x,i)=>i>=first||x.bad||x.action)};
    });
  }
  dismiss(id){ this.setState(s=>({toasts:s.toasts.filter(x=>x.id!==id)})); }
  runAction(toast){ this.dismiss(toast.id); toast.action.run(); }
  shown(){ return this.state.toasts.slice(-TOASTS_SHOWN); }
  /** `why` is what rests on the toast, the pointer or the focus. Its time stands still until both left. */
  hold(id,why,on){
    const countdown=this._countdowns.get(id);
    if(!countdown)return;
    if(on)countdown.holds.add(why);else countdown.holds.delete(why);
    this.runCountdowns();
  }
  runCountdowns(){
    const kept=new Set(this.state.toasts.map(x=>x.id)),shown=new Set(this.shown().map(x=>x.id));
    for(const [id,countdown] of this._countdowns){
      if(!shown.has(id))countdown.holds.clear();
      countdown.run(shown.has(id)&&!countdown.holds.size&&!this.state.confirm);
      if(!kept.has(id))this._countdowns.delete(id);
    }
  }
  updated(prev){
    this.runCountdowns();
    const newest=toasts=>toasts.length?toasts[toasts.length-1].id:0;
    if(!prev||newest(prev.toasts)>=newest(this.state.toasts))return;
    const stack=document.getElementById('toasts');
    stack.scrollTop=stack.scrollHeight;
  }
  vals(){
    const waiting=this.state.toasts.length-TOASTS_SHOWN;
    const icon=bad=>React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:bad?'var(--block)':'var(--ok)',strokeWidth:1.85,strokeLinecap:'round',strokeLinejoin:'round'},React.createElement('path',{d:bad?'M12 8v5m0 3h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z':'M20 6 9 17l-5-5'}));
    const toasts=this.shown().map(x=>{
      const textId='toast-'+x.id,button=name=>({id:textId+'-'+name,by:textId+'-'+name+' '+textId});
      return {id:x.id,text:x.text,textId,role:x.bad?'alert':'status',live:x.bad?'assertive':'polite',cls:x.bad?'od-toast bad':'od-toast',icon:icon(x.bad),
        action:!!x.action,actionLabel:x.action?x.action.label:'',undo:button('action'),close:button('close'),closeLabel:this.t('알림 닫기'),
        onAction:()=>this.runAction(x),onClose:()=>this.dismiss(x.id),
        onEnter:()=>this.hold(x.id,'pointer',true),onLeave:()=>this.hold(x.id,'pointer',false),
        onFocus:()=>this.hold(x.id,'focus',true),onBlur:()=>this.hold(x.id,'focus',false)};
    });
    return {toasts,hasToasts:toasts.length>0,toastsWaiting:waiting>0?this.tr('알림 {n}개 더',{n:waiting}):''};
  }
}
