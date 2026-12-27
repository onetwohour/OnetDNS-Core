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
  // The toast with the focus. It stays up wherever it is in the queue.
  _focused=null;
  initial(){ return {toasts:[]}; }
  stop(){ for(const countdown of this._countdowns.values())countdown.run(false); this._countdowns.clear(); }
  /**
   * A message already up moves to the bottom instead of piling up. It is a new toast, so it is told
   * again, and the focus on the old one moves to the same button of the new.
   */
  show(msg,bad,action){
    const text=this.t(String(msg==null?'':msg)),toast={id:++this._seq,text,bad:!!bad,action:action||null};
    if(!bad)this._countdowns.set(toast.id,new Countdown(action?8000:2600,()=>this.dismiss(toast.id)));
    this.keepFocus(this.state.toasts.find(x=>x.text===text&&x.bad===toast.bad),toast);
    this.setState(s=>{
      const toasts=[...s.toasts.filter(x=>x.text!==toast.text||x.bad!==toast.bad),toast],first=toasts.length-TOASTS_SHOWN;
      return {toasts:toasts.filter((x,i)=>i>=first||x.bad||x.action||x.id===this._focused)};
    });
  }
  dismiss(id){ this.keepFocus(); this.setState(s=>({toasts:s.toasts.filter(x=>x.id!==id)})); }
  runAction(toast){ this.dismiss(toast.id); toast.action.run(); }
  /** The newest few, and the one with the focus. */
  shown(){
    const list=this.state.toasts,tail=list.slice(-TOASTS_SHOWN),held=list.find(x=>x.id===this._focused);
    return !held||tail.includes(held)?tail:[held,...list.slice(1-TOASTS_SHOWN)];
  }
  /** `why` is what rests on the toast, the pointer or the focus. Its time stands still until both left. */
  hold(id,why,on){
    const countdown=this._countdowns.get(id);
    if(!countdown)return;
    if(on)countdown.holds.add(why);else countdown.holds.delete(why);
    this.runCountdowns();
  }
  /** Time runs only while a toast can be read: on a visible page, in view in the stack, with no question over it. */
  runCountdowns(){
    const kept=new Set(this.state.toasts.map(x=>x.id)),shown=new Set(this.shown().map(x=>x.id)),open=!document.hidden&&!this.state.confirm;
    for(const [id,countdown] of this._countdowns){
      if(!shown.has(id))countdown.holds.clear();
      countdown.run(open&&shown.has(id)&&!countdown.holds.size&&this.inView(id));
      if(!kept.has(id))this._countdowns.delete(id);
    }
  }
  /** Whether some of the toast's row is inside what the stack shows of its scrolled content. */
  inView(id){
    const text=document.getElementById('toast-'+id),stack=document.getElementById('toasts');
    if(!text||!stack)return false;
    const row=text.parentElement.getBoundingClientRect(),view=stack.getBoundingClientRect();
    return row.bottom>view.top&&row.top<view.bottom;
  }
  /** Notes the toast button with the focus before the stack changes, and where its row is. A button of `from` is wanted in `to`. */
  keepFocus(from,to){
    const el=document.activeElement,stack=document.getElementById('toasts');
    if(!stack||!el||!stack.contains(el))return;
    const own=from?'toast-'+from.id+'-':null,id=own&&el.id.startsWith(own)?'toast-'+to.id+'-'+el.id.slice(own.length):el.id;
    this._refocus={id,at:[...stack.querySelectorAll('.od-toast')].findIndex(row=>row.contains(el))};
  }
  /** Moving or removing a row takes the focus off its button. It goes back, or to the row now in its place. */
  refocus(){
    const want=this._refocus;
    this._refocus=null;
    if(!want||document.activeElement&&document.activeElement.id===want.id)return;
    const rows=document.querySelectorAll('#toasts .od-toast'),row=rows[Math.min(want.at,rows.length-1)];
    (document.getElementById(want.id)||row&&row.querySelector('button:last-child')||document.getElementById('view-title')).focus();
  }
  updated(prev){
    const stack=document.getElementById('toasts');
    if(stack&&stack!==this._stack){this._stack=stack;stack.addEventListener('scroll',()=>this.runCountdowns(),{passive:true});}
    this.refocus();
    this.runCountdowns();
    const toasts=this.state.toasts,newest=toasts[toasts.length-1];
    if(!stack||!prev||!newest||prev.toasts.includes(newest))return;
    // A new toast is scrolled to, unless that would hide the one with the focus.
    const focused=document.activeElement&&stack.contains(document.activeElement)?document.activeElement.closest('.od-toast'):null;
    if(focused)focused.scrollIntoView({block:'nearest'});else stack.scrollTop=stack.scrollHeight;
  }
  vals(){
    const shown=this.shown(),waiting=this.state.toasts.length-shown.length;
    const icon=bad=>React.createElement('svg',{width:16,height:16,viewBox:'0 0 24 24',fill:'none',stroke:bad?'var(--block)':'var(--ok)',strokeWidth:1.85,strokeLinecap:'round',strokeLinejoin:'round'},React.createElement('path',{d:bad?'M12 8v5m0 3h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z':'M20 6 9 17l-5-5'}));
    const toasts=shown.map(x=>{
      const textId='toast-'+x.id,button=name=>({id:textId+'-'+name,by:textId+'-'+name+' '+textId});
      return {id:x.id,text:x.text,textId,role:x.bad?'alert':'status',live:x.bad?'assertive':'polite',cls:x.bad?'od-toast bad':'od-toast',icon:icon(x.bad),
        action:!!x.action,actionLabel:x.action?x.action.label:'',undo:button('action'),close:button('close'),closeLabel:this.t('알림 닫기'),
        onAction:()=>this.runAction(x),onClose:()=>this.dismiss(x.id),
        onEnter:()=>this.hold(x.id,'pointer',true),onLeave:()=>this.hold(x.id,'pointer',false),
        onFocus:()=>{this._focused=x.id;this.hold(x.id,'focus',true);},
        onBlur:()=>{if(this._focused===x.id)this._focused=null;this.hold(x.id,'focus',false);}};
    });
    return {toasts,hasToasts:toasts.length>0,toastsWaiting:waiting>0?this.tr('알림 {n}개 더',{n:waiting}):''};
  }
}
