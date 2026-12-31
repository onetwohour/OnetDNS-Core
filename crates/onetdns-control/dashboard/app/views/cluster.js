class ClusterView extends View {
  icon='cluster';
  reads=['/v1/cluster'];
  // Cluster status does not come over the stream.
  refreshMs=5000;
  title(){ return this.t('클러스터'); }
  subtitle(){ return this.t('노드 상태'); }
  help(){ return this.t('노드와 합의 상태'); }
  initial(){ return {cluster:null,forms:{cpKey:'',cpVal:''}}; }
  load(){ return [this.loadCluster()]; }
  refresh(){ this.loadCluster(true); }
  async loadCluster(background){const r=await this.apiGet('/v1/cluster/nodes',background);if(!(r.ok&&r.body))return false;this.setState({cluster:{identity:r.body.identity||null,self:r.body.self||{role:'standalone',listeners:0},peers:(r.body.peers||[]).map(x=>({id:x.id,url:x.url,votes:x.votes,healthy:x.healthy,role:x.role,rtt:x.rtt_ms,version:x.version}))}});return true;}
  clusterPropose=()=>{const self=this.state.cluster&&this.state.cluster.self;if(this.state.authRole!=='admin'||!self||self.role!=='leader')return this.toastMsg('리더 관리자 노드에서만 설정 동기화 요청을 보낼 수 있습니다',true); const f=this.state.forms; const k=(f.cpKey||'').trim(); if(!k) return this.toastMsg('설정 항목을 입력하세요',true);
    const v=(f.cpVal||'').trim(); const fd=this.app.config.field(k)||{}; let pv=v;
    if(fd.kind==='bool'&&(v==='true'||v==='false'))pv=v==='true';
    else if(fd.kind==='int'){pv=Number(v);if(v===''||!Number.isSafeInteger(pv))return this.toastMsg('정수를 입력하세요',true);}
    else if(fd.kind==='array'){pv=v.split(',').map(x=>x.trim()).filter(Boolean);if(fd.items==='int'){pv=pv.map(Number);if(!pv.every(Number.isSafeInteger))return this.toastMsg('정수를 입력하세요',true);}}
    const patch={[k]:pv};
    this.apiSend('/v1/cluster/propose','POST',{patch}).then(r=>this.toastMsg(r.ok?this.tr('클러스터 설정 동기화 요청을 보냈습니다 (인덱스 {index})',{index:(r.body&&r.body.index)||'?'}):(this.t('제안 실패: ')+this.errorText(r)),!r.ok)); };
  setVotes=async(node,votes)=>{
    if(!votes&&!await this.askConfirm('이 노드를 투표 노드에서 뺄까요?',node.url))return;
    const r=await this.apiSend('/v1/cluster/voters','POST',votes?{add:node.id}:{remove:node.id});
    this.toastMsg(r.ok?'투표 노드를 바꿨습니다':this.errorText(r),!r.ok);
    this.loadCluster(true);
  };
  copyRaftPeerEntry=async()=>{const id=this.state.cluster&&this.state.cluster.identity;if(id&&id.peer_entry&&await this.copy(id.peer_entry))this.toastMsg('피어 항목을 복사했습니다');};
  vals(){
    const s=this.state,read=!!s.cluster,cluster=s.cluster||{self:{},peers:[]};
    const cself=cluster.self;
    const clusterSelfDetail=[typeof cself.version==='string'?this.tr('버전 {value}',{value:cself.version}):null,cself.term!=null?this.tr('현재 임기 {value}',{value:cself.term}):null,cself.leader?this.tr('리더 {value}',{value:cself.leader}):null,cself.listeners!=null?this.tr('일반 DNS 수신 주소 {count}개',{count:this.app.language.fmt(cself.listeners)}):null,typeof cself.fatal==='string'?cself.fatal:null].filter(Boolean).join(' · ')||this.t('클러스터 정보가 없습니다');
    const clusterCanPropose=s.authRole==='admin'&&cself.role==='leader';
    const roleNames={leader:this.t('리더'),member:this.t('멤버'),follower:this.t('팔로워'),candidate:this.t('후보'),standalone:this.t('단독 실행'),unknown:this.t('알 수 없음')};
    // Nodes of other versions drop each other's cluster messages.
    const peers=cluster.peers.map(p=>{
      const otherVersion=typeof p.version==='string'&&typeof cself.version==='string'&&p.version!==cself.version;
      const node={id:p.id,url:p.url||this.tr('노드 {id}',{id:p.id})};
      return {...p,...node,role:p.votes===false?this.t('투표하지 않음'):roleNames[p.role]||p.role,
        canAdd:clusterCanPropose&&p.votes===false,onAdd:()=>this.setVotes(node,true),
        canRemove:clusterCanPropose&&p.votes===true,onRemove:()=>this.setVotes(node,false),
        dot:otherVersion?'var(--warn)':p.healthy===true?'var(--ok)':p.healthy===false?'var(--block)':'var(--muted)',
        label:this.t(otherVersion?'버전이 다릅니다':p.healthy===true?'정상':p.healthy===false?'응답 없음':'상태 불명'),
        labelColor:otherVersion?'var(--warn)':p.healthy===true?'var(--ok)':p.healthy===false?'var(--block)':'var(--muted)',
        versionLabel:typeof p.version==='string'?p.version:this.t('버전 미상'),
        rttLabel:p.rtt!=null?(p.rtt+'ms'):this.t('왕복시간 미측정')};
    });
    return {
      isCluster:true,
      hasPeers:peers.length>0, peersEmpty:this.t(read?'연결된 피어 노드가 없습니다.':'아직 읽지 못했습니다'),
      raftKeyNote:this.t(read?'Raft 서명 키가 설정되어 있지 않습니다.':'아직 읽지 못했습니다'),
      cself, cselfRole:read?roleNames[cself.role]||cself.role:'—', peers, clusterPropose:this.clusterPropose, hasRaftKey:!!(cluster.identity&&cluster.identity.public_key), raftKey:(cluster.identity&&cluster.identity.public_key)||'', hasRaftPeerEntry:!!(cluster.identity&&cluster.identity.peer_entry), raftPeerEntry:(cluster.identity&&cluster.identity.peer_entry)||'', copyRaftPeerEntry:this.copyRaftPeerEntry, clusterSelfDetail, clusterHealthLabel:this.t(cself.healthy===true?'정상':cself.healthy===false?'비정상':'상태 불명'), clusterHealthColor:cself.healthy===true?'var(--ok)':cself.healthy===false?'var(--block)':'var(--muted)', clusterCanPropose, clusterProposeStyle:`padding:8px 15px;border-radius:3px;border:0;background:${clusterCanPropose?'var(--violet)':'var(--surface3)'};color:${clusterCanPropose?'var(--on-accent)':'var(--muted)'};font:inherit;font-size:12.5px;font-weight:700;cursor:${clusterCanPropose?'pointer':'not-allowed'}`
    };
  }
}
