// Checks on what the user typed.

function validIpv6(value){
  let v=String(value||'').trim().replace(/%.+$/,'');
  if(v.indexOf(':')<0) return false;
  const groupOk=g=>/^[0-9a-fA-F]{1,4}$/.test(g);
  const parts=v.split('::');
  if(parts.length>2) return false;
  if(parts.length===2){
    const head=parts[0]===''?[]:parts[0].split(':');
    const tail=parts[1]===''?[]:parts[1].split(':');
    if(!head.every(groupOk)||!tail.every(groupOk)) return false;
    return head.length+tail.length<=7;
  }
  const g=v.split(':');
  return g.length===8&&g.every(groupOk);
}
function validIp(value){
  const v=String(value||'').trim();
  const ipv4=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&v.split('.').every(x=>Number(x)>=0&&Number(x)<=255);
  return ipv4||validIpv6(v);
}
function validPort(p){return /^\d+$/.test(String(p))&&Number(p)>=1&&Number(p)<=65535;}
function validDomain(value,allowWildcard=false){
  let v=String(value||'').trim().replace(/\.$/,'');
  if(allowWildcard&&v.startsWith('*.'))v=v.slice(2);
  if(!v||v.length>253||v.includes('..'))return false;
  return v.split('.').every(label=>label.length<=63&&/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
}
/** Any name the server takes, such as an alias target; host names allow no underscore. */
function validDnsName(value){
  const v=String(value||'').trim().replace(/\.$/,'');
  return v.length<=253&&v.split('.').every(label=>/^[a-zA-Z0-9_-]{1,63}$/.test(label));
}
function validRecordName(value){
  const v=String(value||'').trim().replace(/\.$/,'');
  if(v==='@'||v==='*')return true;
  return !!v&&v.length<=253&&v.split('.').every(label=>label.length<=63&&/^(?:\*|[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)$/.test(label));
}
function validSocketAddress(value){
  const v=String(value||'').trim();
  let m=v.match(/^\[([^\]]+)\]:(\d+)$/);if(m)return validIpv6(m[1])&&validPort(m[2]);
  m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);return !!m&&validIp(m[1])&&validPort(m[2]);
}
function validRecordValue(type,value){
  const v=String(value||'').trim(),t=String(type||'').toUpperCase();if(!v)return false;
  if(t==='A')return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&validIp(v);
  if(t==='AAAA')return validIpv6(v);
  if(t==='CNAME'||t==='NS')return validDomain(v);
  if(t==='MX'){const m=v.match(/^(\d{1,5})\s+(.+)$/);return !!m&&Number(m[1])<=65535&&validDomain(m[2]);}
  if(t==='TXT')return v.length<=4096&&!/[\r\n]/.test(v);
  return true;
}
function validUpstream(value){
  const v=String(value||'').trim();
  if(!v) return false;
  let m=v.match(/^\[([0-9a-fA-F:]+)\](?::(\d+))?$/);
  if(m) return validIpv6(m[1])&&(m[2]===undefined||validPort(m[2]));
  m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);
  if(m) return validIp(m[1])&&validPort(m[2]);
  if(validIp(v)) return true;
  if(/^sdns:\/\/[A-Za-z0-9_-]+(?:#sdns:\/\/[A-Za-z0-9_-]+)?$/.test(v)) return true;
  try{const u=new URL(v);if(!['https:','tls:','quic:','h3:'].includes(u.protocol)||!u.hostname||u.username||u.password)return false;if(u.port&&!validPort(u.port))return false;return validDomain(u.hostname)||validIp(u.hostname.replace(/^\[|\]$/g,''));}catch(e){return false;}
}
// 주소와 포트를 갈라 담는다. IPv6는 대괄호를 벗겨 두고 다시 씌운다.
function splitSocketAddress(value){
  const raw=String(value||'').trim();
  const at=raw.lastIndexOf(':');
  if(at<0) return {host:raw,port:''};
  let host=raw.slice(0,at),port=raw.slice(at+1);
  if(host.charAt(0)==='['&&host.charAt(host.length-1)===']') host=host.slice(1,-1);
  return {host,port};
}
function joinSocketAddress(host,port){
  const h=String(host||'').trim(),p=String(port||'').trim();
  if(!h||!p) return '';
  return (h.indexOf(':')>=0?'['+h+']':h)+':'+p;
}
