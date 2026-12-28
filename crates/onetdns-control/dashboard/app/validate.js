// Checks on what the user typed.

function validIpv6(value){
  const v=String(value||'').trim();
  if(!/^[0-9a-fA-F:.]+$/.test(v))return false;
  try{return !!new URL('http://['+v+']/');}catch(e){return false;}
}
function validIp(value){
  const v=String(value||'').trim();
  const ipv4=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)&&v.split('.').every(x=>Number(x)>=0&&Number(x)<=255);
  return ipv4||validIpv6(v);
}
function validPort(p){return /^\d+$/.test(String(p))&&Number(p)>=1&&Number(p)<=65535;}
/** One host name label of up to 63 letters, digits and inner hyphens. */
function validHostLabel(label){return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label);}
function validDomain(value,allowWildcard=false){
  let v=String(value||'').trim().replace(/\.$/,'');
  if(allowWildcard&&v.startsWith('*.'))v=v.slice(2);
  if(!v||v.length>253||v.includes('..'))return false;
  return v.split('.').every(label=>validHostLabel(label));
}
/** Any name the server takes, such as an alias target; host names allow no underscore. */
function validDnsName(value){
  const v=String(value||'').trim().replace(/\.$/,'');
  return v.length<=253&&v.split('.').every(label=>/^[a-zA-Z0-9_-]{1,63}$/.test(label));
}
// One byte as zone files escape it: a backslash and the character, or a backslash and its number.
const ESCAPE=String.raw`\\(?:[ -/:-~]|[01]\d\d|2[0-4]\d|25[0-5])`,ESCAPES=new RegExp(ESCAPE,'g');
// Labels of 1 to 63 bytes.
const ZONE_FILE_NAME=new RegExp(String.raw`^(?:(?:[!#-'*-\-/-:<-\[\]-~]|${ESCAPE}){1,63}(?:\.|$))+$`);
/** A name in a zone file, which may be `@` or a wildcard. */
function validRecordName(value){
  return ZONE_FILE_NAME.test(value)&&value.replace(ESCAPES,'x').replace(/\.$/,'').length<=253;
}
function validSocketAddress(value){
  const v=String(value||'').trim();
  let m=v.match(/^\[([^\]%]+)(?:%\d+)?\]:(\d+)$/);if(m)return validIpv6(m[1])&&validPort(m[2]);
  m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);return !!m&&validIp(m[1])&&validPort(m[2]);
}
function validMx(value){
  const [,preference,exchange]=value.match(/^(\d{1,5})\s+(\S+)$/)||[];
  // `0 .` says that the name takes no mail.
  return Number(preference)<=65535&&(validRecordName(exchange)||exchange==='.'&&Number(preference)===0);
}
// The most bytes a string of a TXT record holds.
const TXT_STRING=255;
const QUOTED=new RegExp(String.raw`"(?:[^"\\]|${ESCAPE})*"`,'g');
const utf8=new TextEncoder();
/** Plain text as the strings it takes, or the strings as they are when `value` is already in quotes. */
function txtData(value){
  if(value.startsWith('"')){
    const bytes=string=>utf8.encode(string.slice(1,-1).replace(ESCAPES,'x')).length;
    return !value.replace(QUOTED,'').trim()&&value.match(QUOTED).every(string=>bytes(string)<=TXT_STRING)?value:null;
  }
  const strings=[[]];
  for(const character of value){
    const bytes=utf8.encode(character);
    if(strings[strings.length-1].length+bytes.length>TXT_STRING)strings.push([]);
    strings[strings.length-1].push(...bytes);
  }
  const escaped=byte=>byte<32||byte>126?'\\'+String(byte).padStart(3,'0'):(byte===34||byte===92?'\\':'')+String.fromCharCode(byte);
  return strings.map(string=>'"'+string.map(escaped).join('')+'"').join(' ');
}
/** The data of a `type` record as a zone file has it, or null when `value` does not fit the type. */
function recordData(type,value){
  const v=value.trim();
  if(!v)return null;
  if(type==='TXT')return txtData(v);
  const valid={A:v=>!v.includes(':')&&validIp(v),AAAA:validIpv6,CNAME:validRecordName,NS:validRecordName,MX:validMx}[type];
  return valid(v)?v:null;
}
// The URL schemes `upstream_urls` takes.
const UPSTREAM_SCHEMES=['udp:','tcp:','tls:','https:','quic:','h3:','odoh:','ohttp:'];
function validUpstream(value){
  const v=String(value||'').trim();
  if(!v) return false;
  let m=v.match(/^\[([0-9a-fA-F:]+)\](?::(\d+))?$/);
  if(m) return validIpv6(m[1])&&(m[2]===undefined||validPort(m[2]));
  m=v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);
  if(m) return validIp(m[1])&&validPort(m[2]);
  if(validIp(v)) return true;
  if(/^sdns:\/\/[A-Za-z0-9_-]+(?:#sdns:\/\/[A-Za-z0-9_-]+)?$/.test(v)) return true;
  try{const u=new URL(v);if(!UPSTREAM_SCHEMES.includes(u.protocol)||!u.hostname||u.username||u.password)return false;if(u.port&&!validPort(u.port))return false;return validDomain(u.hostname)||validIp(u.hostname.replace(/^\[|\]$/g,''));}catch(e){return false;}
}
/** An upstream as the server stores it: a plain address with a port is a udp:// URL. */
function upstreamEntry(value){
  const v=String(value||'').trim(),m=v.match(/^\[([0-9a-fA-F:]+)\](?::(\d+))?$/)||v.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/);
  return !m?v:m[2]===undefined?m[1]:'udp://'+v;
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
