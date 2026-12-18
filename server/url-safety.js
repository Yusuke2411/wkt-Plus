"use strict";
const dns=require("node:dns").promises,net=require("node:net"),http=require("node:http"),https=require("node:https"),axios=require("axios");
function ipv4Number(ip){const p=ip.split(".").map(Number);if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255))return null;return p.reduce((n,x)=>n*256+x,0);}
function inRange(v,bitsBase,bits){const shift=32n-BigInt(bits);return(v>>shift)===(bitsBase>>shift);}
function publicIPv4(ip){
 const n=ipv4Number(ip);if(n===null)return false;const v=BigInt(n);
 const ranges=[["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],["169.254.0.0",16],["172.16.0.0",12],["192.0.0.0",24],["192.0.2.0",24],["192.88.99.0",24],["192.168.0.0",16],["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],["224.0.0.0",4],["240.0.0.0",4]];
 return !ranges.some(([base,bits])=>inRange(v,BigInt(ipv4Number(base)),bits));
}
function ipv6Number(input){
 let ip=String(input).toLowerCase().split("%")[0];
 if(ip.includes(".")){const at=ip.lastIndexOf(":"),n=ipv4Number(ip.slice(at+1));if(at<0||n===null)return null;ip=ip.slice(0,at)+":"+((n>>>16)&65535).toString(16)+":"+(n&65535).toString(16);}
 const h=ip.split("::");if(h.length>2)return null;const l=h[0]?h[0].split(":"):[],r=h.length===2&&h[1]?h[1].split(":"):[];
 const missing=8-l.length-r.length;if((h.length===1&&missing!==0)||(h.length===2&&missing<1))return null;
 const g=[...l,...Array(missing).fill("0"),...r];if(g.length!==8||g.some(x=>!/^[a-f0-9]{1,4}$/.test(x)))return null;
 return g.reduce((n,x)=>(n<<16n)|BigInt(parseInt(x,16)),0n);
}
function isPublicIp(ip){
 const f=net.isIP(String(ip));if(f===4)return publicIPv4(ip);if(f!==6)return false;
 const v=ipv6Number(ip);if(v===null)return false;
 if((v>>32n)===0xffffn){const n=Number(v&0xffffffffn);return publicIPv4([(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join("."));}
 const first=Number(v>>112n);if(first<0x2000||first>0x3fff)return false;
 // IANA special-purpose/documentation allocations inside the global-unicast block.
 if((v>>105n)===BigInt(0x2001*128))return false; // 2001::/23 (Teredo, benchmarking, ORCHID, etc.)
 if((v>>96n)===0x20010db8n)return false; // 2001:db8::/32 documentation
 if((v>>112n)===0x2002n)return false; // 6to4
 if((v>>108n)===0x3fff0n)return false; // 3fff::/20 documentation
 return true;
}
async function safeGet(raw,options={}){
 let u;try{u=new URL(String(raw));}catch{throw Object.assign(new Error("有効なURLを指定してください。"),{code:"ERR_UNSAFE_URL"});}
 if(!["http:","https:"].includes(u.protocol)||u.username||u.password||(u.port&&u.port!==(u.protocol==="http:"?"80":"443")))throw Object.assign(new Error("HTTP/HTTPSの標準ポートを使う公開URLのみ利用できます。"),{code:"ERR_UNSAFE_URL"});
 const host=u.hostname.replace(/^\[|\]$/g,"");let records;
 try{records=await dns.lookup(host,{all:true,verbatim:true});}catch{throw Object.assign(new Error("接続先ホストを解決できません。"),{code:"ERR_UNSAFE_URL"});}
 if(!records.length||records.some(r=>!isPublicIp(r.address)))throw Object.assign(new Error("プライベートネットワークや予約済みアドレスへの接続は許可されていません。"),{code:"ERR_UNSAFE_URL"});
 const chosen=records[0],lookup=(_h,o,cb)=>o&&o.all?cb(null,[chosen]):cb(null,chosen.address,chosen.family);
 const agent=u.protocol==="https:"?new https.Agent({keepAlive:false,lookup}):new http.Agent({keepAlive:false,lookup});
 try{return await axios.get(u.toString(),{headers:options.headers||{},httpAgent:u.protocol==="http:"?agent:undefined,httpsAgent:u.protocol==="https:"?agent:undefined,proxy:false,maxRedirects:0,timeout:10000,responseType:"text",maxContentLength:2*1024*1024,maxBodyLength:2*1024*1024});}
 finally{agent.destroy();}
}
module.exports={isPublicIp,safeGet};
