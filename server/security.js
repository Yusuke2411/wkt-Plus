"use strict";
const crypto=require("node:crypto");
const {promisify}=require("node:util");
const scrypt=promisify(crypto.scrypt);
const pbkdf2=promisify(crypto.pbkdf2);
const KEY_LENGTH=64, PBKDF2_ITERATIONS=600000, MAX_TTL=8*60*60*1000;
function validSecret(secret){return typeof secret==="string"&&Buffer.byteLength(secret,"utf8")>=32;}
function safeEqual(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
async function hashPassword(password){
 if(typeof password!=="string"||password.length<14||password.length>1024)throw new Error("Password must be between 14 and 1024 characters.");
 const salt=crypto.randomBytes(16);
 const derived=await pbkdf2(password,salt,PBKDF2_ITERATIONS,KEY_LENGTH,"sha256");
 return "pbkdf2-sha256$"+PBKDF2_ITERATIONS+"$"+salt.toString("hex")+"$"+derived.toString("hex");
}
async function verifyPassword(password,encoded){
 if(typeof password!=="string"||typeof encoded!=="string")return false;
 const pbkdf2Match=/^pbkdf2-sha256\$(\d{6})\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(encoded);
 if(pbkdf2Match&&Number(pbkdf2Match[1])===PBKDF2_ITERATIONS){
  const actual=await pbkdf2(password,Buffer.from(pbkdf2Match[2],"hex"),PBKDF2_ITERATIONS,KEY_LENGTH,"sha256");
  return crypto.timingSafeEqual(actual,Buffer.from(pbkdf2Match[3],"hex"));
 }
 // Backward compatibility: existing Netlify hashes continue to work until replaced.
 const legacyMatch=/^scrypt\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(encoded);
 if(!legacyMatch)return false;
 const actual=Buffer.from(await scrypt(password,Buffer.from(legacyMatch[1],"hex"),KEY_LENGTH));
 return crypto.timingSafeEqual(actual,Buffer.from(legacyMatch[2],"hex"));
}
function createSessionToken(secret,now=Date.now(),ttlMs=MAX_TTL){
 if(!validSecret(secret))throw new Error("WKT_SESSION_SECRET must contain at least 32 bytes.");
 if(!Number.isSafeInteger(ttlMs)||ttlMs<60000||ttlMs>MAX_TTL)throw new Error("Invalid session lifetime.");
 const payload="v1."+(Math.floor(now/1000)+Math.floor(ttlMs/1000));
 const signature=crypto.createHmac("sha256",secret).update(payload).digest("base64url");
 return payload+"."+signature;
}
function verifySessionToken(token,secret,now=Date.now()){
 if(!validSecret(secret)||typeof token!=="string"||token.length>256)return false;
 const p=token.split(".");if(p.length!==3||p[0]!=="v1"||!/^\d{10,12}$/.test(p[1]))return false;
 const exp=Number(p[1]),nowSec=Math.floor(now/1000);
 if(!Number.isSafeInteger(exp)||exp<=nowSec||exp>nowSec+8*60*60+60)return false;
 const payload=p[0]+"."+p[1],expected=crypto.createHmac("sha256",secret).update(payload).digest("base64url");
 return safeEqual(p[2],expected);
}
module.exports={hashPassword,verifyPassword,createSessionToken,verifySessionToken};
