"use strict";
const express=require("express"),router=express.Router();
const {safeGet}=require("../../../server/url-safety");
const userAgent=process.env.USER_AGENT||"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36";
const headers={"User-Agent":userAgent,"Accept-Language":"ja;q=1.0,en;q=0.5","Accept":"text/html,application/xhtml+xml"};
function targetOf(v){const u=String(v||"").replace(/\.wakame02\./g,".");if(!u)throw Object.assign(new Error("URLが入力されていません。"),{code:"ERR_UNSAFE_URL"});return u;}
function esc(v){return String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#039;");}
function fail(res,e){const unsafe=e&&e.code==="ERR_UNSAFE_URL";return res.status(unsafe?400:502).type("text/plain; charset=utf-8").send(unsafe?e.message:"接続先の取得に失敗しました。");}
router.get("/gethtml/:Url",async(req,res)=>{
 try{const target=targetOf(req.params.Url),r=await safeGet(target,{headers}),source=typeof r.data==="string"?r.data:String(r.data);res.set("Cache-Control","no-store");res.type("html").send("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>View Source: "+esc(target)+"</title><style>body{background:#1e1e1e;color:#d4d4d4;font-family:monospace;margin:0;padding:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head><body><pre>"+esc(source)+"</pre></body></html>");}
 catch(e){fail(res,e);}
});
router.get("/get/:Url",async(req,res)=>{
 try{
  const target=targetOf(req.params.Url),base=new URL(target),r=await safeGet(target,{headers});let html=typeof r.data==="string"?r.data:String(r.data);
  html=html.replace(/<a\s+([\s\S]*?)href="([\s\S]*?)"([\s\S]*?)>([\s\S]*?)<\/a>/gi,(m,b,h,a,i)=>{try{const abs=new URL(h,base).href,enc=encodeURIComponent(abs.replace(/\./g,".wakame02."));return "<a "+b+"href=\"/tools/html/get/"+enc+"\""+a+">"+i+"</a>";}catch{return m;}});
  res.set({"Cache-Control":"no-store","Content-Security-Policy":"sandbox; default-src https: data:; img-src https: data:; style-src 'unsafe-inline' https: data:; font-src https: data:; media-src https: data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer"});res.type("html").send(html);
 }catch(e){fail(res,e);}
});
module.exports=router;
