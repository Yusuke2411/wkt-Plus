"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const security=require("../server/security");
const {isPublicIp,safeGet}=require("../server/url-safety");

test("password hashes verify only the original password",async()=>{
 const h=await security.hashPassword("a-long-test-password-123");
 assert.match(h,/^pbkdf2-sha256\$600000\$[a-f0-9]{32}\$[a-f0-9]{128}$/);
 assert.equal(await security.verifyPassword("a-long-test-password-123",h),true);
 assert.equal(await security.verifyPassword("wrong-password-123",h),false);
});
test("password hashing rejects short passwords",async()=>{
 await assert.rejects(()=>security.hashPassword("short"));
});
test("session tokens are signed and expire",()=>{
 const s="test-secret-that-is-at-least-32-bytes-long",n=1800000000000,t=security.createSessionToken(s,n);
 assert.equal(security.verifySessionToken(t,s,n),true);
 assert.equal(security.verifySessionToken(t+"x",s,n),false);
 assert.equal(security.verifySessionToken(t,s,n+9*60*60*1000),false);
 assert.equal(security.verifySessionToken(t,"short",n),false);
});
test("public IP validation rejects private and reserved ranges",()=>{
 for(const ip of ["127.0.0.1","10.0.0.1","172.16.0.1","192.168.1.1","169.254.1.1","100.64.0.1","::1","fc00::1","fe80::1","2001:db8::1","2001:10::1","2001:20::1","2001:0:1::1","3fff::1","2002::1","::ffff:127.0.0.1"]) assert.equal(isPublicIp(ip),false,ip);
 for(const ip of ["1.1.1.1","8.8.8.8","2606:4700:4700::1111","::ffff:8.8.8.8"]) assert.equal(isPublicIp(ip),true,ip);
});
test("safe URL fetch rejects non-HTTP schemes and non-standard ports",async()=>{
 await assert.rejects(()=>safeGet("file:///etc/passwd"),e=>e.code==="ERR_UNSAFE_URL");
 await assert.rejects(()=>safeGet("http://8.8.8.8:8080/"),e=>e.code==="ERR_UNSAFE_URL");
 await assert.rejects(()=>safeGet("https://8.8.8.8:80/"),e=>e.code==="ERR_UNSAFE_URL");
 await assert.rejects(()=>safeGet("http://8.8.8.8:443/"),e=>e.code==="ERR_UNSAFE_URL");
});
test("safe URL fetch rejects loopback destinations",async()=>{
 await assert.rejects(()=>safeGet("http://127.0.0.1/"),e=>e.code==="ERR_UNSAFE_URL");
});
