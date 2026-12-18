#!/usr/bin/env node
"use strict";
const {hashPassword}=require("../server/security");
let input="";
process.stdin.setEncoding("utf8");
process.stdin.on("data",chunk=>{input+=chunk;});
process.stdin.on("end",async()=>{
 const password=input.replace(/[\r\n]+$/,"");
 try{process.stdout.write((await hashPassword(password))+"\n");}
 catch(error){process.stderr.write(error.message+"\n");process.exitCode=1;}
});
