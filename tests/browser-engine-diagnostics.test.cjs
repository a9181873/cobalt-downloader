'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const html=fs.readFileSync(path.join(__dirname,'../public/index.html'),'utf8');
function loadFormatter(){
 const start=html.indexOf('    function formatDownloadError(');
 assert.notEqual(start,-1,'Browser must format structured engine diagnostics');
 const end=html.indexOf('    function showSuccessResult(',start);
 const context=vm.createContext({});
 vm.runInContext(html.slice(start,end)+'\nthis.format=formatDownloadError;',context);
 return context.format;
}
test('browser JSON and stream failures show both engine reasons and request id',()=>{
 const format=loadFormatter();
 const detail={message:'Download failed',request_id:'abc123',attempts:[
  {engine:'yt-dlp',code:'error.local',message:'Local failed'},
  {engine:'cobalt-official',code:'error.upstream',message:'Upstream failed'}
 ]};
 for(const payload of [{status:'error',error:detail},{type:'error',...detail}]){
  const result=format(payload);
  assert.match(result,/yt-dlp.*Local failed/);
  assert.match(result,/cobalt-official.*Upstream failed/);
  assert.match(result,/abc123/);
 }
 assert.match(html,/formatDownloadError\(data,/);
 assert.match(html,/formatDownloadError\(msg,/);
});
