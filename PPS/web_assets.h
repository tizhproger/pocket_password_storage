#pragma once
#include <Arduino.h>
#include "config.h"
static const char WEB_INDEX[] PROGMEM =
R"PPSWEB(<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Pocket Password Storage</title><link rel="stylesheet" href="/style.css"><script src="/script.js" defer></script></head>
<body><header><div><small>PERSONAL STORAGE</small><h1>Pocket Password Storage</h1></div><span id="connection">Device check…</span></header>
<div id="toastHost" class="ppsToastHost" aria-label="Notifications"></div>
<main>
<section id="auth"><h2 id="authTitle">Login</h2><p id="authHelp"></p>
<form id="authForm"><label>Master-password<input id="master" type="password" required maxlength="128" autocomplete="current-password"></label>
<label id="legacyLabel" hidden>Old master password<input id="legacyPassword" type="password" maxlength="128" autocomplete="off"></label>
<label id="ownerLabel">One-time device code (only if login is throttled)<input id="ownerCode" maxlength="16" autocomplete="off" spellcheck="false"></label>
<label id="confirmationLabel" hidden>Repeat master-password<input id="masterConfirm" type="password" maxlength="128" autocomplete="new-password"></label>
<label id="codeLabel" hidden>Code from the device screen<input id="setupCode" maxlength="8" autocomplete="off" spellcheck="false"></label>
<button id="authSubmit">Login</button><button type="button" id="checkStatus" class="secondary">Check status</button></form>
<div id="authProgress" class="progressNotice" role="status" aria-live="polite" aria-atomic="true" hidden><span class="spinner" aria-hidden="true"></span><span id="authProgressText"></span></div>
<p class="hint">Before entering your password, compare all 64 characters of the certificate's SHA-256 fingerprint as shown in your browser and on the device screen (LEFT on the lock screen). <a href="/device.crt">Device certificate</a>.</p></section>
<section id="vault" hidden><nav><button id="add">Add record</button><button id="refresh" class="secondary">Refresh</button><button id="backup" class="secondary">Backup</button><label class="fileButton">Import<input id="importFile" type="file" accept=".json,application/json"></label><button id="restore" class="secondary">Restore the previous snapshot</button><button id="settings" class="secondary">Settings</button><button id="lock" class="secondary">Block everything</button><button id="logout" class="secondary">Logout</button></nav>
<div class="listHeader"><h2 id="recordsHeading" tabindex="-1">My records</h2><span id="count" role="status" aria-live="polite"></span></div>
<div class="filters">
<label class="searchLabel">Search records<input id="search" type="search" placeholder="Name, Login/E-Mail, tag or field name" autocomplete="off" spellcheck="false" aria-controls="records"></label>
<label>Match<select id="searchMatch"><option value="partial">Contains</option><option value="exact">Exact field value</option></select></label>
<label>Tag<select id="tagFilter"><option value="">All tags</option><option value="untagged">Without tags</option></select></label>
<button type="button" id="clearFilters" class="secondary">Clear filters</button>
</div><div id="records"></div><nav aria-label="Record pages"><button id="prevPage" class="secondary">Previous page</button><button id="nextPage" class="secondary">Next page</button><form id="pageJumpForm" class="pageJumpForm"><label for="pageJump">Page</label><input id="pageJump" type="number" min="1" value="1" step="1" inputmode="numeric" required aria-label="Page number"><span id="pageTotal">of 1</span><button type="submit" class="secondary">Go</button></form></nav><p class="hint">The session will end in 2 minutes due to inactivity. Changes are saved on the device.</p></section>
</main>
<dialog id="reauth" aria-labelledby="reauthTitle" aria-describedby="reauthDescription"><form id="reauthForm" autocomplete="off"><div class="confirmHeader"><span id="reauthIcon" class="confirmWarningIcon confirmInfoIcon" aria-hidden="true">&#128274;</span><h2 id="reauthTitle">Confirm action</h2></div><p id="reauthRecordName" class="deleteRecordName" hidden></p><p id="reauthDescription" class="hint confirmDescription"></p><label>Current master password<input id="reauthPassword" required type="password" maxlength="128" autocomplete="current-password"></label><div class="actions confirmActions"><button type="button" data-close="reauth" class="secondary">Cancel</button><button id="reauthConfirm" type="submit">Confirm</button></div></form></dialog>
<dialog id="editor" aria-labelledby="editorTitle"><form id="entryForm" autocomplete="off"><h2 id="editorTitle">Record</h2>
<label>Website / name<input id="site" required maxlength="128" autocomplete="off"></label>
<label>Login/E-Mail<input id="login" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
<label>Password<input id="password" type="password" maxlength="256" autocomplete="new-password" autocapitalize="none" spellcheck="false"></label>
<div class="actions"><button type="button" id="showPassword" class="secondary" aria-controls="password" aria-pressed="false">Show password</button><button type="button" id="generate" class="secondary">Create a 20-character password</button></div>
<label>Tags<input id="tags" maxlength="512" placeholder="Personal, Work, Wallet" autocomplete="off" spellcheck="false" aria-describedby="tagsHelp"></label>
<p id="tagsHelp" class="hint">Separate tags with commas. Up to 8 tags, 32 UTF-8 bytes each. Tags use one additional field.</p>
<h3>Additional fields</h3><p class="hint">Up to 8 fields including tags; each value can contain up to 512 UTF-8 bytes. Values are hidden in the records list until revealed.</p>
<div id="extras"></div>
<div class="fieldTools"><label>New field<select id="extraType"><option value="text">Text / note</option><option value="phrase">Recovery phrase (word grid)</option><option value="key">Wallet private key</option><option value="codes">Security / recovery codes</option></select></label><button type="button" id="extraAdd" class="secondary">Add field</button></div>
<p id="extraCount" class="hint" role="status"></p>
<div class="actions"><button>Save</button><button type="button" data-close="editor" class="secondary">Cancel</button></div></form></dialog>
<dialog id="phraseDialog" aria-labelledby="phraseTitle"><form id="phraseForm" autocomplete="off"><h2 id="phraseTitle">Recovery phrase</h2>
<p class="hint">Enter the words in their original order. Paste a complete phrase into the first cell, or several words into any cell. Nothing is saved until you apply the phrase and save the record.</p>
<label>Number of words<select id="phraseLength"><option>12</option><option>15</option><option>18</option><option>21</option><option selected>24</option></select></label>
<label class="check"><input id="showPhrase" type="checkbox">Show words</label>
<div id="phraseWords" class="wordGrid"></div><p id="phraseCount" class="hint" role="status" aria-live="polite"></p>
<p class="hint">Input helper only: words and wallet checksum are not verified. Keep the original phrase exactly as issued by your wallet.</p>
<div class="actions"><button>Use phrase</button><button type="button" data-close="phraseDialog" class="secondary">Cancel</button></div></form></dialog>
<dialog id="backupDialog"><form id="backupForm"><h2>Encrypted copy</h2><p>A separate password will protect the backup file. Without it, recovery is impossible.</p><label>Copy password (at least 12 bytes)<input id="backupPassword" type="password" required maxlength="128" autocomplete="new-password"></label><label>Repeat password<input id="backupConfirm" type="password" required maxlength="128" autocomplete="new-password"></label><div class="actions"><button>Download an encrypted copy</button><button type="button" data-close="backupDialog" class="secondary">Cancel</button></div><button type="button" id="plainExport" class="danger">Unprotected JSON export</button></form></dialog>
<dialog id="decryptDialog"><form id="decryptForm"><h2>Open backup</h2><label>Backup password<input id="decryptPassword" type="password" required maxlength="128" autocomplete="off"></label><div class="actions"><button>Decrypt</button><button type="button" data-close="decryptDialog" class="secondary">Cancel</button></div></form></dialog>
<dialog id="importDialog"><h2>Replace records?</h2><p id="importSummary"></p><p>All current records will be replaced with the contents of the file. Save a backup first.</p><div class="actions"><button id="confirmImport" class="danger">Replace all records</button><button data-close="importDialog" class="secondary">Cancel</button></div></dialog>
<dialog id="restoreDialog" aria-labelledby="restoreTitle" aria-describedby="restoreWarning"><form id="restoreForm" autocomplete="off"><div class="confirmHeader"><span class="confirmWarningIcon" aria-hidden="true">!</span><h2 id="restoreTitle">Restore previous records?</h2></div><p id="restoreWarning" class="hint confirmDescription">Current records will be replaced with the previous valid snapshot. The snapshot is retained until the next write attempt; even a failed attempt may replace it. Save an external backup before importing. Your current master password and PIN will be preserved. All sessions will be locked.</p><label>Snapshot<select id="restoreSource"><option value="last">Previous write</option><option value="import">Before latest import attempt</option></select></label><label>Current master password<input id="restorePassword" type="password" required maxlength="128" autocomplete="current-password"></label><div class="actions confirmActions"><button type="button" data-close="restoreDialog" class="secondary">Cancel</button><button type="submit" class="danger">Restore records</button></div></form></dialog>
<dialog id="settingsDialog"><h2>Settings</h2><button type="button" id="diagnostics" class="secondary">Refresh memory diagnostics</button><pre id="diagnosticsResult" role="status"></pre><p id="networkWarning" class="hint"></p><form id="networkForm"><label>Mode<select id="wifiMode"><option value="ap">Access point</option><option value="wifi">Home network</option></select></label><label>Home network SSID<input id="ssid" maxlength="32" autocomplete="off"></label><label>New home network password<input id="wifiPassword" type="password" maxlength="63" autocomplete="new-password" placeholder="Leave blank to keep the current password"></label><label class="check"><input id="openWifi" type="checkbox">Home network without a password</label><label>Access point SSID<input id="apSsid" required maxlength="32" autocomplete="off"></label><label>New access point password<input id="apPassword" type="password" maxlength="63" autocomplete="new-password" placeholder="Leave blank to keep the current password"></label><div class="actions"><button>Save network settings</button><button type="button" id="applyNetwork" class="secondary">Apply and reconnect</button></div></form><hr>
<button type="button" id="openMasterChange" class="secondary">Change master password</button><p class="hint">The PIN is changed using the device buttons after entering the current PIN.</p><button type="button" data-close="settingsDialog" class="secondary">Close</button></dialog>
<dialog id="changeMasterDialog" aria-labelledby="changeMasterTitle" aria-describedby="changeMasterDescription"><form id="masterForm" autocomplete="off"><div class="confirmHeader"><span class="confirmWarningIcon confirmInfoIcon" aria-hidden="true">&#128274;</span><h2 id="changeMasterTitle">Change master password</h2></div><p id="changeMasterDescription" class="hint confirmDescription">Choose a new master password. All sessions will be locked, and you will need to log in again.</p><label>Current master password<input id="oldMaster" type="password" required maxlength="128" autocomplete="current-password"></label><label>New master password (at least 12 bytes)<input id="newMaster" type="password" required maxlength="128" autocomplete="new-password"></label><label>Repeat new master password<input id="newMasterConfirm" type="password" required maxlength="128" autocomplete="new-password"></label><div class="actions confirmActions"><button type="button" class="secondary" data-close="changeMasterDialog">Cancel</button><button type="submit">Change and lock</button></div></form></dialog>
<button type="button" id="backToTop" class="backToTop" aria-label="Back to top" hidden>↑ Back to top</button>
<footer>Original project: <a href='https://github.com/tizhproger/pocket_password_storage'>tizhproger</a> · Version 3.0.0</footer></body></html>)PPSWEB";
static const char WEB_SCRIPT[] PROGMEM =
"'use strict';\n"
"const PPS_LIMITS=Object.freeze({maxEntries:" PPS_STRINGIFY(PPS_MAX_ENTRIES)
",vaultBytes:" PPS_STRINGIFY(PPS_VAULT_MAX_BYTES) "});\n"
R"PPSWEB(const PPS = (() => {
  const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
  const byteLength=s=>enc.encode(s).length;
  function insist(ok,msg='Invalid file format'){if(!ok)throw new Error(msg);}
  const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
  const str=(x,min,max)=>typeof x==='string'&&!x.includes('\0')&&byteLength(x)>=min&&byteLength(x)<=max;
  const keys=(o,expected)=>obj(o)&&Object.keys(o).sort().join('|')===[...expected].sort().join('|');
  const TAG_FIELD='__pps_tags_v1';
  const fold=s=>s.toLocaleLowerCase('en-US');
  function validTags(tags){
    return Array.isArray(tags)&&tags.length<=8&&tags.every(t=>str(t,1,32)&&t===t.trim()&&!/[,\r\n]/.test(t))&&new Set(tags.map(fold)).size===tags.length;
  }
  function parseTags(text){
    const tags=[];
    for(const part of text.split(',')){const tag=part.trim();if(tag&&!tags.some(t=>fold(t)===fold(tag)))tags.push(tag);}
    insist(validTags(tags),'Use up to 8 tags, each 1–32 UTF-8 bytes, without line breaks');
    insist(byteLength(JSON.stringify(tags))<=512,'Tags exceed the 512-byte field limit');return tags;
  }
  function tagMetadata(entry){
    const index=entry.extras.findIndex(x=>x.name===TAG_FIELD);
    if(index<0)return null;
    try{const tags=JSON.parse(entry.extras[index].value);return validTags(tags)?{index,tags,extra:entry.extras[index]}:null;}catch{return null;}
  }
  const tagsFor=entry=>tagMetadata(entry)?.tags||[];
  function withTags(extras,text,original=null){
    const tags=parseTags(text),out=extras.map(x=>({...x}));
    if(tags.length)insist(!out.some(x=>x.name===TAG_FIELD),'A field named '+TAG_FIELD+' already exists. Rename it before adding tags.');
    const unchanged=original&&JSON.stringify(tags)===JSON.stringify(original.tags);
    if(unchanged||tags.length){
      const extra=unchanged?{...original.extra}:{name:TAG_FIELD,value:JSON.stringify(tags)};
      out.splice(original?Math.min(original.index,out.length):out.length,0,extra);
    }
    insist(out.length<=8,'No more than 8 additional fields, including the tags field');return out;
  }
  function matches(entry,query,exact=false,tag=''){
    const tags=tagsFor(entry);
    if(tag==='untagged'&&tags.length)return false;
    if(tag.startsWith('tag:')&&!tags.some(t=>fold(t)===tag.slice(4)))return false;
    const q=fold(query.trim());if(!q)return true;
    const meta=tagMetadata(entry),values=[entry.site,entry.login,...tags];
    for(const [i,x] of entry.extras.entries())if(i!==meta?.index)values.push(x.name,x.value);
    return values.some(v=>exact?fold(v.trim())===q:fold(v).includes(q));
  }
  function validate(data,legacy=false){
    if(!legacy)insist(keys(data,['schema','entries'])&&data.schema===2);
    const a=legacy?data:data.entries;insist(Array.isArray(a)&&a.length<=PPS_LIMITS.maxEntries);const ids=new Set();
    for(const e of a){insist(obj(e)&&str(e.site,1,128)&&str(e.login,0,256)&&str(e.password,0,256));
      if(legacy){const extras=Object.entries(e).filter(([k])=>!['site','login','password'].includes(k));insist(extras.length<=8);for(const [k,v] of extras)insist(str(k,1,64)&&str(v,0,512));}
      else {insist(keys(e,['id','site','login','password','extras'])&&typeof e.id==='string'&&/^[a-f0-9]{32}$/i.test(e.id)&&!ids.has(e.id));ids.add(e.id);insist(Array.isArray(e.extras)&&e.extras.length<=8);const names=new Set();for(const x of e.extras){insist(keys(x,['name','value'])&&str(x.name,1,64)&&str(x.value,0,512)&&!names.has(x.name));names.add(x.name);}}
    }
    insist(byteLength(JSON.stringify(data))<=PPS_LIMITS.vaultBytes,'Storage size exceeds '+(PPS_LIMITS.vaultBytes/1024)+' KiB');return data;
  }
  function estimateRemaining(data){
    const usedBytes=byteLength(JSON.stringify(data));
    const remainingBytes=Math.max(0,PPS_LIMITS.vaultBytes-usedBytes);
    const count=data.entries.length;
    const remainingCount=Math.max(0,PPS_LIMITS.maxEntries-count);
    const baseBytes=byteLength(JSON.stringify({schema:2,entries:[]}));
    const averageBytes=count>0?Math.max(1,(usedBytes-baseBytes)/count):0;
    const estimatedAdditional=count>0?
      Math.min(remainingCount,Math.floor(remainingBytes/averageBytes)):null;
    return {usedBytes,remainingBytes,remainingCount,estimatedAdditional};
  }
  const hex=a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');
  function unhex(s,n){insist(typeof s==='string'&&s.length===n*2&&/^[a-f0-9]+$/i.test(s));return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));}
  function b64(a){let s='';for(const x of a)s+=String.fromCharCode(x);return btoa(s);}
  function unb64(s){insist(typeof s==='string'&&s.length<=4*Math.ceil((PPS_LIMITS.vaultBytes+16)/3)&&s.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(s));return Uint8Array.from(atob(s),x=>x.charCodeAt(0));}
  async function key(password,salt,iterations){const raw=enc.encode(password);try{const material=await crypto.subtle.importKey('raw',raw,'PBKDF2',false,['deriveKey']);return await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}finally{raw.fill(0);}}
  async function encryptBackup(data,password){validate(data);insist(str(password,12,128),'Backup password must be 12–128 bytes long');const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),plain=enc.encode(JSON.stringify(data));try{const k=await key(password,salt,250000),cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode('PPS backup v2')},k,plain));return {format:'pps-backup',version:2,iterations:250000,salt:hex(salt),iv:hex(iv),data:b64(cipher)};}finally{plain.fill(0);}}
  async function decryptBackup(backup,password){
    insist(keys(backup,['format','version','iterations','salt','iv','data'])&&backup.format==='pps-backup'&&backup.version===2&&Number.isInteger(backup.iterations)&&backup.iterations>=120000&&backup.iterations<=1000000);
    insist(str(password,1,128));const salt=unhex(backup.salt,16),iv=unhex(backup.iv,12),cipher=unb64(backup.data);insist(cipher.length>=18&&cipher.length<=PPS_LIMITS.vaultBytes+16);let plain;
    try{const k=await key(password,salt,backup.iterations);plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode('PPS backup v2')},k,cipher));return validate(JSON.parse(dec.decode(plain)));}
    catch{throw new Error('Could not open backup: incorrect password or corrupted file');}finally{if(plain)plain.fill(0);}
  }
  function randomInt(n){const limit=Math.floor(256/n)*n,a=new Uint8Array(1);do{crypto.getRandomValues(a);}while(a[0]>=limit);return a[0]%n;}
  function generatePassword(n=20){insist(Number.isInteger(n)&&n>=12&&n<=128);const groups=['ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!@#$%&*+-=?'];const all=groups.join(''),a=groups.map(g=>g[randomInt(g.length)]);while(a.length<n)a.push(all[randomInt(all.length)]);for(let i=a.length-1;i>0;i--){let j=randomInt(i+1);[a[i],a[j]]=[a[j],a[i]];}return a.join('');}
  function importChunks(entries){
    const chunks=[];let rows=[],bytes=2;
    function flush(){if(rows.length)chunks.push({wire:'['+rows.join(',')+']',count:rows.length});rows=[];bytes=2;}
    for(const entry of entries){
      const wire=JSON.stringify(entry),size=byteLength(wire);
      if(rows.length&&(rows.length===24||bytes+size+1>6060))flush();
      rows.push(wire);bytes+=size+1;
    }
    flush();return chunks;
  }
  async function importDigest(chunks){
    let hash=new Uint8Array(32);
    for(const {wire} of chunks){
      const data=enc.encode(wire),input=new Uint8Array(32+data.length);input.set(hash);input.set(data,32);
      try{hash=new Uint8Array(await crypto.subtle.digest('SHA-256',input));}finally{input.fill(0);data.fill(0);}
    }
    return hex(hash);
  }
  return {importChunks,importDigest,limits:PPS_LIMITS,validate,estimateRemaining,encryptBackup,decryptBackup,generatePassword,byteLength,parseTags,tagMetadata,tagsFor,withTags,matches,fold};
})();
if(typeof module!=='undefined')module.exports=PPS;
if(typeof document!=='undefined'){
  const $=id=>document.getElementById(id);
  let token='',records={schema:2,entries:[]},revision='',vaultReady=false,status={},editId='',editRevision='',networkRevision='',pendingImport=null,encryptedImport=null,importRevision='',restoreRevision='',busy=false,lastActivity=0,lastTouch=0;
  const revealTimers=new Set(),extraReaders=new WeakMap();
  let catalogTotal=0,pageNumber=0,editPosition=0;
  const pageSize=24;
  let searchTimer=null,usedBytes=0,sessionEpoch=0,revealEpoch=0,toastTimer=null;
  const requests=new Set();
  let originalTags=null,originalEntry=null,originalInputs={},phraseTarget=null,phraseSize=24;
  function notice(message,type='info'){
    if(toastTimer!==null){clearTimeout(toastTimer);toastTimer=null;}
    document.querySelectorAll('.ppsToastHost').forEach(host=>host.replaceChildren());
    if(!message)return;
    if(!['success','error','warning','info'].includes(type))type='info';
    const dialogs=[...document.querySelectorAll('dialog[open]')];
    const active=document.activeElement?.closest('dialog[open]');
    const modal=active||dialogs.at(-1);
    let host=modal?.querySelector('.ppsToastHost');
    if(modal&&!host){host=document.createElement('div');host.className='ppsToastHost';host.setAttribute('aria-label','Notifications');modal.append(host);}
    host=host||$('toastHost');
    const titles={success:'Success',error:'Error',warning:'Warning',info:'Notice'};
    const symbols={success:'✓',error:'!',warning:'!',info:'i'};
    const toast=document.createElement('div');toast.className='ppsToast ppsToast--'+type;
    toast.setAttribute('role',type==='error'?'alert':'status');
    toast.setAttribute('aria-live',type==='error'?'assertive':'polite');
    toast.setAttribute('aria-atomic','true');
    const icon=document.createElement('span');icon.className='ppsToastSymbol';icon.setAttribute('aria-hidden','true');icon.textContent=symbols[type];
    const body=document.createElement('div');body.className='ppsToastBody';
    const title=document.createElement('strong');title.className='ppsToastTitle';title.textContent=titles[type];
    const text=document.createElement('p');text.className='ppsToastMessage';text.textContent=message;
    body.append(title,text);
    const close=document.createElement('button');close.type='button';close.className='ppsToastClose';close.setAttribute('aria-label','Dismiss notification');close.textContent='×';
    close.onclick=()=>{if(toastTimer!==null){clearTimeout(toastTimer);toastTimer=null;}toast.remove();};
    toast.append(icon,body,close);host.append(toast);
    const delay={success:4200,info:5500,warning:8500,error:0}[type];
    if(delay)toastTimer=setTimeout(()=>{toast.remove();toastTimer=null;},delay);
  }
  function authProgress(message,label){
    $('authProgress').hidden=!message;$('authProgressText').textContent=message;
    $('authForm').setAttribute('aria-busy',message?'true':'false');
    if(label)$('authSubmit').textContent=label;
  }
  async function run(fn){
    if(busy)return;busy=true;
    const states=[...document.querySelectorAll('button')].map(b=>[b,b.disabled]),authLabel=$('authSubmit').textContent;
    states.forEach(([b])=>{if(b.id!=='lock'&&b.id!=='logout')b.disabled=true;});
    try{notice('');await fn();}catch(e){if(e?.code!=='action_cancelled')notice(e.message||'Error','error');}
    finally{authProgress('');$('authSubmit').textContent=authLabel;states.forEach(([b,disabled])=>b.disabled=disabled);if(!token&&status.state)updateAuth();busy=false;}
  }
  async function api(path,data){
    const epoch=sessionEpoch;
    const headers={};if(token)headers.Authorization='Bearer '+token;if(data!==undefined)headers['Content-Type']='application/json';
    const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),60000);let response,body;requests.add(controller);
    try{
      response=await fetch('/api/'+path,{method:data===undefined?'GET':'POST',headers,body:data===undefined?undefined:JSON.stringify(data),credentials:'omit',cache:'no-store',signal:controller.signal});
      try{body=await response.json();}catch(e){if(controller.signal.aborted)throw e;throw new Error('The device returned an incomplete response');}
    }catch(e){
      if(controller.signal.aborted)throw new Error('The device did not respond within 60 seconds. Check the connection. Before trying again, refresh the page and verify the result of the operation.');
      if(e instanceof TypeError)throw new Error('Could not connect to the device. Check Wi-Fi and access to the HTTPS page.');
      throw e;
    }finally{clearTimeout(timeout);requests.delete(controller);}
    if(epoch!==sessionEpoch)throw new Error("Session changed");
    if(response.status===401&&token)clearClient();
    if(!response.ok){if(body.error==='reauth_required'){const e=new Error(body.message);e.code=body.error;throw e;}const errors={insufficient_space:'Not enough flash for a verified write and recovery reserve. The current vault is still active.',memory_unavailable:'Not enough RAM. Close unnecessary connections, refresh the list, and check the result before trying again.',invalid_request:'Invalid values. Check the fields and their limits.',invalid_credentials:'Incorrect current password.',storage_error:'Device storage error. Refresh the data before trying again.',vault_corrupt:'The vault is corrupted. Use recovery on the device.',no_previous_snapshot:'No valid previous snapshot is available. Import a backup.',unavailable:'This operation is currently unavailable. Check the device status.',serialization_error:'Could not prepare the complete device response.',device_busy:'Device busy. Let the current operation finish; refresh and verify the result before retrying.',setup_failed:'Setup or migration is incomplete. Check the status on the device.',session_expired:'Session ended. Log in again.'};if(body.error&&errors[body.error]){
      const failedForMemory=body.error==='memory_unavailable';
      const stage=failedForMemory?response.headers.get('X-PPS-Memory-Stage'):null;
      const phase=failedForMemory?response.headers.get('X-PPS-Save-Phase'):null;
      const boot=failedForMemory?response.headers.get('X-PPS-Boot-Marker'):null;
      const diagnostic=[stage?'stage: '+stage:null,phase?'save phase: '+phase:null,boot?'boot: '+boot:null].filter(Boolean);
      throw new Error(errors[body.error]+(diagnostic.length?' ['+diagnostic.join('; ')+']':''));
    }if(response.status===409)throw new Error('The data has changed. Close the form, refresh the list, and try the change again.');if(response.status===429)throw new Error('Too many attempts. Wait and try again.');throw new Error(body.message||'Device error');}
    return {body,response};
  }
  function askMaster({title,description,action='Confirm',danger=false,recordName=''}){
    const dialog=$('reauth'),field=$('reauthPassword'),button=$('reauthConfirm'),icon=$('reauthIcon'),name=$('reauthRecordName');
    $('reauthTitle').textContent=title;
    $('reauthDescription').textContent=description;
    name.textContent=recordName;
    name.hidden=!recordName;
    dialog.setAttribute('aria-describedby',recordName?'reauthRecordName reauthDescription':'reauthDescription');
    icon.textContent=danger?'!':'🔒';
    icon.classList.toggle('confirmInfoIcon',!danger);
    button.textContent=action;
    button.classList.toggle('danger',danger);
    field.value='';
    return new Promise((resolve,reject)=>{
      let value='';
      $('reauthForm').onsubmit=event=>{event.preventDefault();value=field.value;dialog.close();};
      dialog.addEventListener('close',()=>{
        field.value='';$('reauthForm').onsubmit=null;
        if(value&&token)resolve(value);
        else {const error=new Error('Action cancelled');error.code='action_cancelled';reject(error);}
      },{once:true});
      dialog.querySelectorAll('button').forEach(b=>b.disabled=false);
      dialog.showModal();field.focus();
    });
  }
  async function confirmed(path,data,options){
    const epoch=sessionEpoch,master=await askMaster(options);
    if(epoch!==sessionEpoch||!token)throw new Error('Session ended');
    return api(path,{...data,current_master:master});
  }
  async function detail(entry){
    const data={id:entry.id,position:entry.position,revision};
    let r;
    try{r=await api('record',data);}
    catch(error){if(error.code!=='reauth_required')throw error;r=await confirmed('record',data,{title:'Continue viewing secrets',recordName:entry.site,description:'The device requires an additional master-password check before showing more secret values.',action:'Show secrets'});}
    if(r.body.id!==entry.id)throw new Error('Record changed');
    PPS.validate({schema:2,entries:[r.body]});editPosition=entry.position;return r.body;
  }
  function showPassword(visible){
    $('password').type=visible?'text':'password';
    $('showPassword').textContent=visible?'Hide password':'Show password';
    $('showPassword').setAttribute('aria-pressed',String(visible));
  }
  function mask(){
    revealEpoch++;
    for(const timer of revealTimers)clearTimeout(timer);revealTimers.clear();
    document.querySelectorAll('.secret').forEach(el=>el.textContent=el.dataset.empty==='true'?'—':'••••••••');
    showPassword(false);
  }
  function hideEditorSecrets(){
    showPassword(false);
    $('extras').querySelectorAll('.extra').forEach(row=>{
      row.querySelector('textarea').hidden=true;row.querySelector('.extraToggle').textContent='Show / edit value';
      row.querySelector('.extraToggle').setAttribute('aria-expanded','false');
    });
    $('showPhrase').checked=false;togglePhrase();
  }
  function clearClient(){
    sessionEpoch++;for(const request of requests)request.abort();requests.clear();
    if(searchTimer!==null){clearTimeout(searchTimer);searchTimer=null;}
    mask();hideEditorSecrets();token='';records={schema:2,entries:[]};revision='';vaultReady=false;editId='';pendingImport=null;encryptedImport=null;originalTags=null;originalEntry=null;originalInputs={};phraseTarget=null;
    $('records').replaceChildren();
    document.querySelectorAll('dialog').forEach(d=>d.close());document.querySelectorAll('form').forEach(f=>f.reset());
    $('extras').replaceChildren();$('phraseWords').replaceChildren();$('search').value='';$('searchMatch').value='partial';
    $('tagFilter').replaceChildren(new Option('All tags',''),new Option('Without tags','untagged'));
    $('count').textContent='';$('vault').hidden=true;$('auth').hidden=false;$('backToTop').hidden=true;status.state='locked';updateAuth();
  }
  function updateAuth(){const setup=['empty','legacy'].includes(status.state);$('codeLabel').hidden=!setup;$('confirmationLabel').hidden=!setup;$('legacyLabel').hidden=status.state!=='legacy';$('ownerLabel').hidden=setup;$('authTitle').textContent=setup?(status.state==='legacy'?'Migrate legacy vault':'Initial setup'):'Login';$('authSubmit').textContent=setup?'Confirm setup':'Log in';$('authHelp').textContent=setup?'Press SELECT on the device, set and confirm a new PIN. Enter the displayed code and your '+(status.state==='legacy'?'old and new master passwords.':'new master password (at least 12 bytes).'):['corrupt','fs_error'].includes(status.state)?'Vault error. Use physical recovery on the device; do not create a new vault over the old one.':'Enter your master password to access the records.';$('authSubmit').disabled=['corrupt','fs_error'].includes(status.state);$('connection').textContent='Device · '+(status.version||'PPS');}
  async function check(){status=(await api('status')).body;updateAuth();}
  function requireFreshList(){
    if(!vaultReady||!revision)throw new Error('The record list is not current. Use Refresh before making changes or exporting a backup.');
  }
  function invalidateList(){
    vaultReady=false;revision='';records={schema:2,entries:[]};mask();
    $('records').replaceChildren(element('p','Records are unavailable. Use Refresh to load the current list.'));
    $('count').textContent='List unavailable — use Refresh';
  }
  async function loadPage(first=false){
    const offset=first?0:records.entries.length;
    const r=(await api('list',{offset,revision:first?'':revision})).body;
    if(!r.revision||(!first&&revision!==r.revision)||!Number.isInteger(r.total)||r.total<0||r.total>PPS.limits.maxEntries||
       !Array.isArray(r.items)||offset+r.items.length>r.total||(!r.items.length&&offset<r.total)||
       !r.items.every((item,i)=>item.position===offset+i))throw new Error('Invalid or stale list; refresh');
    if(first){records={schema:2,entries:[]};pageNumber=0;}
    records.entries.push(...r.items);catalogTotal=r.total;usedBytes=r.used_bytes;revision=r.revision;vaultReady=true;
  }
  async function ensureLoaded(end){while(records.entries.length<Math.min(end,catalogTotal))await loadPage();}
  async function refresh(){
    const epoch=sessionEpoch;
    try{await loadPage(true);await ensureLoaded(pageSize);if($('search').value||$('tagFilter').value)await ensureLoaded(catalogTotal);render();}
    catch(error){if(epoch===sessionEpoch)invalidateList();throw error;}
  }
  function element(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;}
  function action(text,fn,cls='secondary'){const b=element('button',text,cls);b.type='button';b.addEventListener('click',()=>run(fn));return b;}
  function syncTagFilter(){
    const selected=$('tagFilter').value,tags=new Map();
    for(const entry of records.entries)for(const tag of entry.tags)if(!tags.has(PPS.fold(tag)))tags.set(PPS.fold(tag),tag);
    $('tagFilter').replaceChildren(new Option('All tags',''),new Option('Without tags','untagged'));
    for(const [key,name] of [...tags].sort((a,b)=>a[1].localeCompare(b[1])))$('tagFilter').add(new Option(name,'tag:'+key));
    $('tagFilter').value=[...$('tagFilter').options].some(o=>o.value===selected)?selected:'';
  }
  function secretLine(label,present){
    const line=element('p',undefined,'recordField'),text=element('span',present?'••••••••':'—','secret');
    text.dataset.empty=String(!present);line.append(element('span',label+': ','fieldLabel'),text);
    return line;
  }
  function render(){
    if(searchTimer!==null){clearTimeout(searchTimer);searchTimer=null;}
    mask();syncTagFilter();$('records').replaceChildren();
    const query=PPS.fold($('search').value.trim()),tag=$('tagFilter').value,exact=$('searchMatch').value==='exact';
    const visible=records.entries.filter(e=>{
      if(tag==='untagged'&&e.tags.length)return false;
      if(tag.startsWith('tag:')&&!e.tags.some(t=>PPS.fold(t)===tag.slice(4)))return false;
      return !query||[e.site,e.login,...e.tags,...e.fields.map(f=>f.name)].some(v=>exact?PPS.fold(v.trim())===query:PPS.fold(v).includes(query));
    });
    const filtered=!!(query||tag);
    const available=filtered?visible.length:catalogTotal;
    const totalPages=Math.max(1,Math.ceil(available/pageSize));
    pageNumber=Math.max(0,Math.min(pageNumber,totalPages-1));
    $('prevPage').hidden=pageNumber===0;$('nextPage').hidden=pageNumber+1>=totalPages;
    $('pageJump').max=String(totalPages);$('pageJump').value=String(pageNumber+1);$('pageTotal').textContent='of '+totalPages;
    $('count').textContent=(filtered?visible.length+' matches · ':'')+catalogTotal+' / '+PPS.limits.maxEntries+' records · page '+(pageNumber+1)+' · '+(usedBytes/1024).toFixed(1)+' KiB used';
    if(!visible.length)$('records').append(element('p',records.entries.length?'No matching records. Change or clear the filters.':'No records yet. Add your first record.'));
    for(const e of visible.slice(pageNumber*pageSize,(pageNumber+1)*pageSize)){
      const card=element('article');card.dataset.id=e.id;
      card.append(element('h3',e.site),element('p','Login/E-Mail: '+(e.login||'—')));
      if(e.tags.length){const tags=element('div',undefined,'tags');for(const tag of e.tags)tags.append(element('span',tag,'tag'));card.append(tags);}
      card.append(secretLine('Password',e.has_password));
      for(const field of e.fields)card.append(secretLine(field.name,field.present));
      const actions=element('div',undefined,'actions');
      actions.append(action('Show secrets for 10 seconds',async()=>{
        mask();const generation=revealEpoch;
        const full=await detail(e);
        if(document.hidden||generation!==revealEpoch||!card.isConnected)return;
        const spans=card.querySelectorAll('.secret');spans[0].textContent=full.password||'—';
        e.fields.forEach((f,i)=>{spans[i+1].textContent=full.extras.find(x=>x.name===f.name)?.value||'—';});
        const timer=setTimeout(mask,10000);revealTimers.add(timer);
      }),action('Edit',async()=>{const full=await detail(e);if(!document.hidden)openEditor(full);}),action('Delete',async()=>{
        requireFreshList();
        await confirmed('delete',{id:e.id,position:e.position,revision},{title:'Delete record?',recordName:e.site,description:'This record will be permanently deleted. This action cannot be undone.',action:'Delete record',danger:true});
        try{await refresh();notice('Record deleted','success');}
        catch(error){notice('Record deleted, but list refresh failed. Use Refresh to check the list: '+error.message,'warning');}
      },'danger'));
      card.append(actions);$('records').append(card);
    }
    updateBackToTop();
  }
  function fieldCount(){
    let tags=originalTags?.tags.length===0?1:0;try{if(PPS.parseTags($('tags').value).length)tags=1;}catch{tags=1;}
    return $('extras').children.length+tags;
  }
  function updateFieldCount(){$('extraCount').textContent=fieldCount()+' / 8 additional fields used (including tags)';}
  function requireFieldSlot(){if(fieldCount()>=8)throw new Error('No more than 8 additional fields, including the tags field');}
  function uniqueFieldName(base){
    const names=[...$('extras').querySelectorAll('.extraName')].map(n=>n.value);
    let name=base,n=2;while(names.includes(name))name=base+' '+n++;return name;
  }
  function addExtra(name='',value='',editing=false){
    if(!editing)requireFieldSlot();
    const row=element('div',undefined,'extra'),nameLabel=element('label','Field name'),valueLabel=element('label','Value'),n=element('input'),v=element('textarea');
    n.className='extraName';n.value=name;n.maxLength=64;n.required=true;n.autocomplete='off';nameLabel.append(n);const initialName=n.value;
    v.className='extraValue';v.value=value;v.rows=4;v.maxLength=512;v.autocomplete='off';v.spellcheck=false;v.setAttribute('autocapitalize','none');
    v.placeholder='Text, private key or one security code per line';v.hidden=editing&&value!=='';valueLabel.append(v);
    let originalValue=value,initialValue=v.value;
    const bytes=element('p',undefined,'hint'),updateBytes=()=>{
      const count=PPS.byteLength(v.value);bytes.textContent=count+' / 512 UTF-8 bytes';
      bytes.classList.toggle('limitExceeded',count>512);
    };
    extraReaders.set(row,()=>({name:n.value===initialName?name:n.value,value:v.value===initialValue?originalValue:v.value}));
    row.setValue=value=>{v.value=value;originalValue=value;initialValue=v.value;updateBytes();};
    v.addEventListener('input',updateBytes);updateBytes();
    const buttons=element('div',undefined,'actions'),toggle=action(v.hidden?'Show / edit value':'Hide value',()=>{
      v.hidden=!v.hidden;toggle.textContent=v.hidden?'Show / edit value':'Hide value';toggle.setAttribute('aria-expanded',String(!v.hidden));if(!v.hidden)v.focus();
    },'secondary extraToggle');toggle.setAttribute('aria-expanded',String(!v.hidden));
    buttons.append(toggle,action('Word grid',()=>openPhrase(row)),action('Delete field',()=>{v.value='';row.remove();updateFieldCount();}));
    row.append(nameLabel,valueLabel,bytes,buttons);$('extras').append(row);updateFieldCount();return row;
  }
  function openEditor(e){
    requireFreshList();
    if(!e&&catalogTotal>=PPS.limits.maxEntries)throw new Error('Limit reached: '+PPS.limits.maxEntries+' records');
    mask();editId=e?.id||'';editRevision=revision;originalTags=e?PPS.tagMetadata(e):null;originalEntry=e||null;
    $('entryForm').reset();$('extras').replaceChildren();showPassword(false);$('editorTitle').textContent=e?'Edit record':'New record';
    $('site').value=e?.site||'';$('login').value=e?.login||'';$('password').value=e?.password||'';
    originalInputs={site:$('site').value,login:$('login').value,password:$('password').value};
    $('tags').value=originalTags?.tags.join(', ')||'';
    for(const [i,x] of (e?.extras||[]).entries())if(i!==originalTags?.index)addExtra(x.name,x.value,true);
    updateFieldCount();$('editor').showModal();
  }
  function phraseInputs(){return [...$('phraseWords').querySelectorAll('input')];}
  function togglePhrase(){for(const input of phraseInputs())input.type=$('showPhrase').checked?'text':'password';}
  function updatePhraseCount(){
    const words=phraseInputs().map(i=>i.value.trim());
    $('phraseCount').textContent=words.filter(Boolean).length+' / '+words.length+' words · '+PPS.byteLength(words.join(' '))+' / 512 UTF-8 bytes';
  }
  function drawPhrase(size,words=[]){
    $('phraseWords').replaceChildren();phraseSize=size;$('phraseLength').value=String(size);
    for(let i=0;i<size;i++){
      const label=element('label',String(i+1)),input=element('input');input.type=$('showPhrase').checked?'text':'password';
      input.value=words[i]||'';input.required=true;input.maxLength=512;input.autocomplete='off';input.spellcheck=false;input.setAttribute('autocapitalize','none');input.setAttribute('aria-label','Word '+(i+1));
      input.addEventListener('input',updatePhraseCount);
      input.addEventListener('paste',event=>{
        const pasted=event.clipboardData?.getData('text');if(!pasted)return;
        const parts=pasted.trim().split(/\s+/);if(parts.length<2)return;
        event.preventDefault();
        if(i+parts.length>phraseSize){notice('The pasted phrase does not fit. Choose the correct word count first; no words were replaced.','warning');return;}
        if(parts.some(word=>word.length>512)||PPS.byteLength(parts.join(' '))>512){notice('The pasted words exceed the 512-byte field limit; no words were replaced.','warning');return;}
        const inputs=phraseInputs();parts.forEach((word,j)=>inputs[i+j].value=word);
        inputs[Math.min(i+parts.length,phraseSize-1)].focus();updatePhraseCount();
      });label.append(input);$('phraseWords').append(label);
    }
    updatePhraseCount();
  }
  function openPhrase(row=null){
    if(!row)requireFieldSlot();
    const value=row?extraReaders.get(row)().value:'',words=value.trim()?value.trim().split(/\s+/):[];
    if(words.length>24)throw new Error('The word grid supports up to 24 words. Edit longer text in the value field.');
    phraseTarget=row;$('phraseForm').reset();$('showPhrase').checked=false;
    drawPhrase([12,15,18,21,24].find(n=>n>=words.length)||24,words);
    if(!words.length)drawPhrase(24);
    $('phraseDialog').showModal();
  }
  function updateBackToTop(){$('backToTop').hidden=$('vault').hidden||window.scrollY<400;}
  function download(data,name){const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'})),a=element('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  function previewImport(data){requireFreshList();const legacy=Array.isArray(data);PPS.validate(data,legacy);pendingImport={data,legacy};importRevision=revision;$('importSummary').textContent='Records in file: '+(legacy?data.length:data.entries.length)+'. Currently on device: '+catalogTotal+'.';$('importDialog').showModal();}
  document.querySelectorAll('[data-close]').forEach(b=>b.addEventListener('click',()=>$(b.dataset.close).close()));
  document.querySelectorAll('dialog').forEach(d=>d.addEventListener('close',()=>{
    d.querySelectorAll('form').forEach(f=>f.reset());d.querySelectorAll('input,textarea').forEach(i=>{if(i.type!=='checkbox')i.value='';});
    const p=d.querySelector('.dialogNotice');if(p)p.remove();
    if(d.id==='editor'){$('extras').replaceChildren();editId='';originalTags=null;originalEntry=null;originalInputs={};showPassword(false);}
    if(d.id==='phraseDialog'){$('phraseWords').replaceChildren();phraseTarget=null;}
    if(d.id==='importDialog')pendingImport=null;if(d.id==='decryptDialog')encryptedImport=null;
  }));
  $('search').addEventListener('input',()=>{
    mask();
    if(searchTimer!==null)clearTimeout(searchTimer);
    searchTimer=setTimeout(()=>{searchTimer=null;run(async()=>{await ensureLoaded(catalogTotal);pageNumber=0;render();});},180);
  });
  async function goToPage(page){
    requireFreshList();
    const totalPages=Number($('pageJump').max);
    if(!Number.isSafeInteger(page)||page<1||page>totalPages)throw new Error('Choose a page between 1 and '+totalPages);
    await ensureLoaded(page*pageSize);
    pageNumber=page-1;render();
    $('recordsHeading').scrollIntoView({behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
  }
  $('prevPage').onclick=()=>run(()=>goToPage(pageNumber));
  $('nextPage').onclick=()=>run(()=>goToPage(pageNumber+2));
  $('pageJumpForm').onsubmit=e=>{e.preventDefault();run(()=>goToPage(Number($('pageJump').value)));};
  $('searchMatch').onchange=$('tagFilter').onchange=()=>run(async()=>{await ensureLoaded(catalogTotal);pageNumber=0;render();});
  $('tagFilter').addEventListener('focus',()=>{if(records.entries.length<catalogTotal)run(async()=>{await ensureLoaded(catalogTotal);syncTagFilter();});});
  $('clearFilters').onclick=()=>{$('search').value='';$('searchMatch').value='partial';$('tagFilter').value='';render();$('search').focus();};
  $('tags').addEventListener('input',updateFieldCount);
  $('showPassword').onclick=()=>showPassword($('password').type==='password');
  $('showPhrase').addEventListener('change',togglePhrase);
  $('phraseLength').addEventListener('change',()=>{
    const size=Number($('phraseLength').value),words=phraseInputs().map(i=>i.value);
    if(size<phraseSize&&words.slice(size).some(Boolean)){$('phraseLength').value=String(phraseSize);notice('Clear the extra word cells before reducing the word count. No words were removed.','warning');return;}
    drawPhrase(size,words);
  });
  $('phraseForm').onsubmit=event=>{event.preventDefault();run(()=>{
    const words=phraseInputs().map(i=>i.value.trim());
    if(words.some(w=>!w||/\s/.test(w)))throw new Error('Enter exactly one word in each numbered cell');
    const value=words.join(' ');if(PPS.byteLength(value)>512)throw new Error('The phrase exceeds 512 UTF-8 bytes');
    if(phraseTarget&&!phraseTarget.isConnected)throw new Error('The field was removed. Close this window and try again.');
    const row=phraseTarget||addExtra(uniqueFieldName('Recovery phrase ('+words.length+' words)'));
    row.setValue(value);row.querySelector('textarea').hidden=true;
    const toggle=row.querySelector('.extraToggle');toggle.textContent='Show / edit value';toggle.setAttribute('aria-expanded','false');
    $('phraseDialog').close();
    const hint=element('p','Phrase applied to the form. Save the record to store it.','dialogNotice');hint.setAttribute('role','status');
    $('editor').querySelector('.dialogNotice')?.remove();$('editor').prepend(hint);
  });};
  $('backToTop').onclick=()=>{
    $('recordsHeading').focus({preventScroll:true});window.scrollTo({top:0,behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'});
  };
  window.addEventListener('scroll',updateBackToTop,{passive:true});
  $('checkStatus').onclick=()=>run(check);
  $('authForm').onsubmit=e=>{e.preventDefault();run(async()=>{
    const password=$('master').value,setup=['empty','legacy'].includes(status.state);
    if(setup&&(password!==$('masterConfirm').value||PPS.byteLength(password)<12))throw new Error('Passwords must match and be at least 12 bytes long');
    const code=$('setupCode').value.trim(),legacy_password=$('legacyPassword').value,owner_code=$('ownerCode').value.trim();$('legacyPassword').value='';$('ownerCode').value='';$('setupCode').value='';$('master').value='';$('masterConfirm').value='';
    if(setup){
      authProgress(status.state==='legacy'?'Migrating records to the new vault… Do not close this page.':'Creating a secure vault… Do not close this page.','Setting up…');
      await api('setup',{password,code,legacy_password});authProgress('Checking device status…','Checking…');await check();
      notice('Setup complete. Log in with your master password.','success');return;
    }
    authProgress('Verifying master password… Do not close this page.','Logging in…');
    token=(await api('login',{password,owner_code})).body.token;lastActivity=Date.now();lastTouch=0;
    $('auth').hidden=true;$('vault').hidden=false;updateBackToTop();
    authProgress('Loading records…','Loading…');
    try{await refresh();}
    catch(error){
      $('count').textContent='Record list unavailable. Use Refresh to try loading it again.';
      notice('Signed in, but the record list could not be loaded: '+error.message,'error');
    }
  });};
  $('add').onclick=()=>run(()=>openEditor());$('refresh').onclick=()=>run(refresh);
  $('extraAdd').onclick=()=>run(()=>{
    const type=$('extraType').value;
    if(type==='phrase')return openPhrase();
    const row=addExtra(type==='key'?uniqueFieldName('Wallet private key'):type==='codes'?uniqueFieldName('Security / recovery codes'):'');
    row.querySelector(type==='text'?'input':'textarea').focus();
  });
  $('generate').onclick=()=>run(()=>{$('password').value=PPS.generatePassword();notice('A new random password has been generated. Save the record.');});
  $('entryForm').onsubmit=e=>{e.preventDefault();run(async()=>{
    requireFreshList();
    const extras=[...$('extras').children].map(row=>extraReaders.get(row)());
    const names=new Set();
    for(const extra of extras){
      if(names.has(extra.name))throw new Error('Additional field names must be unique');names.add(extra.name);
      if(!extra.name||PPS.byteLength(extra.name)>64)throw new Error('Field names must be 1–64 UTF-8 bytes long');
      if(PPS.byteLength(extra.value)>512)throw new Error('The value of “'+extra.name+'” exceeds 512 UTF-8 bytes');
    }
    if(PPS.byteLength($('site').value)>128||PPS.byteLength($('login').value)>256||PPS.byteLength($('password').value)>256)throw new Error('Name: up to 128 UTF-8 bytes. Login/E-Mail and password: up to 256 bytes each.');
    const value=id=>originalEntry&&$(id).value===originalInputs[id]?originalEntry[id]:$(id).value;
    const entry={site:value('site'),login:value('login'),password:value('password'),extras:PPS.withTags(extras,$('tags').value,originalTags)};
    const candidate={...entry,id:editId||'0'.repeat(32)};PPS.validate({schema:2,entries:[candidate]});
    if(editId)entry.id=editId;
    await api(editId?'edit':'add',editId?{revision:editRevision,id:editId,position:editPosition,entry}:{revision:editRevision,entry});
    $('editor').close();
    try{await refresh();notice('Record saved','success');}
    catch(error){notice('Record saved, but list refresh failed. Use Refresh and verify the entry: '+error.message,'warning');}
  });};
  async function exportAll(unprotected=false){
    const prompt=unprotected?
      {title:'Export unprotected JSON?',description:'The downloaded file will contain all passwords and secret fields in plain text. Anyone with the file can read them.',action:'Export unprotected JSON',danger:true}:
      {title:'Create encrypted backup',description:'Confirm access to the records before downloading a backup protected by your separate copy password.',action:'Continue to backup'};
    const epoch=sessionEpoch,start=(await confirmed('export',{revision},prompt)).body;
    if(!Number.isInteger(start.total)||start.total<0||start.total>PPS.limits.maxEntries||start.ticket?.length!==32)throw new Error('Invalid export ticket');
    const entries=[];
    do{
      const part=(await api('export/page',{ticket:start.ticket,offset:entries.length})).body;
      if(epoch!==sessionEpoch||!Array.isArray(part.items)||part.total!==start.total||
         part.next!==entries.length+part.items.length||part.next>start.total||(!part.items.length&&part.next<start.total))
        throw new Error('Incomplete export; refresh and start again');
      entries.push(...part.items);lastActivity=Date.now();
    }while(entries.length<start.total);
    return PPS.validate({schema:2,entries});
  }
  $('backup').onclick=()=>run(()=>{requireFreshList();$('backupForm').reset();$('backupDialog').showModal();});
  $('backupForm').onsubmit=e=>{e.preventDefault();run(async()=>{requireFreshList();if($('backupPassword').value!==$('backupConfirm').value)throw new Error('Backup passwords do not match');const p=$('backupPassword').value;$('backupForm').reset();const epoch=sessionEpoch;const all=await exportAll(false);const copy=await PPS.encryptBackup(all,p);if(epoch!==sessionEpoch||!token)return;download(copy,'pps-backup-encrypted.json');$('backupDialog').close();notice('Encrypted backup is ready','success');});};
  $('plainExport').onclick=()=>run(async()=>{requireFreshList();const all=await exportAll(true);PPS.validate(all);download(all,'pps-backup-UNENCRYPTED.json');$('backupDialog').close();});
  $('importFile').onchange=()=>{const file=$('importFile').files[0];$('importFile').value='';if(!file)return;run(async()=>{if(file.size>8*1024*1024)throw new Error('File exceeds 8 MiB');const data=JSON.parse(await file.text());if(data?.format==='pps-backup'){encryptedImport=data;$('decryptForm').reset();$('decryptDialog').showModal();}else previewImport(data);});};
  $('decryptForm').onsubmit=e=>{e.preventDefault();run(async()=>{const password=$('decryptPassword').value;$('decryptPassword').value='';const data=await PPS.decryptBackup(encryptedImport,password);$('decryptDialog').close();previewImport(data);});};
  $('confirmImport').onclick=()=>run(async()=>{
    requireFreshList();if(!pendingImport)throw new Error('Select the file again');
    const {legacy,data}=pendingImport,entries=legacy?data:data.entries;
    const chunks=PPS.importChunks(entries),digest=await PPS.importDigest(chunks);
    const start=await confirmed('import/start',{revision:importRevision,total:entries.length,digest,confirm_replace:true},{title:'Replace all records?',description:'All current records will be replaced with the imported data. Save a backup first. This operation cannot be undone without a previous snapshot or backup.',action:'Replace all records',danger:true});
    let offset=0;
    for(const chunk of chunks){
      await api('import/chunk',{ticket:start.body.ticket,offset,wire:chunk.wire,legacy});
      lastActivity=Date.now();offset+=chunk.count;notice('Staged '+offset+' of '+entries.length+' records','info');
    }
    await api('import/finish',{ticket:start.body.ticket});$('importDialog').close();
    try{await refresh();notice('Records replaced. The previous snapshot is available until the next write attempt. Save an external backup.','success');}
    catch(error){notice('Import saved, but list refresh failed. Use Refresh to verify. The previous snapshot is available until the next write attempt: '+error.message,'warning');}});
  $('restore').onclick=()=>run(()=>{requireFreshList();restoreRevision=revision;$('restoreForm').reset();$('restoreDialog').showModal();});
  $('restoreForm').onsubmit=e=>{e.preventDefault();run(async()=>{const password=$('restorePassword').value;$('restorePassword').value='';await api('restore',{revision:restoreRevision,password,confirm_replace:true,before_import:$('restoreSource').value==='import'});clearClient();notice('Previous records restored. Your master password and PIN were preserved; log in again.','success');});};
  $('settings').onclick=()=>run(async()=>{const s=(await api('settings')).body;networkRevision=s.revision;$('networkForm').reset();$('ssid').value=s.ssid;$('apSsid').value=s.ap_ssid;$('wifiMode').value=s.wifi_mode;$('openWifi').checked=!s.has_password;$('networkWarning').textContent=s.warning||'';$('diagnosticsResult').textContent='Click “Refresh memory diagnostics” to load fresh readings.';$('settingsDialog').showModal();});
  $('diagnostics').onclick=()=>run(async()=>{const d=(await api('diagnostics')).body;const kib=n=>Number.isFinite(n)?(n/1024).toFixed(1)+' KiB':'unavailable';$('diagnosticsResult').textContent=['Firmware: '+d.firmware,'Free RAM: '+kib(d.heap_free),'Minimum RAM since startup: '+kib(d.heap_min),'Largest free block: '+kib(d.heap_largest_block),'Allocation failures: '+d.allocation_failures,'  Heap reserve: '+(d.heap_reserve_failures??'—')+'; largest block: '+(d.largest_block_failures??'—'),'  JSON budget: '+(d.json_budget_failures??'—')+'; malloc: '+(d.malloc_failures??'—')+'; other: '+(d.other_allocation_failures??'—'),'  Last failed allocation: '+(d.last_failed_allocation_bytes??'—')+' bytes ('+(d.last_allocation_failure_reason??'—')+')','Limit: '+d.max_entries+' records, '+kib(d.vault_max_bytes),'Vault read: '+(d.vault_read_last_ms??'—')+' ms last, '+(d.vault_read_peak_ms??'—')+' ms max',
      'Vault JSON allocator: read '+kib(d.vault_read_json_alloc_bytes)+'; save '+kib(d.vault_save_json_alloc_bytes)+' / '+kib(d.json_budget_bytes),
      'Last save size: '+kib(d.vault_save_serialized_bytes),
      'Last save phase: '+(d.vault_save_phase||'not available'),
      'Boot marker: '+(d.boot_marker||'not available'),
      'Uptime: '+(Number.isFinite(d.uptime_ms)?(d.uptime_ms/1000).toFixed(1)+' seconds':'not available'),
      'Last reset: '+(d.reset_reason||'not available')+' (code '+(d.reset_reason_code??'—')+')',
      'Last memory response save phase: '+(d.last_memory_response_save_phase||'none'),
      'Allocation failures at last memory response: '+(d.last_memory_response_allocation_failures??'—'),
      'Last memory response stage: '+(d.last_memory_response_stage||'none'),
      'At last memory response: free '+kib(d.last_memory_response_heap_free)+', largest block '+kib(d.last_memory_response_largest_block),'Arduino-ESP32: '+(d.arduino_core||'—')+'; ESP-IDF: '+(d.esp_idf||'—'),'ArduinoJson: '+d.arduinojson+'; Mbed TLS: '+d.mbedtls,d.tls_sdk_review_required?'TLS SDK security updates need to be reviewed; see the firmware release notes.':''].filter(Boolean).join('\n');});
  $('networkForm').onsubmit=e=>{e.preventDefault();run(async()=>{await confirmed('settings',{revision:networkRevision,ssid:$('ssid').value,password:$('wifiPassword').value,ap_ssid:$('apSsid').value,ap_password:$('apPassword').value,wifi_mode:$('wifiMode').value,open_wifi:$('openWifi').checked},{title:'Save network settings',description:'Confirm the updated Wi-Fi and access point settings before saving them to the device.',action:'Save settings'});networkRevision=(await api('settings')).body.revision;$('wifiPassword').value='';$('apPassword').value='';notice('Settings saved. Click “Apply” to reconnect.','success');});};
  $('wifiPassword').addEventListener('input',()=>{if($('wifiPassword').value)$('openWifi').checked=false;});
  $('openWifi').addEventListener('change',()=>{if($('openWifi').checked)$('wifiPassword').value='';});
  $('applyNetwork').onclick=()=>run(async()=>{await confirmed('apply',{},{title:'Apply network settings?',description:'Applying the network settings may disconnect this browser. You will need to reconnect to the device.',action:'Apply and reconnect'});clearClient();notice('Connect to the selected network and open https://pps.local','warning');});
  $('openMasterChange').onclick=()=>{$('masterForm').reset();$('changeMasterDialog').showModal();$('oldMaster').focus();};
  $('masterForm').onsubmit=e=>{e.preventDefault();run(async()=>{const old_password=$('oldMaster').value,new_password=$('newMaster').value;if(new_password!==$('newMasterConfirm').value||PPS.byteLength(new_password)<12||PPS.byteLength(new_password)>128)throw new Error('The new password must be 12–128 bytes long; both entries must match');$('masterForm').reset();await api('master',{old_password,new_password});clearClient();notice('Master password changed. All sessions are locked.','success');});};
  async function endSession(route){
    const old=token;clearClient();
    if(!old)return;
    try{
      const response=await fetch('/api/'+route,{method:'POST',headers:{Authorization:'Bearer '+old,'Content-Type':'application/json'},body:'{}',credentials:'omit',keepalive:true,signal:AbortSignal.timeout(8000)});
      if(!response.ok)throw new Error();
    }catch{notice('This tab is cleared. Device did not confirm '+route+'.','error');}
  }
  $('logout').onclick=()=>endSession('logout');$('lock').onclick=()=>endSession('lock');
  const activity=()=>{if(!token)return;lastActivity=Date.now();if(lastActivity-lastTouch>30000&&!busy){lastTouch=lastActivity;api('touch',{}).catch(()=>{});}};
  document.addEventListener('pointerdown',activity);document.addEventListener('keydown',activity);document.addEventListener('visibilitychange',()=>{if(document.hidden){mask();hideEditorSecrets();}});
  window.addEventListener('scroll',activity,{passive:true});
  window.addEventListener('pagehide',clearClient);
  setInterval(()=>{if(token&&Date.now()-lastActivity>=120000){const old=token;clearClient();fetch('/api/logout',{method:'POST',headers:{Authorization:'Bearer '+old,'Content-Type':'application/json'},body:'{}',credentials:'omit',keepalive:true}).catch(()=>{});notice('Session ended due to inactivity','warning');}},10000);
  run(check);
})PPSWEB";
static const char WEB_STYLE[] PROGMEM =
R"PPSWEB(:root{color-scheme:dark;--bg:#10181b;--card:#1b292d;--line:#3a5056;--text:#f1f6f5;--muted:#b5c9c9;--accent:#8fe0bd;font-family:system-ui,sans-serif}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);line-height:1.5}header,main,body>footer{max-width:1000px;margin:auto;padding:24px}header{display:flex;justify-content:space-between;gap:24px;align-items:center;border-bottom:1px solid var(--line)}h1{font-size:1.5rem;margin:6px 0}small{letter-spacing:.15em;color:var(--accent)}h2{font-size:1.3rem}#connection,.hint,body>footer{color:var(--muted);font-size:.9rem}section{padding:24px;background:var(--card);border:1px solid var(--line);border-radius:16px}#auth{max-width:620px;margin:auto}label{display:block;margin:14px 0}input,select,button,.fileButton{font:inherit}input,select{display:block;width:100%;padding:12px;color:var(--text);background:#101b1f;border:1px solid var(--line);border-radius:8px;margin-top:6px}input:focus,button:focus-visible,select:focus{outline:2px solid var(--accent);outline-offset:2px}button,.fileButton{border:1px solid transparent;border-radius:8px;padding:10px 14px;background:var(--accent);color:#10261d;cursor:pointer;white-space:normal}button:disabled{opacity:.5;cursor:wait}.secondary,.fileButton{color:var(--text);background:transparent;border-color:var(--line)}.danger{background:#663333;color:#fff;border-color:#bb7777}nav,.actions{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}.fileButton{margin:0;position:relative;overflow:hidden}.fileButton input{position:absolute;inset:0;opacity:0;cursor:pointer;margin:0}a{color:var(--accent)}.listHeader{display:flex;align-items:center;justify-content:space-between}article{border-top:1px solid var(--line);padding:18px 0}article h3{margin:0 0 12px;overflow-wrap:anywhere}article p{margin:6px 0;overflow-wrap:anywhere}.secret{font-family:ui-monospace,monospace;white-space:pre-wrap}.extra{display:grid;grid-template-columns:1fr 1fr auto;gap:8px;align-items:center;margin:12px 0}.extra input{min-width:0}.extra button{padding:8px}dialog{color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:16px;width:min(600px,calc(100% - 24px));max-height:calc(100dvh - 32px);padding:24px;overflow:auto}dialog::backdrop{background:#000a}dialog h2{margin-top:0}hr{border:0;border-top:1px solid var(--line);margin:26px 0}.check{display:flex;align-items:center;gap:12px}.check input{width:auto;margin:0}.dialogNotice{white-space:pre-wrap;overflow-wrap:anywhere;color:#ffdca0}[hidden]{display:none!important}body>footer{text-align:center}@media(max-width:600px){header{display:block}main,header{padding:16px}section{padding:16px}nav button,nav .fileButton{flex:1 1 40%}.extra{grid-template-columns:1fr}.extra button{justify-self:end}.actions button{flex:1 1 45%}}

.confirmHeader{display:flex;align-items:center;gap:12px}.confirmHeader h2{margin:0;overflow-wrap:anywhere}.confirmWarningIcon{display:inline-flex;align-items:center;justify-content:center;flex:none;width:32px;height:32px;border-radius:50%;background:#663333;color:#fff;border:1px solid #bb7777;font-weight:700;font-size:1.2rem}.confirmInfoIcon{background:#244536;border-color:#477a63;color:var(--accent);font-size:1rem}.deleteRecordName{font-weight:650;overflow-wrap:anywhere;margin:18px 0 4px}.confirmDescription{margin:12px 0 20px;overflow-wrap:anywhere}.confirmActions{justify-content:flex-end;margin-bottom:0}
.ppsToastHost{position:fixed;top:calc(16px + env(safe-area-inset-top,0px));right:16px;z-index:9999;width:min(420px,calc(100vw - 32px));pointer-events:none}
.ppsToast{--toastAccent:#8fe0bd;display:flex;align-items:flex-start;gap:12px;padding:15px 12px 15px 15px;border:1px solid #477a63;border-left:4px solid var(--toastAccent);border-radius:13px;background:#20352f;color:var(--text);box-shadow:0 10px 32px #0009;pointer-events:auto;overflow-wrap:anywhere;animation:ppsToastIn .18s ease-out}
.ppsToast--error{--toastAccent:#ff9d9d;background:#3b2428;border-color:#a45a63;border-left-color:var(--toastAccent)}
.ppsToast--warning{--toastAccent:#ffd38c;background:#3a3124;border-color:#89704a;border-left-color:var(--toastAccent)}
.ppsToast--info{--toastAccent:#a2dce8;background:#20343c;border-color:#5d8190;border-left-color:var(--toastAccent)}
.ppsToastSymbol{display:inline-flex;justify-content:center;align-items:center;width:27px;height:27px;border-radius:50%;flex:none;background:var(--toastAccent);color:#132023;font-weight:800;font-size:1rem;line-height:1}
.ppsToastBody{min-width:0;flex:1}.ppsToastTitle{display:block;font-size:.95rem;line-height:1.35}.ppsToastMessage{margin:4px 0 0;font-size:.91rem;line-height:1.45;white-space:pre-wrap}
button.ppsToastClose{flex:none;display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;margin:-5px -4px 0 0;padding:0;border:0;background:transparent;color:var(--muted);border-radius:8px;font-size:1.45rem;line-height:1;cursor:pointer;opacity:1}
button.ppsToastClose:hover{background:#ffffff1a;color:var(--text)}button.ppsToastClose:focus-visible{outline:2px solid var(--toastAccent);outline-offset:2px}
@keyframes ppsToastIn{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}
@media(max-width:600px){.ppsToastHost{left:12px;right:12px;width:auto;top:calc(12px + env(safe-area-inset-top,0px))}.ppsToast{padding:13px 10px 13px 12px;gap:10px}}
@media(prefers-reduced-motion:reduce){.ppsToast{animation:none}}
#diagnosticsResult {white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:.85rem;}
.progressNotice{display:flex;align-items:center;gap:12px;margin-top:16px;padding:12px;border:1px solid var(--line);border-radius:8px;color:var(--accent);overflow-wrap:anywhere}
.spinner{display:inline-block;flex:0 0 auto;width:20px;height:20px;border:2px solid var(--line);border-top-color:var(--accent);border-radius:50%;animation:ppsSpin .8s linear infinite}
@keyframes ppsSpin{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){.spinner{animation:none}}
textarea{display:block;width:100%;padding:12px;color:var(--text);background:#101b1f;border:1px solid var(--line);border-radius:8px;margin-top:6px;font:inherit;resize:vertical;min-height:100px}
textarea:focus{outline:2px solid var(--accent);outline-offset:2px}
.filters{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1fr);gap:12px;margin-bottom:24px;align-items:end}
.filters label{margin:0;min-width:0}.filters button{justify-self:start}.filters .searchLabel{grid-column:1/-1}
.listHeader{flex-wrap:wrap;gap:8px;margin-bottom:16px}.listHeader h2{margin-bottom:0}#count{color:var(--muted);font-size:.85rem}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}.tag{border:1px solid var(--line);border-radius:999px;padding:2px 10px;color:var(--accent);font-size:.85rem;overflow-wrap:anywhere;max-width:100%}
.pageJumpForm{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:0}.pageJumpForm label{margin:0}.pageJumpForm input{width:5.5rem;max-width:100%;margin:0;padding:8px}.pageJumpForm button{flex:0 0 auto}.pageJumpForm span{color:var(--muted)}
.fieldLabel{color:var(--muted)}.recordField .secret{overflow-wrap:anywhere}
.extra{display:block;border:1px solid var(--line);border-radius:12px;padding:12px;margin:16px 0}.extra label{margin:0 0 10px}.extra .actions{margin-bottom:0}.extra textarea{font-family:ui-monospace,monospace;font-size:.95rem}
.extra .hint{margin:8px 0}.limitExceeded{color:#ffdca0}.fieldTools{display:flex;align-items:end;flex-wrap:wrap;gap:10px}.fieldTools label{flex:1;margin:0;min-width:180px}.fieldTools button{margin-bottom:1px}
.wordGrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}.wordGrid label{display:flex;align-items:center;gap:6px;margin:0;min-width:0;color:var(--muted);font-size:.85rem}.wordGrid input{min-width:0;margin:0;padding:10px 6px;font-size:1rem}
.backToTop{position:fixed;right:20px;bottom:calc(20px + env(safe-area-inset-bottom,0px));z-index:2;box-shadow:0 4px 20px #0008}body>footer{padding-bottom:100px}
@media(max-width:600px){.filters{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}.filters button{grid-column:1/-1}.wordGrid{grid-template-columns:repeat(2,minmax(0,1fr))}.backToTop{right:12px;font-size:.9rem}dialog{padding:18px}.extra .actions button{flex:1 1 100%}})PPSWEB";
