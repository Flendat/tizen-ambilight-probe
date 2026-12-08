'use strict';

const fs = require('fs');
const http = require('http');

const PORT = 18773;
const os = require('os');


const LIBRARY_PATHS = [
  '/usr/lib/libvideoenhance.so',
  '/usr/lib64/libvideoenhance.so',
  '/lib/libvideoenhance.so'
];

const FAMILIES = [
  'cs_ve',
  've',
  'ppi_ve'
];

const FUNCTIONS = [
  'get_rgb_measure_condition',
  'set_rgb_measure_position',
  'get_rgb_measure_pixel'
];

// Read the dynamic symbol table from an ELF binary.
// Supports 32-bit and 64-bit, little/big endian ELF.
function readElfSymbols(filePath) {
  const buf = fs.readFileSync(filePath);

  if (buf.length < 64 ||
      buf.toString('hex', 0, 4) !== '7f454c46') {
    throw new Error('Not a valid ELF file');
  }

  const elfClass = buf[4];
  const byteOrder = buf[5];

  if (elfClass !== 1 && elfClass !== 2) {
    throw new Error('Unsupported ELF class');
  }

  if (byteOrder !== 1 && byteOrder !== 2) {
    throw new Error('Unsupported byte order');
  }

  const little = byteOrder === 1;
  const is64 = elfClass === 2;

  function check(pos, size) {
    if (pos < 0 || size < 0 ||
        pos + size > buf.length) {
      throw new Error('ELF offset outside file');
    }
  }

  function u16(pos) {
    check(pos, 2);
    return little
      ? buf.readUInt16LE(pos)
      : buf.readUInt16BE(pos);
  }

  function u32(pos) {
    check(pos, 4);
    return little
      ? buf.readUInt32LE(pos)
      : buf.readUInt32BE(pos);
  }

  function u64(pos) {
    const low = little ? u32(pos) : u32(pos + 4);
    const high = little ? u32(pos + 4) : u32(pos);

    const value = high * 4294967296 + low;

    if (!Number.isSafeInteger(value)) {
      throw new Error('ELF offset too large');
    }

    return value;
  }

  const sectionOffset = is64 ? u64(40) : u32(32);
  const sectionEntrySize = u16(is64 ? 58 : 46);
  const sectionCount = u16(is64 ? 60 : 48);

  if (!sectionOffset || !sectionCount) {
    throw new Error('No ELF section table');
  }

  if (sectionEntrySize < (is64 ? 64 : 40)) {
    throw new Error('Invalid section header size');
  }

  check(sectionOffset, sectionEntrySize * sectionCount);

  function getSection(index) {
    if (index < 0 || index >= sectionCount) {
      throw new Error('Invalid section index');
    }

    const p = sectionOffset + index * sectionEntrySize;

    return {
      type: u32(p + 4),
      offset: is64 ? u64(p + 24) : u32(p + 16),
      size: is64 ? u64(p + 32) : u32(p + 20),
      link: u32(p + (is64 ? 40 : 24)),
      entrySize: is64 ? u64(p + 56) : u32(p + 36)
    };
  }

  const dependencies = [];
  let soname = null;
  for (let i = 0; i < sectionCount; i++) {
    const d = getSection(i);
    if (d.type !== 6) continue;
    const strings = getSection(d.link);
    check(d.offset, d.size);
    check(strings.offset, strings.size);
    const step = is64 ? 16 : 8;
    for (let p = d.offset; p + step <= d.offset + d.size; p += step) {
      const tag = u32(p + (is64 && !little ? 4 : 0));
      if (tag === 0) break;
      if (tag !== 1 && tag !== 14) continue;
      const n = is64 ? u64(p + 8) : u32(p + 4);
      if (n >= strings.size) continue;
      const start = strings.offset + n;
      const end = buf.indexOf(0, start);
      if (end < 0 || end >= strings.offset + strings.size) continue;
      const name = buf.toString('utf8', start, end);
      if (tag === 1) dependencies.push(name);
      else soname = name;
    }
  }
  const symbols = new Set();
  let foundDynsym = false;

  for (let i = 0; i < sectionCount; i++) {
    const section = getSection(i);

    // SHT_DYNSYM = 11
    if (section.type !== 11) continue;

    foundDynsym = true;

    const strings = getSection(section.link);

    check(section.offset, section.size);
    check(strings.offset, strings.size);

    const entrySize =
      section.entrySize || (is64 ? 24 : 16);

    if (entrySize < (is64 ? 24 : 16)) {
      throw new Error('Invalid symbol entry size');
    }

    const end = section.offset + section.size;

    for (let p = section.offset;
         p + entrySize <= end;
         p += entrySize) {

      const nameOffset = u32(p);
      const defined = u16(p + (is64 ? 6 : 14));

      // Skip undefined/imported symbols.
      if (defined === 0) continue;

      if (nameOffset >= strings.size) continue;

      const start = strings.offset + nameOffset;
      const stringEnd = strings.offset + strings.size;

      const zero = buf.indexOf(0, start);

      if (zero < 0 || zero >= stringEnd) continue;

      const name = buf.toString('utf8', start, zero);

      if (name) symbols.add(name);
    }
  }

  if (!foundDynsym) {
    throw new Error('Dynamic symbol table not found');
  }

  return {
    machine: u16(18),
    dependencies: dependencies,
    soname: soname,
    elfClass: is64 ? 'ELF64' : 'ELF32',
    endian: little ? 'little' : 'big',
    fileSize: buf.length,
    exportedSymbols: Array.from(symbols).sort()
  };
}

let nativeResults = {status:'not run',stage:'idle',results:[],log:[]};
let job = null;
function nativeState(){
  return Object.assign({},nativeResults,{elapsedMs:nativeResults.startedAt?(nativeResults.endedAt||Date.now())-nativeResults.startedAt:0,busy:!!job});
}
function logNative(stage,message){
  nativeResults.stage=stage;
  nativeResults.log.push({ms:Date.now()-nativeResults.startedAt,stage:stage,message:String(message)});
}
function finishNative(j,status){
  if(job!==j)return;
  clearTimeout(j.watchdog);clearTimeout(j.timer);
  if(j.tmp&&!j.child){
    try{if(j.executable)fs.unlinkSync(j.executable);}catch(e){}
    try{fs.rmdirSync(j.tmp);}catch(e){}
  }
  logNative('finish',status);
  nativeResults.status=status;nativeResults.endedAt=Date.now();job=null;
}
function cancelNative(reason){
  if(!job)return;
  const j=job;j.cancelled=true;
  logNative('cancel',reason);
  if(j.child){
    try{j.child.kill('SIGKILL');}catch(e){logNative('kill',e.message);}
    clearTimeout(j.timer);
    j.timer=setTimeout(function(){
      if(job===j){nativeResults.status='blocked';logNative('blocked','Child termination not confirmed; restart service before retry');}
    },2000);
  }else finishNative(j,reason);
}
function runNative(res){
  if(job){json(res,409,nativeState());return;}
  const j={child:null,tmp:null,executable:null,cancelled:false};
  job=j;nativeResults={status:'running',stage:'queued',startedAt:Date.now(),results:[],log:[]};
  j.watchdog=setTimeout(function(){if(job===j)cancelNative('watchdog timeout');},22000);
  json(res,202,nativeState());
  setTimeout(function(){
    if(job!==j||j.cancelled)return;
    let cp,path,buf,stage='child_process';
    try{
      logNative(stage,'Loading child_process');
      cp=require('child_process');
      if(typeof cp.execFile!=='function')throw Error('execFile unavailable');
      logNative(stage,'execFile available');
      stage='path';logNative(stage,'Resolving module path');
      path=require('path');
      const dir=path.join(__dirname,'native');
      stage='base64';logNative(stage,'Reading '+path.join(dir,'native-probe.b64'));
      const encoded=fs.readFileSync(path.join(dir,'native-probe.b64'),'utf8').trim();
      if(encoded.length>2000000||!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))throw Error('Invalid helper encoding');
      buf=Buffer.from(encoded,'base64');
      stage='elf';logNative(stage,'Validating '+buf.length+' bytes');
      if(buf.length<52||buf.toString('hex',0,4)!=='7f454c46'||buf[4]!==1||buf[5]!==1||buf.readUInt16LE(18)!==40)throw Error('Expected ARM32 ELF');
      logNative(stage,'ARM32 ELF; flags 0x'+buf.readUInt32LE(36).toString(16));
      stage='temp';logNative(stage,'Temporary directory: '+os.tmpdir());
      j.tmp=fs.mkdtempSync(path.join(os.tmpdir(),'ambilight-'));
      j.executable=path.join(j.tmp,'probe');
      stage='write';logNative(stage,'Writing helper');
      fs.writeFileSync(j.executable,buf,{mode:448,flag:'wx'});
      stage='permissions';fs.accessSync(j.executable,fs.constants.X_OK);
      logNative(stage,'Executable mode: '+(fs.statSync(j.executable).mode&511).toString(8));
    }catch(e){logNative(stage,e.stack||e.message);nativeResults.results.push({stage:stage,ok:false,error:e.message,code:e.code});finishNative(j,'failed');return;}
    const stages=['hello','0','1','2'];
    function next(){
      if(job!==j)return;
      if(j.cancelled){finishNative(j,'cancelled');return;}
      if(!stages.length){finishNative(j,'completed');return;}
      const stage=stages.shift(),start=Date.now();
      logNative(stage,'Starting isolated helper');
      try{
        j.child=cp.execFile(j.executable,[stage],{timeout:4000,killSignal:'SIGKILL',maxBuffer:65536},function(err,stdout,stderr){
          if(job!==j)return;
          clearTimeout(j.timer);j.child=null;
          nativeResults.results.push({stage:stage,ok:!err,elapsedMs:Date.now()-start,code:err?err.code:0,signal:err?err.signal:null,error:err?err.message:null,stdout:stdout,stderr:stderr});
          logNative(stage,err?err.message:(stdout||'OK'));
          if(j.cancelled){finishNative(j,'cancelled');return;}
          if(stage==='hello'&&err){finishNative(j,'execution failed');return;}
          next();
        });
        logNative(stage,'execFile returned; pid='+j.child.pid);
        j.timer=setTimeout(function(){if(job===j)cancelNative('stage callback timeout');},5500);
      }catch(e){logNative(stage,e.stack||e.message);nativeResults.results.push({stage:stage,ok:false,error:e.message});if(j.child)cancelNative('execution error');else finishNative(j,'execution failed');}
    }
    next();
  },50);
}
function makeReport() {
  const report = {
    service: 'running',
    version: '0.5.1',
    node: process.version,
    architecture: process.arch,
    platform: process.platform,
    kernel: os.release(),
    nodeAbi: process.versions.modules,
    nativeCaptureTested: false,
    nativeBridge: nativeState(),
    libraries: [],
    elf: null,
    families: [],
    relatedSymbols: [],
    error: null
  };

  const capturePaths = [
    '/usr/lib/libvideo-capture.so',
    '/usr/lib/libvideo-capture.so.0.1.0',
    '/usr/lib/libvideo-capture-impl-sec.so',
    '/usr/lib/libvideo-capture-impl-sec.so.0.1.0',
    '/lib/libvideo-capture.so',
    '/lib/libvideo-capture-impl-sec.so',
    '/usr/lib/libdisplay-capture-api.so.0.0',
    '/usr/lib/libdisplay-capture-api.so',
    '/lib/libdisplay-capture-api.so.0.0',
    '/usr/lib/libvideo-capture.so.0'
  ];
  report.captureLibraries = capturePaths.map(function(path) {
    const result = { path: path, exists: fs.existsSync(path) };
    if (!result.exists) return result;
    try {
      result.realPath = fs.realpathSync(path);
      const elf = readElfSymbols(path);
      result.machine = elf.machine;
      result.soname = elf.soname;
      result.dependencies = elf.dependencies.map(function(name) {
        return {name: name, standardPaths: ['/usr/lib/', '/lib/', '/usr/lib64/', '/lib64/'].filter(function(dir) {
          return fs.existsSync(dir + name);
        }).map(function(dir) {return dir + name;})};
      });
      result.elfClass = elf.elfClass;
      result.size = elf.fileSize;
      result.symbolCount = elf.exportedSymbols.length;
      result.exportedSymbols = elf.exportedSymbols;
      result.captureSymbols = elf.exportedSymbols.filter(function(name) {
        return /secvideo|capture|scaler|ppi|frame|screen|rgb/i.test(name);
      });
      result.hasVideoMain = elf.exportedSymbols.indexOf('secvideo_api_capture_video_main') !== -1;
    } catch (err) {
      result.error = err.message;
    }
    return result;
  });

  report.network = networkInfo();
  report.toolchain = ['/usr/bin/gcc','/usr/bin/g++','/usr/bin/make','/usr/include/node/node.h','/usr/include/node/node_api.h'].map(function(path){return {path:path,exists:fs.existsSync(path)};});
  report.osRelease = null;
  try { report.osRelease = fs.readFileSync('/etc/os-release','utf8').slice(0,4096); } catch (e) {}
  report.tizenRelease = null;
  try { report.tizenRelease = fs.readFileSync('/etc/tizen-release','utf8').slice(0,4096); } catch (e) {}
  report.cpuInfo = [];
  try {
    report.cpuInfo = fs.readFileSync('/proc/cpuinfo','utf8').split(/\r?\n/).filter(function(line) {
      return /^(Hardware|model name|Processor|CPU architecture|CPU implementer|CPU part)\s*:/i.test(line);
    }).filter(function(line,index,arr){return arr.indexOf(line)===index;});
  } catch (e) {}
  let library = null;

  for (const path of LIBRARY_PATHS) {
    const exists = fs.existsSync(path);

    report.libraries.push({
      path: path,
      exists: exists
    });

    if (exists && !library) {
      library = path;
    }
  }

  if (!library) {
    report.error = 'libvideoenhance.so not found';
    return report;
  }

  try {
    const elf = readElfSymbols(library);

    report.elf = {
      path: library,
      class: elf.elfClass,
      endian: elf.endian,
      size: elf.fileSize,
      symbolCount: elf.exportedSymbols.length,
      exportedSymbols: elf.exportedSymbols
    };

    const exported = new Set(elf.exportedSymbols);

    for (const family of FAMILIES) {
      const checks = FUNCTIONS.map(function(fn) {
        const name = family + '_' + fn;

        return {
          name: name,
          exported: exported.has(name)
        };
      });

      report.families.push({
        family: family,
        completeSymbols: checks.every(function(item) {
          return item.exported;
        }),
        symbols: checks
      });
    }

    // Show other possibly relevant exported functions.
    report.relatedSymbols = elf.exportedSymbols
      .filter(function(name) {
        return /rgb|measure|capture/i.test(name);
      })
      .slice(0, 100);

  } catch (err) {
    report.error = err.message;
  }

  return report;
}

// Read-only report export; activated by local UI, expires after five minutes.
let lan = null;
let lastError = null;
function networkInfo() {
  const result = {addresses:[],error:null};
  try {
    const interfaces = os.networkInterfaces();
    Object.keys(interfaces).forEach(function(key) {
      interfaces[key].forEach(function(a) {
        if (!a.internal && (a.family === 'IPv4' || a.family === 4))
          result.addresses.push({interface:key,address:a.address});
      });
    });
  } catch(e) {result.error=e.message;}
  return result;
}
function json(res,status,data) {
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Access-Control-Allow-Origin':'*','Cache-Control':'no-store'});
  res.end(JSON.stringify(data,null,2));
}
function stopExport() {
  if (!lan) return;
  const old=lan; lan=null;
  clearTimeout(old.timer);
  try {old.server.close();} catch(e) {}
}
function state() {
  return {version:'0.5.1',service:'running',network:networkInfo(),lan:lan?lan.status:'off',lastError:lastError};
}
function startExport(res) {
  if (lan) {json(res,200,{status:lan.status,url:lan.url||null,selfTest:lan.selfTest||null});return;}
  let stage='network';
  try {
    const net=networkInfo();
    const candidates=net.addresses.filter(function(a){return /^(192[.]168[.]|10[.]|172[.](1[6-9]|2[0-9]|3[01])[.])/.test(a.address);});
    if (!candidates.length) throw Error(net.error||'No private IPv4 address');
    const ip=candidates[0].address;
    stage='token';
    const token=require('crypto').randomBytes(16).toString('hex');
    stage='snapshot';
    
    const path='/report/'+token;
    stage='listen';
    const srv=http.createServer(function(req,reply){
      if (!lan || lan.server!==srv || Date.now()>lan.expires || req.method!=='GET'||req.url!==path){reply.writeHead(404);reply.end();return;}
      reply.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Disposition':'attachment; filename="ambilight-probe-0.5.1.json"'});
      try{reply.end(JSON.stringify(makeReport(),null,2));}catch(e){reply.end(JSON.stringify({error:e.message}));}
    });
    const current={server:srv,status:'starting',url:null,timer:null,expires:Date.now()+300000};
    lan=current;
    srv.on('error',function(e){
      lastError='listen: '+(e.code||'')+' '+e.message;
      if(lan===current)stopExport();
      if(!res.finished)json(res,500,{error:lastError});
    });
    srv.listen(18769,ip,function(){
      if(lan!==current)return;
      current.status='listening';
      current.url='http://'+ip+':18769'+path;
      current.expires=Date.now()+300000;
      current.timer=setTimeout(stopExport,300000);
      lastError=null;
      const test=http.get(current.url,function(reply){
        reply.resume();
        current.selfTest='HTTP '+reply.statusCode;
        if(!res.finished)json(res,200,{status:current.status,url:current.url,selfTest:current.selfTest});
      });
      test.on('error',function(e){
        current.selfTest=e.message;
        if(!res.finished)json(res,200,{status:current.status,url:current.url,selfTest:current.selfTest});
      });
      test.setTimeout(3000,function(){test.destroy(new Error('self-test timeout'));});
    });
  } catch(e) {
    lastError=stage+': '+e.message;
    stopExport();
    if(!res.finished)json(res,500,{error:lastError});
  }
}
const server=http.createServer(function(req,res){
  const path=req.url.split('?')[0];
  if(req.method==='OPTIONS'){
    res.writeHead(204,{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET, POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type'});res.end();return;
  }
  if(req.method==='GET' && path==='/health'){json(res,200,state());return;}
  if(req.method==='GET' && path==='/native/status'){json(res,200,nativeState());return;}
  if(req.method==='POST' && (path==='/export'||path==='/native/start'||path==='/native/cancel')){
    // Only the local TizenBrew HTTP UI may activate LAN export.
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed: '+req.headers.origin});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    req.resume();if(path==='/native/start')runNative(res);else if(path==='/native/cancel'){cancelNative('user cancelled');json(res,200,nativeState());}else startExport(res);return;
  }
  if(req.method!=='GET'||path!=='/'){json(res,404,{error:'Unknown endpoint'});return;}
  try{json(res,200,makeReport());}catch(e){json(res,500,{error:e.message});}
});
server.on('error',function(e){console.error('[Probe] '+e.message);});
server.listen(PORT,'127.0.0.1',function(){console.log('[Probe] v0.5.1 listening '+PORT);});
