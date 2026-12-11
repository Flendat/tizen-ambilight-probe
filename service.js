'use strict';

const fs = require('fs');
const http = require('http');

const PORT = 18782;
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

let runtime={status:'not run',checks:[],stage:'idle'};
function runtimeCheck(name,fn){
 try{runtime.checks.push({name:name,ok:true,value:fn()});}
 catch(e){runtime.checks.push({name:name,ok:false,error:String(e.message||e)});}
}
function startRuntime(res){
 if(runtime.status==='running'){json(res,409,runtime);return;}
 runtime={status:'running',checks:[],stage:'environment',startedAt:Date.now()};
 json(res,202,runtime);
 setTimeout(function(){
  ['child_process','path','os','vm'].forEach(function(name){runtimeCheck(name,function(){return typeof require(name);});});
  runtimeCheck('cwd',function(){return process.cwd();});
  runtimeCheck('tmpdir',function(){return os.tmpdir();});
  runtimeCheck('__dirname',function(){return typeof __dirname==='undefined'?null:__dirname;});
  runtimeCheck('dlopen',function(){return typeof process.dlopen;});
  runtimeCheck('execFile',function(){return typeof require('child_process').execFile;});
  runtime.stage='temporary file';
  try{
   fs.mkdtemp(require('path').join(os.tmpdir(),'ambilight-check-'),function(err,dir){
    if(err){runtime.checks.push({name:'mkdtemp',ok:false,error:err.message});finish();return;}
    runtime.checks.push({name:'mkdtemp',ok:true});
    const file=require('path').join(dir,'test.txt');
    fs.writeFile(file,'ambilight-test',{flag:'wx',mode:384},function(e){
     if(e){runtime.checks.push({name:'write',ok:false,error:e.message});cleanup();return;}
     fs.readFile(file,'utf8',function(e,data){
      runtime.checks.push({name:'write/read',ok:!e&&data==='ambilight-test',error:e?e.message:null});cleanup();
     });
    });
    function cleanup(){fs.unlink(file,function(){fs.rmdir(dir,function(e){runtime.checks.push({name:'cleanup',ok:!e,error:e?e.message:null});finish();});});}
   });
  }catch(e){runtime.checks.push({name:'temporary file',ok:false,error:e.message});finish();}
  function finish(){runtime.stage='idle';runtime.status='completed';runtime.endedAt=Date.now();}
 },500);
}

const BUILD_ID='060-compatibility-1';
const startedAt=Date.now();
let uiApis=null, feasibility=null, backgroundTest=null, backgroundObservation=null;
const heartbeat={ticks:0,lastAt:Date.now(),maxGapMs:0};
setInterval(function(){const now=Date.now();heartbeat.maxGapMs=Math.max(heartbeat.maxGapMs,now-heartbeat.lastAt);heartbeat.lastAt=now;heartbeat.ticks++;},1000);
function serviceInfo(){
 return {buildId:BUILD_ID,pid:typeof process.pid==='number'?process.pid:null,startedAt:startedAt,uptimeSeconds:Math.floor((Date.now()-startedAt)/1000)};
}
const apiKeys=['tizen','application','systeminfo','tvinputdevice','webapis','productinfo','avplay'];
function acceptApis(req,res){
 let body='',tooLarge=false;
 req.setEncoding('utf8');
 req.on('data',function(chunk){if(tooLarge)return;if(body.length+chunk.length>2048){tooLarge=true;return;}body+=chunk;});
 req.on('error',function(){if(!res.finished)json(res,400,{error:'Request failed'});});
 req.on('end',function(){
  if(tooLarge){json(res,413,{error:'Too large'});return;}
  try{
   const value=JSON.parse(body), result={};
   if(!value||typeof value!=='object')throw Error('Invalid API report');
   apiKeys.forEach(function(k){if(typeof value[k]!=='boolean')throw Error('Expected boolean '+k);result[k]=value[k];});
   uiApis=result;json(res,200,{ok:true});
  }catch(e){json(res,400,{error:e.message});}
 });
}
function acceptFeasibility(req,res){
 let body='',large=false;
 req.setEncoding('utf8');
 req.on('data',function(chunk){if(!large){if(body.length+chunk.length>8192)large=true;else body+=chunk;}});
 req.on('error',function(){if(!res.finished)json(res,400,{error:'Request failed'});});
 req.on('end',function(){
  if(large){json(res,413,{error:'Too large'});return;}
  try{
   const v=JSON.parse(body);
   if(!v||typeof v!=='object'||Array.isArray(v))throw Error('Expected object');
   const allowed=['status','source','width','height','frames','elapsedMs','fps','meanProcessingMs','zones','expected','maxChannelError','scriptStatus','apis','error','videoStatus'];
   const clean={receivedAt:Date.now()};
   allowed.forEach(function(k){if(Object.prototype.hasOwnProperty.call(v,k))clean[k]=v[k];});
   feasibility=clean;json(res,200,{ok:true});
  }catch(e){json(res,400,{error:e.message});}
 });
}
function backgroundState(){
 if(!backgroundTest)return null;
 return {baseline:backgroundTest,current:serviceInfo(),elapsedMs:Date.now()-backgroundTest.at,ticks:heartbeat.ticks-backgroundTest.ticks,maxGapMs:heartbeat.maxGapMs};
}
function acceptObservation(req,res){
 let body='',large=false;
 req.setEncoding('utf8');
 req.on('data',function(c){if(!large){if(body.length+c.length>2048)large=true;else body+=c;}});
 req.on('error',function(){if(!res.finished)json(res,400,{error:'Request failed'});});
 req.on('end',function(){
  if(large){json(res,413,{error:'Too large'});return;}
  try{
   const b=JSON.parse(body),now=serviceInfo();
   if(!b||!b.service||!Number.isFinite(b.at)||!Number.isFinite(b.ticks)||!Number.isFinite(b.service.startedAt))throw Error('Invalid baseline');
   backgroundObservation={baseline:{at:b.at,ticks:b.ticks,service:{pid:typeof b.service.pid==='number'?b.service.pid:null,startedAt:b.service.startedAt}},current:now,elapsedMs:Date.now()-b.at,sameService:b.service.pid===now.pid&&b.service.startedAt===now.startedAt};
   json(res,200,{ok:true});
  }catch(e){json(res,400,{error:e.message});}
 });
}
let pipeline=null, outputTest=null, outputTimer=null;
function pipelineState(){
 if(!pipeline)return null;
 return {id:pipeline.id,received:pipeline.received,lastSeq:pipeline.lastSeq,gaps:pipeline.gaps,bytes:pipeline.bytes,firstAt:pipeline.firstAt,lastAt:pipeline.lastAt,lastZones:pipeline.lastZones,summary:pipeline.summary,productApi:pipeline.productApi};
}
function acceptPipeline(req,res,kind){
 let body='',large=false;
 req.setEncoding('utf8');
 req.on('data',function(c){if(!large){if(body.length+c.length>16384)large=true;else body+=c;}});
 req.on('error',function(){if(!res.finished)json(res,400,{error:'Request failed'});});
 req.on('end',function(){
  if(large){json(res,413,{error:'Too large'});return;}
  try{
   const v=JSON.parse(body);
   if(!v||typeof v!=='object'||Array.isArray(v))throw Error('Expected object');
   if(kind==='start'){
    pipeline={id:require('crypto').randomBytes(8).toString('hex'),received:0,lastSeq:-1,gaps:0,bytes:0,firstAt:null,lastAt:null,lastZones:[],summary:null,productApi:null};
   }else{
    if(!pipeline||v.id!==pipeline.id)throw Error('Pipeline session mismatch');
    if(kind==='frame'){
     if(!Number.isSafeInteger(v.seq)||v.seq<=pipeline.lastSeq||!Array.isArray(v.zones)||[16,32,64].indexOf(v.zones.length)<0||!v.zones.every(function(c){return Array.isArray(c)&&c.length===3&&c.every(function(n){return Number.isInteger(n)&&n>=0&&n<=255;});}))throw Error('Invalid RGB frame');
     pipeline.gaps+=v.seq-pipeline.lastSeq-1;pipeline.lastSeq=v.seq;pipeline.received++;pipeline.bytes+=Buffer.byteLength(body,'utf8');pipeline.lastAt=Date.now();if(pipeline.firstAt===null)pipeline.firstAt=pipeline.lastAt;pipeline.lastZones=v.zones;
    }else{
     if(!Array.isArray(v.summary)||v.summary.length>9)throw Error('Invalid benchmark summary');
     pipeline.summary=v.summary;pipeline.productApi=v.productApi||null;
    }
   }
   json(res,200,{ok:true,id:pipeline.id,received:pipeline.received,lastSeq:pipeline.lastSeq});
  }catch(e){json(res,400,{error:e.message});}
 });
}
function startOutputTest(){
 if(outputTimer)clearInterval(outputTimer);
 outputTest={startedAt:Date.now(),endedAt:null,ticks:0,expectedTicks:1800,maxGapMs:0,lastAt:null,lastColors:[],checksum:0,mode:'local simulation only; no network output'};
 const tick=function(){
  const o=outputTest,now=Date.now();
  if(now-o.startedAt>=180000){clearInterval(outputTimer);outputTimer=null;o.endedAt=now;return;}
  if(o.lastAt!==null)o.maxGapMs=Math.max(o.maxGapMs,now-o.lastAt);
  o.lastAt=now;o.ticks++;
  o.lastColors=Array.from({length:64},function(_,i){return [(o.ticks+i*3)%256,(o.ticks*2+i*5)%256,(o.ticks*3+i*7)%256];});
  o.checksum=o.lastColors.reduce(function(a,c){return (a+c[0]+c[1]+c[2])%65536;},o.checksum);
 };
 outputTimer=setInterval(tick,100);return outputTest;
}
// Read-only compatibility inventory. Fixed paths; no loading, execution or API calls.
function compatibilityFile(path){
 const item={path:path,status:'unknown',kind:null,size:null,format:null,machine:null,managedAssemblyHeader:null};
 let fd=null;
 try{
  const st=fs.statSync(path);
  item.kind=st.isFile()?'file':st.isDirectory()?'directory':'other';
  item.size=st.size;item.status='present';
  if(item.kind!=='file')return item;
  fd=fs.openSync(path,'r');
  const b=Buffer.alloc(4096),n=fs.readSync(fd,b,0,b.length,0);
  item.headerReadable=true;
  if(n>=20&&b[0]===127&&b[1]===69&&b[2]===76&&b[3]===70){
   item.format=b[4]===1?'ELF32':b[4]===2?'ELF64':'ELF';
   if(b[5]===1||b[5]===2)item.machine=b[5]===1?b.readUInt16LE(18):b.readUInt16BE(18);
  }else if(n>=64&&b[0]===77&&b[1]===90){
   item.format='MZ';
   const p=b.readUInt32LE(60);
   if(p<=n-24&&b.readUInt32LE(p)===0x4550){
    item.format='PE';item.machine=b.readUInt16LE(p+4);
    const opt=p+24,sz=b.readUInt16LE(p+20);
    if(sz>=2&&opt+2<=n){
     const magic=b.readUInt16LE(opt),dir=magic===0x10b?96:magic===0x20b?112:null;
     if(dir!==null){
      item.format=magic===0x10b?'PE32':'PE32+';
      if(sz>=dir+120&&opt+dir+120<=n){
       const count=b.readUInt32LE(opt+dir-4);
       item.managedAssemblyHeader=count>14&&b.readUInt32LE(opt+dir+112)!==0&&b.readUInt32LE(opt+dir+116)!==0;
      }
     }
    }
   }
  }else item.format='other';
 }catch(e){
  if(item.status==='present'){item.headerReadable=false;item.headerError=e.code||String(e.message);}
  else{item.status=e.code==='ENOENT'||e.code==='ENOTDIR'?'not found':e.code==='EACCES'||e.code==='EPERM'?'access denied':'error';item.error=e.code||String(e.message);}
 }finally{if(fd!==null){try{fs.closeSync(fd);}catch(e){}}}
 return item;
}
function runtimeDirectory(path){
 const item={path:path,status:'unknown',versions:[]};
 try{
  const entries=fs.readdirSync(path);
  item.status='readable';
  item.versions=entries.filter(function(n){return /^v?[0-9]+(?:[.][0-9]+){1,3}(?:[-+][A-Za-z0-9.-]+)?$/.test(n);}).sort().slice(0,40);
 }catch(e){item.status=e.code==='ENOENT'||e.code==='ENOTDIR'?'not found':e.code==='EACCES'||e.code==='EPERM'?'access denied':'error';item.error=e.code||String(e.message);}
 return item;
}
function compatibilityInventory(){
 const files=[
  '/usr/share/dotnet.tizen/framework/Tizen.TV.System.ContentAnalysis.dll',
  '/usr/share/dotnet.tizen/framework/Tizen.TV.System.dll',
  '/usr/share/dotnet.tizen/framework/Tizen.dll',
  '/usr/lib/libcapi-video-capture.so',
  '/usr/lib/libcapi-video-capture.so.0',
  '/lib/libcapi-video-capture.so',
  '/usr/share/dotnet.tizen/framework/System.Private.CoreLib.dll',
  '/usr/share/dotnet.tizen/framework/libcoreclr.so',
  '/usr/share/dotnet/dotnet'
 ].map(compatibilityFile);
 const runtimeDirectories=[
  '/usr/share/dotnet.tizen',
  '/usr/share/dotnet.tizen/framework',
  '/usr/share/dotnet/shared/Microsoft.NETCore.App',
  '/usr/share/dotnet.tizen/shared/Microsoft.NETCore.App'
 ].map(runtimeDirectory);
 return {checkedAt:Date.now(),mode:'read-only fixed path and header inventory',files:files,runtimeDirectories:runtimeDirectories,limitations:['Not found means only the tested path was not found.','PE machine alone does not determine the target architecture of managed IL.','Version directory names are hints, not a running runtime version.','Presence and readable headers do not establish support, permissions or API usability.'],nativeLibrariesLoaded:false,apiMethodsCalled:false,runtimeExecuted:false};
}

function compactReport(){
 const r=makeReport(),seen={};
 r.compatibility=compatibilityInventory();
 r.captureLibraries=(r.captureLibraries||[]).filter(function(l){if(!l.exists)return false;const key=l.realPath||l.path;if(seen[key])return false;seen[key]=true;return true;}).map(function(l){
 return {path:l.path,realPath:l.realPath,elfClass:l.elfClass,machine:l.machine,symbolCount:l.symbolCount,hasVideoMain:l.hasVideoMain,error:l.error||null,missingDirectDependencies:(l.dependencies||[]).filter(function(d){return !d.standardPaths.length;}).map(function(d){return d.name;})};
 });
 delete r.elf;delete r.relatedSymbols;delete r.libraries;delete r.families;
 return r;
}

function makeReport() {
  const report = {
    service: 'running',
    version: '0.6.0',
    node: process.version,
    architecture: process.arch,
    platform: process.platform,
    kernel: os.release(),
    nodeAbi: process.versions.modules,
    nativeCaptureTested: false,
    runtime: runtime,
    buildId: BUILD_ID,
    serviceInfo: serviceInfo(),
    uiApis: uiApis,
    feasibility: feasibility,
    pipeline: pipelineState(),
    outputTest: outputTest,
    backgroundTest: backgroundState(),
    backgroundObservation: backgroundObservation,
    heartbeat: heartbeat,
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
  return {version:'0.6.0',service:'running',serviceInfo:serviceInfo(),runtimeStatus:runtime.status,heartbeat:heartbeat,backgroundTest:backgroundState(),network:networkInfo(),lan:lan?lan.status:'off',lastError:lastError};
}
function startExport(res) {
  if (lan) stopExport();
  let stage='network';
  try {
    const net=networkInfo();
    const candidates=net.addresses.filter(function(a){return /^(192[.]168[.]|10[.]|172[.](1[6-9]|2[0-9]|3[01])[.])/.test(a.address);});
    if (!candidates.length) throw Error(net.error||'No private IPv4 address');
    const ip=candidates[0].address;
    stage='token';
    const token=require('crypto').randomBytes(16).toString('hex');
    stage='snapshot';
    const snapshot=JSON.stringify(compactReport(),null,2);
    const path='/report/'+token;
    stage='listen';
    const srv=http.createServer(function(req,reply){
      if (!lan || lan.server!==srv || Date.now()>lan.expires || req.method!=='GET'||req.url!==path){reply.writeHead(404);reply.end();return;}
      reply.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Disposition':'attachment; filename="ambilight-probe-0.6.0.json"'});
      reply.end(snapshot);
    });
    const current={server:srv,status:'starting',url:null,timer:null,expires:Date.now()+300000};
    lan=current;
    srv.on('error',function(e){
      lastError='listen: '+(e.code||'')+' '+e.message;
      if(lan===current)stopExport();
      if(!res.finished)json(res,500,{error:lastError});
    });
    srv.listen(0,ip,function(){
      if(lan!==current)return;
      current.status='listening';
      current.url='http://'+ip+':'+srv.address().port+path;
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
  if(req.method==='POST' && (path==='/feasibility'||path==='/background-start'||path==='/background-observation')){
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed'});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    if(path==='/feasibility'){acceptFeasibility(req,res);return;}
    if(path==='/background-observation'){acceptObservation(req,res);return;}
    req.resume();heartbeat.maxGapMs=0;backgroundTest={at:Date.now(),ticks:heartbeat.ticks,service:serviceInfo()};json(res,200,backgroundState());return;
  }
  if(req.method==='POST' && ['/pipeline-start','/pipeline-frame','/pipeline-finish','/output-test'].indexOf(path)>=0){
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed'});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    if(path==='/output-test'){req.resume();json(res,200,startOutputTest());return;}
    acceptPipeline(req,res,path.slice(10));return;
  }
  if(req.method==='POST' && path==='/ui-apis'){
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed'});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    acceptApis(req,res);return;
  }
  if(req.method==='GET' && path==='/runtime'){json(res,200,runtime);return;}
  if(req.method==='POST' && path==='/runtime'){
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed'});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    req.resume();startRuntime(res);return;
  }
  if(req.method==='GET' && path==='/health'){json(res,200,state());return;}
  if(req.method==='POST' && path==='/export'){
    // Only the local TizenBrew HTTP UI may activate LAN export.
    if(req.headers.origin !== 'http://127.0.0.1:8081' && req.headers.origin !== 'http://localhost:8081'){json(res,403,{error:'Origin not allowed: '+req.headers.origin});return;}
    if(!/^text\/plain(?:\s*;|$)/i.test(req.headers['content-type']||'')){json(res,415,{error:'Unexpected content type'});return;}
    req.resume();startExport(res);return;
  }
  if(req.method!=='GET'||path!=='/'){json(res,404,{error:'Unknown endpoint'});return;}
  try{json(res,200,compactReport());}catch(e){json(res,500,{error:e.message});}
});
server.on('error',function(e){console.error('[Probe] '+e.message);});
server.listen(PORT,'127.0.0.1',function(){console.log('[Probe] v0.6.0 listening '+PORT);});
