import {Fip106SectorRegistry,mlDsa65FromSeed,hexToBytes,bytesToHex,deriveFip106Ids,porepHash, signMlDsa65,FIP106_OBSERVATION_PROFILE} from '../dist/src/index.js'
import assert from 'node:assert/strict';
import {readFileSync as read, writeFileSync as write} from 'node:fs';
import {spawnSync} from 'node:child_process';
const cfg=hexToBytes(FIP106_OBSERVATION_PROFILE);
const array=n=>new Uint8Array(32).fill(n);
const kp=mlDsa65FromSeed(array(0x41)), assignment=array(0x66);
const r42={chainId:4080n, genesisHash:array(34),profile:cfg,providerPubkey:kp.publicKey,sectorNumber:42n,regEpoch:7n,regAnchor:array(68),regBeacon:array(85),kind:0,assignmentId:array(0),commD:array(1),commC:array(2),commR:array(3), replacesPcId:array(0),precommitHeight:100n,minChallengeDelay:10n,proveWindow:50n};
const ids=r=>deriveFip106Ids(r), id=r=>ids(r).precommitId;
const r43={...r42,sectorNumber:43n,regEpoch:8n,kind:1,assignmentId:assignment,commD:array(7),commC:array(8),commR:array(9),replacesPcId:id(r42),precommitHeight:130n};
const r44={...r43,sectorNumber:44n,regEpoch:9n,commR:array(11),precommitHeight:200n};
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const phase=Number(process.argv[2]||0);
const dir=phase ? process.argv[3] : mkdtempSync(join(tmpdir(), 'fort-lifecycle-'));
const file=join(dir,'lifecycle.json');
if (!phase){
 try { for(let n=1;n<=5;n++){
  const run=spawnSync(process.execPath,[process.argv[1],String(n),dir],{stdio:'inherit'});assert.equal(run.status,0);
 }} finally { rmSync(dir,{recursive:true}); }
}else{
 const reg=phase===1 ? new Fip106SectorRegistry():Fip106SectorRegistry.fromStateJson(read(file,'utf8'));
 const pre=r=>assert.equal(reg.precommit(r,id(r)).ok,true);
 const approve=r=>{
  const challengeHeight=r.precommitHeight+10n, challengeSeed=array(193),columnOpeningDigest=array(209);
  const signature=signMlDsa65(kp.secretKey,porepHash('prove',new Uint8Array([...id(r),...challengeSeed,...columnOpeningDigest])));
  const prove=height=>reg.proveCommit({record:r,challengeHeight,proveHeight:height,challengeSeed,columnOpeningDigest,signature}).ok;
  assert.equal(prove(challengeHeight),false);assert.equal(prove(challengeHeight+1n),true);
 };
 if(phase===1){reg.registerProfile(cfg);reg.authorizeAssignment(assignment);pre(r42)}
 if(phase===2){approve(r42);pre(r43)}
 if(phase===3){assert.equal(reg.expirePending(id(r43),190n).ok,false);assert.equal(reg.expirePending(id(r43),191n).ok,true);pre(r44)}
 if(phase===4){approve(r44)}
 const snap=JSON.parse(reg.exportStateJson()),states=Object.values(snap.sectors).map(x=>x.status);
 console.log('phase',phase,'pid',process.pid,'hw',reg.highWaterFor(ids(r42).provider),'reserved',snap.reservedCommR.length,'lineages',reg.creditedLineageCount(),states);
 if(phase===5){
  assert.equal(reg.highWaterFor(ids(r42).provider),44n);assert.equal(reg.creditedLineageCount(),1);
  assert.deepEqual(states,['Retired','Expired','Active']);
  for(const r of [r42,r43,r44])assert(reg.isCommRReserved(r.commR));
  assert.deepEqual(snap.registeredProfiles,[bytesToHex(cfg)]);assert.deepEqual(snap.authorizedAssignments,[bytesToHex(assignment)]);
  assert.equal(Object.keys(snap.pendingReplacements).length,0);
 }
 write(file,reg.exportStateJson());
}
