const snarkjs = require('./node_modules/snarkjs');
const binFileUtils = require('./node_modules/@iden3/binfileutils');
const path = require('path');
const BUILD = path.join(__dirname, 'build');

const logger = {
  debug: msg => process.stdout.write('[D] ' + msg + '\n'),
  info:  msg => process.stdout.write('[I] ' + msg + '\n'),
  warn:  msg => process.stdout.write('[W] ' + msg + '\n'),
  error: msg => process.stdout.write('[E] ' + msg + '\n'),
};

const PTAU   = `${BUILD}/pot13_final.ptau`;
const R1CS   = `${BUILD}/certificate_verifier.r1cs`;
const ZKEY0  = `${BUILD}/zkey_0000.zkey`;
const ZKEYF  = `${BUILD}/zkey_final.zkey`;
const VK     = `${BUILD}/vk.json`;

async function main() {
  console.log('=== Phase 2 Step 5: newZKey ===');
  let t = Date.now();
  await snarkjs.zKey.newZKey(R1CS, PTAU, ZKEY0, logger);
  console.log(`newZKey done in ${((Date.now()-t)/1000).toFixed(1)}s`);
  
  console.log('=== Phase 2 Step 6: zKey beacon ===');
  t = Date.now();
  const beaconHash = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
  await snarkjs.zKey.beacon(ZKEY0, ZKEYF, 'Final', beaconHash, 10, logger);
  console.log(`beacon done in ${((Date.now()-t)/1000).toFixed(1)}s`);
  
  console.log('=== Phase 2 Step 7: exportVerificationKey ===');
  t = Date.now();
  const vk = await snarkjs.zKey.exportVerificationKey(ZKEYF, logger);
  const fs = require('fs');
  fs.writeFileSync(VK, JSON.stringify(vk, null, 2));
  console.log(`exportVerificationKey done in ${((Date.now()-t)/1000).toFixed(1)}s`);
  console.log('VK protocol:', vk.protocol, 'curve:', vk.curve);
  
  console.log('=== Phase 2 Step 8: exportSolidityVerifier ===');
  t = Date.now();
  const template = fs.readFileSync('./node_modules/snarkjs/templates/verifier_groth16.sol.ejs', 'utf8');
  const solidityCode = await snarkjs.zKey.exportSolidityVerifier(ZKEYF, {groth16: template}, logger);
  const VERIFIER_SOL = path.join(__dirname, '..', 'contracts', 'Groth16Verifier.sol');
  fs.writeFileSync(VERIFIER_SOL, solidityCode);
  console.log(`exportSolidityVerifier done in ${((Date.now()-t)/1000).toFixed(1)}s`);
  console.log('Written to:', VERIFIER_SOL);
  
  console.log('\n=== ALL DONE ===');
  // List build files
  const files = fs.readdirSync(BUILD).filter(f => f.endsWith('.zkey') || f.endsWith('.json') || f.endsWith('.ptau'));
  files.forEach(f => {
    const stat = fs.statSync(path.join(BUILD, f));
    console.log(' ', f, Math.round(stat.size/1024) + 'KB');
  });
}

main().then(()=>process.exit(0)).catch(e=>{console.error('FAIL:',e.message,'\n',e.stack);process.exit(1);});
