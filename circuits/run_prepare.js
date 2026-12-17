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

const BEACON = `${BUILD}/pot13_beacon.ptau`;
const FINAL  = `${BUILD}/pot13_final.ptau`;

async function main() {
  console.log('Starting preparePhase2...');
  const start = Date.now();
  await snarkjs.powersOfTau.preparePhase2(BEACON, FINAL, logger);
  const elapsed = ((Date.now()-start)/1000).toFixed(1);
  console.log(`preparePhase2 complete in ${elapsed}s`);
  
  const {fd,sections} = await binFileUtils.readBinFile(FINAL,'ptau',1);
  console.log('Final ptau sections:', Object.keys(sections).join(','));
  await fd.close();
}

main().then(()=>process.exit(0)).catch(e=>{console.error('FAIL:',e.message,e.stack);process.exit(1);});
