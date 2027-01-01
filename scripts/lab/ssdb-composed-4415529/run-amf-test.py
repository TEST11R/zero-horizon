import os,subprocess,signal,time,sys
from pathlib import Path
w=Path(__file__).resolve().parent
tool='/opt/sentinelx-cloud-core/.rustup/toolchains/1.89.0-aarch64-unknown-linux-gnu/bin'
env={**os.environ,'PATH':tool+':'+os.environ['PATH'],'RUSTC':tool+'/rustc','CARGO_HOME':'/var/tmp/zh-e5-budget-eXTuel/cargo-home','CARGO_TARGET_DIR':str(w/'target'),'CARGO_INCREMENTAL':'0','CARGO_PROFILE_RELEASE_DEBUG':'0','T4_COMPOSED_A1_PROBE':str(w/'target/release/composed-client-amf')}
def headroom(p):
 f=os.statvfs(p);return int(.84*(f.f_blocks-f.f_bfree+f.f_bavail)*f.f_frsize)-(f.f_blocks-f.f_bfree)*f.f_frsize
def run(name,cmd,cwd,lim):
 start=time.monotonic()
 with (w/'evidence'/f'{name}.log').open('wb') as log:
  p=subprocess.Popen(cmd,cwd=cwd,env=env,start_new_session=True,stdout=log,stderr=log)
  try:
   while p.poll() is None:
    if any(headroom(x)<50_000_000 for x in ['/','/data']):raise RuntimeError('disk guard')
    if time.monotonic()-start>lim:raise TimeoutError('bounded time')
    time.sleep(.5)
  finally:
   if p.poll() is None:
    os.killpg(p.pid,signal.SIGTERM)
    try:p.wait(timeout=8)
    except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
 (w/'evidence'/f'{name}.exit').write_text(str(p.returncode)+'\n')
 print(name,p.returncode,flush=True)
 return p.returncode==0
cargo=tool+'/cargo'
steps=[
 ('amf-client-lock',[cargo,'generate-lockfile','--offline'],w/'client-amf',60),
 ('amf-client-build',[cargo,'build','--offline','--locked','--release','-j1'],w/'client-amf',360),
 ('amf-composed-test',[cargo,'test','--locked','--offline','--release','-p','ssdb-reception','--test','composed_legacy_80','-j1','--','--nocapture','--test-threads=1'],w/'source',360),
]
for name,cmd,cwd,lim in steps:
 if not run(name,cmd,cwd,lim):sys.exit(1)
