import os,subprocess,signal,time,sys
from pathlib import Path
w=Path(__file__).resolve().parent
tool='/opt/sentinelx-cloud-core/.rustup/toolchains/1.89.0-aarch64-unknown-linux-gnu/bin'
env={**os.environ,'PATH':tool+':'+os.environ['PATH'],'RUSTC':tool+'/rustc','CARGO_HOME':'/var/tmp/zh-e5-budget-eXTuel/cargo-home','CARGO_TARGET_DIR':str(w/'target'),'CARGO_INCREMENTAL':'0','CARGO_PROFILE_RELEASE_DEBUG':'0'}
def disk():
 return [(p,f'{(f.f_blocks-f.f_bfree)*f.f_frsize}',str(f.f_bavail*f.f_frsize),int(.84*((f.f_blocks-f.f_bfree+f.f_bavail)*f.f_frsize))-(f.f_blocks-f.f_bfree)*f.f_frsize) for p in ['/','/data'] if (f:=os.statvfs(p))]
def run():
 with (w/'evidence/pair-build.log').open('wb') as f:
  p=subprocess.Popen([tool+'/cargo','build','--locked','--offline','--release','-p','ssdb-reception','--bin','ssdb','--bin','ssdb-legacy-stage','-j1'],cwd=w/'source',env=env,start_new_session=True,stdout=f,stderr=f)
  try:
   for _ in range(1500):
    if p.poll() is not None:break
    d=disk()
    if any(x[3]<50_000_000 for x in d):raise RuntimeError('guard threshold '+str(d))
    time.sleep(0.5)
   else:raise TimeoutError('build time limit')
  finally:
   if p.poll() is None:
    os.killpg(p.pid,signal.SIGTERM)
    try:p.wait(timeout=8)
    except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
  return p.returncode
try:rc=run()
except Exception as e:print(str(e));rc=1
(w/'evidence/pair-build.exit').write_text(str(rc)+'\n')
print('pair-build',rc,disk())
sys.exit(rc)
