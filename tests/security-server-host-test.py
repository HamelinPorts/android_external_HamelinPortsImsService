#!/usr/bin/env python3
from pathlib import Path
import argparse,subprocess,tempfile,os,json,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
r=Path(__file__).resolve().parents[4];app=r/'packages/apps/HamelinPortsImsService';lib=Path('/tmp/hamelinports-367-dum-host')
p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');p.add_argument('--mutants',action='store_true');a=p.parse_args()
native=(app/'jni/hamelinports_ims_jni.cpp').read_text()
def fragment(s,marker):
 start=s.index(marker);end=s.index('{',start)+1;depth=1
 while depth:depth+=(s[end]=='{')-(s[end]=='}');end+=1
 return s[start:end]
probe=(app/'tests/host/native/security_server_test.cpp').read_text()
probe=probe.replace('INSPECT_FUNCTION',fragment(native,'static hamelinports::SecuritySelection inspectSecurityServer('))
handler=native[native.index('class HamelinPortsRegHandler'):]
probe=probe.replace('ON_FAILURE',fragment(handler,'void onFailure(').replace('resip::ClientRegistrationHandle','int').replace(' override',''))
probe=probe.replace('INSTALL_SECURITY_CALLBACK',fragment(native,'mRegHandler.securityRejected = [this]')+';')
with tempfile.TemporaryDirectory(prefix='r25-security-server-') as td:
 t=Path(td);(t/'probe.cpp').write_text(probe);header=(app/'jni/security_server.h').read_text()
 def run():
  flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if a.sanitize else []
  command=['g++','-std=c++17','-O1','-g','-DHAVE_CONFIG_H',*flags,'-I'+str(t),'-I'+str(app/'jni'),'-I'+str(lib),'-I'+str(r/'external/resiprocate'),str(t/'probe.cpp')]
  command += [str(lib/x) for x in ['resip/stack/libresip.a','rutil/librutil.a','rutil/dns/ares/libresipares.a']]+['-lpthread','-ldl','-o',str(t/'test')]
  s=subprocess.run(command,capture_output=True,text=True);assert s.returncode==0,s.stderr
  return subprocess.run([str(t/'test')],capture_output=True,text=True,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=1','UBSAN_OPTIONS':'halt_on_error=1'})
 (t/'security_server.h').write_text(header);s=run();assert s.returncode==0,s.stderr;print(s.stdout,end='')
 if a.mutants:
  cases=[('q-range','if(!secPreference(t,q,result))good=false;','if(false)good=false;'),('first-only','size_t current=index++;','size_t current=index++;if(current)break;'),('lowest-q','if(q>result.q)','if(result.q<0 || q<result.q)'),('missing-is-zero','result.reject(f,SecError::MISSING);return false;','result.reject(f,SecError::ZERO);return false;'),('zero-accepted','if(n==0)','if(false)'),('spi-range-lost','if(n>max)','if(false)'),('unsupported-algorithm','if(alg!="hmac-md5-96"&&alg!="hmac-sha-1-96")','if(false)'),('unsupported-encryption','if(secParam(t,"ealg",v)&&secLower(v)!="null")','if(false)'),('tied-best-accepted','if(tied){','if(false){'),('resource-limit','if(tokens.size()>64)','if(false)'),('duplicate-spi','if(c&&c==s)','if(false)'),('duplicate-port','if(pc&&pc==ps)','if(false)')]
  for label,before,after in cases:
   assert header.count(before)==1,label;(t/'security_server.h').write_text(header.replace(before,after));s=run();assert s.returncode!=0,label
  for label,before,after in [('missing-error-propagation','securityRejected(response)','false'),('fallback-selection-skipped','!inspectSecurityServer(response).valid','false'),('cached-error-ignored','mAkaCache.securityServerInvalid || ','')]:
   assert probe.count(before)==1,label
   (t/'security_server.h').write_text(header);(t/'probe.cpp').write_text(probe.replace(before,after))
   assert run().returncode!=0,label
  print(json.dumps(dict(result='PASS',mutants_killed=len(cases)+3)))
