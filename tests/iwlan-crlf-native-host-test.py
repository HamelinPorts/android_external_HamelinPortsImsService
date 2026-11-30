#!/usr/bin/env python3
"""Actual JNI/Bridge/DUM TCP CRLF bytes, registered-flow identity and no reconnect."""
from pathlib import Path
import importlib.util
import subprocess
import tempfile

APP=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('native_live',APP/'tests/iwlan-liveness-native-host-test.py')
base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
JNI=(APP/'jni/hamelinports_ims_jni.cpp').read_text()
HEADER=(APP/'jni/registered_keepalive_flow.h').read_text()
DUM=base.ROOT/'external/resiprocate/resip/dum/DialogUsageManager.cxx'
PROGRAM=r'''
static std::string raw(Fixture& f,int fd,size_t wanted){
 std::string bytes;auto until=std::chrono::steady_clock::now()+std::chrono::seconds(2);
 while(bytes.size()<wanted&&std::chrono::steady_clock::now()<until){f.pump();char buf[128];int n=recv(fd,buf,sizeof(buf),MSG_DONTWAIT);if(n>0)bytes.append(buf,n);}
 check(bytes.size()==wanted,"raw keepalive byte count");return bytes;
}
static void configure(bool enabled){Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeConfigureIwlanKeepalive(nullptr,nullptr,0,enabled);}
static void sendPing(int seq){check(Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSendKeepalive(nullptr,nullptr,0,seq),"JNI queues ping");}
int main(){
 Log::initialize(Log::OnlyExternal,Log::Crit,Data("host"));
 try {
  Bridge bridge;Fixture f(bridge,loopback().c_str());gNativeProbeBridge=&bridge;configure(true);establish(f);
  int registeredFd=f.outgoing.fd;
  for(int seq=1;seq<=3;seq++){
   sendPing(seq);check(raw(f,registeredFd,4)=="\r\n\r\n","double CRLF on registered socket");
   check(bridge.events.back()==std::make_pair(seq,1),"send callback has current sequence");
   f.outgoing.sendText("\r\n");pumpFor(f);
   check(bridge.events.back()==std::make_pair(seq,2),"single CRLF reaches DUM observer and JNI boundary");
  }
  check(bridge.events.size()==6,"three sends and exactly three pongs");
  f.outgoing.sendText("\r\n");pumpFor(f);check(bridge.events.size()==6,"unsolicited duplicate pong ignored");
  f.outgoing.sendText("\r\n\r\n");check(raw(f,registeredFd,2)=="\r\n","peer ping answered");
  check(bridge.events.size()==6,"peer ping cannot impersonate pong");
  f.connectIncoming();pumpFor(f);sendPing(4);check(raw(f,registeredFd,4)=="\r\n\r\n","next ping stays on client flow");
  size_t before=bridge.events.size();f.incoming.sendText("\r\n");pumpFor(f);
  check(bridge.events.size()==before,"pong on accepted reverse socket rejected");
  f.outgoing.sendText("\r\n");pumpFor(f);check(bridge.events.back()==std::make_pair(4,2),"correct flow pong accepted");
  hamelinports::RegisteredKeepaliveFlow state;Tuple source(Data(loopback()),f.proxyPort,TCP);source.mFlowKey=17;source.mTransportKey=9;Tuple target;
  state.registered(true,source,9,f.proxyPort);check(state.ping(1,target),"protected flow positive control");
  Tuple wrong=source;wrong.mFlowKey=18;check(!state.pong(wrong),"same address but wrong socket rejected");
  wrong=source;wrong.mTransportKey=10;check(!state.pong(wrong),"wrong transport rejected");
  check(state.pong(source)==1,"original socket still accepted after wrong pongs");
  state.registered(true,source,9,f.proxyPort+1);check(!state.ping(2,target),"unprotected peer port rejected");
  state.registered(true,source,10,f.proxyPort);check(!state.ping(2,target),"wrong registered client transport rejected");
  source.setType(UDP);state.registered(true,source,9,f.proxyPort);check(!state.ping(2,target),"UDP cannot be a CRLF flow");
  configure(false);before=bridge.events.size();check(!Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSendKeepalive(nullptr,nullptr,0,9),"LTE native guard blocks ping");pumpFor(f);check(bridge.events.size()==before,"disabled mode has no native callbacks");
  configure(true);close(f.outgoing.fd);f.outgoing.fd=-1;pumpFor(f,50);
  sendPing(5);pumpFor(f,100);check(f.outgoing.fd==-1,"keepalive must never create replacement connection");
  std::cout<<"PASS real CRLF registered-flow/JNI: "<<checks<<" checks\n";
 }catch(const std::exception&){std::cerr<<"FAIL CRLF behavioral oracle\n";return 1;}
}
'''

def source(jni):
 text=base.test_source(jni).split('int main(){')[0]
 text='#include "resip/stack/ExtensionParameter.hxx"\n#include "registered_keepalive_flow.h"\n#include "resip/stack/KeepAliveMessage.hxx"\n'+text
 text=text.replace('struct Bridge {','''struct Bridge {
 hamelinports::RegisteredKeepaliveFlow mKeepaliveFlow;
 std::vector<std::pair<int,int>> events;
 void upcallKeepalive(int seq,int event){events.emplace_back(seq,event);}
 '''+base.flow.fragment(jni,'void configureIwlanKeepalive(')+'\n'+base.flow.fragment(jni,'bool sendKeepalive('))
 text=text.replace('using HamelinPortsRegHandler=RegProbe;',base.flow.fragment(jni,'class KeepaliveCommand')+';\nusing HamelinPortsRegHandler=RegProbe;')
 text=text.replace('int failures=0;bool mLivenessOnly=false;','int failures=0;bool mLivenessOnly=false;std::function<void(const SipMessage&)> onKeepaliveRegistration;')
 text=text.replace('handle=h;++successes;','if(onKeepaliveRegistration)onKeepaliveRegistration(response);handle=h;++successes;')
 hook=base.flow.fragment(jni,'mRegHandler.onKeepaliveRegistration = [this]')+';\n'+base.flow.fragment(jni,'mDum->setKeepalivePongObserver([this]')+');'
 text=text.replace('mProf=std::make_shared<MasterProfile>();mDum->setMasterProfile(mProf);','mProf=std::make_shared<MasterProfile>();mDum->setMasterProfile(mProf);\n'+hook)
 wrapper='''\n#define BRIDGE_OR_VOID() Bridge* b=gNativeProbeBridge;if(!b||slotId!=0)return
'''
 wrapper+='void '+base.flow.fragment(jni,'Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeConfigureIwlanKeepalive(')+'\n'
 wrapper+='jboolean '+base.flow.fragment(jni,'Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSendKeepalive(')+'\n'
 return text+wrapper+PROGRAM


def run(label,jni=JNI,header=HEADER,dum=None):
 with tempfile.TemporaryDirectory(prefix='ims-crlf-native-') as d:
  work=Path(d);objects=[]
  if dum is not None:
   (work/'dum.cxx').write_text(dum);obj=work/'dum.o'
   r=subprocess.run(['g++','-std=c++17','-DHAVE_CONFIG_H','-I'+str(base.flow.LIB),'-I'+str(base.ROOT/'external/resiprocate'),'-c',str(work/'dum.cxx'),'-o',str(obj)],capture_output=True,text=True)
   assert r.returncode==0,'DUM mutant must compile (details suppressed)'
   objects=[obj]
  # flow.run's include root is the app JNI directory; replace the helper in the TU
  # so mutants never rewrite production files or depend on include search ordering.
  text=source(jni).replace('#include "registered_keepalive_flow.h"',header)
  result=base.flow.run(jni,test_source=text,objects=objects)
  if label=='production':
   assert result.returncode==0,result.stderr
   print(result.stdout.strip(),flush=True)
  else:
   assert result.returncode!=0 and 'FAIL CRLF behavioral oracle' in result.stderr,label+': mutant survived or failed outside oracle'
   print('CAUGHT '+label,flush=True)

if __name__=='__main__':
 run('production')
 mutants={
  'ping-wrong-socket':('target = mFlow;','target = mFlow; ++target.mFlowKey;'),
  'new-socket-allowed':('target.onlyUseExistingConnection = true;','target.onlyUseExistingConnection = false;'),
  'wrong-socket-pong':('|| source.mFlowKey != mFlow.mFlowKey','|| false'),
  'wrong-transport-pong':('|| source.mTransportKey != mFlow.mTransportKey','|| false'),
  'protected-port-guard':('source.getPort() == protectedServerPort','true'),
  'registered-transport-guard':('source.mTransportKey == clientTransport','true'),
  'UDP-ping-allowed':('source.getType() == resip::TCP','true'),
 }
 for name,(old,new) in mutants.items():
  assert old in HEADER,name;run(name,header=HEADER.replace(old,new))
 old='if (!mStarted || !mDum || !mIwlanKeepalive.load()) return false;'
 assert old in JNI;run('LTE-native-guard',jni=JNI.replace(old,'if (!mStarted || !mDum) return false;'))
 # The per-stack observer must receive actual parser-generated single-CRLF events.
 old='if (mKeepalivePongObserver) mKeepalivePongObserver(pong->getFlow());'
 assert old in DUM.read_text();run('DUM-pong-observer-lost',dum=DUM.read_text().replace(old,';'))
 print('PASS CRLF native mutations 9/9',flush=True)
