#!/usr/bin/env python3
"""Exercise accepted event metadata with the real vendored SDP parser."""
from pathlib import Path
import subprocess,tempfile
APP=Path(__file__).resolve().parents[1];ROOT=APP.parents[2];RESIP=ROOT/'external/resiprocate';BUILD=Path('/tmp/hamelinports-367-dum-host')
source=(APP/'jni/hamelinports_ims_jni.cpp').read_text()
def fragment(s,marker):
 start=s.index(marker);o=s.index('{',start);e=o+1;depth=1
 while depth:depth+=(s[e]=='{')-(s[e]=='}');e+=1
 return s[start:e]
import re
call=re.search(r'env->CallVoidMethod\(listener.get\(\), gIds.callAnswer,[\s\S]*?\);',source).group()
helpers='\n'.join(fragment(source,m)+(';' if m.startswith('struct ') else '') for m in ['struct NegotiatedEvents','static int eventMask(', 'template <class Medium> static NegotiatedEvents negotiatedEvents('])
probe=r'''
#include "resip/stack/SdpContents.hxx"
#include "rutil/Log.hxx"
#include <stdexcept>
#include <iostream>
#include <string>
#include <arpa/inet.h>
HELPERS
NegotiatedEvents emit(NegotiatedEvents events) {
 using jint=int;
 struct Env { NegotiatedEvents captured; void CallVoidMethod(int,int,const char*,int,int,int,int,const char*,const char*,int pt,int rate,int mask){captured={pt,rate,mask};} } storage;
 Env* env=&storage;struct {int get(){return 1;}} listener;struct {int callAnswer=1;} gIds;
 const char *jIp="",*jName="AMR-WB",*jFmtp="";int audioPort=4000,audioRtcpPort=4001,audioPt=96,audioRate=16000;
 CALL
 return storage.captured;
}
int checks=0;void check(bool b){++checks;if(!b)throw std::runtime_error("event metadata assertion "+std::to_string(checks));}
resip::SdpContents parse(std::string s){resip::HeaderFieldValue h(s.data(),s.size());resip::SdpContents out(h,resip::Mime("application","sdp"));out.session();return resip::SdpContents(out);}
std::string body(int pt,int clock,const std::string& fmtp="0-15",int port=4000){
 in_addr addr{};addr.s_addr=htonl(INADDR_LOOPBACK);std::string loop=inet_ntoa(addr);
 return "v=0\r\no=- 1 1 IN IP4 "+loop+"\r\ns=-\r\nc=IN IP4 "+loop+"\r\nt=0 0\r\nm=audio "+std::to_string(port)+" RTP/AVP 96"+(pt?" "+std::to_string(pt):"")+"\r\na=rtpmap:96 AMR-WB/16000\r\n"+(pt?"a=rtpmap:"+std::to_string(pt)+" telephone-event/"+std::to_string(clock)+"\r\n"+(fmtp=="absent"?"":"a=fmtp:"+std::to_string(pt)+" "+fmtp+"\r\n"):"");
}
NegotiatedEvents select(const std::string& p,const std::string& l,bool remote=false,int speech=96){auto peer=parse(p),local=parse(l);return negotiatedEvents(peer.session().media().front(),&local.session().media().front(),remote,speech);}
int main(){resip::Log::initialize(resip::Log::Cout,resip::Log::None,"events");try{
 for(int rate:{8000,16000}){auto e=select(body(113,rate),body(113,rate));check(e.pt==113&&e.rate==rate&&e.mask==0xfff);auto delivered=emit(e);check(delivered.pt==e.pt&&delivered.rate==e.rate&&delivered.mask==e.mask);e=select(body(113,rate),body(113,rate),true);check(e.pt==113&&e.rate==rate);}
 check(select(body(0,0),body(97,16000)).pt==0);check(select(body(113,16000),body(97,16000)).pt==0);
 check(select(body(113,8000),body(113,16000)).pt==0);check(select(body(113,16000,"0-15",0),body(113,16000)).pt==0);
 check(select(body(113,16000),body(113,16000,"0-15",0)).pt==0);
 check(select(body(113,16000,"1-3"),body(113,16000,"2-4")).mask==12);
 check(select(body(113,16000,"0-15"),body(113,16000,"absent")).mask==0xfff);
 check(select(body(113,16000,"1-3"),body(113,16000,"4-6")).pt==0);
 check(select(body(113,16000),body(113,16000),false,113).pt==0);
 check(select(body(95,16000),body(95,16000)).pt==0);check(select(body(113,16001),body(113,16001)).pt==0);
 for(const char* bad:{"1,","4-2","a","1-999"})check(eventMask(resip::Data(bad))==0);
 auto a=body(113,16000);auto pos=a.find("telephone-event/16000");a.replace(pos,21,"telephone-event/16000/2");check(select(a,body(113,16000)).pt==0);
 std::cout<<"PASS accepted event metadata assertions="<<checks<<"\n";
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
'''
mutants={
 'jni-event-payload-lost':('(jint)events.pt','(jint)0'),
 'jni-event-clock-lost':('(jint)events.rate','(jint)0'),
 'jni-event-mask-lost':('(jint)events.mask','(jint)0'),
 'answer-omission-uses-offer':('const auto& answer = remoteOffer ? *local : peer;','const auto& answer = *local;'),
 'payload-mismatch-admitted':('offered.payloadType() != pt ||','false ||'),
 'clock-mismatch-admitted':('offered.getRate() != rate','false'),
 'mask-intersection-omitted':('eventMask(accepted.parameters()) & eventMask(offered.parameters())','eventMask(accepted.parameters())'),
 'speech-payload-used':('pt == speechPt','false'),
 'nonintegral-clock':('(rate != 8000 && rate != 16000)','false'),
 'rejected-media':('peer.port() == 0 || local->port() == 0','false'),
}
def run(m=None):
 with tempfile.TemporaryDirectory(prefix='ims-event-native-') as tmp:
  d=Path(tmp);h=helpers;c=call
  if m:
   if m[0] in h:h=h.replace(*m)
   else:assert m[0] in c;c=c.replace(*m)
  (d/'probe.cpp').write_text(probe.replace('HELPERS',h).replace('CALL',c))
  p=subprocess.run(['g++','-std=c++17','-DHAVE_CONFIG_H','-I'+str(BUILD),'-I'+str(RESIP),str(d/'probe.cpp'),str(BUILD/'resip/stack/libresip.a'),str(BUILD/'rutil/librutil.a'),str(BUILD/'rutil/dns/ares/libresipares.a'),'-lpthread','-ldl','-o',str(d/'probe')],capture_output=True,text=True);assert p.returncode==0,p.stderr
  p=subprocess.run([str(d/'probe')],capture_output=True,text=True);assert p.returncode in [0,1],p.stderr;return p
p=run();assert p.returncode==0,p.stderr;print(p.stdout.strip())
for n,m in mutants.items():
 p=run(m);assert p.returncode==1,'mutation survived: '+n;print('CAUGHT:',n)
print('PASS event metadata mutation controls='+str(len(mutants)))
