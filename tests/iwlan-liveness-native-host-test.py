#!/usr/bin/env python3
"""Real DUM/TCP liveness cycles; preserve handle/auth/routes, not the lease.

Only loopback peers are used. No Android, device, real credentials or identifiers.
Mutants compile in temporary directories and must fail the behavioral oracle.
"""
import importlib.util
from pathlib import Path
import resource
import subprocess
import tempfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
spec = importlib.util.spec_from_file_location('flow', APP/'tests/registration-flow-host-test.py')
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)
JNI = (APP/'jni/hamelinports_ims_jni.cpp').read_text()
DUM = ROOT/'external/resiprocate/resip/dum/ClientRegistration.cxx'
BASE = (APP/'tests/host/native/registration_flow_test.cpp').read_text().split('int main(){')[0]
PROGRAM = r'''
static void pumpFor(Fixture& f,unsigned ms=30){
 auto until=std::chrono::steady_clock::now()+std::chrono::milliseconds(ms);
 while(std::chrono::steady_clock::now()<until)f.pump();
}
static void establish(Fixture& f){
 auto registration=f.bridge.mDum->makeRegistration(NameAddr(Data(identity())),f.bridge.mProf);
 Auth auth;auth.scheme()="Digest";auth.param(p_username)="synthetic";auth.param(p_nonce)="synthetic";auth.param(p_response)="synthetic";registration->header(h_Authorizations).push_back(auth);
 Tuple target(Data(loopback()),f.proxyPort,TCP);target.mTransportKey=f.bridge.mPortCTransportKey;
 registration->setDestination(target);f.bridge.mDum->send(registration);
 auto reg=f.request(REGISTER);
 std::unique_ptr<SipMessage> response(Helper::makeResponse(*reg,200));response->header(h_To).param(p_tag)="peer";
 response->header(h_Contacts)=reg->header(h_Contacts);response->header(h_Contacts).front().param(p_expires)=600;
 response->header(h_PAssociatedUris).push_back(NameAddr(Data(identity())));
 auto route=peerAddress(f.proxyPort,"route");route.uri().param(p_lr);response->header(h_ServiceRoutes).push_back(route);
 f.outgoing.sendText(encoded(*response));auto sub=f.request(SUBSCRIBE);f.reply(*sub,true);pumpFor(f);
 check(f.bridge.mRegHandler.handle.isValid(),"initial registration handle valid");
}
static void failure(Fixture& f,const SipMessage& req,int code,bool local=false){
 std::unique_ptr<SipMessage> response(Helper::makeResponse(req,code));response->header(h_RetryAfter).value()=355;
 if(local){check(!response->isFromWire(),"synthetic local response must not be from wire");f.bridge.mRegHandler.handle->dispatch(*response);}
 else {f.outgoing.sendText(encoded(*response));pumpFor(f);}
}
int main(){
 Log::initialize(Log::OnlyExternal,Log::Crit,Data("host"));
 try {
  for(int code:{503,400,401,403,408,423,480,500,600}){
   Bridge bridge;Fixture f(bridge,loopback().c_str());gNativeProbeBridge=&bridge;establish(f);auto handle=f.bridge.mRegHandler.handle;
   check(!f.bridge.mProf->getServiceRoute().empty(),"initial service route present");auto originalExpiry=handle->whenExpires();auto routes=encoded(f.bridge.mProf->getServiceRoute().front());
   check(!f.bridge.mRegHandler.ClientRegistrationHandler::isLivenessRefresh(handle),"default handler must not opt in");
   Data call;unsigned seq=0;
   for(int cycle=0;cycle<3;cycle++){
    check(Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRefreshRegister(nullptr,nullptr,0,"",true),"production refresh bridge queues liveness command");
    auto req=f.request(REGISTER);
    if(cycle==0)call=req->header(h_CallId).value();
    check(req->header(h_CallId).value()==call,"liveness keeps registration dialog set");
    check(req->header(h_CSeq).sequence()>seq,"liveness increments CSeq");seq=req->header(h_CSeq).sequence();
    check(req->exists(h_Authorizations)&&!req->header(h_Authorizations).empty()&&encoded(req->header(h_Authorizations).front()).find("synthetic")!=std::string::npos,"authenticated request header survives");
    check(!f.bridge.mProf->getServiceRoute().empty(),"service routes survive sending probe");
    failure(f,*req,code);
    check(handle.isValid(),"answered liveness response must retain handle");
    check(handle->whenExpires()<=originalExpiry,"negative liveness proof must not extend lease");
    if(f.bridge.mProf->getServiceRoute().empty()||encoded(f.bridge.mProf->getServiceRoute().front())!=routes)std::cerr<<"ROUTE_STATE empty="<<f.bridge.mProf->getServiceRoute().empty()<<" cycle="<<cycle<<"\n";
    check(!f.bridge.mProf->getServiceRoute().empty()&&encoded(f.bridge.mProf->getServiceRoute().front())==routes,"answered liveness response must retain service routes");
    check(f.bridge.mRegHandler.failures==cycle+1&&f.bridge.mRegHandler.successes==1,"proof is not a new registration");
    check(f.bridge.mSubscribeFired,"existing reg-event subscription stays latched");
    check(!f.outgoing.receive(),"no autonomous retry, fresh REGISTER or SUBSCRIBE");
   }
   check(Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRefreshRegister(nullptr,nullptr,0,"",false),"normal renewal command queues");auto normal=f.request(REGISTER);failure(f,*normal,503);
   check(!handle.isValid(),"normal renewal keeps old terminal 503 behavior");
  }
  for(int code:{408,503}){
   Bridge bridge;Fixture f(bridge,loopback().c_str());gNativeProbeBridge=&bridge;establish(f);auto handle=f.bridge.mRegHandler.handle;Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRefreshRegister(nullptr,nullptr,0,"",true);auto req=f.request(REGISTER);failure(f,*req,code,true);
   check(!handle.isValid(),"local failure must not preserve liveness handle");
  }
  std::cout<<"PASS real DUM/TCP IWLAN liveness: "<<checks<<" checks, 3 answered cycles per status, no fresh/AKA/SA/subscribe churn\n";
 }catch(const std::exception&){std::cerr<<"FAIL liveness behavioral oracle\n";return 1;}
}
'''


def test_source(jni):
    text = BASE.replace('if (!ok) throw std::runtime_error(why);', 'if (!ok) {std::cerr<<\"CONTROL_FAILED \"<<why<<\"\\n\";throw std::runtime_error(why);}')
    text = text.replace('#include "resip/dum/ClientRegistration.hxx"', '#include "resip/dum/ClientRegistration.hxx"\n#include "resip/dum/DumCommand.hxx"')
    text = text.replace('#define LOGI', '#define LOGW(...) ((void)0)\n#define LOGI')
    extra = '''int failures=0;bool mLivenessOnly=false;
 void onFailure(ClientRegistrationHandle,const SipMessage&) override {mLivenessOnly=false;++failures;}
 int onRequestRetry(ClientRegistrationHandle,int,const SipMessage&) override {return -1;}
 void onRefreshNotSent(){throw std::runtime_error("no live handle");}
 ''' + flow.fragment(jni,'bool isLivenessRefresh(')
    text = text.replace('int successes=0;', 'int successes=0;'+extra)
    text = text.replace('struct AkaCache', 'using HamelinPortsRegHandler=RegProbe;\n'+flow.fragment(jni,'class RegistrationRefreshCommand')+';\nstruct FakeOffer {void offer(const Data&) {}};\nstruct AkaCache')
    text = text.replace('std::shared_ptr<int> mImsDecorator,mRegisterSecurityClient;', 'std::shared_ptr<int> mImsDecorator;std::shared_ptr<FakeOffer> mRegisterSecurityClient;')
    text = text.replace('    SUBSCRIPTION_METHODS', '    '+flow.fragment(jni,'bool refreshRegister(')+'\n    SUBSCRIPTION_METHODS')
    wrapper = r'''using JNIEnv=void;using jclass=void*;using jint=int;using jstring=const char*;using jboolean=bool;
#define JNI_FALSE false
#define JNI_TRUE true
static Bridge* gNativeProbeBridge;
#define BRIDGE_OR(fallback) Bridge* b=gNativeProbeBridge;if(!b||slotId!=0)return fallback
static std::string jstrUtf(JNIEnv*,jstring s){return s?s:"";}
''' + 'jboolean ' + flow.fragment(jni,'Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRefreshRegister(')
    return text+wrapper+PROGRAM


def run(label, jni=JNI, dum=None):
    with tempfile.TemporaryDirectory(prefix='ims-liveness-dum-') as directory:
        objects=[]
        if dum is not None:
            path=Path(directory);(path/'ClientRegistration.cxx').write_text(dum)
            obj=path/'registration.o'
            built=subprocess.run(['g++','-std=c++17','-DHAVE_CONFIG_H','-I'+str(flow.LIB),'-I'+str(ROOT/'external/resiprocate'),'-c',str(path/'ClientRegistration.cxx'),'-o',str(obj)],capture_output=True,text=True)
            assert built.returncode==0,'mutant must compile (details suppressed)'
            objects=[obj]
        result=flow.run(jni,test_source=test_source(jni),objects=objects)
        if label=='production':
            assert result.returncode==0,result.stderr
            print(result.stdout.strip(),flush=True)
        else:
            assert result.returncode!=0 and 'FAIL liveness behavioral oracle' in result.stderr,label+': mutant survived or invalid failure'
            print('CAUGHT '+label,flush=True)


if __name__=='__main__':
    run('production')
    source=DUM.read_text()
    controls={
      'answered-handle-destroyed':('&& mDum.mClientRegistrationHandler->isLivenessRefresh(getHandle())','&& false'),
      'normal-renewal-also-preserved':('&& mDum.mClientRegistrationHandler->isLivenessRefresh(getHandle())','&& true'),
      'local-failure-preserved':('&& msg.isFromWire()','&& true'),
      'probe-service-route-lost':('getUserProfile()->setServiceRoute(routes);',';'),
      'negative-proof-extends-lease':('// Keep the original lease, authentication, routes and refresh timer.','mExpires = Timer::getTimeSecs() + 7200;'),
      'retained-handle-not-ready':('mState = Registered;\n            mUserRefresh = false;','mState = Refreshing;\n            mUserRefresh = false;'),
    }
    for name,(old,new) in controls.items():
        assert source.count(old)==1,name
        run(name,dum=source.replace(old,new))
    old='new RegistrationRefreshCommand(mRegHandle, &mRegHandler, livenessOnly)'
    assert JNI.count(old)==1
    run('JNI-liveness-flag-lost',jni=JNI.replace(old,'new RegistrationRefreshCommand(mRegHandle, &mRegHandler, false)'))
    old='b->refreshRegister(securityClient, livenessOnly == JNI_TRUE)'
    assert JNI.count(old)==1
    run('JNI-entry-flag-lost',jni=JNI.replace(old,'b->refreshRegister(securityClient, false)'))
    print('PASS native liveness mutations 8/8',flush=True)
