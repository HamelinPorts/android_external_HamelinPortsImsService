#!/usr/bin/env python3
"""Production subscription lifecycle with real TCP, early NOTIFY and recovery."""
import hashlib
import importlib.util
import json
from pathlib import Path
import resource
import shlex
import subprocess
import tempfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
APP=Path(__file__).resolve().parents[1]
ROOT=APP.parents[2]
spec=importlib.util.spec_from_file_location('flow',APP/'tests/registration-flow-host-test.py')
flow=importlib.util.module_from_spec(spec);spec.loader.exec_module(flow)
base=(APP/'tests/host/native/registration_flow_test.cpp').read_text().split('int main(){')[0]
probe=r'''
static const char* phase="SETUP";
static void replaceHeader(std::string& wire,const std::string& field,const std::string& value){
    auto at=wire.find("\r\n"+field+":");check(at!=std::string::npos,"fixture header absent");
    auto end=wire.find("\r\n",at+2);wire.replace(at+2,end-at-2,field+": "+value);
}
static void duration(Fixture& f,unsigned ms){
    auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(ms);
    while(std::chrono::steady_clock::now()<end)f.pump();
}
static std::unique_ptr<SipMessage> registered(Fixture& f){
    auto registration=f.bridge.mDum->makeRegistration(NameAddr(Data(identity())),f.bridge.mProf);
    Tuple target(Data(loopback()),f.proxyPort,TCP);target.mTransportKey=f.bridge.mPortCTransportKey;
    registration->setDestination(target);f.bridge.mDum->send(registration);
    auto reg=f.request(REGISTER);f.reply(*reg);return f.request(SUBSCRIBE);
}
static void failRefresh(Fixture& f,ClientSubscriptionHandle live,bool withExpires=false){
    live->requestRefresh();std::unique_ptr<SipMessage> refresh;Channel* channel=nullptr;
    auto end=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!refresh&&std::chrono::steady_clock::now()<end){
        f.pump();for(auto* candidate:{&f.outgoing,&f.incoming}){
            auto message=candidate->receive();
            if(message&&message->isRequest()&&message->method()==SUBSCRIBE){refresh=std::move(message);channel=candidate;break;}
        }
    }
    check(bool(refresh),"dialog refresh must reach its selected TCP flow");
    check(refresh->header(h_To).exists(p_tag),"refresh must use the established dialog");
    std::unique_ptr<SipMessage> failure(Helper::makeResponse(*refresh,481));
    if(withExpires)failure->header(h_Expires).value()=600;
    else check(!failure->exists(h_Expires),"network 481 fixture deliberately has no Expires");
    channel->sendText(encoded(*failure));duration(f,20);
}
static void recoveryPolicy(){
    hamelinports::RegSubscriptionRetry retry;uint64_t now=100;
    for(unsigned expected:{5000u,10000u,20000u,40000u,80000u,160000u,300000u,300000u}){
        retry.terminated(now);check(retry.deadline()==now+expected,"backoff progression/cap");
        retry.terminated(now+1);check(retry.deadline()==now+expected,"duplicate termination must coalesce");
        check(!retry.due(now+expected-1)&&retry.due(now+expected),"backoff deadline gate");
        now=retry.deadline();retry.dispatched();check(!retry.pending(),"one dispatch per loss");
    }
    retry.terminated(now,600);check(retry.deadline()==now+600000,"network Retry-After is a floor");
    retry.accepted();check(!retry.pending(),"accepted NOTIFY cancels retry");
    retry.terminated(now);check(retry.deadline()==now+5000,"success resets backoff");
    retry.reset();check(!retry.due(now+1000000),"teardown cancels recovery");
}
int main(){
    Log::initialize(Log::Cout,Log::None,"subscription-race-host");
    const auto originalT1=Timer::T1;
    try{
        recoveryPolicy();
        for(unsigned order:{0u,1u,2u}){
            Bridge bridge;Fixture f(bridge,loopback().c_str());phase="REGISTER";auto sub=registered(f);f.connectIncoming();
            ClientSubscriptionHandle live;
            auto accepted=bridge.mSubHandler.onAccepted;
            bridge.mSubHandler.onAccepted=[&](ClientSubscriptionHandle h){live=h;accepted(h);};
            // Check exact pending subscription identity/Event before creating a dialog.
            if(order){
                for(const char* kind:{"call","local","event","id","from"}){
                    auto bad=inbound(*sub,NOTIFY,1,kind);
                    if(std::string(kind)=="call")replaceHeader(bad,"Call-ID","foreign");
                    if(std::string(kind)=="local"){
                        auto value=sub->header(h_From);value.param(p_tag)="foreign";replaceHeader(bad,"To",encoded(value));
                    }
                    if(std::string(kind)=="event"){
                        bridge.mDum->addClientSubscriptionHandler("presence",&bridge.mSubHandler);
                        replaceHeader(bad,"Event","presence");
                    }
                    if(std::string(kind)=="id")replaceHeader(bad,"Event","reg;id=foreign");
                    if(std::string(kind)=="from"){
                        auto value=sub->header(h_To);value.remove(p_tag);replaceHeader(bad,"From",encoded(value));
                    }
                    f.incoming.sendText(bad);f.response(f.incoming,481);
                    check(!live.isValid(),"foreign early NOTIFY must not create subscription");
                }
            }
            Timer::resetT1(1); // Accelerate the production 64*T1 initial-NOTIFY timer.
            if(order==2){
                std::unique_ptr<SipMessage> trying(Helper::makeResponse(*sub,100));
                f.outgoing.sendText(encoded(*trying));duration(f,2);
            }
            if(!order){f.reply(*sub,true);duration(f,2);}
            f.incoming.sendText(inbound(*sub,NOTIFY,2,"live"));f.response(f.incoming,200);
            check(live.isValid(),"early/late live NOTIFY reaches production acceptUpdate");
            if(order)f.reply(*sub,true);
            duration(f,140);check(!f.outgoing.receive()&&!f.incoming.receive(),"accepted initial NOTIFY must cancel 64*T1 recovery refresh");
            check(!bridge.mSubscriptionRetry.pending(),"accepted subscription has no recovery pending");
            auto foreign=inbound(*sub,NOTIFY,3,"remote");
            auto from=sub->header(h_To);from.param(p_tag)="other-notifier";
            replaceHeader(foreign,"From",encoded(from));
            f.incoming.sendText(foreign);f.response(f.incoming,481);
            phase="REFRESH";failRefresh(f,live,order==1);
            check(!bridge.mSubscribeFired&&bridge.mSubscriptionRetry.pending(),"481 refresh clears latch and schedules recovery");
            auto due=bridge.mSubscriptionRetry.deadline();
            bridge.maintainRegSubscriptionOnDum(due-1);duration(f,3);
            check(!f.outgoing.receive(),"recovery must not send before backoff");
            // A valid unrelated reg usage must not cancel this generation's retry.
            auto foreignSub=bridge.mDum->makeSubscription(peerAddress(f.proxyPort),bridge.mProf,Data("reg"));
            Tuple foreignTarget(Data(loopback()),f.proxyPort,TCP);foreignTarget.mTransportKey=bridge.mPortCTransportKey;
            foreignSub->setDestination(foreignTarget);bridge.mDum->send(foreignSub);
            auto foreignRequest=f.request(SUBSCRIBE);f.reply(*foreignRequest,true);
            f.incoming.sendText(inbound(*foreignRequest,NOTIFY,2,"other-usage"));f.response(f.incoming,200);
            auto foreignHandle=live;
            check(bridge.mSubscriptionRetry.pending()&&bridge.mSubscriptionRetry.deadline()==due,"foreign accepted usage must not reset recovery");
            bridge.mDumRun=false;bridge.maintainRegSubscriptionOnDum(due);duration(f,3);
            check(!f.outgoing.receive(),"stop cancels recovery dispatch");bridge.mDumRun=true;
            bridge.mRegHandleValid=false;bridge.maintainRegSubscriptionOnDum(due);duration(f,3);
            check(!f.outgoing.receive(),"recovery requires a current registration");bridge.mRegHandleValid=true;
            bridge.mRegHandler.handle->requestRefresh();auto reg=f.request(REGISTER);f.reply(*reg);duration(f,3);
            check(!f.outgoing.receive(),"REGISTER renewal must not bypass pending backoff");
            phase="RECOVER";bridge.maintainRegSubscriptionOnDum(due);auto next=f.request(SUBSCRIBE);
            check(next->header(h_CallId).value()!=sub->header(h_CallId).value()&&
                  next->header(h_From).param(p_tag)!=sub->header(h_From).param(p_tag),"recovery must create a new subscription key");
            check(!next->header(h_To).exists(p_tag),"recovery must send initial, not refresh SUBSCRIBE");
            check(next->header(h_Event).value()=="reg"&&next->header(h_Expires).value()==600000,"recovery preserves reg request policy");
            check(bridge.mSubscribeFired&&!bridge.mSubscriptionRetry.pending(),"recovery dispatch consumes retry once");
            bridge.maintainRegSubscriptionOnDum(due+1000000);duration(f,3);
            check(!f.outgoing.receive(),"no overlapping retry dispatch");
            f.reply(*next,true);f.incoming.sendText(inbound(*next,NOTIFY,2,"recovered"));f.response(f.incoming,200);
            duration(f,10);check(!bridge.mSubscriptionRetry.pending(),"recovery completes with NOTIFY 200");
            bridge.mSubHandler.onLost(foreignHandle,0);
            check(bridge.mSubscribeFired&&!bridge.mSubscriptionRetry.pending(),"foreign termination must not replace current subscription");
            foreignHandle->end(true);
            bridge.mSubHandler.onLost(ClientSubscriptionHandle::NotValid(),0);
            check(bridge.mSubscribeFired&&!bridge.mSubscriptionRetry.pending(),"invalid old callback must not replace current subscription");
            f.incoming.sendText(inbound(*sub,NOTIFY,4,"retired"));f.response(f.incoming,481);
            phase="REFRESH";failRefresh(f,live,order==1);check(bridge.mSubscriptionRetry.pending(),"second real loss schedules again");
            bridge.mSubscriptionRetry.reset();bridge.mSubscriptionRetry.terminated(0);
            phase="AUTOMATIC_POLL";auto automatically=f.request(SUBSCRIBE);
            check(automatically->header(h_CallId).value()!=next->header(h_CallId).value(),"production loop hook must dispatch recovery");
            bridge.mSubscriptionRetry.terminated(Timer::getTimeMs());
            bridge.tearDown();check(!bridge.mSubscriptionRetry.pending(),"DUM teardown cancels pending retry");
            Timer::resetT1(originalT1);
        }
        std::cout<<"PASS subscription race/recovery: "<<checks<<" assertions; 200-first, NOTIFY-first, provisional-first; live TCP 481 refresh and fresh retry\n";
    }catch(const std::exception& e){Timer::resetT1(originalT1);std::cerr<<"FAIL "<<phase<<" "<<e.what()<<"\n";return 1;}
}
'''

def compile_dialog_set(work, source):
    options=[]
    for line in (flow.LIB/'resip/dum/CMakeFiles/dum.dir/flags.make').read_text().splitlines():
        if line.startswith(('CXX_DEFINES =','CXX_INCLUDES =','CXX_FLAGS =')):options+=shlex.split(line.split('=',1)[1])
    p=work/'dialog-set.cxx';p.write_text(source);obj=work/'dialog-set.o'
    result=subprocess.run(['g++',*options,'-std=c++17','-c',str(p),'-o',str(obj)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    return obj


def legacy_reproduction(work):
    snapshot=ROOT/'claude/logs/20261123-367-r18-host/r18-input-r17b'
    legacy_app=snapshot/'packages/apps/HamelinPortsImsService'
    spec=importlib.util.spec_from_file_location('legacy_flow',legacy_app/'tests/registration-flow-host-test.py')
    legacy=importlib.util.module_from_spec(spec);spec.loader.exec_module(legacy)
    legacy.ROOT=ROOT
    old_ds=(snapshot/'external/resiprocate/resip/dum/DialogSet.cxx').read_text()
    r16=json.loads((ROOT/'claude/logs/20261123-367-r17-host/r17-input-r16/manifest.json').read_text())
    assert hashlib.sha256(old_ds.encode()).hexdigest()==r16['external/resiprocate/resip/dum/DialogSet.cxx']
    r16_app=ROOT/'claude/logs/20261123-367-r17-host/r17-input-r16/packages/apps/HamelinPortsImsService/jni/hamelinports_ims_jni.cpp'
    for key in ('class HamelinPortsSubHandler','mRegHandler.onPublicIdentity = [this]'):
        assert legacy.fragment(legacy.SOURCE,key)==legacy.fragment(r16_app.read_text(),key)
    fixture=(legacy_app/'tests/host/native/registration_flow_test.cpp').read_text().split('int main(){')[0]
    fixture+=probe.split('static void recoveryPolicy(){')[0]
    fixture+=r''' 
int main(){
    Log::initialize(Log::Cout,Log::None,"legacy-subscription-race");auto previous=Timer::T1;
    try{
        Bridge bridge;Fixture f(bridge,loopback().c_str());auto sub=registered(f);f.connectIncoming();
        f.incoming.sendText(inbound(*sub,NOTIFY,2,"early"));f.response(f.incoming,481);
        Timer::resetT1(1);f.reply(*sub,true);
        std::unique_ptr<SipMessage> refresh;Channel* channel=nullptr;
        auto end=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        while(!refresh&&std::chrono::steady_clock::now()<end){
            f.pump();for(auto* candidate:{&f.outgoing,&f.incoming}){
                auto message=candidate->receive();
                if(message&&message->isRequest()&&message->method()==SUBSCRIBE){refresh=std::move(message);channel=candidate;break;}
            }
        }
        check(bool(refresh),"legacy initial-NOTIFY timer must send early refresh");
        std::unique_ptr<SipMessage> failure(Helper::makeResponse(*refresh,481));
        check(!failure->exists(h_Expires),"legacy 481 fixture has no Expires");channel->sendText(encoded(*failure));
        duration(f,130);check(bridge.mSubscribeFired,"legacy termination leaves latch set");
        check(!f.outgoing.receive()&&!f.incoming.receive(),"legacy app never sends fresh subscription");
        Timer::resetT1(previous);std::cout<<"PASS legacy r16/r17b reproduction: early NOTIFY 481; 64*T1 refresh; network 481 without Expires; latched without recovery\n";
    }catch(const std::exception& e){Timer::resetT1(previous);std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
}
'''
    obj=compile_dialog_set(work,old_ds)
    r=legacy.run(legacy.SOURCE,test_source=fixture,objects=[obj])
    assert r.returncode==0,r.stderr
    print(r.stdout.strip(),flush=True)

def main():
    fixture=base+probe
    result=flow.run(flow.SOURCE,test_source=fixture)
    assert result.returncode==0,result.stderr
    print(result.stdout.strip(),flush=True)
    ds=(ROOT/'external/resiprocate/resip/dum/DialogSet.cxx').read_text()
    mutations={
        'early-notify-guard-restored':('(mState == Initial || mState == ReceivedProvisional)','false'),
        'early-event-identity-omitted':('request.header(h_Event).value() == initial->header(h_Event).value()','true'),
        'early-event-id-omitted':('request.header(h_Event).exists(p_id) == initial->header(h_Event).exists(p_id) &&\n                    (!request.header(h_Event).exists(p_id) ||\n                     request.header(h_Event).param(p_id) == initial->header(h_Event).param(p_id))','true'),
    }
    with tempfile.TemporaryDirectory(prefix='ims-subscription-race-') as temporary:
        work=Path(temporary)
        legacy_reproduction(work)
        current_client=(ROOT/'external/resiprocate/resip/dum/ClientSubscription.cxx').read_text()
        assert current_client.count('!handler->handlesSubscriptionRecovery()')==1
        obj=compile_dialog_set(work,current_client.replace('!handler->handlesSubscriptionRecovery()','true'))
        r=flow.run(flow.SOURCE,test_source=fixture,objects=[obj])
        assert r.returncode!=0 and 'FAIL ' in r.stderr,'481 positive-Expires automatic restart bypassed bounded recovery'
        print('CAUGHT 481-auto-restart-bypasses-app-recovery',flush=True)
        for name,(before,after) in mutations.items():
            assert ds.count(before)==1,name
            obj=compile_dialog_set(work,ds.replace(before,after))
            r=flow.run(flow.SOURCE,test_source=fixture,objects=[obj])
            assert r.returncode!=0 and 'FAIL ' in r.stderr,name
            print('CAUGHT',name,flush=True)
    controls={
        'production-recovery-loop-omitted':('                        maintainRegSubscriptionOnDum();',''),
        'foreign-termination-not-filtered':('if (!h.isValid() || h->getAppDialogSet()->getDialogSetId() != mRegSubscriptionId) return;', 'if (!h.isValid()) return;'),
        'foreign-acceptance-not-filtered':('h.isValid() && h->getAppDialogSet()->getDialogSetId() == mRegSubscriptionId', 'h.isValid()'),
        'termination-latch-not-reset':('mSubscribeFired = false;\n                mSubscriptionRetry.terminated','mSubscriptionRetry.terminated'),
        'recovery-poll-not-dispatched':('if (sendRegSubscriptionOnDum(mPublicIdentity)) return;','return;'),
        'recovery-ignores-backoff':('!mSubscriptionRetry.due(now)','!mSubscriptionRetry.pending()'),
        'register-renewal-bypasses-backoff':('&& !mSubscriptionRetry.pending()',''),
    }
    for name,(before,after) in controls.items():
        assert flow.SOURCE.count(before)==1,name
        r=flow.run(flow.SOURCE.replace(before,after),test_source=fixture)
        assert r.returncode!=0 and 'FAIL ' in r.stderr,name
        print('CAUGHT',name,flush=True)
    policy=(APP/'jni/reg_subscription_retry.h').read_text()
    for name,before,after in [
        ('backoff-cap-removed','300000u','600000u'),
        ('retry-after-floor-ignored','std::max<uint64_t>(mDelay, uint64_t(retryAfterSeconds) * 1000)','mDelay')]:
        assert policy.count(before)==1,name
        r=flow.run(flow.SOURCE,test_source=fixture,retry_header=policy.replace(before,after))
        assert r.returncode!=0 and 'FAIL ' in r.stderr,name
        print('CAUGHT',name,flush=True)
    print('PASS subscription lifecycle mutations: 13/13',flush=True)

if __name__=='__main__':main()
