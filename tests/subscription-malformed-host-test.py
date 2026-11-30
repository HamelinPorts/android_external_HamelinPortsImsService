#!/usr/bin/env python3
"""Compare actual r16 and observed DUM TCP output, keeping wire data in memory."""
import importlib.util
import hashlib
import json
import resource
import shlex
import subprocess
import tempfile
from pathlib import Path

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
spec = importlib.util.spec_from_file_location('flow', APP/'tests/registration-flow-host-test.py')
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)
fixture = (APP/'tests/host/native/registration_flow_test.cpp').read_text().split('int main(){')[0]
fixture += r'''
static void replaceAll(std::string& value, const std::string& before, const std::string& after) {
    size_t at=0;
    while((at=value.find(before,at))!=std::string::npos){value.replace(at,before.size(),after);at+=after.size();}
}
static void replaceHeader(std::string& wire, const std::string& name, const std::string& value) {
    auto at=wire.find("\r\n"+name+":");check(at!=std::string::npos,"fixture header absent");
    auto end=wire.find("\r\n",at+2);wire.replace(at+2,end-at-2,name+": "+value);
}
int main(){
    Log::initialize(Log::Cout,Log::None,"subscription-malformed-host");
    try {
        unsigned index=0;
        for(auto method:{NOTIFY,SUBSCRIBE}) for(const auto& field:{"Event","Subscription-State","From","To","Call-ID"}) {
            Bridge bridge;Fixture f(bridge,loopback().c_str());
            auto reg=bridge.mDum->makeRegistration(NameAddr(Data(identity())),bridge.mProf);
            Tuple target(Data(loopback()),f.proxyPort,TCP);target.mTransportKey=bridge.mPortCTransportKey;
            reg->setDestination(target);bridge.mDum->send(reg);auto registration=f.request(REGISTER);f.reply(*registration);
            auto sub=f.request(SUBSCRIBE);f.reply(*sub,true);f.connectIncoming();
            for(int i=0;i<20;++i)f.pump();
            // Prove the subscription is live before each hostile input.
            f.incoming.sendText(inbound(*sub,NOTIFY,1,"valid"));f.response(f.incoming,200);
            auto raw=inbound(*sub,NOTIFY,2,"hostile");
            if(method==SUBSCRIBE){replaceAll(raw,"NOTIFY ","SUBSCRIBE ");replaceAll(raw," NOTIFY\r\n"," SUBSCRIBE\r\n");}
            const std::string name(field);
            if(name=="Event")replaceHeader(raw,name,"reg;id=\"unterminated");
            if(name=="Subscription-State")replaceHeader(raw,name,"active;retry-after=broken");
            if(name=="From" || name=="To") {
                auto value=encoded(name=="From"?sub->header(h_To):sub->header(h_From));
                const auto tag=value.find(";tag=");if(tag!=std::string::npos)value.resize(tag);
                replaceHeader(raw,name,value+";tag=\"unterminated");
            }
            if(name=="Call-ID")replaceHeader(raw,name,encoded(sub->header(h_CallId).value())+";from-tag=\"unterminated");
            // Ensure the named lazy header really throws on first access.
            std::unique_ptr<SipMessage> probe(SipMessage::make(Data(raw)));
            bool threw=!probe; // Basic validation may reject the header earlier.
            try {
                if(probe) {
                    if(name=="Event")(void)probe->header(h_Event).value();
                    if(name=="Subscription-State")(void)probe->header(h_SubscriptionState).value();
                    if(name=="From")(void)probe->header(h_From).param(p_tag);
                    if(name=="To")(void)probe->header(h_To).param(p_tag);
                    if(name=="Call-ID")(void)probe->header(h_CallId).value();
                }
            } catch(const BaseException&){threw=true;}
            if(!threw)throw std::runtime_error(std::string("fixture not malformed: ")+field);
            f.incoming.sendText(raw);
            std::string bytes;char buffer[8192];
            const auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
            while(std::chrono::steady_clock::now()<end){
                f.pump();int n;while((n=recv(f.incoming.fd,buffer,sizeof(buffer),MSG_DONTWAIT))>0)bytes.append(buffer,n);
            }
            // Canonicalize ONLY independently generated request echo values.
            // All response bytes (including status/body/header order) remain compared.
            replaceAll(bytes,encoded(sub->header(h_CallId).value()),"<request-call-id>");
            replaceAll(bytes,encoded(sub->header(h_From).param(p_tag)),"<request-local-tag>");
            replaceAll(bytes,":"+std::to_string(f.proxyPort),":<request-proxy-port>");
            replaceAll(bytes,":"+std::to_string(bridge.mUePortS),":<request-server-port>");
            std::cout<<++index<<":"<<bytes.size()<<":"<<bytes<<"\n";
        }
        return 0;
    } catch(const std::exception& e){std::cerr<<"FAIL malformed wire fixture: "<<e.what()<<"\n";return 1;}
}
'''


def compile_dum(work, source):
    options = []
    for line in (flow.LIB/'resip/dum/CMakeFiles/dum.dir/flags.make').read_text().splitlines():
        if line.startswith(('CXX_DEFINES =', 'CXX_INCLUDES =', 'CXX_FLAGS =')):
            options += shlex.split(line.split('=', 1)[1])
    path=work/'dum.cxx';path.write_text(source)
    obj=work/'dum.o'
    built=subprocess.run(['g++',*options,'-std=c++17','-c',str(path),'-o',str(obj)],capture_output=True,text=True)
    assert built.returncode==0, 'DUM test compilation failed'
    return obj


def main():
    current=(ROOT/'external/resiprocate/resip/dum/DialogUsageManager.cxx').read_text()
    baseline=(ROOT/'claude/logs/20261123-367-r17-host/r17-input-r16/external/resiprocate/resip/dum/DialogUsageManager.cxx').read_text()
    manifest=json.loads((ROOT/'claude/logs/20261123-367-r17-host/r17-input-r16/manifest.json').read_text())
    assert hashlib.sha256(baseline.encode()).hexdigest()==manifest['external/resiprocate/resip/dum/DialogUsageManager.cxx']
    with tempfile.TemporaryDirectory(prefix='ims-subscription-malformed-') as temporary:
        work=Path(temporary)
        obj=compile_dum(work,baseline)
        r16=flow.run(flow.SOURCE,test_source=fixture,objects=[obj])
        assert r16.returncode==0, 'r16 wire baseline failed code='+str(r16.returncode)+' '+r16.stderr
        r17b=flow.run(flow.SOURCE,test_source=fixture)
        assert r17b.returncode==0, 'observed wire fixture failed'
        assert r17b.stdout==r16.stdout, 'observer changed malformed request wire output'
        disabled=flow.run(flow.SOURCE.replace('mSubscriptionDiagnostics.observe(message, stage);','(void)message; (void)stage;'),test_source=fixture)
        assert disabled.returncode==0 and disabled.stdout==r16.stdout, 'disabled observer differs from r16'
        print('PASS malformed Event/Subscription-State/From tag/To tag/Call-ID: 10 TCP cases match actual r16 wire bytes; request-generated echo fields normalized')
        before='observeSubscription(diagnostic, SubscriptionStage::Received);'
        assert current.count(before)==1
        obj=compile_dum(work,current.replace(before,'observeSubscription(request, SubscriptionStage::Received);'))
        mutant=flow.run(flow.SOURCE,test_source=fixture,objects=[obj])
        assert mutant.returncode==0 and mutant.stdout!=r16.stdout, 'original-message observation mutation survived'
        print('CAUGHT original-message RX observation mutation')


if __name__=='__main__':main()
