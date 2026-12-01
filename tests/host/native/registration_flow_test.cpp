#include "resip/dum/DialogUsageManager.hxx"
#include "resip/dum/AppDialogSet.hxx"
#include "resip/dum/MasterProfile.hxx"
#include "resip/dum/ClientInviteSession.hxx"
#include "resip/dum/ServerInviteSession.hxx"
#include "resip/dum/ClientRegistration.hxx"
#include "resip/dum/ClientSubscription.hxx"
#include "resip/dum/SubscriptionHandler.hxx"
#include "resip/dum/test/TestDumHandlers.hxx"
#include "resip/stack/SipStack.hxx"
#include "resip/stack/SipMessage.hxx"
#include "resip/stack/TcpBaseTransport.hxx"
#include "resip/stack/Helper.hxx"
#include "resip/stack/BranchParameter.hxx"
#include "resip/stack/SdpContents.hxx"
#include "rutil/Log.hxx"
#include "reginfo_summary.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

#define LOGI(...) ((void)0)
#define LOGE(...) ((void)0)
using namespace resip;
static int checks;
static void check(bool ok, const char* why) { ++checks; if (!ok) throw std::runtime_error(why); }
template<class T> static std::string encoded(const T& value) { std::ostringstream out; out << value; return out.str(); }
namespace hamelinports { static std::string maskedLogValue(const std::string&) { return "redacted"; } }
static std::string loopback(unsigned offset=0) {
    in_addr address{htonl(INADDR_LOOPBACK+offset)};char text[INET_ADDRSTRLEN];
    inet_ntop(AF_INET,&address,text,sizeof(text));return text;
}
static std::string identity(){return std::string("sip")+":alice@"+"example.invalid";}
static NameAddr peerAddress(int port,const char* user="peer") {
    return NameAddr(Data(std::string("sip")+":"+user+"@"+loopback()+":"+std::to_string(port)+";transport=tcp"));
}
static SdpContents sdp(const char* direction) {
    std::string body="v=0\r\no=- 1 1 IN IP4 "+loopback()+"\r\ns=host\r\nc=IN IP4 "+loopback()+"\r\nt=0 0\r\nm=audio 4000 RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\na="+direction+"\r\n";
    HeaderFieldValue h(body.data(),body.size()); SdpContents value(h,Mime("application","sdp"));
    value.session(); return SdpContents(value);
}
struct InviteProbe : TestInviteSessionHandler {
    int connected=0,offers=0,acks=0;
    void clearActive() { connected=offers=acks=0; }
    void onConnected(ClientInviteSessionHandle,const SipMessage&) override { ++connected; }
    void onOffer(InviteSessionHandle h,const SipMessage&,const SdpContents&) override { ++offers; h->provideAnswer(sdp("recvonly")); }
    void onAckReceived(InviteSessionHandle,const SipMessage&) override { ++acks; }
    void onReferNoSub(InviteSessionHandle,const SipMessage&) override {}
};
struct RegProbe : TestClientRegistrationHandler {
    std::function<void(const std::string&)> onPublicIdentity;
    std::function<void(ClientRegistrationHandle)> onHandle;
    ClientRegistrationHandle handle;
    int successes=0;
    void onSuccess(ClientRegistrationHandle h,const SipMessage& response) override {
        handle=h;++successes;
        if(onHandle)onHandle(h);
        onPublicIdentity(encoded(response.header(h_PAssociatedUris).front().uri()));
    }
};
struct AkaCache { int pcscfPortS=0; };
struct SipListenerCreation {};
static constexpr unsigned NETWORK_UNSPECIFIED=0;
static std::array<std::atomic<unsigned>,2> gSipNetwork;

#include "subscription_diagnostics.h"
#include "reg_subscription_retry.h"
#include "production_subscription.inc"

// Real DUM/transport/profile; JNI/network policy hooks are the explicit host boundary.
struct Bridge {
    std::mutex mMu;
    std::unique_ptr<SipStack> mStack;
    std::unique_ptr<DialogUsageManager> mDum;
    std::shared_ptr<MasterProfile> mProf;
    InviteProbe mInviteHandler;
    RegProbe mRegHandler;
    HamelinPortsSubHandler mSubHandler;
    std::unordered_map<int,int> mSessionListeners;
    ClientRegistrationHandle mRegHandle;
    std::vector<std::string> diagnostics;
    hamelinports::SubscriptionDiagnostics mSubscriptionDiagnostics;
    hamelinports::RegSubscriptionRetry mSubscriptionRetry;
    DialogSetId mRegSubscriptionId{DialogSetId::Empty};
    bool mRegHandleValid=false,mStarted=false,mSubscribeFired=false;
    std::atomic<bool> mDumRun{true};
    std::atomic<bool> mIwlanKeepalive{false};
    std::vector<unsigned> mTransports;
    std::shared_ptr<int> mImsDecorator,mRegisterSecurityClient;
    AkaCache mAkaCache;
    unsigned mPortCTransportKey=0;
    int mUePortC=0,mUePortS=0,mSlotId=0;
    std::string mPublicIdentity,mPcscfHostForSends,mLocalIpForCallId;

    void init() {
        mStack=std::make_unique<SipStack>();mDum=std::make_unique<DialogUsageManager>(*mStack);
        mSubscriptionDiagnostics.output=[this](const std::string& line){diagnostics.push_back(line);};
        INSTALL_SUBSCRIPTION_OBSERVER
        mProf=std::make_shared<MasterProfile>();mDum->setMasterProfile(mProf);
        mDum->setClientRegistrationHandler(&mRegHandler);mDum->setInviteSessionHandler(&mInviteHandler);
        mDum->addClientSubscriptionHandler("reg",&mSubHandler);
        mProf->addSupportedMethod(NOTIFY);mProf->addSupportedMethod(SUBSCRIBE);
        mStarted=true;
        INSTALL_SUBSCRIPTION_RECOVERY
        INSTALL_PUBLIC_IDENTITY
    }
    SUBSCRIPTION_METHODS
    ADD_TRANSPORTS
    TEARDOWN
};

struct Channel {
    int fd=-1;
    int lastStatus=0;
    std::string bytes;
    Channel()=default;explicit Channel(int value):fd(value){fcntl(fd,F_SETFL,O_NONBLOCK);}
    Channel(const Channel&)=delete;
    ~Channel(){if(fd>=0)close(fd);}
    void sendText(const std::string& value) {
        size_t done=0;while(done<value.size()){int n=send(fd,value.data()+done,value.size()-done,MSG_NOSIGNAL);check(n>0,"peer TCP send failed");done+=n;}
    }
    std::unique_ptr<SipMessage> receive() {
        char data[8192];for(;;){int n=recv(fd,data,sizeof(data),MSG_DONTWAIT);if(n<=0)break;bytes.append(data,n);}
        auto end=bytes.find("\r\n\r\n");if(end==std::string::npos)return {};
        size_t length=0;auto header=bytes.find("Content-Length:");
        if(header!=std::string::npos&&header<end)length=std::stoul(bytes.substr(header+15));
        if(bytes.size()<end+4+length)return {};
        const auto wire=bytes.substr(0,end+4+length);bytes.erase(0,end+4+length);
        auto message=std::unique_ptr<SipMessage>(SipMessage::make(Data(wire)));
        if(message->isResponse())lastStatus=message->header(h_StatusLine).statusCode();
        return message;
    }
};
static int portFor(const char* ip) {
    int fd=socket(AF_INET,SOCK_STREAM,0);sockaddr_in addr{};addr.sin_family=AF_INET;inet_pton(AF_INET,ip,&addr.sin_addr);
    check(bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0,"ephemeral port bind");
    socklen_t size=sizeof(addr);getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&size);int port=ntohs(addr.sin_port);close(fd);return port;
}
struct Fixture {
    Bridge& bridge;
    int listener=-1,proxyPort=0,clientPort=0;
    Channel outgoing,incoming;
    std::string localIp;
    Fixture(Bridge& owner,const char* ip):bridge(owner),localIp(ip) {
        listener=socket(AF_INET,SOCK_STREAM,0);sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        check(bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0,"proxy bind");listen(listener,5);fcntl(listener,F_SETFL,O_NONBLOCK);
        socklen_t size=sizeof(address);getsockname(listener,reinterpret_cast<sockaddr*>(&address),&size);proxyPort=ntohs(address.sin_port);
        clientPort=portFor(ip);bridge.init();check(bridge.addSipTransports(ip,clientPort,portFor(ip)),"production transports bind");
        bridge.mPcscfHostForSends=loopback();bridge.mAkaCache.pcscfPortS=proxyPort;
        bridge.mProf->setDefaultFrom(NameAddr(Data(identity())));
        bridge.mProf->setOutboundProxy(Uri(Data(std::string("sip")+":"+loopback()+":"+std::to_string(proxyPort)+";transport=tcp;lr")));
        bridge.mProf->setExpressOutboundAsRouteSetEnabled(true);
    }
    ~Fixture(){bridge.tearDown();close(listener);}
    void pump(){bridge.mStack->process(1);while(bridge.mDum->process()){};
        POLL_SUBSCRIPTION_RECOVERY
        if(outgoing.fd<0){int fd=accept(listener,nullptr,nullptr);if(fd>=0){outgoing.fd=fd;fcntl(fd,F_SETFL,O_NONBLOCK);}}}
    std::unique_ptr<SipMessage> wait(Channel& channel,const std::function<bool(const SipMessage&)>& predicate,int limit=2000){
        auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(limit);
        while(std::chrono::steady_clock::now()<end){pump();if(channel.fd>=0){auto msg=channel.receive();if(msg&&predicate(*msg))return msg;}}
        throw std::runtime_error("expected SIP message did not arrive on selected TCP flow");
    }
    std::unique_ptr<SipMessage> request(MethodTypes method){try{return wait(outgoing,[&](const SipMessage& m){return m.isRequest()&&m.method()==method;});}catch(const std::exception&){throw std::runtime_error("missing outgoing "+encoded(getMethodName(method))+" registrations="+std::to_string(bridge.mRegHandler.successes)+" latched="+std::to_string(bridge.mSubscribeFired));}}
    std::unique_ptr<SipMessage> response(Channel& channel,int code){try{return wait(channel,[&](const SipMessage& m){return m.isResponse()&&m.header(h_StatusLine).statusCode()==code;});}catch(const std::exception&){throw std::runtime_error("missing accepted-flow status "+std::to_string(code)+" got="+std::to_string(channel.lastStatus)+" offers="+std::to_string(bridge.mInviteHandler.offers));}}
    void connectIncoming(){incoming.fd=socket(AF_INET,SOCK_STREAM,0);sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(bridge.mUePortS);inet_pton(AF_INET,localIp.c_str(),&a.sin_addr);
        check(connect(incoming.fd,reinterpret_cast<sockaddr*>(&a),sizeof(a))==0,"accepted portS flow connects");fcntl(incoming.fd,F_SETFL,O_NONBLOCK);}
    void reply(const SipMessage& req,bool subscription=false,bool invite=false){
        std::unique_ptr<SipMessage> answer(Helper::makeResponse(req,200));
        answer->header(h_To).param(p_tag)="peer";
        answer->header(h_Contacts).clear();
        if(subscription){answer->header(h_Expires).value()=600;answer->header(h_Contacts).push_back(peerAddress(proxyPort,"reg"));}
        else if(invite){answer->header(h_Contacts).push_back(peerAddress(proxyPort));auto body=sdp("sendrecv");answer->setContents(&body);}
        else{answer->header(h_Contacts)=req.header(h_Contacts);answer->header(h_Contacts).front().param(p_expires)=600;answer->header(h_PAssociatedUris).push_back(NameAddr(Data(identity())));}
        outgoing.sendText(encoded(*answer));
    }
};

static std::string inbound(const SipMessage& original,MethodTypes method,unsigned sequence,const char* branch,const std::string& body=""){
    std::ostringstream out;out<<getMethodName(method)<<" "<<original.header(h_Contacts).front().uri()<<" SIP/2.0\r\n";
    // Deliberately wrong sent-by: reliable responses must use the accepted request flow.
    out<<"Via: SIP/2.0/TCP "<<loopback()<<":9;branch=z9hG4bK"<<branch<<"\r\nMax-Forwards: 70\r\n";
    NameAddr from=original.header(h_To);from.param(p_tag)="peer";
    out<<"From: "<<from<<"\r\nTo: "<<original.header(h_From)<<"\r\nCall-ID: "<<original.header(h_CallId).value()<<"\r\nCSeq: "<<sequence<<" "<<getMethodName(method)<<"\r\n";
    out<<"Contact: "<<peerAddress(9)<<"\r\n";
    if(method==NOTIFY)out<<"Event: reg\r\nSubscription-State: active;expires=600\r\n";
    if(!body.empty())out<<"Content-Type: application/sdp\r\n";
    out<<"Content-Length: "<<body.size()<<"\r\n\r\n"<<body;return out.str();
}

int main(){
    Log::initialize(Log::Cout,Log::None,"registration-flow-host");
    try{
        std::string staleNotify;
        Bridge persistent;
        for(const auto& local:{loopback(),loopback(1)}){
            Fixture f(persistent,local.c_str());
            const auto diagnosticStart=persistent.diagnostics.size();
            auto registration=f.bridge.mDum->makeRegistration(NameAddr(Data(identity())),f.bridge.mProf);
            Tuple registrationTarget(Data(loopback()),f.proxyPort,TCP);
            registrationTarget.mTransportKey=f.bridge.mPortCTransportKey;
            registration->setDestination(registrationTarget);f.bridge.mDum->send(registration);
            auto reg=f.request(REGISTER);check(encoded(reg->header(h_Contacts).front()).find(local)!=std::string::npos,"fresh REGISTER Contact contains current address");
            sockaddr_in origin{};socklen_t originSize=sizeof(origin);getpeername(f.outgoing.fd,reinterpret_cast<sockaddr*>(&origin),&originSize);
            char originText[INET_ADDRSTRLEN];inet_ntop(AF_INET,&origin.sin_addr,originText,sizeof(originText));
            check(local==originText&&ntohs(origin.sin_port)==f.clientPort,"outgoing TCP uses current local address and protected client port");
            check(reg->header(h_Contacts).front().uri().port()==f.bridge.mUePortS,"REGISTER Contact uses listening portS");f.reply(*reg);
            auto sub=f.request(SUBSCRIBE);check(encoded(sub->header(h_Contacts).front()).find(local)!=std::string::npos,"fresh SUBSCRIBE Contact contains current address");
            check(sub->header(h_Contacts).front().uri().port()==f.bridge.mUePortS,"SUBSCRIBE Contact uses listening portS");f.reply(*sub,true);
            f.connectIncoming();
            if(!staleNotify.empty()){f.incoming.sendText(staleNotify);f.response(f.incoming,481);++checks;}
            f.incoming.sendText(inbound(*sub,NOTIFY,1,"notify"));f.response(f.incoming,200);++checks;
            auto observed=[&](const std::string& shape){
                return std::any_of(persistent.diagnostics.begin()+diagnosticStart,persistent.diagnostics.end(),
                    [&](const std::string& line){return line.find(shape)!=std::string::npos;});
            };
            check(observed("method=SUBSCRIBE stage=TX_QUEUED code=NONE role=REG_LIVE reason=FRESH"),"fresh subscription diagnostic");
            check(observed("method=SUBSCRIBE stage=RX code=S200 role=REG_LIVE"),"actual SUBSCRIBE 200 diagnostic");
            check(observed("method=NOTIFY stage=TX_QUEUED code=S200 role=REG_LIVE reason=ACCEPTED state=ACTIVE"),"actual live NOTIFY 200 diagnostic");
            if(!staleNotify.empty()) check(observed("method=NOTIFY stage=TX_QUEUED code=S481 role=REG_STALE reason=RETIRED_SUBSCRIPTION"),"actual retired NOTIFY 481 diagnostic");
            for(const auto& line:persistent.diagnostics) {
                check(line.find("@") == std::string::npos && line.find("sip:") == std::string::npos &&
                      line.find("Call-ID") == std::string::npos && line.find("peer") == std::string::npos,
                      "diagnostics contain only enum fields");
            }
            staleNotify=inbound(*sub,NOTIFY,2,"stale");
            int registered=f.bridge.mRegHandler.successes;
            f.bridge.mRegHandler.handle->requestRefresh();auto refresh=f.request(REGISTER);f.reply(*refresh);
            for(int i=0;i<30;++i)f.pump();check(f.bridge.mRegHandler.successes==registered+1,"ordinary REGISTER refresh completes");
            check(!f.outgoing.receive(),"REGISTER refresh must not duplicate live subscription");

            auto offer=sdp("sendrecv");auto initialInvite=f.bridge.mDum->makeInviteSession(NameAddr(Data(std::string("sip")+":peer@"+"example.invalid")),f.bridge.mProf,&offer);
            initialInvite->setDestination(registrationTarget);f.bridge.mDum->send(initialInvite);
            auto invite=f.request(INVITE);f.reply(*invite,false,true);f.request(ACK);check(f.bridge.mInviteHandler.connected>0,"MO dialog established on outgoing portC flow");
            f.incoming.sendText(inbound(*invite,INVITE,20,"hold",encoded(sdp("sendonly"))));
            auto answer=f.response(f.incoming,200);check(f.bridge.mInviteHandler.offers==1,"remote reINVITE offered through established MO dialog");
            check(answer->getContents()!=nullptr,"hold 200 contains SDP");check(!f.outgoing.receive(),"reINVITE 200 must not be routed to old dialog outgoing flow");
            f.incoming.sendText(inbound(*invite,ACK,20,"ack"));
            for(int i=0;i<20;++i)f.pump();check(f.bridge.mInviteHandler.acks==1,"ACK received on accepted flow");
            f.bridge.tearDown();
        }
        std::cout<<"PASS registration/subscription/accepted-TCP flow: "<<checks<<" assertions\n";
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
}
