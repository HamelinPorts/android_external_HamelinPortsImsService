#include "sec_agree.h"
#include "sip_log_redact.h"
#include "resip/stack/SipMessage.hxx"
#include "rutil/Log.hxx"
#include <cassert>
#include <iostream>
#include <vector>
#include <functional>
#include <cstdio>
static std::vector<std::string> securityLogs;
template<class... Args> void collect(const char* f,Args... args){char b[1024];snprintf(b,sizeof(b),f,args...);securityLogs.emplace_back(b);}
#define LOGI collect
#define LOGW collect
#define LOGE collect
INSPECT_FUNCTION
std::string diagHeaders(const resip::SipMessage&) { return " synthetic diagnostics"; }
struct HandlerSpy {
 bool mLivenessOnly=false;std::function<bool(const resip::SipMessage&)> securityRejected;std::string last;int status=0;

 void upcallDeregistered(int c,const std::string& r,int,bool){status=c;last=r;}
 ON_FAILURE
};
struct BridgeSpy {
 struct Cache {bool securityServerInvalid=false;} mAkaCache;HandlerSpy mRegHandler;
 struct Offer {
  resip::Data current() const {
   return resip::Data("ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=1000;spi-s=1001;port-c=7101;port-s=7100");
  }
 };
 std::shared_ptr<Offer> mRegisterSecurityClient = std::make_shared<Offer>();
 BridgeSpy(){ INSTALL_SECURITY_CALLBACK }
};
using namespace hamelinports;
std::string good(std::string alg="hmac-md5-96",std::string q="0.5") {return "ipsec-3gpp;alg="+alg+";ealg=null;prot=esp;mod=trans;spi-c=2147483648;spi-s=4294967295;port-c=6200;port-s=6201;q="+q;}
std::string change(std::string s,std::string before,std::string after){auto p=s.find(before);assert(p!=std::string::npos);s.replace(p,before.size(),after);return s;}
int main(){
 auto base=good();
 auto secret=scrubIdentities("Security-Server: spi-c=12345;spi-s=12346;port-c=6200;port-s=6201");assert(secret.find("12345")==std::string::npos&&secret.find("6200")==std::string::npos);
 BridgeSpy bridge;
 auto response=[](std::string h){std::string wire="SIP/2.0 401 Unauthorized\r\nSecurity-Server: "+h+"\r\nContent-Length: 0\r\n\r\n";return std::unique_ptr<resip::SipMessage>(resip::SipMessage::make(resip::Data(wire),false));};
 auto invalid=response(change(base,"spi-c=2147483648","spi-c=0"));
 bridge.mRegHandler.onFailure(0,*invalid);assert(bridge.mRegHandler.last=="SECURITY_SERVER_INVALID"&&bridge.mRegHandler.status==401);
 auto mixed=response(change(base,"spi-c=2147483648;","")
        +"\r\nSecurity-Server: "+base);
 bridge.mRegHandler.onFailure(0,*mixed);assert(bridge.mRegHandler.last=="Unauthorized");
 auto unoffered=response(good("hmac-sha-1-96"));
 bridge.mRegHandler.onFailure(0,*unoffered);assert(bridge.mRegHandler.last=="SECURITY_SERVER_INVALID");
 auto privateParameter=response(good("private-test-value"));
 bridge.mRegHandler.onFailure(0,*privateParameter);
 for(const auto& line:securityLogs)assert(line.find("private-test-value")==std::string::npos);
 auto valid=response(base);bridge.mRegHandler.onFailure(0,*valid);assert(bridge.mRegHandler.last=="Unauthorized");
 bridge.mAkaCache.securityServerInvalid=true;bridge.mRegHandler.onFailure(0,*valid);assert(bridge.mRegHandler.last=="SECURITY_SERVER_INVALID");
 for(const auto& line:securityLogs)assert(line.find("2147483648")==std::string::npos&&line.find("6200")==std::string::npos);
 for(auto text:{"spi-c=12345","SPI-S = 12345","port-c =\t6200","PORT-S=6200"}) {auto masked=scrubIdentities(text);assert(masked.find("12345")==std::string::npos&&masked.find("6200")==std::string::npos);}
 std::cout<<"PASS security_server invalid_401=CLASSIFIED multi_line=ACCEPTED offered_alg=REQUIRED privacy=MASKED\n";
}
