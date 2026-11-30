#include "security_server.h"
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
struct HandlerSpy {
 bool mLivenessOnly=false;std::function<bool(const resip::SipMessage&)> securityRejected;std::string last;int status=0;
 void logFailureCause(const resip::SipMessage&){}
 void upcallDeregistered(int c,const std::string& r,int,bool){status=c;last=r;}
 ON_FAILURE
};
struct BridgeSpy {
 struct Cache {bool securityServerInvalid=false;} mAkaCache;HandlerSpy mRegHandler;
 BridgeSpy(){ INSTALL_SECURITY_CALLBACK }
};
using namespace hamelinports;
std::vector<resip::Token> parse(std::string h) {
 // The actual reSIProcate SIP header container performs comma/multiple-line parsing.
 std::string message="SIP/2.0 401 Unauthorized\r\nSecurity-Server: "+h+"\r\nContent-Length: 0\r\n\r\n";
 std::unique_ptr<resip::SipMessage> msg(resip::SipMessage::make(resip::Data(message),false));assert(msg);
 std::vector<resip::Token> out;for(const auto& t:msg->header(resip::h_SecurityServers))out.push_back(t);return out;
}
std::string good(std::string alg="hmac-md5-96",std::string q="0.5") {return "ipsec-3gpp;alg="+alg+";ealg=null;prot=esp;mod=trans;spi-c=2147483648;spi-s=4294967295;port-c=6200;port-s=6201;q="+q;}
std::string change(std::string s,std::string before,std::string after){auto p=s.find(before);assert(p!=std::string::npos);s.replace(p,before.size(),after);return s;}
int main(){
 auto base=good();auto one=selectSecurityServer(parse(base));assert(one.valid&&one.spiC==2147483648U&&one.spiS==UINT32_MAX&&one.portC==6200);
 auto many=selectSecurityServer(parse(change(base,"spi-c=2147483648;","")+","+good("hmac-sha-1-96","0.8")+","+base));
 assert(many.valid&&many.index==1&&many.alg=="hmac-sha-1-96"&&many.total==3&&many.accepted==2);
 assert(many.errors[size_t(SecField::SPI_C)][size_t(SecError::MISSING)]==1);
 auto zero=selectSecurityServer(parse(change(base,"spi-c=2147483648","spi-c=0")));
 assert(!zero.valid&&zero.errors[size_t(SecField::SPI_C)][size_t(SecError::ZERO)]==1&&zero.errors[size_t(SecField::SPI_C)][size_t(SecError::MISSING)]==0);
 for(auto field:{std::string("spi-c=2147483648"),std::string("spi-s=4294967295"),std::string("port-c=6200"),std::string("port-s=6201")}) {
  auto absent=selectSecurityServer(parse(change(base,field+";","")));assert(!absent.valid);
  auto allzero=selectSecurityServer(parse(change(base,field,field.substr(0,field.find('=')+1)+"0")));assert(!allzero.valid);
 }
 for(auto bad:{change(base,"spi-c=2147483648","spi-c=4294967296"),change(base,"spi-c=2147483648","spi-c=-1"),change(base,"spi-c=2147483648","spi-c=255"),change(base,"port-c=6200","port-c=65536"),good("unknown"),change(base,"ealg=null","ealg=aes-cbc"),change(base,"prot=esp","prot=ah"),change(base,"mod=trans","mod=tun"),change(base,"ipsec-3gpp","tls"),change(base,";alg=hmac-md5-96",""),change(base,"spi-c=2147483648","spi-c=4294967295"),change(base,"port-c=6200","port-c=6201")})assert(!selectSecurityServer(parse(bad)).valid);
 assert(!selectSecurityServer(parse(base+","+good("hmac-sha-1-96"))).valid); // equal-best ambiguity
 auto low=selectSecurityServer(parse(good("hmac-sha-1-96","0.1")+","+good("hmac-md5-96","0.9")));assert(low.valid&&low.index==1);
 auto all=selectSecurityServer(parse(change(base,"spi-c=2147483648","spi-c=0")+","+good("unknown")));assert(!all.valid&&all.total==2);
 auto none=selectSecurityServer(std::vector<resip::Token>{});assert(!none.valid&&none.errors[0][0]==1);
 auto noEncrypt=selectSecurityServer(parse(change(base,";ealg=null","")));assert(noEncrypt.valid);
 auto zeroQ=selectSecurityServer(parse(good("hmac-md5-96","0")));assert(zeroQ.valid);
 for(auto q:{"2","0.1234","1.001","-1","xyz","0.5;q=0.9"})assert(!selectSecurityServer(parse(good("hmac-md5-96",q))).valid);
 auto separateLines=selectSecurityServer(parse(change(base,"spi-c=2147483648","spi-c=0")+"\r\nSecurity-Server: "+good("hmac-sha-1-96","0.8")));assert(separateLines.valid&&separateLines.total==2);
 auto zeros=selectSecurityServer(parse(change(change(change(change(base,"spi-c=2147483648","spi-c=0"),"spi-s=4294967295","spi-s=0"),"port-c=6200","port-c=0"),"port-s=6201","port-s=0")));assert(!zeros.valid);for(auto f:{SecField::SPI_C,SecField::SPI_S,SecField::PORT_C,SecField::PORT_S})assert(zeros.errors[size_t(f)][size_t(SecError::ZERO)]==1);
 auto noQ=selectSecurityServer(parse(change(base,";q=0.5","")));assert(noQ.valid);
 auto tooMany=selectSecurityServer(std::vector<resip::Token>(65,parse(base)[0]));assert(!tooMany.valid&&tooMany.errors[size_t(SecField::HEADER)][size_t(SecError::LIMIT)]==1);
 auto secret=scrubIdentities("Security-Server: spi-c=12345;spi-s=12346;port-c=6200;port-s=6201");assert(secret.find("12345")==std::string::npos&&secret.find("6200")==std::string::npos);
 BridgeSpy bridge;
 auto response=[](std::string h){std::string wire="SIP/2.0 401 Unauthorized\r\nSecurity-Server: "+h+"\r\nContent-Length: 0\r\n\r\n";return std::unique_ptr<resip::SipMessage>(resip::SipMessage::make(resip::Data(wire),false));};
 auto invalid=response(change(base,"spi-c=2147483648","spi-c=0"));
 bridge.mRegHandler.onFailure(0,*invalid);assert(bridge.mRegHandler.last=="SECURITY_SERVER_INVALID"&&bridge.mRegHandler.status==401);
 auto valid=response(base);bridge.mRegHandler.onFailure(0,*valid);assert(bridge.mRegHandler.last=="Unauthorized");
 bridge.mAkaCache.securityServerInvalid=true;bridge.mRegHandler.onFailure(0,*valid);assert(bridge.mRegHandler.last=="SECURITY_SERVER_INVALID");
 for(const auto& line:securityLogs)assert(line.find("2147483648")==std::string::npos&&line.find("6200")==std::string::npos);
 for(auto text:{"spi-c=12345","SPI-S = 12345","port-c =\t6200","PORT-S=6200"}) {auto masked=scrubIdentities(text);assert(masked.find("12345")==std::string::npos&&masked.find("6200")==std::string::npos);}
 std::cout<<"PASS security_server proposals=ALL missing_zero=DISTINCT unsigned=VALID selection=HIGHEST_Q privacy=MASKED\n";
}
