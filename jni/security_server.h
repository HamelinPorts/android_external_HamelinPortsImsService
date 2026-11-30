#pragma once
#include "resip/stack/Token.hxx"
#include "resip/stack/ParameterTypes.hxx"
#include "resip/stack/ExtensionParameter.hxx"
#include "rutil/DataStream.hxx"
#include <array>
#include <cstdint>
#include <string>
#include <algorithm>
namespace hamelinports {
enum class SecField { HEADER, MECHANISM, PROTOCOL, MODE, ALGORITHM, ENCRYPTION, SPI_C, SPI_S, PORT_C, PORT_S, Q, COUNT };
enum class SecError { MISSING, ZERO, RANGE, UNSUPPORTED, PARSE, DUPLICATE, LIMIT, COUNT };
inline const char* secFieldName(size_t f) {static const char* n[]={"HEADER","MECHANISM","PROTOCOL","MODE","ALGORITHM","ENCRYPTION","SPI_C","SPI_S","PORT_C","PORT_S","Q"};return f<11?n[f]:"OTHER";}
inline const char* secErrorName(size_t e) {static const char* n[]={"MISSING","ZERO","RANGE","UNSUPPORTED","PARSE","DUPLICATE","LIMIT"};return e<7?n[e]:"OTHER";}
struct SecuritySelection {
 bool valid=false;size_t total=0,accepted=0,index=0;int q=-1;
 uint32_t spiC=0,spiS=0;int portC=0,portS=0;std::string alg;
 std::array<std::array<unsigned,7>,11> errors{};
 void reject(SecField f,SecError e){++errors[size_t(f)][size_t(e)];}
};
inline std::string secLower(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c+=32;return s;}
inline bool secParam(const resip::Token& t,const char* name,std::string& out){
 resip::ExtensionParameter p(name);if(!t.exists(p))return false;out=t.param(p).c_str();return true;
}
inline bool secNumber(const resip::Token& t,const char* name,uint32_t max,uint32_t min,SecField f,uint32_t& out,SecuritySelection& result){
 std::string s;if(!secParam(t,name,s)){result.reject(f,SecError::MISSING);return false;}
 if(s.empty()){result.reject(f,SecError::PARSE);return false;}
 uint64_t n=0;for(char c:s){if(c<'0'||c>'9'){result.reject(f,SecError::PARSE);return false;}n=n*10+unsigned(c-'0');if(n>max){result.reject(f,SecError::RANGE);return false;}}
 if(n==0){result.reject(f,SecError::ZERO);return false;}
 if(n<min){result.reject(f,SecError::RANGE);return false;}out=uint32_t(n);return true;
}
// reSIProcate's qVal() maps malformed values such as "2" to zero. Validate
// the original token before using a preference; retain RFC 3329's legal q=0.
inline bool secPreference(const resip::Token& t,int& q,SecuritySelection& result){
 resip::Data data;resip::DataStream stream(data);t.encode(stream);stream.flush();
 std::string raw(data.data(),data.size());bool quote=false,escape=false,seen=false;
 size_t start=0;q=1000;
 auto trim=[](std::string s){auto a=s.find_first_not_of(" \t\r\n"),b=s.find_last_not_of(" \t\r\n");return a==std::string::npos?std::string():s.substr(a,b-a+1);};
 for(size_t i=0;i<=raw.size();++i){
  char c=i<raw.size()?raw[i]:';';
  if(escape){escape=false;continue;}if(quote&&c=='\\'){escape=true;continue;}
  if(c=='"'){quote=!quote;continue;}if(c!=';'||quote)continue;
  auto part=raw.substr(start,i-start);start=i+1;auto eq=part.find('=');
  if(secLower(trim(part.substr(0,eq)))!="q")continue;
  if(seen){result.reject(SecField::Q,SecError::DUPLICATE);return false;}seen=true;
  std::string v=eq==std::string::npos?"":trim(part.substr(eq+1));
  if(v.empty()||(v[0]!='0'&&v[0]!='1')||v.size()>5||(v.size()>1&&v[1]!='.')){result.reject(SecField::Q,SecError::PARSE);return false;}
  q=v[0]=='1'?1000:0;int scale=100;
  for(size_t j=2;j<v.size();++j){if(v[j]<'0'||v[j]>'9'||(v[0]=='1'&&v[j]!='0')){result.reject(SecField::Q,SecError::PARSE);return false;}q+=(v[j]-'0')*scale;scale/=10;}
 }
 return true;
}
template<class Tokens> SecuritySelection selectSecurityServer(const Tokens& tokens){
 SecuritySelection result;result.total=tokens.size();if(tokens.empty()){result.reject(SecField::HEADER,SecError::MISSING);return result;}
 if(tokens.size()>64){result.reject(SecField::HEADER,SecError::LIMIT);return result;}
 size_t index=0;bool tied=false;
 for(const auto& t:tokens){size_t current=index++;
  try{
   if(!t.isWellFormed()){result.reject(SecField::HEADER,SecError::PARSE);continue;}
   if(secLower(t.value().c_str())!="ipsec-3gpp"){result.reject(SecField::MECHANISM,SecError::UNSUPPORTED);continue;}
   bool good=true;std::string v,alg;
   if(secParam(t,"prot",v)&&secLower(v)!="esp"){result.reject(SecField::PROTOCOL,SecError::UNSUPPORTED);good=false;}
   if(secParam(t,"mod",v)&&secLower(v)!="trans"){result.reject(SecField::MODE,SecError::UNSUPPORTED);good=false;}
   if(!secParam(t,"alg",alg)){result.reject(SecField::ALGORITHM,SecError::MISSING);good=false;}
   else {alg=secLower(alg);if(alg!="hmac-md5-96"&&alg!="hmac-sha-1-96"){result.reject(SecField::ALGORITHM,SecError::UNSUPPORTED);good=false;}}
   if(secParam(t,"ealg",v)&&secLower(v)!="null"){result.reject(SecField::ENCRYPTION,SecError::UNSUPPORTED);good=false;}
   uint32_t c=0,s=0,pc=0,ps=0;
   good=secNumber(t,"spi-c",UINT32_MAX,256,SecField::SPI_C,c,result)&&good;
   good=secNumber(t,"spi-s",UINT32_MAX,256,SecField::SPI_S,s,result)&&good;
   good=secNumber(t,"port-c",65535,1,SecField::PORT_C,pc,result)&&good;
   good=secNumber(t,"port-s",65535,1,SecField::PORT_S,ps,result)&&good;
   if(c&&c==s){result.reject(SecField::SPI_S,SecError::DUPLICATE);good=false;}
   if(pc&&pc==ps){result.reject(SecField::PORT_S,SecError::DUPLICATE);good=false;}
   // An omitted preference on a single mechanism defaults to 1. Equal-best
   // distinct proposals remain ambiguous and fail closed (RFC 3329 section 2.2).
   int q=1000;if(!secPreference(t,q,result))good=false;
   if(!good)continue;++result.accepted;
   if(q>result.q){result.valid=true;result.q=q;result.index=current;result.spiC=c;result.spiS=s;result.portC=pc;result.portS=ps;result.alg=alg;tied=false;}
   else if(q==result.q)tied=true;
  }catch(...){result.reject(SecField::HEADER,SecError::PARSE);}
 }
 if(tied){result.valid=false;result.reject(SecField::Q,SecError::DUPLICATE);}return result;
}
}
