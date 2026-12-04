#!/usr/bin/env python3
"""Compile production log expressions and prove structured identifiers stay masked."""
from pathlib import Path
import re
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SRC = APP / 'src/org/hamelinports/ims'
JAVA = {
    'ImsRegistrationController.java': ['IMS PDN props:', 'Attempting registration via', 'local IMS PDN address =', 'REGISTER failed/removed:',
                                       'SECURITY_OFFER outcome=RESERVATION_FAILED', 'SECURITY_OFFER outcome=RESERVED_SPIS_REJECTED'],
    'HamelinPortsSmsImpl.java': ['SMSC URI domain empty', 'RP-ACK destination=', 'MO MESSAGE SIP ', 'MO SMS failed at SIP layer:'],
    'sip/SipClient.java': ['sim not ready:', 'device instance=', 'credentials subscriber=', 'getWifiBssidForPani failed:', 'getCellIdForPani failed:'],
    'sip/HamelinPortsSipStack.java': ['native bridge unavailable:'],
    'net/EspRoutingFix.java': ['ESP routing rule added for', 'XFRM_POLICY outcome=INSTALL_REQUESTED', 'xfrm flush trigger failed'],
    'CarrierConfigInjector.java': ['" addr(s)"', '" -> NXDOMAIN"', '" unexpected: "', 'override digest failed:', 'carrier config unreadable'],
}
NATIVE = ['AKA: REGISTER 2 destination pinned', 'retargeted to %s (outbound-proxy updated)',
          'public identity set', 'SUBSCRIBE reg fired', 'SIP_TRANSPORT role=CLIENT', 'SIP_TRANSPORT role=SERVER',
          'Via/Contact host:port', 'startRegister submitted:', 'MESSAGE submitted:']

NATIVE += ['SMS onSuccess:', 'SMS onFailure:', 'formatSipFailure(facts)', 'formatSipOk(facts)', 'summarizeReginfo(xml)']

def expressions(text, prefix, markers):
    calls = re.findall(prefix + r'\([\s\S]*?\);', text)
    out = []
    for marker in markers:
        found = [s for s in calls if marker in s]
        assert len(found) == 1, 'log fixture missing or ambiguous: ' + marker
        out.append(found[0])
    return out

def java_run(calls, helper):
    with tempfile.TemporaryDirectory(prefix='ims-log-java-') as tmp:
        path = Path(tmp)
        (path / 'LogPrivacy.java').write_text(helper)
        program = '''import org.hamelinports.ims.LogPrivacy;
import java.util.*;
class Probe {
 static final String SECRET="private-canary";
 static final String TAG="test";
 static class Log { static void i(String t,String s){check(s);} static void w(String t,String s){check(s);} static void e(String t,String s){check(s);} }
 static void check(String s){if(s.contains(SECRET))throw new AssertionError("identifier escaped");}
 static class Address {String getHostAddress(){return SECRET;} public String toString(){return SECRET;}}
 static class Credentials {String domain=SECRET;}
 public static void main(String[] args){
 String iface="transport",localIp=SECRET,domain=SECRET,pai=SECRET,reason=SECRET,imsi=SECRET,imei=SECRET,mccMnc=SECRET,localIpv6=SECRET,pcscfIpv6=SECRET,fqdn=SECRET;
 RuntimeException e=new RuntimeException(SECRET);
 int pcscfIdx=0,statusCode=500,retryAfterSec=1,gen=1,rpMr=1,slotId=0,subId=0,pcscfPortC=1,pcscfPortS=2,uePortC=3,uePortS=4,n=1;boolean fromWire=true;
 List<String> pcscfs=List.of(SECRET);Address pcscf=new Address();Credentials c=new Credentials();
 ''' + '\n'.join(calls) + '''
 if(!LogPrivacy.mask(null).equals("<absent>"))throw new AssertionError();
 if(!LogPrivacy.mask("").equals("<empty>"))throw new AssertionError();
 for(String s:List.of(SECRET,"x","7"))if(!LogPrivacy.mask(s).equals("<redacted>"))throw new AssertionError();
 }}'''
        (path / 'Probe.java').write_text(program)
        result = subprocess.run(['javac', '-d', tmp, str(path / 'LogPrivacy.java'), str(path / 'Probe.java')], capture_output=True)
        assert result.returncode == 0, 'Java log probe must compile'
        result=subprocess.run(['java', '-cp', tmp, 'Probe'], capture_output=True)
        assert result.returncode==0 or b'AssertionError' in result.stderr, 'unexpected Java failure'
        return result.returncode

def native_run(calls, diagnostics, helper=None):
    with tempfile.TemporaryDirectory(prefix='ims-log-native-') as tmp:
        path = Path(tmp)
        text = '''#include "sip_log_redact.h"
#include "sip_failure_diag.h"
#include "reginfo_summary.h"
#include <cassert>
#include <cstdio>
#include <sstream>
#include <stdexcept>
#include <vector>
const std::string secret="private-canary";
template<typename... T> void emit(const char* f,T...args){
 char out[2048];
 std::snprintf(out,sizeof(out),f,args...);
 std::string logged(out);
 for (const auto& value : {secret, std::string("001010123456789"), std::string("2001:db8::1")})
  assert(logged.find(value)==std::string::npos);
 if (logged.find("REGISTER failure diagnostics:")==0 || logged.find("SMS on")==0)
  assert(logged.find("P-Debug-Info=")!=std::string::npos);
 if (logged.find("SMS onFailure:")==0)
  assert(logged.find("origin=")==std::string::npos);
}
#define LOGI(...) emit(__VA_ARGS__)
#define LOGW(...) emit(__VA_ARGS__)
#define LOGE(...) emit(__VA_ARGS__)
struct Env {void ExceptionDescribe(){emit("%s",secret.c_str());}};
struct Transport {unsigned getKey(){return 1;}};
namespace resip {
const int h_StatusLine=1,h_Warnings=2,h_Reasons=3;
struct ExtensionHeader {explicit ExtensionHeader(const char*) {}};
struct HeaderValue {
 std::string raw;
 int code() const {return 399;}
 const std::string& text() const {return raw;}
 void encode(std::ostream& out) const {out << raw;}
 const std::string& value() const {return raw;}
};
struct SipMessage {
 bool exists(int) const {return false;}
 bool exists(const ExtensionHeader&) const {return true;}
 std::vector<HeaderValue> header(int) const {return {};}
 std::vector<HeaderValue> header(const ExtensionHeader&) const {
  return {{"impu=sip:" + secret + "@ims.example;imsi=001010123456789;ue=[2001:db8::1]"}};
 }
};
}
struct Message : resip::SipMessage {
 Message& header(int){return *this;}
 std::string reason(){return secret;}
};
struct Bridge {};
std::string paiHost(Message&){return secret;}
std::string maskedContacts(Message&){return secret;}
std::string bridgeLastMtPai(Bridge*){return secret;}
std::string bridgeLastMtCallId(Bridge*){return secret;}
''' + diagnostics + '''
int main(){
std::string mPcscfHost=secret,pcscfUri=secret,uri=secret,localIp=secret,hp=secret,impuUri=secret,domain=secret,pcscfHost=secret,targetUri=secret;
std::string algStr=secret,alg=secret,reason=secret,r=secret;
std::stringstream ws,rs,ss;ws<<secret;rs<<secret;ss<<secret;
std::runtime_error e(secret);Message response,msg;Bridge bridge;auto mBridge=&bridge;
Env environment;auto env=&environment;
bool hasAlg=true,fromWire=true,submitReport=false;long serverSpiC=1,serverSpiS=2;
int code=500,retryAfterSec=1,serverPortC=1;
unsigned mPortCTransportKey=1;int serverPortS=2,portC=3,portS=4,pcscfCleartextPort=5;
Transport transport;auto tC=&transport;auto tS=&transport;std::vector<char> body(3);
hamelinports::SipFailureFacts facts;
facts.reason="sip:" + secret + "@example.net";
facts.server=secret + "@example.net";
const std::string xml="<reginfo><registration aor='" + secret + "'/></reginfo>";
''' + '\n'.join(
    '{ const resip::SipMessage response; ' + call + ' }'
    if 'REGISTER failure diagnostics:' in call else call for call in calls
) + '''
assert(hamelinports::maskedLogValue(secret)=="<redacted>");
assert(hamelinports::maskedLogValue("7")=="<redacted>");
assert(hamelinports::maskedLogValue("")=="<empty>");
}'''
        (path / 'probe.cpp').write_text(text)
        (path / 'sip_failure_diag.h').write_text((APP / 'jni/sip_failure_diag.h').read_text())
        (path / 'sip_log_redact.h').write_text(helper or (APP / 'jni/sip_log_redact.h').read_text())
        result = subprocess.run(['g++', '-std=c++17', '-I' + str(APP / 'jni'), str(path / 'probe.cpp'), '-o', str(path / 'probe')], capture_output=True)
        assert result.returncode == 0, 'native log probe must compile\n' + result.stderr.decode()
        result=subprocess.run([str(path / 'probe')], capture_output=True)
        assert result.returncode==0 or b'assert' in result.stderr.lower(), 'unexpected native failure'
        return result.returncode

def raw_exception_texts(source):
    """e.what() not wrapped in the mask: it can reach a log through any parameter."""
    return re.findall(r'(?<!maskedLogValue\()\be\.what\(\)', source)

def main():
    java = [call for name, markers in JAVA.items() for call in expressions((SRC / name).read_text(), r'Log\.[iwe]', markers)]
    native_source=(APP / 'jni/hamelinports_ims_jni.cpp').read_text()
    reg_handler = native_source[native_source.index('class HamelinPortsRegHandler'):]
    failure = reg_handler[reg_handler.index('void onFailure('):reg_handler.index('void onRemoved(')]
    register_lines = (expressions(failure, r'LOGW', ['REGISTER failure diagnostics:'])
                      if 'REGISTER failure diagnostics:' in failure else [])
    sms_failure, = expressions(native_source, r'LOGE', ['SMS onFailure:'])
    start = native_source.index('std::string diagHeaders(const resip::SipMessage& m) {')
    diagnostics = native_source[start:native_source.index('\n}\n', start) + 2]
    native = expressions(native_source, r'LOG[IEW]', NATIVE) + register_lines
    native += [call for call in re.findall(r'LOG[IEW]\([\s\S]*?\);',native_source)
               if 'hamelinports::maskedLogValue' in call and call not in native]
    assert 'ExceptionDescribe' not in native_source, 'raw JNI exception diagnostics remain'
    assert not raw_exception_texts(native_source), 'raw native exception text remains'
    callback_logs=re.findall(r'LOGE\("JNI callback failed"\);',native_source)
    assert len(callback_logs)==13, 'JNI diagnostic fixture drift'
    native+=callback_logs
    helper = (SRC / 'LogPrivacy.java').read_text()
    assert java_run(java, helper) == native_run(native, diagnostics) == 0
    controls = 0
    unmasked_remove = native_source.replace('onRemoveNotSent(\n                    hamelinports::maskedLogValue(e.what()).c_str())',
                                            'onRemoveNotSent(e.what())')
    assert unmasked_remove != native_source and raw_exception_texts(unmasked_remove), 'raw de-REGISTER exception text survived'
    print('CAUGHT raw de-REGISTER exception text')
    controls += 1
    unchecked =diagnostics.replace('hamelinports::diagnosticHeader(name, value)', 'value')
    assert unchecked != diagnostics and native_run(native, unchecked) != 0, 'diagnostic scrub bypass survived'
    print('CAUGHT diagnostic header scrub bypass')
    controls += 1
    for line in register_lines + [sms_failure]:
        masked = re.sub(r'diagHeaders\((response|msg)\)',
                        lambda match: f'hamelinports::maskedLogValue({match[0]})', line)
        assert masked != line
        assert native_run([masked], diagnostics) != 0, 'fully masked diagnostic survived'
        print('CAUGHT fully masked diagnostic')
        controls += 1
    for lang, calls, marker in [('Java', java, 'LogPrivacy.mask('),
                                 ('native', native, 'hamelinports::maskedLogValue(')]:
        for index, call in enumerate(calls):
            cursor=0
            while (start:=call.find(marker,cursor))>=0:
                opening=start+len(marker);end=opening;depth=1
                while depth:
                    depth+=(call[end]=='(')-(call[end]==')');end+=1
                value=call[opening:end-1]
                if value.startswith('diagHeaders('):
                    cursor=end
                    continue
                if lang=='native' and call[end:end+8]=='.c_str()':
                    end+=8
                    if not value.endswith(('.c_str()','.what()')):value+=' .c_str()'
                mutant = calls.copy()
                mutant[index] = call[:start] + value + call[end:]
                code = java_run(mutant, helper) if lang == 'Java' else native_run(mutant, diagnostics)
                assert code != 0, 'unmasked log mutation survived'
                controls += 1
                print('CAUGHT ' + lang + ' structured log ' + str(index)+':'+str(cursor))
                cursor=end
    assert java_run(java, helper.replace('"<redacted>"', 'value')) != 0
    controls += 1
    print('CAUGHT Java shared mask bypass')
    native_helper=(APP / 'jni/sip_log_redact.h').read_text()
    assert native_run(native,diagnostics,native_helper.replace('return value.empty() ? "<empty>" : "<redacted>";', 'return value;'))!=0
    controls+=1
    print('CAUGHT native shared mask bypass')
    for index,call in enumerate(native):
        if call!='LOGE("JNI callback failed");':continue
        mutant=native.copy();mutant[index]='env->ExceptionDescribe();'
        assert native_run(mutant, diagnostics)!=0,'raw JNI exception log survived'
        controls+=1
        print('CAUGHT native callback exception log '+str(index))
    print('PASS log privacy: %d production expressions, %d runtime controls' % (len(java)+len(native),controls))

if __name__ == '__main__': main()
