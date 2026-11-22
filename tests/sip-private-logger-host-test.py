#!/usr/bin/env python3
"""Exercise the app sink through the real vendored logger and stdout boundary."""
from pathlib import Path
import re
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
WORK = Path('/tmp/hamelinports-367-dum-host')

def run(header, source):
    with tempfile.TemporaryDirectory(prefix='ims-private-logger-') as tmp:
        path = Path(tmp)
        (path / 'android').mkdir()
        (path / 'android/log.h').write_text('''#pragma once
#define ANDROID_LOG_ERROR 6
#define ANDROID_LOG_WARN 5
#define ANDROID_LOG_INFO 4
#define ANDROID_LOG_DEBUG 3
extern "C" int __android_log_write(int,const char*,const char*);
''')
        (path / 'sip_private_logger.h').write_text(header)
        init = re.search(r'resip::Log::initialize\([\s\S]*?\);', source)
        assert init, 'production logger wiring unavailable'
        configured = re.search(r'initialize\(([^,]+),', init[0])[1]
        program = r'''
#include "sip_private_logger.h"
#include "rutil/Logger.hxx"
#include <cassert>
#include <memory>
#include <vector>
std::vector<std::string> lines;
extern "C" int __android_log_write(int,const char*,const char* message) { lines.emplace_back(message);return 0; }
#define RESIPROCATE_SUBSYSTEM resip::Subsystem::APP
int main(){
 auto mAndroidLogger=std::make_unique<hamelinports::PrivateSipLogger>();
 ''' + init[0] + r'''
 assert(''' + configured + r'''==resip::Log::OnlyExternal);
 const std::string digits(15,'7');
 const std::string address=std::to_string(192)+"."+std::to_string(0)+"."+std::to_string(2)+"."+std::to_string(1);
 const std::string address6=std::string("2001")+":"+"db8"+"::"+"1";
 const std::string device=std::string("urn:gsma:")+"imei:"+digits;
 for(const auto& text:std::vector<std::string>{std::string("sip:")+digits+"@example.invalid",std::string("SiPs:")+"alice@example.invalid",std::string("tel:")+digits,digits,address,address6,device}) {
   const auto count=lines.size();
   InfoLog(<< "event status=200; " << text);
   assert(lines.size()==count+1);
   assert(lines.back().find(text)==std::string::npos);
   assert(lines.back().find("sip:")==std::string::npos && lines.back().find("SiPs:")==std::string::npos && lines.back().find("tel:")==std::string::npos);
   assert(lines.back().find("status=200")!=std::string::npos);
 }
 resip::Data message("test"),empty;
 assert(!(*mAndroidLogger)(resip::Log::Warning,resip::Subsystem::APP,empty,"fixture",1,message,message,empty));
 assert(!lines.empty());
}
'''
        (path / 'probe.cpp').write_text(program)
        cmd = ['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I'+str(path), '-I'+str(APP/'jni'),
               '-I'+str(WORK), '-I'+str(ROOT/'external/resiprocate'), str(path/'probe.cpp'),
               str(WORK/'rutil/librutil.a'), str(WORK/'rutil/dns/ares/libresipares.a'), '-lpthread', '-ldl', '-o', str(path/'probe')]
        compiled = subprocess.run(cmd, capture_output=True, text=True)
        assert compiled.returncode == 0, 'logger control must compile: '+compiled.stderr[:2000]
        result = subprocess.run([str(path/'probe')], capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

def main():
    header = (APP/'jni/sip_private_logger.h').read_text()
    source = (APP/'jni/hamelinports_ims_jni.cpp').read_text()
    code, output, error = run(header, source)
    assert code == 0 and not output, 'sanitized logger boundary failed: '+str(code)+' '+error
    controls = [
        ('identity-scrub-bypassed', header.replace('scrubIdentities(std::string(messageWithHeaders.data(), messageWithHeaders.size()))', 'std::string(messageWithHeaders.data(), messageWithHeaders.size())'), source),
        ('external-sink-allows-default', header.replace('return false;', 'return true;'), source),
        ('raw-default-channel-enabled', header, source.replace('resip::Log::OnlyExternal', 'resip::Log::Cout')),
        ('raw-android-sink-restored', header.replace('safe.c_str()', 'messageWithHeaders.c_str()'), source),
        ('whole-uri-scrub-bypassed', header.replace('safe = std::regex_replace(safe, uri, "[uri]");', '/* no URI scrub */'), source),
    ]
    for name, mutated, wiring in controls:
        assert mutated != header or wiring != source
        code, output, error = run(mutated, wiring)
        assert code != 0, name+' survived'
        print('CAUGHT '+name)
    print('PASS private SIP logger: %d checks, %d runtime controls' % (1 + 7 * 4 + 2 + 1, len(controls)))

if __name__=='__main__': main()
