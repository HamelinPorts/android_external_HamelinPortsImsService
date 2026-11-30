#!/usr/bin/env python3
"""Run the finite service log expression and audit the exact native send path."""
from pathlib import Path
import subprocess,tempfile,re
APP=Path(__file__).resolve().parents[1];ROOT=APP.parents[2]
MEDIA=ROOT/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia'
def fragment(s,marker):
 start=s.index(marker);o=s.index('{',start);e=o+1;depth=1
 while depth:depth+=(s[e]=='{')-(s[e]=='}');e+=1
 return s[start:e]
method=fragment((MEDIA/'AudioSession.java').read_text(),'public void sendDtmf(').replace('@Override','')
program='''import java.util.*;class Probe {
 static final String TAG="test";static final int CMD_SEND_DTMF=107;Object mHandler=new Object();
 static class Log {static final List<String> messages=new ArrayList<>();static void dc(String tag,String msg){messages.add(msg);}}
 static class Utils {static final int UNUSED=0;static void sendMessage(Object h,int command,int duration,int ignored,char value){}}
 METHOD
 public static void main(String[] args){Probe p=new Probe();for(char key:new char[]{'0','1','2','3','4','5','6','7','8','9','*','#'}){
 Log.messages.clear();p.sendDtmf(key,100);if(!Log.messages.equals(List.of("sendDtmf: duration=100")))throw new AssertionError("sensitive service log");}
 System.out.println("PASS finite service logs contain duration only");}}
'''
def run(text):
 with tempfile.TemporaryDirectory(prefix='dtmf-private-') as tmp:
  d=Path(tmp);(d/'Probe.java').write_text(program.replace('METHOD',text))
  p=subprocess.run(['javac','-d',tmp,str(d/'Probe.java')],capture_output=True,text=True);assert p.returncode==0,p.stderr
  return subprocess.run(['java','-cp',tmp,'Probe'],capture_output=True,text=True)
p=run(method);assert p.returncode==0;print(p.stdout.strip())
mutant=method.replace('"sendDtmf: duration=" + duration','"sendDtmf: digit=" + digit + ",duration=" + duration')
p=run(mutant);assert p.returncode!=0 and 'AssertionError' in p.stderr;print('CAUGHT: service digit log restored')
paths={
 'lib/libimsmedia/core/audio/nodes/DtmfEncoderNode.cpp':['bool DtmfEncoderNode::convertSignal(', 'void DtmfEncoderNode::OnDataFromFrontNode('],
 'lib/libimsmedia/core/audio/AudioStreamGraphRtpTx.cpp':['bool AudioStreamGraphRtpTx::sendDtmf('],
}
for name,markers in paths.items():
 text=(MEDIA/name).read_text()
 for marker in markers:
  code=fragment(text,marker)
  logs=re.findall(r'IMLOG\w*\([\s\S]*?\);',code)
  for log in logs:
   assert '%c' not in log and not re.search(r',\s*(?:digit|signal|nSignal|\*pData)\b',log),'finite native log discloses input'
wrapper=(APP/'src/org/hamelinports/ims/HamelinPortsImsMediaSession.java').read_text()
assert 'Log.' not in fragment(wrapper,'public synchronized boolean sendDtmf(')
assert 'Log.' not in fragment(wrapper,'static void send(char digit,')
print('PASS native finite encoder/graph and app log audit; no digit expressions')
