#!/usr/bin/env python3
"""Compile production MO codec rewriting and MT answer generation with the shared SDP helper."""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
MO = (APP/'src/org/hamelinports/ims/HamelinPortsCallSession.java').read_text()
MT = (APP/'src/org/hamelinports/ims/HamelinPortsIncomingCallSession.java').read_text()


def fragment(source, marker):
    start = source.index(marker)
    opening = source.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


PROGRAM = r'''import org.hamelinports.ims.call.*;import java.util.*;
public class SessionSdpProbe {
 static int checks;static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
 MO_METHOD
 MO_OFFER
 MT_REMOTE
 MT_ANSWER
 static String offer(int speech,int event){return "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 5000 RTP/AVP "+speech+(event==0?"":" "+event)+"\r\na=rtpmap:"+speech+" AMR-WB/16000\r\na=fmtp:"+speech+" octet-align=1; mode-set=1,2\r\n"+(event==0?"":"a=rtpmap:"+event+" telephone-event/16000\r\na=fmtp:"+event+" 0-11\r\n")+"a=sendrecv\r\n";}
 static void mappings(String sdp){
  boolean audio=false;List<String> payloads=new ArrayList<>();Set<String> maps=new HashSet<>();
  for(String line:sdp.split("\\r?\\n")){if(line.startsWith("m=")){if(audio)break;audio=line.startsWith("m=audio ");if(audio){String[] fields=line.split(" +");payloads.addAll(Arrays.asList(fields).subList(3,fields.length));}}
   else if(audio&&line.startsWith("a=rtpmap:"))maps.add(line.substring(9,line.indexOf(' ')));}
  check(payloads.size()==new HashSet<>(payloads).size());for(String payload:payloads)check(maps.contains(payload));check(maps.equals(new HashSet<>(payloads)));
 }
 public static void main(String[] args)throws Exception{
  String mo=buildSdp(java.net.InetAddress.getLoopbackAddress().getHostAddress(),4000,4001,0,0,"sendrecv");mappings(mo);
  check(mo.contains("m=audio 4000 RTP/AVP 104 96 97\r\n"));
  check(mo.contains("a=fmtp:104 mode-set=0,1,2; octet-align=0\r\n"));
  check(mo.contains("a=fmtp:96 mode-set=0,1,2; octet-align=1\r\n"));
  for(int pt:new int[]{104,96}){
   String aligned=negotiatedAudioSdp(mo,pt,16000,"AMR-WB","octet-align="+(pt==104?0:1)+"; mode-set=1,2");mappings(aligned);
   check(aligned.contains("m=audio 4000 RTP/AVP "+pt+" 97\r\n"));check(SdpNegotiation.telephoneEvent(aligned)[0]==97);
   check(!aligned.contains("a=rtpmap:"+(pt==104?96:104)+" "));
  }
  String video=buildSdp("::1",4000,4001,6000,6001,"recvonly");mappings(video);
  check(video.contains("IN IP6 ::1\r\n"));check(video.contains("m=video 6000 RTP/AVP 99\r\n"));
  String local=offer(96,97);String remoteHold=DirectionSdp.withDirection(offer(111,105),1,2);
  String held=SdpNegotiation.localTemplate(local,remoteHold);held=DirectionSdp.withDirection(held,2,2);mappings(held);
  check(SdpNegotiation.telephoneEvent(held)[0]==105);check(held.contains("a=fmtp:105 0-11"));
  String resumed=SdpNegotiation.localTemplate(held,offer(112,105));resumed=DirectionSdp.withDirection(resumed,3,3);mappings(resumed);
  String localHeld=negotiatedAudioSdp(DirectionSdp.withDirection(resumed,0,4),112,16000,"AMR-WB","octet-align=1; mode-set=1,2");mappings(localHeld);
  check(SdpNegotiation.telephoneEvent(localHeld)[0]==105);check(localHeld.contains("a=rtpmap:105 telephone-event/16000"));check(localHeld.contains("a=fmtp:105 0-11"));check(!localHeld.contains("a=rtpmap:97 "));
  String localResumed=negotiatedAudioSdp(DirectionSdp.withDirection(localHeld,3,5),112,16000,"AMR-WB","octet-align=1; mode-set=1,2");mappings(localResumed);check(SdpNegotiation.telephoneEvent(localResumed)[0]==105);check(DirectionSdp.audioDirection(localResumed)==3);
  RemoteAudio speech97=new RemoteAudio("127.0.0.1",5000,5001,97,16000,"AMR-WB","octet-align=1; mode-set=1,2");
  String initial=buildAnswerSdp("127.0.0.1",4000,4001,speech97,null,0,0,offer(97,105));mappings(initial);check(initial.contains("m=audio 4000 RTP/AVP 97 105"));check(SdpNegotiation.telephoneEvent(initial)[0]==105);check(initial.contains("a=fmtp:105 0-11"));
  String absent=buildAnswerSdp("127.0.0.1",4000,4001,speech97,null,0,0,offer(97,0));mappings(absent);check(SdpNegotiation.telephoneEvent(absent)[0]==0);check(absent.contains("m=audio 4000 RTP/AVP 97\r\n"));
  String unknown=buildAnswerSdp("127.0.0.1",4000,4001,speech97,null,0,0,null);mappings(unknown);check(SdpNegotiation.telephoneEvent(unknown)[0]==0);
  String colliding=negotiatedAudioSdp(offer(96,97),97,16000,"AMR-WB","octet-align=1");mappings(colliding);check(SdpNegotiation.telephoneEvent(colliding)[0]==0);check(colliding.contains("m=audio 5000 RTP/AVP 97\r\n"));
  String multiple=offer(97,105).replace("RTP/AVP 97 105","RTP/AVP 97 106 105")+"a=rtpmap:106 telephone-event/8000\r\na=fmtp:106 0-15\r\n";
  String selected=buildAnswerSdp("127.0.0.1",4000,4001,speech97,null,0,0,multiple);mappings(selected);check(SdpNegotiation.telephoneEvent(selected)[0]==105);check(!selected.contains("a=rtpmap:106 "));
  System.out.println("production session SDP assertions="+checks);
 }
}'''
PROGRAM = PROGRAM.replace('MO_METHOD', fragment(MO,'static String negotiatedAudioSdp('))
PROGRAM = PROGRAM.replace('MO_OFFER', fragment(MO,'private static String buildSdp('))
PROGRAM = PROGRAM.replace('MT_REMOTE', fragment(MT,'static final class RemoteAudio'))
PROGRAM = PROGRAM.replace('MT_ANSWER', fragment(MT,'private static String buildAnswerSdp('))
HELPER = (APP/'src/org/hamelinports/ims/call/SdpNegotiation.java').read_text()
MUTATIONS = {
    'offer-octet-aligned-preferred': ('RTP/AVP 104 96 97', 'RTP/AVP 96 104 97'),
    'offer-bandwidth-efficient-mislabelled': ('mode-set=0,1,2; octet-align=0', 'mode-set=0,1,2; octet-align=1'),
    'negotiated-event-format-dropped': ('if (parameters != null) result.append("a=fmtp:").append(event).append(\' \').append(parameters).append("\\r\\n");', ';'),
    'negotiated-event-payload-dropped': ('for (String event : eventPayloads) result.append(\' \').append(event);', ';'),
    'initial-event-source-ignored': ('Media events = null;', 'offeredEvents = null; Media events = null;'),
    'speech-event-payload-collision': ('!candidate.equals(Integer.toString(payload))', 'true'),
}
with tempfile.TemporaryDirectory(prefix='ims-session-sdp-') as directory:
    root=Path(directory)
    for index,(name,mutation) in enumerate([('production',None),*MUTATIONS.items()]):
        source=HELPER
        program=PROGRAM
        if mutation:
            before,after=mutation
            if name.startswith('offer-'):
                original=fragment(MO,'private static String buildSdp(')
                assert original.count(before)==1,name
                program=program.replace(original,original.replace(before,after))
            else:
                assert before in source,name
                source=source.replace(before,after)
        (root/'SessionSdpProbe.java').write_text(program)
        (root/'SdpNegotiation.java').write_text(source)
        built=subprocess.run(['javac','-d',str(root),str(root/'SessionSdpProbe.java'),str(root/'SdpNegotiation.java'),str(APP/'src/org/hamelinports/ims/call/DirectionSdp.java')],capture_output=True,text=True)
        assert built.returncode==0,built.stderr
        result=subprocess.run(['java','-cp',str(root),'SessionSdpProbe'],capture_output=True,text=True)
        if index==0:
            assert result.returncode==0,result.stderr
            print(result.stdout.strip())
        else:
            assert result.returncode!=0 and 'AssertionError' in result.stderr,name
            print('mutation caught:',name)
print('session SDP mutation controls='+str(len(MUTATIONS)))
