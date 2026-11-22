#!/usr/bin/env python3
"""Chain Java SDP answers, real vendored native selection, MO callbacks and imsmedia config."""
import ast
import json
import pathlib
import runpy
import subprocess
import tempfile

APP = pathlib.Path(__file__).resolve().parents[1]
MEDIA = runpy.run_path(str(APP/'tests/media-direction-host-test.py'), run_name='media_fixtures')
tree = ast.parse((APP/'tests/call-hold-java-host-test.py').read_text())
controller_stubs = next(ast.literal_eval(node.value) for node in tree.body
                        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                        and target.id == 'STUBS' for target in node.targets))
STUBS = dict(MEDIA['STUBS'])
STUBS['android/os/Handler'] = STUBS['android/os/Handler'].replace('delay>10000', 'delay>34000')
for name, source in controller_stubs.items():
    STUBS.setdefault(name.removesuffix('.java'), source.split(';', 1)[1])
STUBS['android/telephony/ims/ImsStreamMediaProfile'] = STUBS['android/telephony/ims/ImsStreamMediaProfile'].replace(
    'public int mAudioDirection;', 'public int mAudioDirection,mAudioQuality;')
SOURCES = dict(MEDIA['SOURCES'])
for name in ['CallHoldController', 'call/CallModification', 'call/DirectionSdp', 'call/SdpNegotiation', 'sip/CallSessionListener']:
    SOURCES[name] = (APP/('src/org/hamelinports/ims/'+name+'.java')).read_text()
MO = (APP/'src/org/hamelinports/ims/HamelinPortsCallSession.java').read_text()


def fragment(marker):
    start = MO.index(marker)
    opening = MO.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (MO[end] == '{') - (MO[end] == '}')
        end += 1
    return MO[start:end].replace('@Override ', '')


MO_METHODS = '\n'.join(fragment(marker) for marker in [
    'private static final class RemoteAudio', '@Override public void onAnswer(String remoteIp',
    'public void applyDirection(int direction', 'public void applyInitialDirection(int direction',
    'private synchronized void applyVideoDirection(', 'static String negotiatedAudioSdp('])

PROBE = r'''package org.hamelinports.ims;
import android.telephony.ims.*;import android.telephony.imsmedia.*;import android.util.Log;
import org.hamelinports.ims.call.*;import org.hamelinports.ims.sip.*;
import java.nio.file.*;import java.util.*;import java.util.concurrent.atomic.AtomicBoolean;import java.util.function.Consumer;
public class RemoteCodecProbe {
 static int checks;static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
 static String BASE="v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96 97\r\na=rtcp:4001\r\na=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 mode-set=0,1,2; octet-align=1\r\na=rtpmap:97 telephone-event/16000\r\na=fmtp:97 0-15\r\na=sendrecv\r\n";
 static String initialFormat="octet-align=1; mode-set=1,2";
 static String offer(int octetPt,String direction){return "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 5000 RTP/AVP 104 "+octetPt+" 113\r\na=rtcp:5001\r\na=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-set=0,1,2,8; octet-align=0\r\na=rtpmap:"+octetPt+" AMR-WB/16000/1\r\na=fmtp:"+octetPt+" OCTET-ALIGN=1; MODE-SET=0,1,2,8\r\na=rtpmap:113 telephone-event/16000\r\na=fmtp:113 0-15\r\na="+direction+"\r\n";}
 static class MoSession implements CallHoldController.Host {
  String TAG="test";final HamelinPortsSipStack sip=new HamelinPortsSipStack();final ImsCallProfile mProfile=new ImsCallProfile();final ImsCallSessionListener mListener=new ImsCallSessionListener();
  final AtomicBoolean mTerminated=new AtomicBoolean(),mTerminalReported=new AtomicBoolean();final CallHoldController mHold=new CallHoldController(this,this);
  HamelinPortsImsMediaSession mImsMedia;HamelinPortsImsMediaVideoSession mImsMediaVideo;RemoteAudio mRemoteAudio;Object mRemoteVideo;
  boolean mPendingReinviteWantVideo,mVideoNeedsInitial;int mNegotiatedVideoDirection,failures;final List<CallHoldController.InitialMediaResult> initial=new ArrayList<>();
  MoSession(){mHold.setSdp(BASE);mHold.setAllowed(true);mHold.established();onAnswer("127.0.0.1",5000,5001,96,16000,"AMR-WB",initialFormat);}
  public HamelinPortsSipStack stack(){return sip;}public ImsCallProfile profile(){return mProfile;}public ImsCallSessionListener listener(){return mListener;}
  public boolean hasNativeSession(){return true;}public void updateRoute(int direction){}
  public void expireInitialDirection(){mImsMedia.expireInitialDirection();}
  public void mediaFailure(){failures++;mHold.end();mImsMedia.stop();}
  boolean prepareVideoMedia(){return true;}static int audioQualityFor(String codec,int rate){return 0;}
  void start(){mImsMedia=new HamelinPortsImsMediaSession(new android.content.Context(),null,null,mRemoteAudio.ip,mRemoteAudio.rtpPort,mRemoteAudio.rtcpPort,mRemoteAudio.payloadType,mRemoteAudio.clockRate,mRemoteAudio.codecName,mRemoteAudio.fmtp);mImsMedia.start();mHold.initialMedia(initial::add);}
  void selected(Properties values,String prefix){onAnswer("127.0.0.1",5000,5001,Integer.parseInt(values.getProperty(prefix+".pt")),Integer.parseInt(values.getProperty(prefix+".rate")),values.getProperty(prefix+".name"),values.getProperty(prefix+".fmtp"));}
  void close(){mHold.end();mImsMedia.stop();}
  MO_METHODS
 }
 static void answerChecks(String answer,int pt){check(answer.contains("m=audio 4000 RTP/AVP "+pt+" 113"),"answer selects later octet-aligned payload");check(!answer.contains("a=rtpmap:104 "),"answer excludes incompatible first payload");check(answer.contains("a=fmtp:"+pt+" octet-align=1; mode-set=1,2"),"answer intersects AMR modes");}
 static AudioConfig latest(ImsAudioSession session){return session.sent.get(session.sent.size()-1);}
 static void configChecks(AudioConfig config,int pt,int direction){
  check(config.getTxPayloadTypeNumber()==pt,"actual TX payload matches negotiated answer");check(config.getRxPayloadTypeNumber()==pt,"actual RX payload matches negotiated answer");
  check(config.getAmrParams().getOctetAligned(),"actual AMR packetization is octet-aligned");check(config.getAmrParams().getAmrMode()==6,"actual AMR mode subset matches answer");
  check(config.getMediaDirection()==direction,"actual media direction follows negotiation");
 }
 public static void main(String[] args)throws Exception{
  if(args[0].equals("generate")){
   MoSession current=new MoSession();String hold=offer(111,"sendonly"),resume=offer(112,"sendrecv");
   Files.writeString(Path.of(args[1]),hold);Files.writeString(Path.of(args[2]),DirectionSdp.withDirection(SdpNegotiation.localTemplate(current.mHold.sdp(),hold),2,2));
   Files.writeString(Path.of(args[3]),resume);Files.writeString(Path.of(args[4]),DirectionSdp.withDirection(SdpNegotiation.localTemplate(current.mHold.sdp(),resume),3,3));return;
  }
  Properties nativeSelected=new Properties();try(java.io.Reader reader=Files.newBufferedReader(Path.of(args[1]))){nativeSelected.load(reader);}
  MoSession current=new MoSession();current.start();ImsMediaManager manager=ImsMediaManager.latest();manager.connection.onConnected();ImsAudioSession session=new ImsAudioSession();manager.audio.onOpenSessionSuccess(session);
  configChecks(latest(session),96,3);manager.audio.onModifySessionResponse(latest(session),0);check(current.initial.equals(List.of(CallHoldController.InitialMediaResult.APPLIED)),"initial MO media completes");
  check(current.mHold.remoteOffer(10,offer(111,"sendonly")),"remote hold is accepted");answerChecks(current.sip.sdp,111);check(DirectionSdp.audioDirection(current.sip.sdp)==2,"hold answer is recvonly");
  current.selected(nativeSelected,"hold");current.mHold.remoteCommitted(10,2);configChecks(latest(session),111,2);manager.audio.onModifySessionResponse(latest(session),0);
  check(current.mListener.remoteHeld==1,"remote held callback once");
  check(current.mHold.remoteOffer(11,offer(112,"sendrecv")),"remote resume is accepted");answerChecks(current.sip.sdp,112);current.selected(nativeSelected,"resume");current.mHold.remoteCommitted(11,3);
  configChecks(latest(session),112,3);manager.audio.onModifySessionResponse(latest(session),0);check(current.mListener.remoteResumed==1,"remote resumed callback once");
  check(current.mProfile.getMediaProfile().mAudioDirection==ImsStreamMediaProfile.DIRECTION_SEND_RECEIVE,"resume profile restores sendrecv");
  check(latest(session).getTxDtmfPayloadTypeNumber()==113&&latest(session).getRxDtmfPayloadTypeNumber()==113,"telephone-event remains negotiated");
  check(current.mHold.remoteOffer(12,offer(112,"sendrecv")),"refresh SDP accepted");current.selected(nativeSelected,"resume");current.mHold.remoteCommitted(12,3);configChecks(latest(session),112,3);manager.audio.onModifySessionResponse(latest(session),0);
  check(current.mListener.remoteResumed==1,"refresh does not duplicate resumed callback");
  current.mHold.request(true,null);current.selected(nativeSelected,"resume");current.mHold.result(current.sip.op,200,0);configChecks(latest(session),112,4);manager.audio.onModifySessionResponse(latest(session),0);check(current.mListener.held==1,"local hold retains selected codec");
  check(latest(session).getTxDtmfPayloadTypeNumber()==113&&latest(session).getRxDtmfPayloadTypeNumber()==113,"local hold preserves negotiated telephone-event");
  current.mHold.request(false,null);check(current.sip.sdp.contains("m=audio 4000 RTP/AVP 112 113"),"local resume advertises negotiated event payload");check(current.sip.sdp.contains("a=rtpmap:113 telephone-event/16000"),"local resume has event mapping");current.selected(nativeSelected,"resume");current.mHold.result(current.sip.op,200,3);configChecks(latest(session),112,3);manager.audio.onModifySessionResponse(latest(session),0);check(current.mListener.resumed==1,"local resume restores selected codec");
  check(latest(session).getTxDtmfPayloadTypeNumber()==113&&latest(session).getRxDtmfPayloadTypeNumber()==113,"local resume preserves negotiated telephone-event");
  check(current.failures==0,"codec negotiation never tears down media");current.close();System.out.println("production remote-codec media assertions="+checks);
 }
}'''.replace('MO_METHODS', MO_METHODS)

MUTATIONS = {
    'mo-selected-codec-endpoint-propagation': ('MO', 'mImsMedia.setRemoteEndpoint(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, fmtp);', ';'),
    'mo-selected-codec-packetization-propagation': ('MO', 'mImsMedia.setRemoteEndpoint(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, fmtp);', 'mImsMedia.setRemoteEndpoint(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, "octet-align=0; mode-set=0,1,2,8");'),
    'media-selected-rx-payload': ('HamelinPortsImsMediaSession', '.setRxPayloadTypeNumber((byte) mPayloadType)', '.setRxPayloadTypeNumber((byte) 96)'),
    'media-selected-tx-payload': ('HamelinPortsImsMediaSession', '.setTxPayloadTypeNumber((byte) mPayloadType)', '.setTxPayloadTypeNumber((byte) 96)'),
    'media-selected-amr-packetization': ('HamelinPortsImsMediaSession', '.setOctetAligned(octetAligned)', '.setOctetAligned(false)'),
    'media-selected-amr-mode-subset': ('HamelinPortsImsMediaSession', 'final int amrMode = negotiatedAmrModes(mFmtp);', 'final int amrMode = 7;'),
    'answer-skips-incompatible-first-packetization': ('call/SdpNegotiation', 'if (!ours.getOrDefault("octet-align", "0").equals(theirs.getOrDefault("octet-align", "0"))) return null;', ''),
    'negotiated-telephone-event-retained': ('call/SdpNegotiation', 'if (events != null) for (String candidate : events.payloads)', 'if (false && events != null) for (String candidate : events.payloads)'),
}


def compile_java(work, mutation=None):
    for name, body in STUBS.items():
        source = work/(name+'.java')
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text('package '+name.rsplit('/',1)[0].replace('/','.')+';\n'+body)
    for name, text in SOURCES.items():
        if mutation and name == mutation[0]:
            assert mutation[1] in text, 'mutation target absent'
            text = text.replace(mutation[1], mutation[2])
        source = work/(name+'.java')
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(text)
    probe = PROBE
    if mutation and mutation[0] == 'MO':
        assert mutation[1] in probe, 'MO mutation target absent'
        probe = probe.replace(mutation[1], mutation[2])
    (work/'RemoteCodecProbe.java').write_text(probe)
    compiled = subprocess.run(['javac','-d',str(work/'classes'),*[str(source) for source in work.rglob('*.java')]],capture_output=True,text=True)
    assert compiled.returncode == 0, compiled.stderr


def java(work, *args):
    return subprocess.run(['java','-cp',str(work/'classes'),'org.hamelinports.ims.RemoteCodecProbe',*map(str,args)],capture_output=True,text=True)


def native_metadata(answer, offer, mutation=None):
    command = ['python3',str(APP/'tests/call-codec-resip-host-test.py'),
               '--bridge-local-answer',str(answer),'--bridge-remote-offer',str(offer)]
    if mutation:
        command += ['--bridge-mutation',mutation]
    result = subprocess.run(command,capture_output=True,text=True)
    assert result.returncode == 0, result.stdout+result.stderr
    return json.loads(result.stdout)


def metadata_file(path, hold, resume):
    lines = []
    for prefix, values in [('hold',hold),('resume',resume)]:
        for name in ['pt','rate','name','fmtp']:
            value = str(values[name])
            assert '\n' not in value and '\r' not in value
            lines.append(prefix+'.'+name+'='+value)
    path.write_text('\n'.join(lines)+'\n')


with tempfile.TemporaryDirectory(prefix='ims-remote-codec-') as directory:
    work = pathlib.Path(directory)
    baseline = work/'baseline'
    baseline.mkdir()
    compile_java(baseline)
    hold_offer, hold_answer = work/'hold-offer.sdp', work/'hold-answer.sdp'
    resume_offer, resume_answer = work/'resume-offer.sdp', work/'resume-answer.sdp'
    generated = java(baseline,'generate',hold_offer,hold_answer,resume_offer,resume_answer)
    assert generated.returncode == 0, generated.stderr
    metadata = work/'selected.properties'
    metadata_file(metadata,native_metadata(hold_answer,hold_offer),native_metadata(resume_answer,resume_offer))
    result = java(baseline,'apply',metadata)
    assert result.returncode == 0, result.stderr
    print(result.stdout.strip())
    for name, mutation in MUTATIONS.items():
        with tempfile.TemporaryDirectory(prefix='mutant-',dir=work) as candidate:
            candidate = pathlib.Path(candidate)
            compile_java(candidate,mutation)
            result = java(candidate,'apply',metadata)
            assert result.returncode != 0 and 'AssertionError' in result.stderr, name
            print('mutation caught:',name)
    first_match = work/'selected-first-match.properties'
    metadata_file(first_match,native_metadata(hold_answer,hold_offer,'first-match'),
                  native_metadata(resume_answer,resume_offer,'first-match'))
    result = java(baseline,'apply',first_match)
    assert result.returncode != 0 and 'AssertionError' in result.stderr, 'native first-match source mutation'
    print('mutation caught: native-first-match-codec-selection')
print('remote-codec media mutation controls='+str(len(MUTATIONS)+1))
