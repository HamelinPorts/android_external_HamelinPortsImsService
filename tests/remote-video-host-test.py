#!/usr/bin/env python3
"""Compile production MO remote-video transport/graph methods with a media-session spy."""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SOURCE = (APP/'src/org/hamelinports/ims/HamelinPortsCallSession.java').read_text()


def fragment(marker):
    start = SOURCE.index(marker)
    opening = SOURCE.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (SOURCE[end] == '{') - (SOURCE[end] == '}')
        end += 1
    return SOURCE[start:end]


PROGRAM = r'''import java.net.*;import java.util.concurrent.atomic.AtomicBoolean;import java.util.function.Consumer;
import org.hamelinports.ims.call.SdpNegotiation;import org.hamelinports.ims.call.DirectionSdp;
public class RemoteVideoProbe {
 static int checks;static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
 static class Log {static void i(String a,String b){}}
 static class ImsReasonInfo {static final int CODE_LOCAL_INTERNAL_ERROR=1;}
 static class Media {
  int starts,stops,initial,modify,direction;String remote;int port,payload;
  Media(Object c,DatagramSocket r,DatagramSocket rr,String ip,int p,int cp,int pt,int rate,String codec,String fmtp,int dir){remote=ip;port=p;payload=pt;direction=dir;}
  void start(){starts++;}void stop(){stops++;}void setPreviewSurface(Object s){}void setDisplaySurface(Object s){}
  void setInitialDirection(int d,Consumer<Boolean> callback){direction=d;initial++;callback.accept(true);}
  void setDirection(int d,Consumer<Boolean> callback){direction=d;modify++;callback.accept(true);}
 }
 static class HamelinPortsImsMediaVideoSession extends Media {
  HamelinPortsImsMediaVideoSession(Object c,DatagramSocket r,DatagramSocket rr,String ip,int p,int cp,int pt,int rate,String codec,String fmtp,int dir){super(c,r,rr,ip,p,cp,pt,rate,codec,fmtp,dir);}
 }
 static class Controller {Object getContext(){return null;}}
 static class Callbacks {void post(Runnable r){r.run();}}
 static class Hold {int direction(){return 3;}}
 static class HamelinPortsCallSession {
  String TAG="test";Object mProfile;Controller mRegController=new Controller();Callbacks mCallbacks=new Callbacks();Hold mHold=new Hold();
  AtomicBoolean mTerminalReported=new AtomicBoolean();int mNegotiatedVideoDirection=3;boolean mVideoNeedsInitial;
  DatagramSocket mRtpSocket,mRtpSocketVideo,mRtcpSocketVideo;int mRtpPort=4000,mRtcpPort=4001,mRtpPortVideo,mRtcpPortVideo,allocations;
  HamelinPortsImsMediaVideoSession mImsMediaVideo;RemoteVideo mRemoteVideo;Object mPendingPreviewSurface,mPendingDisplaySurface;
  HamelinPortsCallSession()throws Exception{mRtpSocket=new DatagramSocket();}
  static int mediaDirectionFor(Object profile){return 3;}static String stripScope(String ip){return ip;}
  void terminate(int reason){mTerminalReported.set(true);}
  void allocateVideoSocketsOnDemand()throws Exception{allocations++;mRtpSocketVideo=new DatagramSocket();mRtcpSocketVideo=new DatagramSocket();mRtpPortVideo=mRtpSocketVideo.getLocalPort();mRtcpPortVideo=mRtcpSocketVideo.getLocalPort();}
  void cleanup(){mRtpSocket.close();if(mRtpSocketVideo!=null)mRtpSocketVideo.close();if(mRtcpSocketVideo!=null)mRtcpSocketVideo.close();}
  METHODS
 }
 public static void main(String[] args)throws Exception{
  String audio="v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=sendrecv\r\n";
  String offer=audio+"m=video 5000 RTP/AVP 111\r\na=rtpmap:111 H264/90000/1\r\na=fmtp:111 packetization-mode=1\r\na=sendrecv\r\n";
  HamelinPortsCallSession session=new HamelinPortsCallSession();try{
   String local=session.remoteOfferTemplate(offer,audio);check(session.allocations==1);check(session.mRtpPortVideo>0);check(local.contains("m=video "+session.mRtpPortVideo+" "));
   String negotiated=SdpNegotiation.localTemplate(local,offer);check(negotiated.contains("RTP/AVP 111"));check(negotiated.contains("a=rtpmap:111 H264/90000/1"));
   session.mRemoteVideo=new HamelinPortsCallSession.RemoteVideo("127.0.0.1",5000,5001,111,90000,"H264","packetization-mode=1");
   check(session.prepareVideoMedia());Media graph=session.mImsMediaVideo;check(graph!=null);check(graph.starts==1);check(graph.port==5000);check(graph.payload==111);
   session.mNegotiatedVideoDirection=2;int[] completions={0};session.applyVideoDirection(3,ok->{check(ok);completions[0]++;});check(graph.initial==1);check(graph.modify==0);check(graph.direction==2);check(completions[0]==1);
   session.applyVideoDirection(0,ok->check(ok));check(graph.modify==1);check(graph.direction==0);
   int reused=session.mRtpPortVideo;String rejected=local.replace("m=video "+reused+" ","m=video 0 ");check(session.remoteOfferTemplate(offer,rejected).contains("m=video "+reused+" "));check(session.allocations==1);
   session.mRemoteVideo=null;check(session.prepareVideoMedia());check(graph.stops==1);check(session.mImsMediaVideo==null);check(!session.mRtpSocketVideo.isClosed());
   session.mTerminalReported.set(true);session.applyVideoDirection(3,ok->check(!ok));check(graph.starts==1);
  }finally{session.cleanup();}
  System.out.println("production remote-video assertions="+checks);
 }
}'''

METHODS = '\n'.join(fragment(marker) for marker in [
    'private static final class RemoteVideo', 'private String remoteOfferTemplate(',
    'private boolean prepareVideoMedia()', 'private synchronized void applyVideoDirection(',
    'private static String buildSdp('])
PROGRAM = PROGRAM.replace('METHODS', METHODS)
MUTATIONS = {
    'remote-video-port-allocation': ('&& mRtpSocketVideo == null) allocateVideoSocketsOnDemand();', '&& false) allocateVideoSocketsOnDemand();'),
    'remote-video-graph-start': ('mImsMediaVideo.start();', ';'),
    'remote-video-direction-cap': ('direction & mNegotiatedVideoDirection', 'direction'),
    'remote-video-initial-apply': ('if (mVideoNeedsInitial)', 'if (false)'),
    'remote-video-downgrade-release': ('mImsMediaVideo.stop();', ';'),
}
with tempfile.TemporaryDirectory(prefix='ims-remote-video-') as directory:
    root = Path(directory)
    for index, (name, mutation) in enumerate([('production', None), *MUTATIONS.items()]):
        text = PROGRAM
        if mutation:
            before, after = mutation
            assert before in text, name
            text = text.replace(before, after)
        source = root/'RemoteVideoProbe.java'
        source.write_text(text)
        compiled = subprocess.run(['javac','-d',str(root),str(source),str(APP/'src/org/hamelinports/ims/call/SdpNegotiation.java'),str(APP/'src/org/hamelinports/ims/call/DirectionSdp.java')],capture_output=True,text=True)
        assert compiled.returncode == 0, compiled.stderr
        result = subprocess.run(['java','-cp',str(root),'RemoteVideoProbe'],capture_output=True,text=True)
        if index == 0:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
        else:
            assert result.returncode != 0 and 'AssertionError' in result.stderr, name
            print('mutation caught:',name)
print('remote-video mutation controls='+str(len(MUTATIONS)))
