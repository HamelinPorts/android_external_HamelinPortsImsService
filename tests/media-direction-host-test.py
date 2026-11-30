#!/usr/bin/env python3
"""Compile both production media wrappers with deterministic imsmedia API spies."""
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCES = {name: (ROOT / ('src/org/hamelinports/ims/' + name + '.java')).read_text()
           for name in ['HamelinPortsImsMediaSession', 'HamelinPortsImsMediaVideoSession', 'MediaConfigDifferences']}
STUBS = {
'android/os/SystemClock': 'public class SystemClock { public static long now; public static long elapsedRealtime(){return now;} }',
'android/os/RemoteException': 'public class RemoteException extends Exception {}',
'android/os/Message': 'public class Message { public Messenger replyTo; public int what; public Object obj; public void sendToTarget(){throw new AssertionError("Binder message has no target");} }',
'android/os/Messenger': 'public class Messenger { public int replies; public boolean dead; public Message last; public void send(Message m) throws RemoteException {replies++;last=m;if(dead)throw new RemoteException();} }',
'android/content/Context': 'public class Context {}',
'android/os/Looper': 'public class Looper { public static Looper getMainLooper(){return null;} }',
'android/os/Handler': '''public class Handler {
 public static java.util.List<Runnable> deadlines=new java.util.ArrayList<>(); public Handler(Looper l){}
 public boolean post(Runnable r){r.run();return true;}
 public boolean postDelayed(Runnable r,long delay){if(delay>10000)throw new AssertionError("late media deadline");deadlines.add(r);return true;}
 public void removeCallbacks(Runnable r){deadlines.remove(r);}
 public static void expire(){java.util.List<Runnable> copy=new java.util.ArrayList<>(deadlines);for(Runnable r:copy)if(deadlines.remove(r))r.run();} }''',
'android/util/Log': 'public class Log { public static final java.util.List<String> warnings=new java.util.ArrayList<>(); public static void i(String t,String m){} public static void w(String t,String m){warnings.add(m);} public static void e(String t,String m){} }',
'android/view/Surface': 'public class Surface {}',
'android/telephony/AccessNetworkConstants': 'public class AccessNetworkConstants { public static class AccessNetworkType { public static final int EUTRAN=1; } }',
'android/telephony/CallQuality': 'public class CallQuality {}',
'android/telephony/imsmedia/RtpConfig': '''public class RtpConfig {
 protected final java.util.Map<String,Object> rtp;
 public RtpConfig(java.util.Map<String,Object> values){rtp=values;}
 public static final int MEDIA_DIRECTION_NO_FLOW=0,MEDIA_DIRECTION_SEND_ONLY=1,MEDIA_DIRECTION_RECEIVE_ONLY=2,MEDIA_DIRECTION_SEND_RECEIVE=3,MEDIA_DIRECTION_INACTIVE=4; }''',
'android/telephony/imsmedia/ImsMediaSession': 'public class ImsMediaSession { public static final int RESULT_SUCCESS=0,SESSION_TYPE_AUDIO=1,SESSION_TYPE_VIDEO=2; }',
'android/telephony/imsmedia/AudioSessionCallback': '''public class AudioSessionCallback {
 public void onOpenSessionSuccess(ImsMediaSession s){} public void onOpenSessionFailure(int e){}
 public void onSessionClosed(){}
 public void onModifySessionResponse(AudioConfig c,int result){} }''',
'android/telephony/imsmedia/VideoSessionCallback': '''public class VideoSessionCallback {
 public void onOpenSessionSuccess(ImsMediaSession s){} public void onOpenSessionFailure(int e){}
 public void onSessionClosed(){}
 public void onModifySessionResponse(VideoConfig c,int result){} }''',
'android/telephony/imsmedia/ImsAudioSession': '''public class ImsAudioSession extends ImsMediaSession {
 public int dtmfCount,dtmfDuration; public char dtmfDigit; public boolean throwDtmf; public void sendDtmf(char c,int duration){if(throwDtmf)throw new IllegalStateException();dtmfCount++;dtmfDigit=c;dtmfDuration=duration;}
 public boolean throwModify; public java.util.List<AudioConfig> sent=new java.util.ArrayList<>(); public void modifySession(AudioConfig c){if(throwModify)throw new IllegalStateException();sent.add(c);}
 public void setMediaQualityThreshold(MediaQualityThreshold t){} }''',
'android/telephony/imsmedia/ImsVideoSession': '''public class ImsVideoSession extends ImsMediaSession {
 public boolean throwModify; public java.util.List<VideoConfig> sent=new java.util.ArrayList<>(); public void modifySession(VideoConfig c){if(throwModify)throw new IllegalStateException();sent.add(c);}
 public void setPreviewSurface(android.view.Surface s){} public void setDisplaySurface(android.view.Surface s){} }''',
'android/telephony/imsmedia/ImsMediaManager': '''public class ImsMediaManager {
 public static final java.util.List<ImsMediaManager> instances=new java.util.ArrayList<>();
 public interface OnConnectedCallback { void onConnected(); void onDisconnected(); }
 public final OnConnectedCallback connection; public AudioSessionCallback audio;public VideoSessionCallback video;
 public Object opened; public int closes,releases; public boolean throwOpen,throwClose;
 public boolean listenerLive=true;
 public ImsMediaManager(android.content.Context c,java.util.concurrent.Executor e,OnConnectedCallback cb){connection=cb;instances.add(this);}
 public void openSession(java.net.DatagramSocket r,java.net.DatagramSocket c,int type,Object config,java.util.concurrent.Executor e,Object cb){if(throwOpen)throw new IllegalStateException();opened=config;if(cb instanceof AudioSessionCallback)audio=(AudioSessionCallback)cb;else video=(VideoSessionCallback)cb;}
 public void closeSession(ImsMediaSession s){closes++;if(throwClose)throw new IllegalStateException();}
 public void release(){releases++;listenerLive=false;}
 // The last unbind clears JNIImsMediaService listeners, dropping the later native ACK.
 public void deliverClose(){if(!listenerLive)return;if(audio!=null)audio.onSessionClosed();else video.onSessionClosed();}
 public static ImsMediaManager latest(){return instances.get(instances.size()-1);} }''',
'android/telephony/imsmedia/MediaQualityStatus': 'public class MediaQualityStatus {}',
'org/hamelinports/ims/HamelinPortsImsService': 'public class HamelinPortsImsService { public static final String TAG=""; }',
}

# Builder spies retain every field so complete-config comparisons see endpoint/codec changes.
METHODS = sorted(set(re.findall(r'\.set([A-Z]\w+)\(', '\n'.join(SOURCES.values()))))
GETTERS = {
 'RtpConfig': {'MediaType':'int','MediaDirection':'int','AccessNetwork':'int','RemoteRtpAddress':'java.net.InetSocketAddress',
               'RtcpConfig':'RtcpConfig','Dscp':'byte','RxPayloadTypeNumber':'byte','TxPayloadTypeNumber':'byte',
               'SamplingRateKHz':'byte','RtpContextParams':'Object','AnbrMode':'Object'},
 'AudioConfig': {'PtimeMillis':'byte','MaxPtimeMillis':'int','DtxEnabled':'boolean','CodecType':'int',
                 'TxDtmfPayloadTypeNumber':'byte','RxDtmfPayloadTypeNumber':'byte','DtmfSamplingRateKHz':'byte',
                 'AmrParams':'AmrParams','EvsParams':'EvsParams'},
 'VideoConfig': {name:'int' for name in ['VideoMode','CodecType','Framerate','Bitrate','CodecProfile','CodecLevel',
                 'IntraFrameIntervalSec','PacketizationMode','CameraId','CameraZoom','ResolutionWidth','ResolutionHeight',
                 'DeviceOrientationDegree','CvoValue','RtcpFbTypes','MaxMtuBytes']},
 'AmrParams': {'AmrMode':'int','OctetAligned':'boolean','MaxRedundancyMillis':'int'},
 'EvsParams': {'EvsBandwidth':'int','EvsMode':'int','ChannelAwareMode':'byte','UseHeaderFullOnly':'boolean','CodecModeRequest':'byte'},
 'RtcpConfig': {'CanonicalName':'String','TransmitPort':'int','IntervalSec':'int','RtcpXrBlockTypes':'int'},
}
GETTERS['VideoConfig']['PauseImagePath'] = 'String'


def getters(name, values):
    result = ''
    for field, kind in GETTERS.get(name, {}).items():
        default = {'int':'0','byte':'(byte)0','boolean':'false'}.get(kind, 'null')
        result += 'public %s get%s(){return (%s)%s.getOrDefault("%s",%s);}' % (kind, field, kind, values, field, default)
    return result


STUBS['android/telephony/imsmedia/RtpConfig'] = STUBS['android/telephony/imsmedia/RtpConfig'].replace(' }', getters('RtpConfig', 'rtp') + ' }')
for name in ['AudioConfig', 'VideoConfig', 'AmrParams', 'EvsParams', 'RtcpConfig', 'MediaQualityThreshold']:
    constants = {'AudioConfig': 'CODEC_AMR_WB=1', 'VideoConfig': 'VIDEO_CODEC_AVC=1,VIDEO_MODE_RECORDING=2',
                 'AmrParams': 'AMR_MODE_0=1,AMR_MODE_1=2,AMR_MODE_2=4',
                 'EvsParams': 'UNUSED=0', 'RtcpConfig': 'FLAG_RTCPXR_NONE=0', 'MediaQualityThreshold': 'UNUSED=0'}[name]
    setters = ''.join('public Builder set%s(Object v){values.put("%s",v);return this;}' % (method, method)
                      for method in METHODS)
    parent = ' extends RtpConfig' if name in ['AudioConfig','VideoConfig'] else ''
    constructor = 'super(v);' if parent else ''
    methods = getters(name, 'values')
    STUBS['android/telephony/imsmedia/' + name] = '''public class %s%s {
 public static final int %s; final java.util.Map<String,Object> values;
 public %s(java.util.Map<String,Object> v){%s values=new java.util.HashMap<>(v);}
 public int getMediaDirection(){return (Integer)values.get("MediaDirection");}
 public Object parameter(String name){return values.get(name);}
 public %s with(String key,Object value){java.util.Map<String,Object> copy=new java.util.HashMap<>(values);copy.put(key,value);return new %s(copy);}
 public void setMediaDirection(int d){values.put("MediaDirection",d);}
 public boolean equals(Object other){return other instanceof %s && values.equals(((%s)other).values);}
 public int hashCode(){return values.hashCode();}
 public static class Builder { final java.util.Map<String,Object> values=new java.util.HashMap<>();
 %s public %s build(){return new %s(values);} } %s }
 ''' % (name, parent, constants, name, constructor, name, name, name, name, setters, name, name, methods)

PROBE = '''package org.hamelinports.ims;
import android.telephony.imsmedia.*; import android.os.Handler;
public class MediaProbe {
 static int checks; static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
 static class Result implements java.util.function.Consumer<Boolean>{int count;boolean ok;public void accept(Boolean value){count++;ok=value;}}
 static HamelinPortsImsMediaSession audio(){return new HamelinPortsImsMediaSession(new android.content.Context(),null,null,"127.0.0.1",4000,4001,96,16000,"AMR-WB","");}
 static HamelinPortsImsMediaVideoSession video(){return new HamelinPortsImsMediaVideoSession(new android.content.Context(),null,null,"127.0.0.1",5000,5001,99,90000,"H264","",3);}
 public static void main(String[] args){
  HamelinPortsImsMediaSession a=audio();a.start();ImsMediaManager am=ImsMediaManager.latest();
  Result ar=new Result();a.setDirection(0,ar);am.connection.onConnected();
  check(((AudioConfig)am.opened).getMediaDirection()==4,"audio inactive deferred open");
  ImsAudioSession as=new ImsAudioSession();am.audio.onOpenSessionSuccess(as);
  check(as.sent.size()==1 && as.sent.get(0).getMediaDirection()==4 && ar.count==0,"audio direction queued");
  am.audio.onModifySessionResponse(as.sent.get(0),0);check(ar.count==1&&ar.ok,"audio media confirmation");
  am.audio.onModifySessionResponse(as.sent.get(0),0);check(ar.count==1,"audio duplicate confirmation");
  Result resume=new Result();a.setRemoteEndpoint("127.0.0.1",4100,4101,96,16000,"AMR-WB","");a.setDirection(3,resume);
  am.audio.onModifySessionResponse(as.sent.get(as.sent.size()-1),0);check(resume.count==1&&resume.ok,"audio endpoint direction accepted");
  Result stop=new Result();a.setDirection(0,stop);a.stop();check(stop.count==1&&!stop.ok,"audio stop fails pending once");
  a.start();ImsMediaManager am2=ImsMediaManager.latest();am2.connection.onConnected();
  Result newer=new Result();a.setDirection(2,newer);ImsAudioSession staleAudio=new ImsAudioSession();am.audio.onOpenSessionSuccess(staleAudio);
  check(am.closes>=1&&staleAudio.sent.isEmpty(),"audio stale open closed");
  am.connection.onDisconnected();check(newer.count==0,"audio stale disconnect ignored");
  am2.audio.onOpenSessionFailure(1);check(newer.count==1&&!newer.ok,"audio open failure delivered");a.stop();
  HamelinPortsImsMediaSession timeoutAudio=audio();timeoutAudio.start();Result atr=new Result();timeoutAudio.setDirection(0,atr);Handler.expire();
  check(atr.count==1&&!atr.ok,"audio deadline");timeoutAudio.stop();
  HamelinPortsImsMediaSession serialAudio=audio();serialAudio.start();ImsMediaManager sam=ImsMediaManager.latest();sam.connection.onConnected();
  check(((AudioConfig)sam.opened).getMediaDirection()==4,"audio initial open never captures");
  ImsAudioSession sas=new ImsAudioSession();sam.audio.onOpenSessionSuccess(sas);Result sar=new Result();serialAudio.setDirection(0,sar);
  check(sas.sent.size()==1,"audio only one actual modify");sam.audio.onModifySessionResponse(sas.sent.get(0),0);
  check(sas.sent.size()==2&&sar.count==0,"audio desired waits prior modify");sam.audio.onModifySessionResponse(sas.sent.get(1),0);
  check(sar.count==1&&sar.ok,"audio serialized modification completes");serialAudio.stop();

  HamelinPortsImsMediaVideoSession v=video();v.start();ImsMediaManager vm=ImsMediaManager.latest();
  Result vr=new Result();v.setDirection(0,vr);vm.connection.onConnected();
  check(((VideoConfig)vm.opened).getMediaDirection()==4,"video inactive deferred open");
  ImsVideoSession vs=new ImsVideoSession();vm.video.onOpenSessionSuccess(vs);
  check(vs.sent.size()==1&&vs.sent.get(0).getMediaDirection()==4&&vr.count==0,"video direction queued");
  vm.video.onModifySessionResponse(vs.sent.get(0),0);check(vr.count==1&&vr.ok,"video media confirmation");
  vm.video.onModifySessionResponse(vs.sent.get(0),0);check(vr.count==1,"video duplicate confirmation");
  Result vrr=new Result();v.setDirection(3,vrr);check(vs.sent.size()==2,"video reply releases actual modify gate");vm.video.onModifySessionResponse(vs.sent.get(1),0);
  check(vrr.count==1&&vrr.ok,"video resume confirmed");
  Object originalVideoOpen=vm.opened;
  v.setRemoteEndpoint("127.0.0.2",5100,5101,100,90000,"H264","");Result remapped=new Result();v.setDirection(3,remapped);
  VideoConfig mapped=vs.sent.get(2);
  check(((java.net.InetSocketAddress)mapped.parameter("RemoteRtpAddress")).getPort()==5100,"existing video RTP endpoint updated");
  check(((Integer)((RtcpConfig)mapped.parameter("RtcpConfig")).parameter("TransmitPort"))==5101,"existing video RTCP endpoint updated");
  check(((Byte)mapped.parameter("TxPayloadTypeNumber"))==100&&((Byte)mapped.parameter("RxPayloadTypeNumber"))==100,"existing video payload remapped");
  check(vm.opened==originalVideoOpen,"video remap preserves existing graph and sockets");
  vm.video.onModifySessionResponse(mapped,0);check(remapped.count==1&&remapped.ok,"video mapped endpoint confirmed");
  Result vstop=new Result();v.setDirection(0,vstop);v.stop();check(vstop.count==1&&!vstop.ok,"video stop fails pending once");
  v.start();ImsMediaManager vm2=ImsMediaManager.latest();vm2.connection.onConnected();Result vnew=new Result();v.setDirection(2,vnew);
  ImsVideoSession staleVideo=new ImsVideoSession();vm.video.onOpenSessionSuccess(staleVideo);
  check(vm.closes>=1&&staleVideo.sent.isEmpty(),"video stale open closed");
  vm.connection.onDisconnected();check(vnew.count==0,"video stale disconnect ignored");
  vm2.video.onOpenSessionFailure(1);check(vnew.count==1&&!vnew.ok,"video open failure delivered");v.stop();
  HamelinPortsImsMediaVideoSession timeoutVideo=video();timeoutVideo.start();Result vtr=new Result();timeoutVideo.setDirection(0,vtr);Handler.expire();
  check(vtr.count==1&&!vtr.ok,"video deadline");timeoutVideo.stop();
  HamelinPortsImsMediaVideoSession serial=video();serial.start();ImsMediaManager sm=ImsMediaManager.latest();sm.connection.onConnected();
  check(((VideoConfig)sm.opened).getMediaDirection()==4,"video initial open never captures");
  ImsVideoSession ss=new ImsVideoSession();sm.video.onOpenSessionSuccess(ss);Result sr=new Result();serial.setDirection(0,sr);
  check(ss.sent.size()==1,"video only one actual modify");sm.video.onModifySessionResponse(ss.sent.get(0),0);
  check(ss.sent.size()==2&&sr.count==0,"video desired waits prior modify");sm.video.onModifySessionResponse(ss.sent.get(1),0);
  check(sr.count==1&&sr.ok,"video serialized modification completes");serial.stop();
  HamelinPortsImsMediaVideoSession late=video();late.start();ImsMediaManager lm=ImsMediaManager.latest();lm.connection.onConnected();
  ImsVideoSession ls=new ImsVideoSession();lm.video.onOpenSessionSuccess(ls);Result lr=new Result();late.setDirection(0,lr);Handler.expire();
  lm.video.onModifySessionResponse(ls.sent.get(0),0);
  check(lr.count==1&&!lr.ok&&ls.sent.size()==1,"video timeout stops late modify");late.stop();
  HamelinPortsImsMediaSession slowAudio=audio();slowAudio.start();ImsMediaManager slowAm=ImsMediaManager.latest();Result slowAr=new Result();
  slowAudio.setInitialDirection(3,slowAr);Handler.expire();check(slowAr.count==0,"slow initial audio is not a modification timeout");
  slowAm.connection.onConnected();ImsAudioSession slowAs=new ImsAudioSession();slowAm.audio.onOpenSessionSuccess(slowAs);Handler.expire();
  int audioWarnings=android.util.Log.warnings.size();slowAm.audio.onModifySessionResponse(slowAs.sent.get(0).with("Dscp",(byte)1),0);
  check(android.util.Log.warnings.size()==audioWarnings+1,"audio normalized reply logs once");
  check(android.util.Log.warnings.get(audioWarnings).equals("Audio media reply fields=dscp"),"audio reply logs field names only");
  check(slowAr.count==1&&slowAr.ok,"normalized initial audio succeeds");
  Result normalizedHold=new Result();slowAudio.setDirection(0,normalizedHold);check(slowAs.sent.size()==2,"audio normalized reply releases busy gate");slowAm.audio.onModifySessionResponse(slowAs.sent.get(1).with("Dscp",(byte)2),0);
  check(normalizedHold.count==1&&normalizedHold.ok,"audio hold after normalized setup completes");
  check(android.util.Log.warnings.size()==audioWarnings+1,"audio normalization diagnostic once");slowAudio.stop();
  HamelinPortsImsMediaVideoSession slowVideo=video();slowVideo.start();ImsMediaManager slowVm=ImsMediaManager.latest();Result slowVr=new Result();
  slowVideo.setInitialDirection(3,slowVr);Handler.expire();check(slowVr.count==0,"slow initial video is not a modification timeout");
  slowVm.connection.onConnected();ImsVideoSession slowVs=new ImsVideoSession();slowVm.video.onOpenSessionSuccess(slowVs);Handler.expire();
  int videoWarnings=android.util.Log.warnings.size();slowVm.video.onModifySessionResponse(slowVs.sent.get(0).with("Bitrate",123),0);
  check(android.util.Log.warnings.size()==videoWarnings+1,"video normalized reply logs once");
  check(android.util.Log.warnings.get(videoWarnings).equals("Video media reply fields=bitrate"),"video reply logs field names only");
  check(slowVr.count==1&&slowVr.ok,"normalized initial video succeeds");
  Result normalizedVideoHold=new Result();slowVideo.setDirection(0,normalizedVideoHold);check(slowVs.sent.size()==2,"video normalized reply releases busy gate");slowVm.video.onModifySessionResponse(slowVs.sent.get(1).with("Bitrate",124),0);
  check(normalizedVideoHold.count==1&&normalizedVideoHold.ok,"video hold after normalized setup completes");
  check(android.util.Log.warnings.size()==videoWarnings+1,"video normalization diagnostic once");slowVideo.stop();
  HamelinPortsImsMediaSession modes=audio();modes.setRemoteEndpoint("127.0.0.1",4000,4001,96,16000,"AMR-WB"," mode-set = 2, 0 ;octet-align=1");
  modes.start();ImsMediaManager modeManager=ImsMediaManager.latest();modeManager.connection.onConnected();
  AmrParams configured=(AmrParams)((AudioConfig)modeManager.opened).parameter("AmrParams");
  check(((Integer)configured.parameter("AmrMode"))==5,"negotiated AMR mode subset reaches engine");modes.stop();
  HamelinPortsImsMediaSession dtmf=audio();dtmf.setDtmfConfiguration(113,8000);dtmf.start();ImsMediaManager dm=ImsMediaManager.latest();dm.connection.onConnected();
  AudioConfig events=(AudioConfig)dm.opened;check(((Byte)events.parameter("TxDtmfPayloadTypeNumber"))==113,"negotiated DTMF TX payload");
  check(((Byte)events.parameter("RxDtmfPayloadTypeNumber"))==113,"negotiated DTMF RX payload");check(((Byte)events.parameter("DtmfSamplingRateKHz"))==8,"negotiated DTMF clock");dtmf.stop();
  HamelinPortsImsMediaSession noDtmf=audio();noDtmf.setDtmfConfiguration(0,0);noDtmf.start();ImsMediaManager ndm=ImsMediaManager.latest();ndm.connection.onConnected();
  check(((Byte)((AudioConfig)ndm.opened).parameter("TxDtmfPayloadTypeNumber"))==0,"unoffered DTMF graph disabled");noDtmf.stop();
  HamelinPortsImsMediaSession expiredAudio=audio();expiredAudio.start();ImsMediaManager expiredAm=ImsMediaManager.latest();expiredAm.connection.onConnected();
  Result expiredAr=new Result();expiredAudio.setInitialDirection(3,expiredAr);ImsAudioSession expiredAs=new ImsAudioSession();expiredAm.audio.onOpenSessionSuccess(expiredAs);
  expiredAudio.expireInitialDirection();check(expiredAr.count==0&&expiredAm.closes==0&&expiredAm.releases==0,"audio soft expiry preserves working graph without success");
  expiredAm.audio.onModifySessionResponse(expiredAs.sent.get(0),0);check(expiredAr.count==0,"audio soft expiry fences old completion");
  int beforeRetry=ImsMediaManager.instances.size();Result audioRetry=new Result();expiredAudio.setDirection(0,audioRetry);
  check(expiredAm.closes==1&&expiredAm.releases==0&&ImsMediaManager.instances.size()==beforeRetry,"audio retry retains listener before close ACK");
  expiredAm.deliverClose();ImsMediaManager retryAm=ImsMediaManager.latest();check(retryAm!=expiredAm&&expiredAm.releases==1,"audio close ACK releases binding then gets fresh manager generation");retryAm.connection.onConnected();
  ImsAudioSession retryAs=new ImsAudioSession();retryAm.audio.onOpenSessionSuccess(retryAs);
  expiredAm.audio.onModifySessionResponse(expiredAs.sent.get(0).with("MediaDirection",4),0);check(audioRetry.count==0,"expired audio reply cannot complete fresh retry");
  retryAm.audio.onModifySessionResponse(retryAs.sent.get(0),0);check(audioRetry.count==1&&audioRetry.ok,"audio retry after soft timeout completes");
  Result wrongAudio=new Result();expiredAudio.setDirection(3,wrongAudio);retryAm.audio.onModifySessionResponse(retryAs.sent.get(1).with("MediaDirection",2),0);
  check(wrongAudio.count==1&&!wrongAudio.ok,"audio wrong direction fails and clears pending");
  Result afterWrongAudio=new Result();expiredAudio.setDirection(0,afterWrongAudio);check(afterWrongAudio.count==0&&retryAm.closes==1,"audio wrong direction permits fenced retry");expiredAudio.stop();
  HamelinPortsImsMediaVideoSession expiredVideo=video();expiredVideo.start();ImsMediaManager expiredVm=ImsMediaManager.latest();expiredVm.connection.onConnected();
  Result expiredVr=new Result();expiredVideo.setInitialDirection(3,expiredVr);ImsVideoSession expiredVs=new ImsVideoSession();expiredVm.video.onOpenSessionSuccess(expiredVs);
  expiredVideo.expireInitialDirection();check(expiredVr.count==0&&expiredVm.closes==0&&expiredVm.releases==0,"video soft expiry preserves working graph without success");
  expiredVm.video.onModifySessionResponse(expiredVs.sent.get(0),0);check(expiredVr.count==0,"video soft expiry fences old completion");
  int beforeVideoRetry=ImsMediaManager.instances.size();Result videoRetry=new Result();expiredVideo.setDirection(0,videoRetry);
  check(expiredVm.closes==1&&expiredVm.releases==0&&ImsMediaManager.instances.size()==beforeVideoRetry,"video retry retains listener before close ACK");
  expiredVm.deliverClose();ImsMediaManager retryVm=ImsMediaManager.latest();check(retryVm!=expiredVm&&expiredVm.releases==1,"video close ACK releases binding then gets fresh manager generation");retryVm.connection.onConnected();
  ImsVideoSession retryVs=new ImsVideoSession();retryVm.video.onOpenSessionSuccess(retryVs);
  expiredVm.video.onModifySessionResponse(expiredVs.sent.get(0).with("MediaDirection",4),0);check(videoRetry.count==0,"expired video reply cannot complete fresh retry");
  retryVm.video.onModifySessionResponse(retryVs.sent.get(0),0);check(videoRetry.count==1&&videoRetry.ok,"video retry after soft timeout completes");
  Result wrongVideo=new Result();expiredVideo.setDirection(3,wrongVideo);retryVm.video.onModifySessionResponse(retryVs.sent.get(1).with("MediaDirection",2),0);
  check(wrongVideo.count==1&&!wrongVideo.ok,"video wrong direction fails and clears pending");
  Result afterWrongVideo=new Result();expiredVideo.setDirection(0,afterWrongVideo);check(afterWrongVideo.count==0&&retryVm.closes==1,"video wrong direction permits fenced retry");expiredVideo.stop();
  HamelinPortsImsMediaSession lostClose=audio();lostClose.start();ImsMediaManager closeAm=ImsMediaManager.latest();closeAm.connection.onConnected();
  lostClose.setInitialDirection(3,new Result());ImsAudioSession closeAs=new ImsAudioSession();closeAm.audio.onOpenSessionSuccess(closeAs);lostClose.expireInitialDirection();
  Result noAck=new Result();lostClose.setDirection(0,noAck);Handler.expire();check(noAck.count==1&&!noAck.ok,"lost close acknowledgement fails bounded retry");
  Result retryNoAck=new Result();lostClose.setDirection(0,retryNoAck);check(retryNoAck.count==1&&!retryNoAck.ok,"lost close acknowledgement prohibits unsafe retry");Handler.expire();
  check(retryNoAck.count==1&&!retryNoAck.ok,"repeated lost close acknowledgement fails explicitly");lostClose.stop();
  HamelinPortsImsMediaSession lateOpen=audio();lateOpen.start();ImsMediaManager lateAm=ImsMediaManager.latest();lateAm.connection.onConnected();lateOpen.setInitialDirection(3,new Result());lateOpen.expireInitialDirection();
  ImsAudioSession lateAs=new ImsAudioSession();lateAm.audio.onOpenSessionSuccess(lateAs);check(lateAs.sent.isEmpty()&&lateAm.closes==1,"expired initial audio open cannot submit unrequested modify");lateOpen.stop();
  HamelinPortsImsMediaVideoSession lateVideoOpen=video();lateVideoOpen.start();ImsMediaManager lateVm=ImsMediaManager.latest();lateVm.connection.onConnected();lateVideoOpen.setInitialDirection(3,new Result());lateVideoOpen.expireInitialDirection();
  ImsVideoSession lateVs=new ImsVideoSession();lateVm.video.onOpenSessionSuccess(lateVs);check(lateVs.sent.isEmpty()&&lateVm.closes==1,"expired initial video open cannot submit unrequested modify");lateVideoOpen.stop();
  HamelinPortsImsMediaSession openError=audio();openError.start();ImsMediaManager oe=ImsMediaManager.latest();Result oer=new Result();openError.setInitialDirection(3,oer);oe.throwOpen=true;oe.connection.onConnected();
  check(oer.count==1&&!oer.ok,"audio open exception releases initial result");Result oeRetry=new Result();openError.setDirection(0,oeRetry);check(ImsMediaManager.latest()!=oe&&oeRetry.count==0,"audio open exception allows fresh retry");openError.stop();
  HamelinPortsImsMediaVideoSession vOpenError=video();vOpenError.start();ImsMediaManager voe=ImsMediaManager.latest();Result voer=new Result();vOpenError.setInitialDirection(3,voer);voe.throwOpen=true;voe.connection.onConnected();
  check(voer.count==1&&!voer.ok,"video open exception releases initial result");Result voeRetry=new Result();vOpenError.setDirection(0,voeRetry);check(ImsMediaManager.latest()!=voe&&voeRetry.count==0,"video open exception allows fresh retry");vOpenError.stop();
  HamelinPortsImsMediaSession sendError=audio();sendError.start();ImsMediaManager se=ImsMediaManager.latest();Result ser=new Result();sendError.setInitialDirection(3,ser);se.connection.onConnected();ImsAudioSession ses=new ImsAudioSession();ses.throwModify=true;se.audio.onOpenSessionSuccess(ses);
  check(ser.count==1&&!ser.ok,"audio modify exception releases pending result");Result seRetry=new Result();sendError.setDirection(0,seRetry);check(se.closes==1&&seRetry.count==0,"audio modify exception permits fenced retry");sendError.stop();
  HamelinPortsImsMediaVideoSession vSendError=video();vSendError.start();ImsMediaManager vse=ImsMediaManager.latest();Result vser=new Result();vSendError.setInitialDirection(3,vser);vse.connection.onConnected();ImsVideoSession vses=new ImsVideoSession();vses.throwModify=true;vse.video.onOpenSessionSuccess(vses);
  check(vser.count==1&&!vser.ok,"video modify exception releases pending result");Result vseRetry=new Result();vSendError.setDirection(0,vseRetry);check(vse.closes==1&&vseRetry.count==0,"video modify exception permits fenced retry");vSendError.stop();
  HamelinPortsImsMediaSession closeError=audio();closeError.start();ImsMediaManager ce=ImsMediaManager.latest();closeError.setInitialDirection(3,new Result());ce.connection.onConnected();ce.audio.onOpenSessionSuccess(new ImsAudioSession());closeError.expireInitialDirection();ce.throwClose=true;
  Result cer=new Result();closeError.setDirection(0,cer);check(cer.count==1&&!cer.ok,"close exception releases retry request");ce.throwClose=false;Result ceRetry=new Result();closeError.setDirection(0,ceRetry);
  check(ce.closes==2&&ceRetry.count==0,"close exception can be retried without stale busy state");closeError.stop();
  HamelinPortsImsMediaSession fencedAudio=audio();fencedAudio.start();ImsMediaManager fa=ImsMediaManager.latest();
  Result faInitial=new Result();fencedAudio.setInitialDirection(3,faInitial);fa.connection.onConnected();ImsAudioSession faSession=new ImsAudioSession();fa.audio.onOpenSessionSuccess(faSession);fa.audio.onModifySessionResponse(faSession.sent.get(0),0);
  int faManagers=ImsMediaManager.instances.size();check(fencedAudio.fenceForRecovery(),"audio recovery fence initiated");
  check(fa.closes==1&&fa.releases==0,"audio recovery closes uncertain capture while retaining listener");
  check(fencedAudio.fenceForRecovery()&&fa.closes==1,"audio recovery fence is idempotent");
  fa.deliverClose();check(ImsMediaManager.instances.size()==faManagers&&fa.releases==1,"audio close ACK alone releases binding without reopening recovery media");
  Result faRecovered=new Result();fencedAudio.setDirection(0,faRecovered);ImsMediaManager faNew=ImsMediaManager.latest();check(faNew!=fa,"audio recovery uses fresh manager");
  faNew.connection.onConnected();check(((AudioConfig)faNew.opened).getMediaDirection()==4,"audio recovery graph opens inactive");ImsAudioSession faNewSession=new ImsAudioSession();faNew.audio.onOpenSessionSuccess(faNewSession);
  fa.audio.onModifySessionResponse(faSession.sent.get(0),0);check(faRecovered.count==0,"audio recovery ignores expired usage reply");
  faNew.audio.onModifySessionResponse(faNewSession.sent.get(0),0);check(faRecovered.count==1&&faRecovered.ok,"audio recovery direction completes once");fencedAudio.stop();
  HamelinPortsImsMediaVideoSession fencedVideo=video();fencedVideo.start();ImsMediaManager fv=ImsMediaManager.latest();
  Result fvInitial=new Result();fencedVideo.setInitialDirection(3,fvInitial);fv.connection.onConnected();ImsVideoSession fvSession=new ImsVideoSession();fv.video.onOpenSessionSuccess(fvSession);fv.video.onModifySessionResponse(fvSession.sent.get(0),0);
  int fvManagers=ImsMediaManager.instances.size();check(fencedVideo.fenceForRecovery(),"video recovery fence initiated");
  check(fv.closes==1&&fv.releases==0,"video recovery closes uncertain capture while retaining listener");
  check(fencedVideo.fenceForRecovery()&&fv.closes==1,"video recovery fence is idempotent");
  Result fvRecovered=new Result();fencedVideo.setDirection(0,fvRecovered);check(ImsMediaManager.instances.size()==fvManagers&&fvRecovered.count==0,"video recovery waits close ACK");
  fv.deliverClose();ImsMediaManager fvNew=ImsMediaManager.latest();check(fvNew!=fv&&fv.releases==1,"video recovery releases binding after ACK then uses fresh manager");
  fvNew.connection.onConnected();check(((VideoConfig)fvNew.opened).getMediaDirection()==4,"video recovery graph opens inactive");ImsVideoSession fvNewSession=new ImsVideoSession();fvNew.video.onOpenSessionSuccess(fvNewSession);
  fv.video.onModifySessionResponse(fvSession.sent.get(0),0);check(fvRecovered.count==0,"video recovery ignores expired usage reply");
  fvNew.video.onModifySessionResponse(fvNewSession.sent.get(0),0);check(fvRecovered.count==1&&fvRecovered.ok,"video recovery direction completes once");fencedVideo.stop();
  HamelinPortsImsMediaSession unopenedAudio=audio();unopenedAudio.start();ImsMediaManager ua=ImsMediaManager.latest();int uaCount=ImsMediaManager.instances.size();
  check(unopenedAudio.fenceForRecovery()&&ua.releases==1,"audio unopened recovery releases binding");
  check(ImsMediaManager.instances.size()==uaCount,"audio recovery does not open before negotiated direction");ua.connection.onConnected();check(ua.opened==null,"audio retired binding cannot open media");unopenedAudio.stop();
  HamelinPortsImsMediaVideoSession unopenedVideo=video();unopenedVideo.start();ImsMediaManager uv=ImsMediaManager.latest();int uvCount=ImsMediaManager.instances.size();
  check(unopenedVideo.fenceForRecovery()&&uv.releases==1,"video unopened recovery releases binding");
  check(ImsMediaManager.instances.size()==uvCount,"video recovery does not open before negotiated direction");uv.connection.onConnected();check(uv.opened==null,"video retired binding cannot open media");unopenedVideo.stop();
  HamelinPortsImsMediaSession fenceError=audio();fenceError.start();ImsMediaManager fe=ImsMediaManager.latest();fe.connection.onConnected();fe.audio.onOpenSessionSuccess(new ImsAudioSession());fe.throwClose=true;
  check(!fenceError.fenceForRecovery(),"audio unsafe close failure is explicit");fe.throwClose=false;fenceError.stop();
  HamelinPortsImsMediaVideoSession videoFenceError=video();videoFenceError.start();ImsMediaManager vfe=ImsMediaManager.latest();vfe.connection.onConnected();vfe.video.onOpenSessionSuccess(new ImsVideoSession());vfe.throwClose=true;
  check(!videoFenceError.fenceForRecovery(),"video unsafe close failure is explicit");vfe.throwClose=false;videoFenceError.stop();
  for(boolean isAudio:new boolean[]{true,false}){
   HamelinPortsImsMediaSession ra=isAudio?audio():null;HamelinPortsImsMediaVideoSession rv=isAudio?null:video();
   if(isAudio)ra.start();else rv.start();ImsMediaManager rm=ImsMediaManager.latest();rm.connection.onConnected();
   Result initial=new Result();if(isAudio){ra.setInitialDirection(3,initial);ImsAudioSession s=new ImsAudioSession();rm.audio.onOpenSessionSuccess(s);rm.audio.onModifySessionResponse(s.sent.get(0),0);}
   else{rv.setInitialDirection(3,initial);ImsVideoSession s=new ImsVideoSession();rm.video.onOpenSessionSuccess(s);rm.video.onModifySessionResponse(s.sent.get(0),0);}
   check(isAudio?ra.fenceForRecovery():rv.fenceForRecovery(),"retirement fence starts");
   check(rm.releases==0&&rm.listenerLive,"retirement keeps service binding and native listener");
   int retiredManagers=ImsMediaManager.instances.size();Handler.expire();
   check(rm.releases==1&&!rm.listenerLive,"retirement independent timeout releases unused binding");
   check(!(isAudio?ra.fenceForRecovery():rv.fenceForRecovery()),"missing close ACK marks recovery unsafe");
   Result blocked=new Result();if(isAudio)ra.setDirection(0,blocked);else rv.setDirection(0,blocked);
   check(blocked.count==1&&!blocked.ok,"missing close ACK fails subsequent direction immediately");
   rm.deliverClose();if(isAudio)rm.audio.onSessionClosed();else rm.video.onSessionClosed();
   check(ImsMediaManager.instances.size()==retiredManagers,"late ACK cannot reopen after retirement timeout");
   if(isAudio)ra.stop();else rv.stop();check(rm.releases==1,"terminal stop does not release timed-out binding twice");
  }
  for(boolean isAudio:new boolean[]{true,false}){
   HamelinPortsImsMediaSession ra=isAudio?audio():null;HamelinPortsImsMediaVideoSession rv=isAudio?null:video();
   if(isAudio)ra.start();else rv.start();ImsMediaManager rm=ImsMediaManager.latest();rm.connection.onConnected();
   if(isAudio){ra.setInitialDirection(3,new Result());ImsAudioSession s=new ImsAudioSession();rm.audio.onOpenSessionSuccess(s);rm.audio.onModifySessionResponse(s.sent.get(0),0);ra.expireInitialDirection();}
   else{rv.setInitialDirection(3,new Result());ImsVideoSession s=new ImsVideoSession();rm.video.onOpenSessionSuccess(s);rm.video.onModifySessionResponse(s.sent.get(0),0);rv.expireInitialDirection();}
   Result closing=new Result();if(isAudio)ra.setDirection(0,closing);else rv.setDirection(0,closing);
   int stoppedManagers=ImsMediaManager.instances.size();if(isAudio)ra.stop();else rv.stop();
   check(closing.count==1&&!closing.ok,"terminal stop fails pending retirement once");
   check(rm.releases==1&&!rm.listenerLive,"terminal stop releases retiring binding");
   check(Handler.deadlines.isEmpty(),"terminal stop cancels independent retirement watchdog");
   rm.deliverClose();if(isAudio)rm.audio.onSessionClosed();else rm.video.onSessionClosed();Handler.expire();
   check(ImsMediaManager.instances.size()==stoppedManagers&&closing.count==1&&rm.releases==1,"late ACK and timeout after stop cannot reopen or complete twice");
  }
  System.out.println("PASS production audio/video wrappers: "+checks+" assertions");
 } }
'''


CLOSE_ACK_PROBE = '''package org.hamelinports.ims;
import android.telephony.imsmedia.*;
public class MediaProbe {
 static int checks; static void check(boolean ok,String label){checks++;if(!ok)throw new AssertionError(label);}
 static class Result implements java.util.function.Consumer<Boolean>{int count;boolean ok;public void accept(Boolean b){count++;ok=b;}}
 public static void main(String[] args){
  for(boolean audio:new boolean[]{true,false}){
   HamelinPortsImsMediaSession a=audio?new HamelinPortsImsMediaSession(new android.content.Context(),null,null,java.net.InetAddress.getLoopbackAddress().getHostAddress(),4000,4001,96,16000,"AMR-WB",""):null;
   HamelinPortsImsMediaVideoSession v=audio?null:new HamelinPortsImsMediaVideoSession(new android.content.Context(),null,null,java.net.InetAddress.getLoopbackAddress().getHostAddress(),4000,4001,99,90000,"H264","",3);
   if(audio)a.start();else v.start();ImsMediaManager old=ImsMediaManager.latest();old.connection.onConnected();
   if(audio){a.setInitialDirection(3,new Result());ImsAudioSession s=new ImsAudioSession();old.audio.onOpenSessionSuccess(s);old.audio.onModifySessionResponse(s.sent.get(0),0);a.expireInitialDirection();}
   else{v.setInitialDirection(3,new Result());ImsVideoSession s=new ImsVideoSession();old.video.onOpenSessionSuccess(s);old.video.onModifySessionResponse(s.sent.get(0),0);v.expireInitialDirection();}
   Result pending=new Result();if(audio)a.setDirection(0,pending);else v.setDirection(0,pending);
   old.deliverClose(); // Exactly models native ACK delivery after service unbind clears its listener.
   ImsMediaManager fresh=ImsMediaManager.latest();check(fresh!=old,"close ACK must reach wrapper and open replacement media");
   check(old.releases==1,"acknowledged usage binding released once");fresh.connection.onConnected();
   if(audio){ImsAudioSession s=new ImsAudioSession();fresh.audio.onOpenSessionSuccess(s);fresh.audio.onModifySessionResponse(s.sent.get(0),0);}
   else{ImsVideoSession s=new ImsVideoSession();fresh.video.onOpenSessionSuccess(s);fresh.video.onModifySessionResponse(s.sent.get(0),0);}
   check(pending.count==1&&pending.ok,"replacement media result follows real close delivery");
   if(audio)a.stop();else v.stop();
  }
  System.out.println("PASS delivered close-ACK recovery: "+checks+" assertions");
 }
}'''


def run(sources, probe=PROBE):
    with tempfile.TemporaryDirectory(prefix='ims-media-direction-') as directory:
        work = pathlib.Path(directory)
        for name, body in STUBS.items():
            path = work / (name + '.java')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('package ' + name.rsplit('/', 1)[0].replace('/', '.') + ';\n' + body)
        for name, source in sources.items():
            (work / (name + '.java')).write_text(source)
        (work / 'MediaProbe.java').write_text(probe)
        build = subprocess.run(['javac', '-d', str(work)] + [str(p) for p in work.rglob('*.java')], capture_output=True, text=True)
        if build.returncode:
            raise RuntimeError(build.stderr)
        return subprocess.run(['java', '-cp', str(work), 'org.hamelinports.ims.MediaProbe'], capture_output=True, text=True)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--close-ack-source-root':
        sources = {name: (pathlib.Path(sys.argv[2]) / ('src/org/hamelinports/ims/' + name + '.java')).read_text()
                   for name in SOURCES}
        regression = run(sources, CLOSE_ACK_PROBE)
        print(regression.stdout, end='')
        if regression.returncode:
            print(regression.stderr, file=sys.stderr, end='')
            raise SystemExit(regression.returncode)
        return
    regression = run(SOURCES, CLOSE_ACK_PROBE)
    if regression.returncode:raise RuntimeError(regression.stderr)
    print(regression.stdout.strip())
    baseline = run(SOURCES)
    if baseline.returncode:
        raise RuntimeError(baseline.stderr)
    print(baseline.stdout.strip())
    mutations = {
      'video-generation': ('HamelinPortsImsMediaVideoSession', '!mStartRequested || mManager != manager || generation != mGeneration', '!mStartRequested'),
      'video-direction': ('HamelinPortsImsMediaVideoSession', 'int effective = direction & mDirectionLimit;', 'int effective = 3;'),
      'video-deadline': ('HamelinPortsImsMediaVideoSession', 'mHandler.postDelayed(mDirectionDeadline, 3500);', ''),
      'video-failure': ('HamelinPortsImsMediaVideoSession', 'if (mManager == manager && generation == mGeneration) finishDirection(false);', ''),
      'video-serialize': ('HamelinPortsImsMediaVideoSession', 'if (mSession == null || mModifyInFlight || mDirectionUncertain) return;', 'if (mSession == null || mDirectionUncertain) return;'),
      'audio-generation': ('HamelinPortsImsMediaSession', 'if (!mStartRequested || mManager != manager || mUsageExpired) {', 'if (!mStartRequested || mUsageExpired) {'),
      'audio-open-inactive': ('HamelinPortsImsMediaSession', 'mConfig.setMediaDirection(RtpConfig.MEDIA_DIRECTION_INACTIVE);', ''),
      'video-open-inactive': ('HamelinPortsImsMediaVideoSession', 'buildVideoConfig(RtpConfig.MEDIA_DIRECTION_INACTIVE)', 'buildVideoConfig(mDirection)'),
      'audio-serialize': ('HamelinPortsImsMediaSession', 'if (mModifyInFlight || mSession == null || mDirectionUncertain || mConfig == null) return;', 'if (mSession == null || mDirectionUncertain || mConfig == null) return;'),
      'audio-initial-unbounded': ('HamelinPortsImsMediaSession', 'setDirection(direction, result, false);', 'setDirection(direction, result, true);'),
      'video-initial-unbounded': ('HamelinPortsImsMediaVideoSession', 'setDirection(direction, result, false);', 'setDirection(direction, result, true);'),
      'amr-mode-subset': ('HamelinPortsImsMediaSession', 'final int amrMode = negotiatedAmrModes(mFmtp);', 'final int amrMode = 7;'),
      'video-remote-endpoint': ('HamelinPortsImsMediaVideoSession', 'mRemoteRtpPort = rtp;', ''),
      'video-remote-payload': ('HamelinPortsImsMediaVideoSession', 'mPayloadType = payload;', ''),
      'audio-dtmf-payload': ('HamelinPortsImsMediaSession', 'mDtmfPayload = payload;', ''),
      'audio-dtmf-rate': ('HamelinPortsImsMediaSession', 'mDtmfClockRate = clockRate;', ''),
      'audio-direction-not-whole-config': ('HamelinPortsImsMediaSession', 'config.getMediaDirection() != sent.getMediaDirection()', '!sent.equals(config)'),
      'video-direction-not-whole-config': ('HamelinPortsImsMediaVideoSession', 'config.getMediaDirection() != sent.getMediaDirection()', '!sent.equals(config)'),
      'audio-wrong-direction': ('HamelinPortsImsMediaSession', 'config.getMediaDirection() != sent.getMediaDirection()', 'false'),
      'video-wrong-direction': ('HamelinPortsImsMediaVideoSession', 'config.getMediaDirection() != sent.getMediaDirection()', 'false'),
      'audio-reply-releases-inflight': ('HamelinPortsImsMediaSession', 'mModifyInFlight = false;\n                            mSentConfig = null;', 'mSentConfig = null;'),
      'video-reply-releases-inflight': ('HamelinPortsImsMediaVideoSession', 'mModifyInFlight = false;\n                            mSentConfig = null;', 'mSentConfig = null;'),
      'audio-reply-field-warning': ('HamelinPortsImsMediaSession', 'Log.w(TAG, "Audio media reply fields=" + fields);', ';'),
      'video-reply-field-warning': ('HamelinPortsImsMediaVideoSession', 'Log.w(TAG, "Video media reply fields=" + fields);', ';'),
      'audio-expiry-retires-before-retry': ('HamelinPortsImsMediaSession', 'if (mUsageExpired) { retireUsageForRetry(); return; }', 'if (mUsageExpired) { mUsageExpired = false; }'),
      'video-expiry-retires-before-retry': ('HamelinPortsImsMediaVideoSession', 'if (mUsageExpired) { retireUsageForRetry(); return; }', 'if (mUsageExpired) { mUsageExpired = false; }'),
      'audio-expired-open': ('HamelinPortsImsMediaSession', 'if (!mStartRequested || mManager != manager || mUsageExpired) {', 'if (!mStartRequested || mManager != manager) {'),
      'video-expired-open': ('HamelinPortsImsMediaVideoSession', 'if (!mStartRequested || mManager != manager || generation != mGeneration || mUsageExpired) {', 'if (!mStartRequested || mManager != manager || generation != mGeneration) {'),
      'audio-retry-close': ('HamelinPortsImsMediaSession', 'previous.closeSession(previousSession);', ''),
      'video-retry-close': ('HamelinPortsImsMediaVideoSession', 'previous.closeSession(previousSession);', ''),
      'audio-release-before-close-ack': ('HamelinPortsImsMediaSession', 'previous.closeSession(previousSession);', 'previous.closeSession(previousSession); previous.release();'),
      'video-release-before-close-ack': ('HamelinPortsImsMediaVideoSession', 'previous.closeSession(previousSession);', 'previous.closeSession(previousSession); previous.release();'),
      'audio-retirement-no-independent-bound': ('HamelinPortsImsMediaSession', 'mHandler.postDelayed(mRetirementDeadline, 3000);', ''),
      'video-retirement-no-independent-bound': ('HamelinPortsImsMediaVideoSession', 'mHandler.postDelayed(mRetirementDeadline, 3000);', ''),
      'audio-retirement-late-ack-unsafe-reopen': ('HamelinPortsImsMediaSession', 'mRetirementFailed = true;', 'mRetirementFailed = false;'),
      'video-retirement-late-ack-unsafe-reopen': ('HamelinPortsImsMediaVideoSession', 'mRetirementFailed = true;', 'mRetirementFailed = false;'),
      'audio-stop-forgets-retiring-binding': ('HamelinPortsImsMediaSession', 'releaseManager(mClosingManager);', ''),
      'video-stop-forgets-retiring-binding': ('HamelinPortsImsMediaVideoSession', 'releaseManager(mClosingManager);', ''),
      'audio-late-reply-generation': ('HamelinPortsImsMediaSession', 'if (!mStartRequested || mManager != manager || mUsageExpired || mDirectionUncertain', 'if (!mStartRequested || mUsageExpired || mDirectionUncertain'),
      'video-late-reply-generation': ('HamelinPortsImsMediaVideoSession', 'if (!mStartRequested || mManager != manager || generation != mGeneration || mUsageExpired || mDirectionUncertain', 'if (!mStartRequested || mUsageExpired || mDirectionUncertain'),
      'audio-recovery-capture-not-closed': ('HamelinPortsImsMediaSession', 'return retireUsage(false);', 'return true;'),
      'video-recovery-capture-not-closed': ('HamelinPortsImsMediaVideoSession', 'return retireUsage(false);', 'return true;'),
      'audio-recovery-opens-before-negotiation': ('HamelinPortsImsMediaSession', 'return retireUsage(false);', 'return retireUsage(true);'),
      'video-recovery-opens-before-negotiation': ('HamelinPortsImsMediaVideoSession', 'return retireUsage(false);', 'return retireUsage(true);'),
      'audio-recovery-close-failure-hidden': ('HamelinPortsImsMediaSession', 'finishDirection(false);\n            return false;', 'finishDirection(false);\n            return true;'),
      'video-recovery-close-failure-hidden': ('HamelinPortsImsMediaVideoSession', 'finishDirection(false);\n            return false;', 'finishDirection(false);\n            return true;'),
      'audio-recovery-reopens-without-direction': ('HamelinPortsImsMediaSession', 'if (mStartRequested && mDirectionResult != null)', 'if (mStartRequested)'),
    }
    for name, (file, before, after) in mutations.items():
        assert SOURCES[file].count(before) == (2 if name == 'video-generation' else 1), name
        sources = dict(SOURCES)
        sources[file] = sources[file].replace(before, after, 1)
        mutant = run(sources)
        assert mutant.returncode != 0 and 'AssertionError' in mutant.stderr, name
        print('CAUGHT', name, mutant.stderr.split('AssertionError: ')[1].splitlines()[0])
    print('PASS media mutations: %d/%d' % (len(mutations), len(mutations)))


if __name__ == '__main__':
    main()
