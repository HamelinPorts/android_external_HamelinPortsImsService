#!/usr/bin/env python3
"""Compile the production controller and route owner with deterministic framework/media spies."""
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
STUBS = {
    'android/os/SystemClock.java': 'package android.os; public class SystemClock { public static long now; public static long elapsedRealtime(){return now;} }',
    'android/util/Log.java': '''package android.util; public class Log {
      public static final java.util.List<String> lines=new java.util.ArrayList<>();
      public static int i(String tag,String message){lines.add(message);return 0;}
    }''',
    'android/os/Looper.java': 'package android.os; public class Looper { public static Looper getMainLooper(){return null;} }',
    'android/os/Handler.java': '''package android.os; import java.util.*; public class Handler {
      static List<Runnable> jobs=new ArrayList<>(); public Handler(Looper l){}
      public boolean postDelayed(Runnable r,long delay){if(delay>34000)throw new AssertionError();jobs.add(r);return true;}
      public void removeCallbacks(Runnable r){jobs.remove(r);}
      public static int count(){return jobs.size();} public static void expire(){List<Runnable> copy=new ArrayList<>(jobs);jobs.clear();for(Runnable r:copy)r.run();}
    }''',
    'android/telephony/ims/ImsReasonInfo.java': '''package android.telephony.ims; public class ImsReasonInfo {
      public static final int CODE_SIP_REQUEST_TIMEOUT=1,CODE_LOCAL_ILLEGAL_STATE=2;
      public static final int CODE_SIP_NOT_ACCEPTABLE=3,CODE_SIP_SERVICE_UNAVAILABLE=4,CODE_SIP_SERVER_ERROR=5;
      public final int extra; public ImsReasonInfo(int a,int b,String c){extra=b;}
    }''',
    'android/telephony/ims/ImsStreamMediaProfile.java': '''package android.telephony.ims; public class ImsStreamMediaProfile {
      public static final int DIRECTION_INACTIVE=0,DIRECTION_SEND=1,DIRECTION_RECEIVE=2,DIRECTION_SEND_RECEIVE=3;
      public int mAudioDirection;
    }''',
    'android/telephony/ims/ImsCallProfile.java': '''package android.telephony.ims; public class ImsCallProfile {
      ImsStreamMediaProfile media=new ImsStreamMediaProfile(); public ImsStreamMediaProfile getMediaProfile(){return media;}
    }''',
    'android/telephony/ims/ImsCallSessionListener.java': '''package android.telephony.ims; public class ImsCallSessionListener {
      public int held,resumed,holdFailed,resumeFailed,remoteHeld,remoteResumed,lastStatus;
      public void callSessionHeld(ImsCallProfile p){held++;} public void callSessionResumed(ImsCallProfile p){resumed++;}
      public void callSessionHoldFailed(ImsReasonInfo r){holdFailed++;lastStatus=r.extra;} public void callSessionResumeFailed(ImsReasonInfo r){resumeFailed++;lastStatus=r.extra;}
      public void callSessionHoldReceived(ImsCallProfile p){remoteHeld++;} public void callSessionResumeReceived(ImsCallProfile p){remoteResumed++;}
    }''',
    'org/hamelinports/ims/sip/HamelinPortsSipStack.java': '''package org.hamelinports.ims.sip; public class HamelinPortsSipStack {
      public long token,op; public int cancels,modifies,answers,rejection,recoveries; public String sdp; public boolean queue=true;
      public boolean modifySession(long t,long o,String s){token=t;op=o;sdp=s;modifies++;return queue;}
      public boolean cancelModification(long t,long o){cancels++;return true;}
      public boolean recoverModification(long t,long o){recoveries++;return queue;}
      public boolean freezeSession(long t,long generation,boolean value){return true;}
      public boolean answerSession(long t,long o,String s){token=t;op=o;sdp=s;answers++;if(s.isEmpty())rejection=488;return queue;}
      public boolean rejectSessionOffer(long t,long o,int status){token=t;op=o;rejection=status;sdp="";return queue;}
    }''',
    'android/content/Context.java': '''package android.content; public class Context {
      public final android.media.AudioManager audio=new android.media.AudioManager(); public <T> T getSystemService(Class<T> c){return c.cast(audio);}
    }''',
    'android/media/AudioDeviceInfo.java': '''package android.media; public class AudioDeviceInfo {
      public static final int TYPE_BLUETOOTH_SCO=7,TYPE_BLE_HEADSET=26; final int type;
      public AudioDeviceInfo(){this(1);}public AudioDeviceInfo(int type){this.type=type;}public int getType(){return type;}
    }''',
    'android/media/AudioManager.java': '''package android.media; public class AudioManager {
      public int clears,sets; public AudioDeviceInfo selected=new AudioDeviceInfo(); public AudioDeviceInfo getCommunicationDevice(){return selected;}
      public final java.util.List<AudioDeviceInfo> available=new java.util.ArrayList<>();public java.util.List<AudioDeviceInfo> getAvailableCommunicationDevices(){return available;}
      public boolean setCommunicationDevice(AudioDeviceInfo d){selected=d;sets++;return true;}
      public void clearCommunicationDevice(){clears++;}
    }''',
}

PROBE = r'''package org.hamelinports.ims;
import org.hamelinports.ims.call.*; import org.hamelinports.ims.sip.*; import android.telephony.ims.*; import android.os.Handler; import java.util.function.Consumer;
public class CallHoldProbe {
 static int checks; static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
 static String SDP="v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96 97\r\na=rtpmap:96 AMR-WB/16000\r\na=sendrecv\r\n";
 static class Host implements CallHoldController.Host {
   HamelinPortsSipStack sip=new HamelinPortsSipStack(); ImsCallProfile profile=new ImsCallProfile(); ImsCallSessionListener listener=new ImsCallSessionListener();
   Consumer<Boolean> apply; int applies,initialApplies,boundedApplies,initialExpirations,direction=-1,failures,routes,fences; boolean bound=true,recoverable,mediaExists=true; CallHoldController controller;
   final android.content.Context routeContext=new android.content.Context();
   Host(){controller=new CallHoldController(this,this);controller.setAllowed(true);controller.setSdp(SDP);controller.established();}
   public HamelinPortsSipStack stack(){return sip;} public ImsCallProfile profile(){return profile;} public ImsCallSessionListener listener(){return listener;}
   private void recordApply(int d,Consumer<Boolean> done){direction=d;applies++;apply=done;}
   public void applyDirection(int d,Consumer<Boolean> done){boundedApplies++;recordApply(d,done);}
   public void applyInitialDirection(int d,Consumer<Boolean> done){initialApplies++;recordApply(d,done);}
   public void expireInitialDirection(){initialExpirations++;}
   public void updateRoute(int d){routes++;CommunicationRoute.update(routeContext,controller.token,d!=0);}
   public boolean fenceMediaForRecovery(){fences++;return recoverable;}
   public void mediaFailure(){failures++;controller.end();}
   public boolean hasNativeSession(){return bound;}
   public boolean hasMediaSession(){return mediaExists;}
   void media(boolean ok){Consumer<Boolean> done=apply;apply=null;done.accept(ok);}
   void hold(){controller.request(true,null);} void result(int status,int dir){controller.result(sip.op,status,dir);}
 }
 public static void main(String[] args){
   for(int d=0;d<4;d++){check(DirectionSdp.reverse(DirectionSdp.reverse(d))==d);check(DirectionSdp.audioDirection(DirectionSdp.withDirection(SDP,d,2))==d);}
   check(DirectionSdp.audioDirection("a=sendonly\r\nm=audio 1 RTP/AVP 96\r\na=recvonly\r\n")==2);
   check(DirectionSdp.audioDirection("m=audio 0 RTP/AVP 96\r\n")==0);
   check(DirectionSdp.audioDirection("m=audio 1 RTP/AVP 96\r\n")==3);
   for(String bad:new String[]{"m=video 1 RTP/AVP 99\r\n","a=sendonly\r\na=inactive\r\nm=audio 1 RTP/AVP 96\r\n","m=audio 1 RTP/AVP 96\r\na=sendonly\r\na=inactive\r\n"}){
     boolean rejected=false;try{DirectionSdp.audioDirection(bad);}catch(IllegalArgumentException e){rejected=true;}check(rejected);
   }
   String preserved=DirectionSdp.withDirection(SDP+"m=video 0 RTP/AVP 99\r\na=sendrecv\r\n",3,4);
   check(preserved.endsWith("a=inactive\r\n"));check(preserved.contains("o=- 1 4 "));check(preserved.contains("m=audio 4000 RTP/AVP 96 97"));
   String inherited=SDP.replace("m=audio", "a=recvonly\r\nm=audio")+"m=video 4002 RTP/AVP 99\r\n";
   check(DirectionSdp.withDirection(inherited,3,5).endsWith("a=recvonly\r\n"));
   CallModification once=new CallModification(true);check(once.complete());check(!once.complete());check(once.isComplete());
   Host h=new Host();h.hold();long op=h.sip.op;check(h.listener.held==0);check(h.sip.token==h.controller.token);check(h.sip.sdp.contains("a=inactive"));
   h.controller.result(op+1,200,0);check(h.applies==0);h.result(200,0);check(h.listener.held==0);h.result(200,0);check(h.applies==1);
   check(Handler.count()==0);
   h.media(true);check(h.controller.held());check(h.listener.held==1);check(h.profile.getMediaProfile().mAudioDirection==0);check(Handler.count()==0);
   h.result(200,0);check(h.listener.held==1);h.controller.request(false,null);check(h.sip.sdp.contains("a=sendrecv"));h.result(200,2);h.media(true);
   check(!h.controller.held());check(h.listener.resumed==1);check(h.profile.getMediaProfile().mAudioDirection==2);
   h.hold();h.controller.request(false,null);check(h.listener.resumeFailed==1);h.result(488,3);check(!h.controller.held());check(h.listener.holdFailed==1);check(h.applies==2);
   h.hold();Handler.expire();check(h.sip.cancels==1);check(h.listener.holdFailed==2);check(h.listener.lastStatus==408);
   h.result(200,0);check(h.applies==3);h.media(true);check(!h.controller.held());check(h.listener.held==1);
   h.controller.negotiated(3);h.media(true);h.result(408,3);check(!h.controller.held());check(h.listener.holdFailed==2);
   Host end=new Host();end.hold();end.controller.end();check(end.sip.cancels==1);check(end.listener.holdFailed==1);end.result(200,0);check(end.applies==0);check(end.listener.held==0);check(Handler.count()==0);
   Host media=new Host();media.hold();media.result(200,0);media.media(false);check(media.listener.holdFailed==1);check(media.failures==1);check(media.listener.held==0);
   Host repair=new Host();repair.recoverable=true;repair.hold();repair.result(200,0);repair.media(false);
   check(repair.listener.holdFailed==1);check(repair.listener.held==0);check(repair.failures==0);check(repair.fences==1);check(repair.sip.recoveries==1);int[] repairedReady={0};repair.controller.whenReady(()->repairedReady[0]++);check(repairedReady[0]==0);
   repair.controller.negotiated(3);repair.result(408,3);check(repairedReady[0]==0);repair.media(true);check(repairedReady[0]==1);check(!repair.controller.held());check(repair.profile.getMediaProfile().mAudioDirection==3);check(Handler.count()==0);repair.controller.end();
   Host resumeRepair=new Host();resumeRepair.recoverable=true;resumeRepair.hold();resumeRepair.result(200,0);resumeRepair.media(true);resumeRepair.controller.request(false,null);resumeRepair.result(200,3);resumeRepair.media(false);
   check(resumeRepair.controller.held());check(resumeRepair.listener.resumeFailed==1);check(resumeRepair.listener.resumed==0);check(resumeRepair.fences==1&&resumeRepair.failures==0);resumeRepair.controller.negotiated(0);resumeRepair.result(408,0);resumeRepair.media(true);check(resumeRepair.direction==0);check(resumeRepair.controller.held());resumeRepair.controller.end();
   Host illegalAnswer=new Host();illegalAnswer.recoverable=true;illegalAnswer.hold();illegalAnswer.controller.recoveryStarted(illegalAnswer.sip.op,488);
   check(illegalAnswer.listener.holdFailed==1&&illegalAnswer.listener.lastStatus==488);check(illegalAnswer.sip.recoveries==0);check(illegalAnswer.fences==1&&illegalAnswer.failures==0);illegalAnswer.controller.negotiated(3);illegalAnswer.result(408,3);illegalAnswer.media(true);check(!illegalAnswer.controller.held());illegalAnswer.controller.end();
   Host expiredRecovery=new Host();expiredRecovery.recoverable=true;expiredRecovery.hold();expiredRecovery.result(200,0);expiredRecovery.media(false);Handler.expire();check(expiredRecovery.failures==1);check(expiredRecovery.listener.holdFailed==1);check(expiredRecovery.listener.held==0);
   Host race=new Host();race.hold();race.result(200,0);race.controller.end();race.media(true);check(race.listener.held==0);check(race.routes==0);
   Host freeze=new Host();freeze.hold();freeze.controller.freeze(true);check(freeze.sip.cancels==1);check(freeze.listener.holdFailed==1);freeze.controller.request(false,null);check(freeze.listener.resumeFailed==1);
   Host readyFreeze=new Host();readyFreeze.hold();readyFreeze.controller.freeze(true);int[] thawed={0};readyFreeze.controller.whenReady(()->thawed[0]++);readyFreeze.controller.freeze(false);readyFreeze.media(true);check(thawed[0]==0);readyFreeze.result(408,3);check(thawed[0]==1);readyFreeze.controller.end();
   Host frozenApply=new Host();frozenApply.hold();frozenApply.result(200,0);frozenApply.controller.freeze(true);frozenApply.media(true);check(frozenApply.routes==0);frozenApply.controller.end();
   Host absentMedia=new Host();absentMedia.mediaExists=false;absentMedia.controller.negotiated(2);check(absentMedia.applies==0);check(absentMedia.failures==0);int[] mediaReady={0};absentMedia.controller.whenReady(()->mediaReady[0]++);check(mediaReady[0]==1);
   CallCoordinator missingCalls=new CallCoordinator();int[] missingAnswers={0},missingFailures={0};
   CallCoordinator.Session missingActive=new CallCoordinator.Session(){
     public boolean isEstablished(){return true;}public boolean isHeld(){return false;}
     public void awaitActivationReady(Runnable ready){absentMedia.controller.whenReady(ready);}
     public void holdForSwap(Consumer<Boolean> result){absentMedia.controller.request(true,result);}
     public void resumeForSwap(Consumer<Boolean> result){throw new AssertionError("missing media cannot resume");}
     public void freezeForSrvcc(boolean value){}public void silentHandover(){}
   };
   CallCoordinator.Session missingWaiting=new CallCoordinator.Session(){
     public boolean isEstablished(){return false;}public boolean isHeld(){return false;}
     public void holdForSwap(Consumer<Boolean> result){throw new AssertionError();}public void resumeForSwap(Consumer<Boolean> result){throw new AssertionError();}
     public void freezeForSrvcc(boolean value){}public void silentHandover(){}
   };
   missingCalls.add(missingActive);missingCalls.add(missingWaiting);
   for(int attempt=0;attempt<2;attempt++){missingCalls.beforeAnswer(missingWaiting,()->missingAnswers[0]++,ok->missingFailures[0]++);check(missingAnswers[0]==0&&missingFailures[0]==attempt+1);}
   check(absentMedia.sip.modifies==0&&absentMedia.applies==0);
   absentMedia.hold();check(absentMedia.sip.modifies==0&&absentMedia.listener.lastStatus==491);check(!absentMedia.controller.remoteOffer(500,SDP));check(absentMedia.sip.rejection==491);absentMedia.mediaExists=true;absentMedia.controller.initialMedia(ok->{});absentMedia.media(true);check(mediaReady[0]==1);check(absentMedia.direction==2);absentMedia.controller.end();
   Host disabled=new Host();disabled.controller.setAllowed(false);disabled.hold();check(disabled.listener.holdFailed==1);check(disabled.sip.modifies==0);
   Host queue=new Host();queue.sip.queue=false;queue.hold();check(queue.listener.holdFailed==1);check(Handler.count()==0);
   Host remote=new Host();remote.controller.remoteOffer(10,DirectionSdp.withDirection(SDP,1,2));check(remote.sip.sdp.contains("a=recvonly"));check(remote.listener.remoteHeld==0);
   remote.controller.remoteCommitted(10,2);remote.media(true);check(remote.listener.remoteHeld==1);remote.controller.remoteCommitted(10,2);check(remote.listener.remoteHeld==1);
   remote.controller.remoteOffer(11,SDP);remote.controller.remoteCommitted(11,3);remote.media(true);check(remote.listener.remoteResumed==1);
   remote.controller.remoteOffer(12,SDP.replace("AMR-WB/16000","OTHER/8000"));check(remote.sip.sdp.isEmpty());
   remote.controller.remoteOffer(13,"m=video 1 RTP/AVP 99\r\n");check(remote.sip.sdp.isEmpty());
   Host restore=new Host();restore.controller.negotiated(2);check(restore.applies==1);restore.media(true);check(restore.direction==2);
   Host cancel=new Host();cancel.hold();long canceledOp=cancel.sip.op;Handler.expire();cancel.controller.result(canceledOp,408,3);cancel.hold();check(cancel.sip.modifies==2);cancel.controller.end();
   Host waiting=new Host();waiting.controller.remoteOffer(20,DirectionSdp.withDirection(SDP,1,2));waiting.controller.remoteCommitted(20,2);
   int waitingAnswers=waiting.sip.answers;
   check(waiting.controller.remoteOffer(21,SDP));check(waiting.sip.answers==waitingAnswers&&waiting.sip.rejection==0);
   waiting.media(true);check(waiting.listener.remoteHeld==1);check(waiting.sip.answers==waitingAnswers+1&&waiting.sip.op==21);
   waiting.controller.remoteCommitted(21,3);waiting.media(true);check(waiting.listener.remoteResumed==1);waiting.controller.end();
   // T8: an acknowledged remote hold is still applying to media when the next
   // offer arrives. Preserve its callback, do not answer/apply it concurrently.
   Host burst=new Host();String burstHold=DirectionSdp.withDirection(SDP,1,2);
   burst.controller.remoteOffer(300,burstHold);burst.controller.remoteCommitted(300,2);
   int[] accepted={0},burstReady={0};
   check(burst.controller.remoteOffer(301,burstHold.getBytes(java.nio.charset.StandardCharsets.UTF_8),s->accepted[0]++));
   burst.controller.whenReady(()->burstReady[0]++);
   check(burst.sip.answers==1&&burst.sip.rejection==0&&burst.applies==1&&accepted[0]==0&&burstReady[0]==0);
   burst.media(true);check(burst.sip.answers==2&&burst.sip.op==301&&accepted[0]==1&&burst.applies==1&&burstReady[0]==0);
   burst.controller.remoteCommitted(301,2);check(burst.applies==2&&burstReady[0]==0);burst.media(true);
   check(burst.listener.remoteHeld==1&&burstReady[0]==1);
   burst.controller.remoteOffer(302,SDP);burst.controller.remoteCommitted(302,3);
   check(burst.controller.remoteOffer(303,SDP));check(burst.sip.answers==3);burst.media(true);
   check(burst.sip.answers==4&&burst.sip.op==303);burst.controller.remoteCommitted(303,3);burst.media(true);
   check(burst.listener.remoteResumed==1&&burst.failures==0);burst.controller.end();
   for(int terminal=0;terminal<4;terminal++){
     Host stopped=new Host();stopped.controller.remoteOffer(310,burstHold);stopped.controller.remoteCommitted(310,2);
     int[] callback={0};check(stopped.controller.remoteOffer(311,SDP.getBytes(java.nio.charset.StandardCharsets.UTF_8),s->callback[0]++));
     check(stopped.sip.answers==1&&stopped.sip.rejection==0);
     if(terminal==0){stopped.controller.end();check(Handler.count()==0);}
     if(terminal==1)stopped.controller.freeze(true);
     if(terminal==2)stopped.media(false);
     if(terminal==3)Handler.expire();
     if(terminal!=2)stopped.media(true);
     check(stopped.sip.answers==1&&callback[0]==0);
     if(terminal==1||terminal==3)check(stopped.sip.rejection==488);
     if(terminal==2)check(stopped.failures==1);
     stopped.controller.end();
   }
   // E: freeze while the previous committed media apply is still in flight.
   Host frozenCommit=new Host();frozenCommit.controller.remoteOffer(340,burstHold);frozenCommit.controller.remoteCommitted(340,2);
   frozenCommit.controller.freeze(true);int frozenTimers=Handler.count();
   check(!frozenCommit.controller.remoteOffer(341,SDP));
   check(frozenCommit.sip.rejection==491&&frozenCommit.sip.answers==1&&Handler.count()==frozenTimers);
   frozenCommit.media(true);check(frozenCommit.sip.answers==1);frozenCommit.controller.end();check(Handler.count()==0);
   // G: a restore apply after a completed commit must not inherit its flag.
   Host restoredCommit=new Host();restoredCommit.controller.remoteOffer(350,burstHold);restoredCommit.controller.remoteCommitted(350,2);
   restoredCommit.media(true);restoredCommit.controller.negotiated(3);check(restoredCommit.applies==2);
   check(!restoredCommit.controller.remoteOffer(351,SDP));
   check(restoredCommit.sip.rejection==491&&restoredCommit.sip.answers==1&&Handler.count()==0);
   restoredCommit.media(true);check(restoredCommit.sip.answers==1);restoredCommit.controller.end();
   // Log payloads carry only a closed reason enum and elapsed milliseconds.
   for(int outcome=0;outcome<4;outcome++){
     Host logged=new Host();logged.controller.remoteOffer(360,burstHold);logged.controller.remoteCommitted(360,2);
     android.util.Log.lines.clear();android.os.SystemClock.now=100;
     check(logged.controller.remoteOffer(361,SDP));
     check(android.util.Log.lines.equals(java.util.List.of("reason=COMMITTED_MEDIA_APPLY durationMs=0")));
     android.os.SystemClock.now=237;
     if(outcome==0)logged.media(true);
     if(outcome==1)logged.controller.freeze(true);
     if(outcome==2)logged.controller.end();
     if(outcome==3)Handler.expire();
     String reason=new String[]{"DRAINED","FROZEN","ENDED","EXPIRED"}[outcome];
     check(android.util.Log.lines.equals(java.util.List.of("reason=COMMITTED_MEDIA_APPLY durationMs=0","reason="+reason+" durationMs=137")));
     logged.controller.end();check(android.util.Log.lines.size()==2);check(Handler.count()==0);
   }
   Host sipBusy=new Host();sipBusy.hold();check(!sipBusy.controller.remoteOffer(320,SDP));
   check(sipBusy.sip.rejection==491&&sipBusy.sip.answers==0);sipBusy.controller.end();
   Host beforeAck=new Host();beforeAck.controller.remoteOffer(330,burstHold);
   check(!beforeAck.controller.remoteOffer(331,SDP));check(beforeAck.sip.rejection==491&&beforeAck.sip.answers==1);beforeAck.controller.end();
   Host recovery=new Host();recovery.controller.negotiated(0);recovery.controller.negotiated(3);check(recovery.applies==1);recovery.media(true);check(recovery.applies==2);recovery.media(true);check(recovery.direction==3);check(recovery.failures==0);
   Host remoteFreeze=new Host();remoteFreeze.controller.remoteOffer(30,DirectionSdp.withDirection(SDP,1,2));remoteFreeze.controller.freeze(true);
   remoteFreeze.controller.remoteCommitted(30,2);check(remoteFreeze.applies==0);check(remoteFreeze.listener.remoteHeld==0);
   remoteFreeze.controller.freeze(false);check(remoteFreeze.direction==2);remoteFreeze.media(true);check(remoteFreeze.listener.remoteHeld==1);
   Host localFreeze=new Host();localFreeze.hold();localFreeze.controller.freeze(true);localFreeze.result(200,0);check(localFreeze.controller.held());check(localFreeze.listener.held==0);check(localFreeze.applies==0);
   localFreeze.controller.freeze(false);check(localFreeze.direction==0);localFreeze.media(true);localFreeze.controller.negotiated(3);localFreeze.media(true);localFreeze.result(408,3);check(!localFreeze.controller.held());check(localFreeze.listener.holdFailed==1);
   Host fence=new Host();fence.controller.freeze(true);int[] exported={0};fence.controller.whenFrozen(()->exported[0]++);
   fence.controller.frozenAcknowledged(0);check(exported[0]==0);fence.controller.frozenAcknowledged(1);check(exported[0]==1);
   fence.controller.whenFrozen(()->exported[0]++);check(exported[0]==2);fence.controller.freeze(false);fence.media(true);fence.controller.freeze(true);
   fence.controller.whenFrozen(()->exported[0]++);fence.controller.frozenAcknowledged(1);check(exported[0]==2);fence.controller.frozenAcknowledged(3);check(exported[0]==3);
   Host unbound=new Host();unbound.bound=false;unbound.controller.freeze(true);int[] localAck={0};unbound.controller.whenFrozen(()->localAck[0]++);check(localAck[0]==1);
   Host codec=new Host();codec.controller.setSdp(SDP+"a=fmtp:96 octet-align=1\r\n");codec.controller.remoteOffer(40,SDP+"a=fmtp:96 octet-align=0\r\n");check(codec.sip.sdp.isEmpty());
   Host video=new Host();video.controller.setSdp(SDP+"m=video 4002 RTP/AVP 99\r\na=rtpmap:99 H264/90000\r\na=sendrecv\r\n");video.controller.remoteOffer(41,SDP+"m=video 4002 RTP/AVP 99\r\na=rtpmap:99 H264/90000/1\r\na=inactive\r\n");check(video.sip.sdp.endsWith("a=rtpmap:99 H264/90000/1\r\n") || DirectionSdp.mediaDirection(video.sip.sdp,"video")==0);
   Host initial=new Host();initial.controller.initialMedia(ok->{});check(initial.applies==1);initial.hold();check(initial.sip.modifies==0);check(initial.listener.holdFailed==1);
   check(initial.initialApplies==1);check(initial.boundedApplies==0);
   initial.controller.remoteOffer(100,SDP);check(initial.sip.rejection==491);check(initial.failures==0);Handler.expire();check(initial.failures==0);initial.media(true);
   initial.hold();check(initial.sip.modifies==1);initial.controller.end();
   Host confirmedInitial=new Host();java.util.List<CallHoldController.InitialMediaResult> initialResults=new java.util.ArrayList<>();
   confirmedInitial.controller.initialMedia(initialResults::add);confirmedInitial.media(true);check(initialResults.equals(java.util.List.of(CallHoldController.InitialMediaResult.APPLIED)));check(Handler.count()==0);
   confirmedInitial.hold();check(confirmedInitial.sip.modifies==1);confirmedInitial.controller.end();
   Host missingInitial=new Host();java.util.List<CallHoldController.InitialMediaResult> missingResults=new java.util.ArrayList<>();
   missingInitial.controller.initialMedia(missingResults::add);Consumer<Boolean> expiredCallback=missingInitial.apply;Handler.expire();
   check(missingResults.equals(java.util.List.of(CallHoldController.InitialMediaResult.UNCONFIRMED)));check(missingInitial.initialExpirations==1);check(missingInitial.failures==0);check(missingInitial.listener.held==0&&missingInitial.listener.resumed==0);
   missingInitial.hold();check(missingInitial.sip.modifies==1);missingInitial.result(200,0);int routesBeforeLate=missingInitial.routes;
   expiredCallback.accept(true);check(missingResults.size()==1);check(missingInitial.routes==routesBeforeLate);missingInitial.controller.request(false,null);check(missingInitial.listener.resumeFailed==1);check(missingInitial.sip.modifies==1);
   missingInitial.media(true);check(missingInitial.listener.held==1);missingInitial.controller.end();
   Host endedInitial=new Host();java.util.List<CallHoldController.InitialMediaResult> endedResults=new java.util.ArrayList<>();endedInitial.controller.initialMedia(endedResults::add);Consumer<Boolean> endedCallback=endedInitial.apply;
   endedInitial.controller.end();check(Handler.count()==0);Handler.expire();endedCallback.accept(true);check(endedResults.isEmpty());check(endedInitial.routes==0);check(endedInitial.initialExpirations==0);
   Host remoteAfterInitial=new Host();remoteAfterInitial.controller.initialMedia(ok->{});Handler.expire();check(remoteAfterInitial.controller.remoteOffer(101,SDP));remoteAfterInitial.controller.remoteCommitted(101,3);remoteAfterInitial.media(true);check(remoteAfterInitial.failures==0);
   remoteAfterInitial.hold();check(remoteAfterInitial.sip.modifies==1);remoteAfterInitial.controller.end();
   Host heldRemote=new Host();heldRemote.hold();heldRemote.result(200,0);heldRemote.media(true);
   heldRemote.controller.remoteOffer(110,SDP);check(DirectionSdp.audioDirection(heldRemote.sip.sdp)==0);
   heldRemote.controller.remoteCommitted(110,3);check(heldRemote.direction==0);heldRemote.media(true);check(heldRemote.controller.held());check(heldRemote.profile.getMediaProfile().mAudioDirection==0);
   Host unchanged=new Host();String holdOffer=DirectionSdp.withDirection(SDP,1,2);
   unchanged.controller.remoteOffer(120,holdOffer);unchanged.controller.remoteCommitted(120,2);unchanged.media(true);check(unchanged.listener.remoteHeld==1);
   unchanged.controller.remoteOffer(121,holdOffer);unchanged.controller.remoteCommitted(121,2);unchanged.media(true);check(unchanged.listener.remoteHeld==1);
   unchanged.controller.remoteOffer(122,SDP);unchanged.controller.remoteCommitted(122,3);unchanged.media(true);check(unchanged.listener.remoteResumed==1);
   unchanged.controller.remoteOffer(123,SDP);unchanged.controller.remoteCommitted(123,3);unchanged.media(true);check(unchanged.listener.remoteResumed==1);
   Host busyCommit=new Host();busyCommit.controller.remoteOffer(130,holdOffer);busyCommit.controller.negotiated(3);busyCommit.controller.remoteCommitted(130,2);
   check(busyCommit.failures==0);check(busyCommit.applies==1);busyCommit.media(true);check(busyCommit.applies==2);busyCommit.media(true);check(busyCommit.listener.remoteHeld==1);
   busyCommit.hold();check(busyCommit.sip.modifies==1);busyCommit.controller.end();
   Host resumeDeadline=new Host();resumeDeadline.hold();resumeDeadline.result(200,0);resumeDeadline.media(true);resumeDeadline.controller.request(false,null);Handler.expire();check(resumeDeadline.listener.resumeFailed==1);
   resumeDeadline.controller.negotiated(3);check(resumeDeadline.direction==0);resumeDeadline.media(true);resumeDeadline.result(200,3);resumeDeadline.media(true);check(resumeDeadline.controller.held());check(resumeDeadline.direction==0);check(resumeDeadline.listener.resumed==0);
   resumeDeadline.controller.negotiated(0);resumeDeadline.media(true);resumeDeadline.result(408,0);check(resumeDeadline.controller.held());
   String codecLocal=SDP+"a=fmtp:96 mode-set=0,1,2; octet-align=1\r\na=rtpmap:97 telephone-event/16000\r\na=fmtp:97 0-15\r\n";
   String codecRemote=codecLocal.replace("96","112").replace("97","113").replace("AMR-WB/16000", "amr-wb/16000/1").replace("mode-set=0,1,2; octet-align=1", "OCTET-ALIGN = 1 ; MODE-SET = 2, 1");
   Host semantic=new Host();semantic.controller.setSdp(codecLocal);check(semantic.controller.remoteOffer(140,codecRemote));check(semantic.sip.sdp.contains("m=audio 4000 RTP/AVP 112 113"));
   check(semantic.sip.sdp.contains("a=rtpmap:112 amr-wb/16000/1"));check(semantic.sip.sdp.contains("a=fmtp:112 octet-align=1; mode-set=1,2"));check(!semantic.sip.sdp.contains("a=fmtp:96"));
   int[] event=SdpNegotiation.telephoneEvent(semantic.sip.sdp);check(event[0]==113);check(event[1]==16000);check(SdpNegotiation.telephoneEvent(SDP)[0]==0);
   Host disjointModes=new Host();disjointModes.controller.setSdp(codecLocal);
   check(!disjointModes.controller.remoteOffer(141,codecLocal.replace("mode-set=0,1,2", "mode-set=8")));
   check(disjointModes.sip.rejection==488);check(disjointModes.sip.sdp.isEmpty());check(disjointModes.sip.answers==1);
   check(DirectionSdp.audioDirection(SDP.replace("127.0.0.1\r\nt=", "0.0.0.0\r\nt="))==0);
   Host bytes=new Host();String malformed=SDP.replace("s=-","s=BAD");byte[] malformedBytes=malformed.getBytes(java.nio.charset.StandardCharsets.UTF_8);int badOffset=malformed.indexOf("BAD");malformedBytes[badOffset]=(byte)0xc3;malformedBytes[badOffset+1]=0x28;
   check(!bytes.controller.remoteOffer(150,malformedBytes));check(bytes.sip.rejection==488&&bytes.sip.answers==0);check(!bytes.controller.remoteOffer(151,(byte[])null));check(bytes.sip.rejection==488);
   byte[] unicodeSdp=SDP.replace("s=-","s=\ud83c\udfb5").getBytes(java.nio.charset.StandardCharsets.UTF_8);check(bytes.controller.remoteOffer(152,unicodeSdp));bytes.controller.remoteCommitted(152,3);bytes.media(true);bytes.controller.end();
   Host routeHeld=new Host();CommunicationRoute.update(routeHeld.routeContext,routeHeld.controller.token,true);routeHeld.hold();routeHeld.result(200,0);routeHeld.media(true);check(routeHeld.routeContext.audio.clears==1);routeHeld.controller.end();
   android.content.Context context=new android.content.Context();CommunicationRoute.update(context,9001,true);check(context.audio.sets==1);
   CommunicationRoute.update(context,9002,false);check(context.audio.clears==0);CommunicationRoute.update(context,9002,true);CommunicationRoute.update(context,9001,false);check(context.audio.clears==0);
   CommunicationRoute.release(context,9002);check(context.audio.clears==1);
   android.media.AudioDeviceInfo sco=new android.media.AudioDeviceInfo(android.media.AudioDeviceInfo.TYPE_BLUETOOTH_SCO);context.audio.available.add(sco);CommunicationRoute.update(context,9003,true);check(context.audio.selected==sco);
   android.media.AudioDeviceInfo speaker=new android.media.AudioDeviceInfo();context.audio.selected=speaker;int routeSets=context.audio.sets;
   CommunicationRoute.update(context,9003,true);check(context.audio.selected==speaker&&context.audio.sets==routeSets);
   CommunicationRoute.update(context,9003,false);CommunicationRoute.update(context,9003,true);check(context.audio.selected==speaker&&context.audio.sets==routeSets);
   CommunicationRoute.release(context,9003);CommunicationRoute.update(context,9003,true);check(context.audio.selected==sco&&context.audio.sets==routeSets+1);
   context.audio.available.clear();android.media.AudioDeviceInfo ble=new android.media.AudioDeviceInfo(android.media.AudioDeviceInfo.TYPE_BLE_HEADSET);context.audio.available.add(ble);CommunicationRoute.update(context,9004,true);check(context.audio.selected==ble);CommunicationRoute.release(context,9004);
   Host btResume=new Host();btResume.routeContext.audio.selected=sco;btResume.controller.remoteOffer(200,DirectionSdp.withDirection(SDP,1,2));btResume.controller.remoteCommitted(200,2);btResume.media(true);check(btResume.fences==0&&btResume.direction==2);
   btResume.controller.remoteOffer(201,DirectionSdp.withDirection(SDP,3,3));btResume.controller.remoteCommitted(201,3);check(btResume.fences==0&&btResume.direction==3);btResume.media(true);
   btResume.controller.remoteOffer(202,DirectionSdp.withDirection(SDP,3,4));btResume.controller.remoteCommitted(202,3);btResume.media(true);check(btResume.fences==0&&btResume.applies==3);
   Host handsetResume=new Host();handsetResume.controller.remoteOffer(210,DirectionSdp.withDirection(SDP,0,2));handsetResume.controller.remoteCommitted(210,0);handsetResume.media(true);
   handsetResume.controller.remoteOffer(211,DirectionSdp.withDirection(SDP,3,3));handsetResume.controller.remoteCommitted(211,3);handsetResume.media(true);check(handsetResume.fences==0&&handsetResume.direction==3);
   Host frozenBt=new Host();frozenBt.routeContext.audio.selected=ble;frozenBt.controller.remoteOffer(220,DirectionSdp.withDirection(SDP,1,2));frozenBt.controller.remoteCommitted(220,2);frozenBt.media(true);
   frozenBt.controller.remoteOffer(221,DirectionSdp.withDirection(SDP,3,3));frozenBt.controller.freeze(true);frozenBt.controller.remoteCommitted(221,3);check(frozenBt.fences==0&&frozenBt.applies==1);frozenBt.controller.freeze(false);check(frozenBt.fences==0&&frozenBt.applies==2);frozenBt.media(true);
   Host heldBt=new Host();heldBt.routeContext.audio.selected=sco;heldBt.hold();heldBt.result(200,0);heldBt.media(true);
   heldBt.controller.remoteOffer(230,DirectionSdp.withDirection(SDP,1,2));heldBt.controller.remoteCommitted(230,0);heldBt.media(true);
   heldBt.controller.remoteOffer(231,DirectionSdp.withDirection(SDP,3,3));heldBt.controller.remoteCommitted(231,0);heldBt.media(true);
   heldBt.controller.request(false,null);heldBt.result(200,3);check(heldBt.fences==0);heldBt.media(true);check(heldBt.direction==3);
   Object lifecycle=new Object();java.util.concurrent.CountDownLatch queued=new java.util.concurrent.CountDownLatch(1), delivered=new java.util.concurrent.CountDownLatch(1);
   java.util.concurrent.atomic.AtomicBoolean terminated=new java.util.concurrent.atomic.AtomicBoolean();java.util.concurrent.atomic.AtomicInteger starts=new java.util.concurrent.atomic.AtomicInteger();
   java.util.concurrent.atomic.AtomicReference<Throwable> error=new java.util.concurrent.atomic.AtomicReference<>();
   SerialCallSessionListener serial=new SerialCallSessionListener(job->{queued.countDown();job.run();},lifecycle,new CallSessionListener(){
     public void onProvisional(int c,String r){} public void onAnswer(String a,int b,int c,int d,int e,String f,String g){}
     public void onConnected(int c,String r){try{check(Thread.holdsLock(lifecycle));if(!terminated.get())starts.incrementAndGet();}catch(Throwable t){error.set(t);}finally{delivered.countDown();}}
     public void onTerminated(int c,String r){} public void onFailure(int c,String r){}
   });
   Thread callback=new Thread(()->serial.onConnected(200,""));
   try{
     synchronized(lifecycle){callback.start();check(queued.await(2,java.util.concurrent.TimeUnit.SECONDS));check(!delivered.await(100,java.util.concurrent.TimeUnit.MILLISECONDS));terminated.set(true);}
     check(delivered.await(2,java.util.concurrent.TimeUnit.SECONDS));callback.join();check(error.get()==null);check(starts.get()==0);
   }catch(InterruptedException e){throw new AssertionError(e);}
   java.util.List<Runnable> queuedOffers=new java.util.ArrayList<>();int[] capturedByte={0};SerialCallSessionListener byteSerial=new SerialCallSessionListener(queuedOffers::add,new Object(),new CallSessionListener(){
     public void onProvisional(int c,String r){}public void onAnswer(String a,int b,int c,int d,int e,String f,String g){}public void onConnected(int c,String r){}public void onTerminated(int c,String r){}public void onFailure(int c,String r){}
     public void onRemoteOffer(long op,byte[] sdp){capturedByte[0]=sdp[0];}
   });byte[] inputBytes={'v'};byteSerial.onRemoteOffer(1,inputBytes);inputBytes[0]='x';queuedOffers.get(0).run();check(capturedByte[0]=='v');
   System.out.println("production controller/SDP/route assertions="+checks);
 }
}'''

SOURCES = ['src/org/hamelinports/ims/CallHoldController.java', 'src/org/hamelinports/ims/CommunicationRoute.java',
           'src/org/hamelinports/ims/call/CallModification.java', 'src/org/hamelinports/ims/call/DirectionSdp.java',
           'src/org/hamelinports/ims/sip/CallSessionListener.java', 'src/org/hamelinports/ims/sip/SerialCallSessionListener.java']
SOURCES.append('src/org/hamelinports/ims/call/SdpNegotiation.java')
SOURCES.append('src/org/hamelinports/ims/call/CallCoordinator.java')
MUTATIONS = {
    'E-frozen-committed-apply-must-reject': (SOURCES[0], '&& !ended && !frozen && host.hasMediaSession()', '&& !ended && host.hasMediaSession()'),
    'G-committed-apply-flag-reset': (SOURCES[0], '            committedMediaApplying = false;\n            remoteOperation = 0;', '            remoteOperation = 0;'),
    'deferred-log-missing': (SOURCES[0], 'logDeferredOffer(DeferredOfferReason.COMMITTED_MEDIA_APPLY, 0);', ';'),
    'deferred-log-duration': (SOURCES[0], 'SystemClock.elapsedRealtime() - next.startedMs', '0'),
    'deferred-log-terminal-missing': (SOURCES[0], 'logDeferredOffer(reason, SystemClock.elapsedRealtime() - next.startedMs);', ';'),
    'post-commit-offer-defer-disabled': (SOURCES[0], 'if (committedMediaApplying && mediaApplying', 'if (false && mediaApplying'),
    'post-commit-offer-never-drained': (SOURCES[0], 'remoteOffer(next.operation, next.sdp, next.accepted);', ';'),
    'post-commit-offer-survives-end': (SOURCES[0], '        clearDeferredOffer(false, DeferredOfferReason.ENDED);\n        committedMediaApplying = false;', '        committedMediaApplying = false;'),
    'post-commit-offer-survives-freeze': (SOURCES[0], 'if (value) clearDeferredOffer(true, DeferredOfferReason.FROZEN);', ';'),
    'post-commit-offer-unbounded': (SOURCES[0], 'handler.postDelayed(next.deadline, 8000);', ';'),
    'post-commit-offer-loses-callback': (SOURCES[0], 'accepted.accept(offer);', ';'),
    'completion-CAS': ('src/org/hamelinports/ims/call/CallModification.java', 'return completed.compareAndSet(false, true);', 'completed.set(true); return true;'),
    'direction-propagation': (SOURCES[0], 'host.applyDirection(value, applied)', 'host.applyDirection(3, applied)'),
    'failure-callback': (SOURCES[0], 'listener.callSessionHoldFailed(failure(status));', '{}'),
    'deadline-cancel': (SOURCES[0], 'host.stack().cancelModification(token, op.token);', '{}'),
    'timer-release': (SOURCES[0], 'handler.removeCallbacks(deadline);', '{}'),
    'route-release': (SOURCES[1], 'manager.clearCommunicationDevice();', '{}'),
    'owner-filter': (SOURCES[1], 'owner == token', 'true'),
    'result-after-end': (SOURCES[0], 'if (ended) return;', 'if (false) return;'),
    'media-result-dedupe': (SOURCES[0], ' || applying) return;', ') return;'),
    'callback-lifecycle-lock': (SOURCES[5], 'synchronized (lock) { callback.run(); }', 'callback.run();'),
    'freeze-generation': (SOURCES[0], ' || generation != freezeGeneration', ''),
    'remote-commit-respects-local-hold': (SOURCES[0], 'apply(negotiated & (held ? 0 : 3), success ->', 'apply(negotiated, success ->'),
    'remote-transition-notification-dedupe': (SOURCES[0], 'if (wasRemoteHeld == remoteHeld) return;', ''),
    'remote-commit-media-serialization': (SOURCES[0], 'if (remoteOperation != operation || ended || mediaApplying) {', 'if (remoteOperation != operation || ended) {'),
    'remote-answer-respects-local-hold': (SOURCES[0], 'withDirection(negotiatedTemplate, held ? 0 : remoteDirection, ++version)', 'withDirection(negotiatedTemplate, remoteDirection, ++version)'),
    'initial-media-busy-reservation': (SOURCES[0], 'mediaApplying = true;', 'mediaApplying = !initial;'),
    'late-resume-held-mask': (SOURCES[0], 'direction = lastNegotiatedDirection & (held ? 0 : 3);', 'direction = lastNegotiatedDirection;'),
    'codec-channel-normalization': (SOURCES[6], 'return normalized.split("/").length == 2 ? normalized + "/1" : normalized;', 'return normalized;'),
    'codec-mode-intersection': (SOURCES[6], 'common.retainAll(modes(theirs.get("mode-set")));', ''),
    'codec-payload-remap': (SOURCES[6], 'payloads.add(remotePt);', 'payloads.add(localPt);'),
    'initial-controller-uses-setup-path': (SOURCES[0], 'if (initial) host.applyInitialDirection(value, applied);', 'if (initial) host.applyDirection(value, applied);'),
    'incompatible-amr-modes-rejected': (SOURCES[6], 'if (common.isEmpty()) return null;', ''),
    'initial-soft-deadline': (SOURCES[0], 'handler.postDelayed(initialMediaDeadline, 10000);', ''),
    'initial-soft-release': (SOURCES[0], 'host.expireInitialDirection();\n                mediaApplying = false;', 'host.expireInitialDirection();'),
    'initial-wrapper-expiry': (SOURCES[0], 'host.expireInitialDirection();', ''),
    'initial-late-completion': (SOURCES[0], 'if (!completed.compareAndSet(false, true)) return;', ''),
    'initial-unconfirmed-status': (SOURCES[0], 'unconfirmed.run();', 'result.accept(true);'),
    'hold-apply-releases-route': (SOURCES[0], 'host.updateRoute(value);', ';'),
    'frozen-apply-route-restoration': (SOURCES[0], 'if (!frozen) host.updateRoute(value);', 'host.updateRoute(value);'),
    'sip-deadline-after-acceptance': (SOURCES[0], '        cancelSipDeadline();\n        if (ended)', '        if (ended)'),
    'failed-media-recovery-fence': (SOURCES[0], 'boolean fenced = host.fenceMediaForRecovery();', 'boolean fenced = true;'),
    'failed-media-recovery-request': (SOURCES[0], 'requestNative && !host.stack().recoverModification(token, op.token)', 'false'),
    'remote-sdp-strict-utf8': (SOURCES[6], '.onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)', '.onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE)'),
    'remote-sdp-input-snapshot': (SOURCES[5], 'sdp.clone()', 'sdp'),
    'headset-route-preference': (SOURCES[1], 'selected = device;', ';'),
    'absent-media-restore-guard': (SOURCES[0], 'if (!host.hasMediaSession()) return;', ''),
    'missing-media-waiting-answer': (SOURCES[0], 'return ended || (!frozen && !mediaApplying', 'return ended || (!frozen && (!established || host.hasMediaSession()) && !mediaApplying'),
    'absent-media-operation-guard': (SOURCES[0], ' || !host.hasMediaSession()', ''),
    'route-preference-once': (SOURCES[1], 'if (!initialized.add(token)) return;', 'initialized.add(token);'),
    'route-lifetime-release': (SOURCES[1], 'initialized.remove(token);', ''),
    'remote-resume-keeps-media-usage': (SOURCES[0], 'boolean wasRemoteHeld = remoteHeld;', 'host.fenceMediaForRecovery(); boolean wasRemoteHeld = remoteHeld;'),
}

def run(mutation=None):
    with tempfile.TemporaryDirectory(prefix='ims-hold-') as tmp:
        directory = pathlib.Path(tmp)
        for name, content in STUBS.items():
            dest = directory/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content)
        for name in SOURCES:
            content = (ROOT/name).read_text()
            if mutation and name == mutation[0]:
                if mutation[1] not in content:
                    raise AssertionError('mutation target absent')
                content = content.replace(mutation[1], mutation[2])
            dest = directory/name.removeprefix('src/')
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content)
        probe = directory/'org/hamelinports/ims/CallHoldProbe.java'
        probe.write_text(PROBE)
        compiled = subprocess.run(['javac', '-d', str(directory/'classes'), *map(str,directory.rglob('*.java'))], capture_output=True, text=True)
        if compiled.returncode:
            raise RuntimeError(compiled.stderr)
        return subprocess.run(['java','-cp',str(directory/'classes'),'org.hamelinports.ims.CallHoldProbe'], capture_output=True,text=True)

baseline = run()
if baseline.returncode:
    raise SystemExit(baseline.stdout+baseline.stderr)
print(baseline.stdout.strip())
for name, mutation in MUTATIONS.items():
    result = run(mutation)
    if result.returncode == 0:
        raise AssertionError('mutation survived: '+name)
    print('mutation caught: '+name)
print('controller mutation controls='+str(len(MUTATIONS)))
