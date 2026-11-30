#!/usr/bin/env python3
"""Actual controller/elapsed-alarm CRLF controls with fake native I/O; no devices."""
from pathlib import Path
import importlib.util

APP=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('liveness',APP/'tests/iwlan-liveness-host-test.py')
base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
EXTRA=r'''
 static int ping(IwlanProbe p,long at){
  int before=p.mStack.keepalives;SystemClock.now=at;p.checkRegistration("ALARM");
  check(p.mStack.keepalives==before+1,"one ping at its elapsed deadline");
  int seq=p.mStack.lastSequence;p.handleKeepalive(p.mState.generation(),seq,IwlanKeepaliveState.SENT);return seq;
 }
 static void pong(IwlanProbe p,int seq,long at){SystemClock.now=at;p.handleKeepalive(p.mState.generation(),seq,IwlanKeepaliveState.PONG);}
 static void proven(){
  IwlanProbe p=new IwlanProbe(true);p.success();int gen=p.mState.generation();
  check(p.mAlarmManager.kind==AlarmManager.ELAPSED_REALTIME_WAKEUP&&p.mAlarmManager.at==T0+55000,"first ping uses wakeup alarm at 55 s");
  SystemClock.now=T0+54999;p.checkRegistration("SCREEN_ON");check(p.mStack.keepalives==0,"no early ping");
  for(int i=1;i<=30;i++){
   int seq=ping(p,T0+i*55000);long bound=i==1?1000:10000;
   check(p.mKeepaliveWakeLock.bound==bound,"separate bounded discovery/proven wakelock");
   if(i>1)check(p.mAlarmManager.at==SystemClock.now+10000,"known pong has ten-second wakeup deadline");
   pong(p,seq,SystemClock.now+100);
   check(!p.mKeepaliveWakeLock.isHeld(),"pong releases its wakelock immediately");
   check(p.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY,"correlated pong proves path");
  }
  check(p.mStack.refreshes==0&&p.fresh==0&&p.stops==0,"pongs suppress early REGISTER and all fresh/SA replacement");
  check(p.mKeepalive.pings()==30&&p.mKeepalive.pongs()==30&&p.mKeepalive.suspects()==0,"privacy-safe counters reflect accepted sends/pongs");
  check(p.mState.regOkMs()==T0&&p.mState.lapseAtMs()==T0+3570000,"pong must not extend registration lease");
  check(p.mState.generation()==gen,"healthy pings never change generation");
  SystemClock.now=T0+2400000;p.checkRegistration("ALARM");check(p.mStack.refreshes==1&&!p.mStack.lastLiveness,"normal renewal remains due at 40 min");
  check(p.wakeBound==40000,"REGISTER retains its own 40-second lock");
 }
 static void sameGeneration(){
  IwlanProbe p=new IwlanProbe(true);p.success();int seq=ping(p,T0+55000);pong(p,seq,T0+55100);
  SystemClock.now=T0+56000;p.success();
  check(p.mKeepalive.mode()==IwlanKeepaliveState.Mode.PROVEN&&p.mKeepalive.pongs()==1,"same-generation REGISTER retains observed pong support and counters");
  ping(p,T0+111000);SystemClock.now=T0+121000;p.checkRegistration("ALARM");
  check(p.mKeepalive.suspects()==1,"missing pong after renewed registration is still detected");
 }
 static void cadence(boolean late,int replyDelayMs,int retryAfter){
  IwlanProbe p=new IwlanProbe(true);p.success();
  long end=T0+2800000,lastPing=T0,maxGap=0,replyAt=-1,retryDue=-1;
  int steps=0,renewals=0,backoffPings=0;
  while(SystemClock.now<end){
   check(++steps<300,"bounded fake alarm loop");
   // Exercise either edge of every window, including the 2400-2700 s renewal.
   long at=Math.max(SystemClock.now+1,p.mAlarmManager.at+(late?p.mAlarmManager.length:0));
   if(replyAt>=0&&replyAt<=at){
    SystemClock.now=replyAt;replyAt=-1;
    if(retryAfter>0){
     p.handleDeregistered(p.mState.generation(),503,"synthetic",retryAfter,true);
     retryDue=p.mState.retryAtMs();end=retryDue-1;
     check(retryDue==SystemClock.now+retryAfter*1000L,"normal renewal retains exact Retry-After");
     check(p.mState.isRegistered()&&p.mKeepalive.active(p.mState,SystemClock.now),"valid registered flow stays active during renewal backoff");
    }else p.success();
    continue;
   }
   if(at>end)break;
   SystemClock.now=at;int sent=p.mStack.keepalives,refreshes=p.mStack.refreshes;
   p.checkRegistration("ALARM");
   if(p.mStack.keepalives>sent){
    check(p.mStack.keepalives==sent+1,"one ping per wakeup");
    maxGap=Math.max(maxGap,at-lastPing);lastPing=at;
    check(maxGap<=60000,"ping gap remains at most 60 s across renewal and backoff");
    int seq=p.mStack.lastSequence;p.handleKeepalive(p.mState.generation(),seq,IwlanKeepaliveState.SENT);pong(p,seq,at);
    if(retryDue>=0){
     backoffPings++;check(p.mState.retryAtMs()==retryDue,"pong does not cancel or move normal renewal retry");
    }
   }
   if(p.mStack.refreshes>refreshes){
    check(!p.mStack.lastLiveness,"healthy pongs leave only the normal renewal");
    check(replyAt<0,"one REGISTER response outstanding");
    renewals++;replyAt=at+replyDelayMs;
   }
   if(replyAt<0){
    long due=p.mKeepalive.nextCheckMs(p.mState,at);
    check(due>=0&&p.mAlarmManager.at+p.mAlarmManager.length<=due,"armed window cannot overrun the next ping");
   }
  }
  check(renewals==1&&p.fresh==0&&p.stops==0,"renewal-window simulation has no fresh registration or stop");
  if(retryAfter>0){
   check(retryAfter==590&&backoffPings>=10,"pings span the 590-second Retry-After");
   SystemClock.now=retryDue-1;p.checkRegistration("SCREEN_ON");check(p.fresh==0,"no early fresh retry during backoff");
   SystemClock.now=retryDue;p.checkRegistration("ALARM");check(p.fresh==1,"normal renewal retry still fires on schedule");
  }else check(p.mStack.keepalives>=50,"simulation spans both sides of the entire renewal window");
  System.out.println("PASS CRLF cadence edge="+(late?"LATE":"EARLY")+" retryAfterS="+retryAfter+" maxPingGapMs="+maxGap);
 }
 static void probeWindowCap(){
  IwlanProbe p=new IwlanProbe(true);p.success();
  for(int i=1;i<=4;i++)ping(p,T0+i*55000);
  SystemClock.now=T0+225000;p.checkRegistration("ALARM");
  check(p.mStack.lastLiveness,"unsupported peer retains early REGISTER probe");
  p.handleDeregistered(p.mState.generation(),503,"synthetic",255,true);
  for(int i=5;i<=8;i++)ping(p,T0+i*55000);
  RefreshPolicy.Window w=p.mState.nextRefreshWindow();long due=p.mKeepalive.nextCheckMs(p.mState,SystemClock.now);
  check(w.lengthMs>0&&w.startMs<due&&w.endMs()>due,"Retry-After probe window overlaps the next ping");
  check(p.mAlarmManager.at==w.startMs&&p.mAlarmManager.length==due-w.startMs,"Retry-After probe window is capped at the ping deadline");
 }
 static void unsupported(){
  IwlanProbe p=new IwlanProbe(true);p.success();
  for(int i=1;i<=4;i++){
   ping(p,T0+i*55000);
   SystemClock.now=Math.min(SystemClock.now+10001,T0+224999);p.checkRegistration("ALARM");
   check(p.mKeepalive.suspects()==0,"never-observed pong is not a failure");
   check(p.mKeepaliveWakeLock.bound==1000,"unsupported peer does not consume a ten-second hold per ping");
  }
  SystemClock.now=T0+225000;p.checkRegistration("ALARM");
  check(p.mStack.refreshes==1&&p.mStack.lastLiveness,"unsupported pong retains r19b liveness probe");
  p.handleDeregistered(p.mState.generation(),503,"synthetic",117,true);
  ping(p,T0+275000);check(p.mKeepalive.suspects()==0&&p.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY,"keep sending without unsupported-pong false failure");
  check(p.fresh==0&&p.stops==0,"answered fallback probe never starts fresh");
 }
 static void missing(){
  IwlanProbe p=new IwlanProbe(true);p.success();int seq=ping(p,T0+55000);pong(p,seq,T0+55100);
  p.callActive=true;ping(p,T0+110000);SystemClock.now=T0+119999;p.checkRegistration("ALARM");
  check(p.mKeepalive.suspects()==0&&p.mStack.refreshes==0,"pong deadline must not fire early");
  SystemClock.now=T0+120000;p.checkRegistration("ALARM");
  check(p.mKeepalive.suspects()==1&&p.mState.pathHealth()==RegistrationState.PathHealth.SUSPECT,"missing proven pong marks suspect at ten seconds");
  check(p.mStack.refreshes==1&&p.mStack.lastLiveness,"suspect immediately uses existing probe");
  check(p.fresh==0&&p.stops==0&&p.mRegImpl.losses==0&&p.mModemBridge.losses==0,"suspect during call never stops stack or publishes loss");
  p.handleDeregistered(p.mState.generation(),503,"synthetic",355,true);
  ping(p,T0+165000);SystemClock.now=T0+175000;p.checkRegistration("ALARM");
  check(p.mKeepalive.suspects()==1&&p.mStack.refreshes==1,"one suspect transition per missing-pong episode; no probe storm");
  check(p.mState.nextRefreshWindow().startMs==T0+475000,"pong loss never evades REGISTER Retry-After");
  seq=ping(p,T0+220000);pong(p,seq,T0+220100);
  check(p.mKeepalive.mode()==IwlanKeepaliveState.Mode.PROVEN,"valid pong recovers capability");
  check(p.mState.nextRefreshWindow().startMs>=T0+475000,"healthy pong honors existing Retry-After floor");
  ping(p,T0+275000);SystemClock.now=T0+285000;p.checkRegistration("ALARM");
  check(p.mKeepalive.suspects()==2&&p.mStack.refreshes==1&&p.mState.nextRefreshWindow().startMs==T0+475000,"renewed missing-pong episode cannot bypass outstanding Retry-After");
 }
 static void staleAndLte(){
  IwlanProbe direct=new IwlanProbe(true);direct.success();SystemClock.now=T0+55000;
  int directSeq=direct.mKeepalive.beginPing(direct.mState,SystemClock.now);
  check(!direct.mKeepalive.sent(direct.mState.generation()-1,directSeq,SystemClock.now),"state rejects stale-generation send directly");
  check(direct.mKeepalive.sent(direct.mState.generation(),directSeq,SystemClock.now),"state positive send control");
  check(!direct.mKeepalive.pong(direct.mState.generation()-1,directSeq,SystemClock.now+100),"state rejects stale-generation pong directly");
  IwlanProbe p=new IwlanProbe(true);p.success();int oldGen=p.mState.generation();int oldSeq=ping(p,T0+55000);
  p.mState.beginFresh(SystemClock.now);p.success();long proof=p.mState.lastPathProofMs();
  p.handleKeepalive(oldGen,oldSeq,IwlanKeepaliveState.PONG);
  check(p.mKeepalive.pongs()==0&&p.mState.lastPathProofMs()==proof,"old-generation pong cannot heal or suppress probe");
  int seq=ping(p,SystemClock.now+55000);
  p.handleKeepalive(p.mState.generation(),oldSeq,IwlanKeepaliveState.PONG);
  check(p.mKeepalive.pongs()==0,"old sequence cannot alias after generation reset");
  pong(p,seq,SystemClock.now+100);check(p.mKeepalive.pongs()==1,"current pong accepted");
  p=new IwlanProbe(true);p.success();seq=ping(p,T0+55000);pong(p,seq,T0+65000);
  check(p.mKeepalive.pongs()==0&&p.mKeepalive.suspects()==0,"late first pong is not evidence or a failure");
  IwlanProbe l=new IwlanProbe(false);l.success();
  for(int i=1;i<=6;i++){SystemClock.now=T0+i*55000;l.checkRegistration("ALARM");}
  check(l.mStack.keepalives==0&&l.mKeepalive.pings()==0,"LTE never sends CRLF");
  check(l.mAlarmManager.at==T0+2400000,"LTE alarm remains normal renewal");
  check(l.mKeepalive.nextCheckMs(l.mState,SystemClock.now)==-1,"disabled LTE state has no timer");
  IwlanProbe swap=new IwlanProbe(true);swap.success();swap.callActive=true;swap.mLastBoundIface="rmnet-test";
  SystemClock.now=T0+55000;swap.checkRegistration("LINK_CHANGE");
  check(swap.mStack.keepalives==0&&swap.mAlarmManager.at>T0+55000,"LTE handover cannot rearm an expired IWLAN ping alarm");
  p=new IwlanProbe(true);p.success();p.mStack.accepted=false;SystemClock.now=T0+55000;p.checkRegistration("ALARM");
  check(p.mKeepalive.pings()==0&&p.mKeepalive.suspects()==1&&p.mStack.refreshes==1,"missing registered flow uses probe without fake send count");
 }
 static void crlfPrivacy(){
  IwlanProbe p=new IwlanProbe(true);p.success();int seq=ping(p,T0+55000);pong(p,seq,T0+55100);
  int count=0;for(String line:Log.lines)if(line.startsWith("IWLAN_CRLF")){
   count++;check(line.matches("IWLAN_CRLF event=(PING_SENT|PONG_RECEIVED|SUSPECT|FLOW_UNAVAILABLE) mode=(UNPROVEN|PROVEN|SUSPECT) pings=[0-9]+ pongs=[0-9]+ suspects=[0-9]+"),"CRLF diagnostics contain only enums and counters");
  }check(count==2,"one send and one pong diagnostic");
 }
'''
base.PROGRAM=base.PROGRAM.replace(' public static void main(String[] args){','\n'+EXTRA+'\n public static void main(String[] args){proven();sameGeneration();cadence(false,31000,0);cadence(true,31000,0);cadence(false,1000,590);cadence(true,1000,590);probeWindowCap();unsupported();missing();staleAndLte();crlfPrivacy();')
CONTROLS={
 'renewal-window-overruns-ping':('ImsRegistrationController.java','windowMs = Math.min(windowMs, Math.max(0, keepaliveAt - w.startMs));','windowMs = w.lengthMs;'),
 'backoff-suppresses-ping':('reg/IwlanKeepaliveState.java','&& state.pathHealth() != RegistrationState.PathHealth.DEAD;','&& state.pathHealth() != RegistrationState.PathHealth.DEAD && state.retryAtMs() < 0;'),
 'renewal-restarts-ping-cadence':('reg/IwlanKeepaliveState.java','if (!sameFlowGeneration) mNextPingMs = nowMs + INTERVAL_MS;','mNextPingMs = nowMs + INTERVAL_MS;'),
 'inflight-suppresses-ping':('reg/IwlanKeepaliveState.java','if (!active(state, nowMs) || nowMs < mNextPingMs','if (!active(state, nowMs) || state.inFlight() != RegistrationState.Op.NONE || nowMs < mNextPingMs'),
 'inflight-suppresses-ping-alarm':('reg/IwlanKeepaliveState.java','return mNextPingMs;','return state.inFlight() == RegistrationState.Op.NONE ? mNextPingMs : -1;'),
 'proof-cleared-at-renewal':('reg/IwlanKeepaliveState.java','if (!sameFlowGeneration) mPongSeen = mSuspect = false;','mPongSeen = mSuspect = false;'),
 'no-ping-deadline':('reg/IwlanKeepaliveState.java','INTERVAL_MS = 55_000','INTERVAL_MS = 550_000'),
 'pong-timeout-disabled':('reg/IwlanKeepaliveState.java','!mPending || !expectsPong() || nowMs < mDeadlineMs','!mPending || true || nowMs < mDeadlineMs'),
 'unsupported-treated-dead':('reg/IwlanKeepaliveState.java','mPongSeen && !mSuspect','!mSuspect'),
 'stale-pong-state-generation':('reg/IwlanKeepaliveState.java','generation == mGeneration && mPending','true && mPending'),
 'sequence-reset-alias':('reg/IwlanKeepaliveState.java','mGeneration = generation;','mSequence = 0; mGeneration = generation;'),
 'LTE-enabled':('ImsRegistrationController.java','mKeepalive.registered(gen, isIwlanIface(mLastBoundIface), now);','mKeepalive.registered(gen, true, now);'),
 'pong-no-health':('ImsRegistrationController.java','mState.onKeepalivePong(generation, now);',';'),
 'lease-extended-by-pong':('reg/RegistrationState.java','RefreshPolicy.Window w = RefreshPolicy.livenessWindow(nowMs, mRefreshOverrideSec, 0);','mRegOkMs = nowMs; RefreshPolicy.Window w = RefreshPolicy.livenessWindow(nowMs, mRefreshOverrideSec, 0);'),
 'ping-queue-treated-as-proof':('reg/IwlanKeepaliveState.java','mSent = true;','mSent = true; mPongSeen = true;'),
 'suspect-probe-omitted':('ImsRegistrationController.java','mState.onKeepaliveSuspect(mState.generation(), now);',';'),
 'handover-alarm-storm':('ImsRegistrationController.java','isIwlanIface(mLastBoundIface) ? mKeepalive.nextCheckMs(mState, now) : -1','mKeepalive.nextCheckMs(mState, now)'),
 'no-keepalive-wakeup':('ImsRegistrationController.java','keepaliveAt, 0, CHECK_ALARM_TAG','keepaliveAt + 60000, 0, CHECK_ALARM_TAG'),
 'discovery-wakelock-too-long':('reg/IwlanKeepaliveState.java','DISCOVERY_WAKELOCK_MS = 1_000','DISCOVERY_WAKELOCK_MS = 10_000'),
 'pong-lock-not-released':('ImsRegistrationController.java','logKeepalive(IwlanKeepaliveState.Event.PONG_RECEIVED);\n            releaseKeepaliveWakeLock();','logKeepalive(IwlanKeepaliveState.Event.PONG_RECEIVED);'),
 'late-pong-accepted':('reg/IwlanKeepaliveState.java','|| nowMs >= mDeadlineMs','|| false'),
 'retry-after-bypassed':('reg/RegistrationState.java','Math.max(nowMs, mProbeNotBeforeMs)','nowMs'),
}
if __name__=='__main__':
 base.run('production')
 for case,mutation in CONTROLS.items():base.run(case,mutation)
 print('PASS CRLF controller mutations '+str(len(CONTROLS))+'/'+str(len(CONTROLS)),flush=True)
