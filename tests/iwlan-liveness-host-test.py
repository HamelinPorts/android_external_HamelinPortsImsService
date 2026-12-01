#!/usr/bin/env python3
"""Execute production IWLAN registration policy/controller methods with fake time and I/O.

No Android runtime, sockets, SIM, adb or device. Mutants must compile and fail an
assertion in the behavioral oracle; a compile error never counts as caught.
"""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SRC = APP / 'src/org/hamelinports/ims'


def method(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


MARKERS = ('private void serviceKeepalive(', 'private void handleKeepalive(', 'private void logKeepalive(', 'private void releaseKeepaliveWakeLock(', 'public void onCallEnded(', 'private void handleCallEnded(', 'private void checkRegistration(', 'private void handleDeregistered(',
           'private void handleRegistered(', 'private void startRefresh(',
           'private void handleOutcomeOverdue(', 'private void markIwlanPathDead(',
           'private void logIwlanPath(', 'private void onTransportFailure(',
           'private void reportIwlanFallback(', 'private void reportDeregistered(',
           'private void notifyDeregistered(', 'private void failTerminally(',
           'private void armNextCheck(', 'private RegistrationSnapshot publishSnapshot(',
           'private static boolean isIwlanIface(')
PROGRAM = r'''package org.hamelinports.ims;
import java.net.*;
import java.util.*;
import org.hamelinports.ims.reg.*;
import org.hamelinports.ims.config.IwlanFallbackPolicy;
import android.os.SystemClock;
import android.os.RemoteException;
public class IwlanProbe {
 static final String TAG="host",CHECK_ALARM_TAG="check";
 static final long STACK_DRAIN_MS=2000,T0=5000000;
 static int checks;
 static void check(boolean b,String label){checks++;if(!b)throw new AssertionError(label);}
 static class Log {static List<String> lines=new ArrayList<>();static void i(String t,String s){lines.add(s);}static void w(String t,String s){lines.add(s);}}
 static class LogPrivacy {static String mask(String s){return "<redacted>";}}
 static class TelephonyManager {static final int DATA_CONNECTED=2;}
 static class ImsReasonInfo {static final int CODE_LOCAL_SERVICE_UNAVAILABLE=131;int code;ImsReasonInfo(int c,int s){code=c;}}
 static class AlarmManager {static final int ELAPSED_REALTIME_WAKEUP=2;int kind,cancels;long at,length;
  void cancel(Object listener){cancels++;}void setWindow(int k,long a,long l,String tag,Object listener,Object h){kind=k;at=a;length=l;}}
 static class Handler {int posted;void post(Runnable r){posted++;r.run();}List<Runnable> delayed=new ArrayList<>();void removeCallbacksAndMessages(Object t){}void postAtTime(Runnable r,Object t,long at){}void postDelayed(Runnable r,Object t,long delay){delayed.add(r);}
  void drain(){List<Runnable> copy=new ArrayList<>(delayed);delayed.clear();for(Runnable r:copy)r.run();}}
 static class Stack {int keepalives,lastSequence;boolean accepted=true;boolean sendKeepalive(int sequence){keepalives++;lastSequence=sequence;return accepted;}int refreshes;boolean sent=true,lastLiveness;boolean refreshRegister(String s,boolean liveness){refreshes++;lastLiveness=liveness;return sent;}}
 enum RefreshSaOutcome {RESERVATION_FAILED, SWITCHED, INSTALL_FAILED}
 static class SecurityClientOffer {String headerValue(){return "synthetic";}}
 static class Provider {
  SecurityClientOffer beginRefresh(Random random){return new SecurityClientOffer();}
  int switchToRefresh(long now){return 0;}
 }
 Provider mAkaProvider=new Provider();
 static class Diag {RefreshSaOutcome mLastRefreshSaOutcome;int mRefreshSaSwitched;long mNextCheckElapsedMs;int regs,deregs;void onRegistered(int e){regs++;}void onDeregistered(int c,String r){deregs++;}void onRefresh(boolean s){}}
 static class HamelinPortsCallSession {}
 static class HamelinPortsIncomingCallSession {}
 static class Calls {IwlanProbe owner;int count;void remove(Object s){owner.callActive=--count>0;}}
 static class HamelinPortsMmTelFeature {int regs;void onRegistered(){regs++;}IwlanProbe mRegController;Calls mCalls;
 // FEATURE_METHODS
 }
 class Reg {int losses,registered,reason;void onRegistered(int tech){registered++;}void onDeregistered(ImsReasonInfo r){
  if(mState.pathHealth()==RegistrationState.PathHealth.DEAD)check(!mSnapshot.isUsable(SystemClock.now),"snapshot must invalidate before framework loss");losses++;reason=r.code;}}
 static class Modem {boolean registered=true;int losses;void sendRegistration(int s,boolean r,int rat,boolean v,boolean sms,boolean video,String u)throws RemoteException{registered=r;if(!r)losses++;}void sendPreference(int s,boolean v,boolean video,boolean sms)throws RemoteException{}}
 static class WakeLock {long until,bound;void acquire(long value){bound=value;until=SystemClock.now+value;}boolean isHeld(){return SystemClock.now<until;}void release(){until=0;}}
 WakeLock mKeepaliveWakeLock=new WakeLock();IwlanKeepaliveState mKeepalive=new IwlanKeepaliveState();
 RegistrationState mState=new RegistrationState();RegistrationSnapshot mSnapshot;
 RefreshPolicy.SecurityRetryBudget mSecurityRetries=new RefreshPolicy.SecurityRetryBudget();
 IwlanFallbackTracker mFallback=new IwlanFallbackTracker();String mLastBoundIface;
 String mStateSummary,mFallbackSummary,mAssociatedUri;int mSlotId,mReportedExpiresSec=3600,mRequestedExpiresSec=3600,mPcscfAttempt;
 List<InetAddress> mPcscfs=Arrays.asList(InetAddress.getLoopbackAddress(),InetAddress.getLoopbackAddress());
 int mLastWlanImsState=TelephonyManager.DATA_CONNECTED;boolean mFrameworkRegistered=true,callActive;
 int mDeferredIwlanLossGen=-1,mDeferredIwlanLossReason,mDeferredIwlanLossSipCode;boolean mDeferredIwlanLossModem;
 HamelinPortsMmTelFeature mMmTelFeature=new HamelinPortsMmTelFeature();Diag mDiag=new Diag();Reg mRegImpl=new Reg();Modem mModemBridge=new Modem();
 Handler mHandler=new Handler();AlarmManager mAlarmManager=new AlarmManager();Stack mStack=new Stack();Object mFallbackExpiry=new Object(),mDelayedRegWork=new Object(),mCheckAlarm=new Object();
 long wakeBound;int fresh,stops,watchdogCancels;
 boolean isCallActive(){return callActive;}void cancelImsPdnWatchdog(){watchdogCancels++;}
 void expireFallbackPending(long now){}void logFreshReason(String trigger,long now){}void abandonRefresh(int statusCode){}void recordRefreshSaRetired(int count){}void scheduleRefreshSaRetire(){}void retireRefreshSas(){}
 void acquireWakeLock(long bound,String why){wakeBound=bound;}void releaseWakeLock(String why){}
 int refreshOverrideSec(){return 0;}int currentRegistrationTech(){return isIwlanIface(mLastBoundIface)?2:0;}int currentModemBridgeRat(){return currentRegistrationTech();}
 void publishState(){publishSnapshot(SystemClock.now);}
 void stopStackAndReleaseSa(){stops++;}
 void startFreshRegistration(String why){fresh++;stopStackAndReleaseSa();mState.beginFresh(SystemClock.now);}
 // METHODS
 IwlanProbe(boolean iwlan){
  SystemClock.now=T0;Log.lines.clear();mMmTelFeature.mRegController=this;mMmTelFeature.mCalls=new Calls();mMmTelFeature.mCalls.owner=this;mLastBoundIface=iwlan?"ipsec-test":"rmnet-test";
  mState.setRunning(true);mState.beginFresh(T0-2000);mState.onRegistered(T0,3600,0,iwlan);publishState();
 }
 void refresh(){SystemClock.now=T0+225000;mState.beginRefresh(SystemClock.now);}
 void success(){handleRegistered(mState.generation(),null);}
 static void timing(){
  IwlanProbe w=new IwlanProbe(true),l=new IwlanProbe(false);
  check(w.mState.nextRefreshWindow().startMs==T0+225000&&w.mState.nextRefreshWindow().endMs()==T0+300000,"IWLAN must use 225-300 s");
  check(l.mState.renewalWindow().startMs==2400000&&l.mState.renewalWindow().endMs()==2700000,"LTE must retain 40-45 min");
  check(RefreshPolicy.livenessWindow(T0,999,0).endMs()==T0+300000,"large override must not disable IWLAN liveness");
  l.mState.onRegistered(T0,3600,999,false);check(l.mState.renewalWindow().endMs()==999000,"LTE override unchanged");
  check(RefreshPolicy.livenessWindow(T0,60,0).endMs()==T0+60000,"earlier test override retained");
  w.mState.onRegistered(T0,120,0,true);check(w.mState.renewalWindow().endMs()==60000,"short grant remains authoritative");
  w.mState.onRegistered(T0,3600,0,false);check(w.mState.renewalWindow().startMs==2400000,"LTE switch removes IWLAN cap");
  w=new IwlanProbe(true);SystemClock.now=T0+300000;w.callActive=true;w.checkRegistration("ALARM");
  check(w.mStack.refreshes==1&&w.stops==0&&w.mStack.lastLiveness,"suspend alarm sends liveness flag without replacing active stack");
  check(w.wakeBound==40000,"refresh uses existing bounded wake lock");
  check(w.mAlarmManager.kind==AlarmManager.ELAPSED_REALTIME_WAKEUP,"must use wakeup alarm");
  check(w.mAlarmManager.at==SystemClock.now+40000,"alarm follows elapsed outcome deadline");
  check(w.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY&&w.mSnapshot.isUsable(SystemClock.now),"pending probe alone cannot mark a healthy path suspect");
  w.checkRegistration("SCREEN_ON");check(w.mStack.refreshes==1,"no repeated in-flight refresh");
 }
 static void local(){
  IwlanProbe p=new IwlanProbe(true);p.refresh();int gen=p.mState.generation();p.handleDeregistered(gen,503,"synthetic",0,false);
  check(p.mState.pathHealth()==RegistrationState.PathHealth.DEAD,"local 503 must mark path dead");
  check(p.mState.isRegistered()&&!p.mSnapshot.isUsable(SystemClock.now),"lease survives but dead path must not be usable");
  check(p.mRegImpl.losses==1&&!p.mFrameworkRegistered&&p.mModemBridge.losses==1,"framework and modem must learn local failure");
  check(p.mState.retryCount()==1&&p.mFallback.failures()==1,"reuse bounded retry/fallback");
  long due=p.mState.retryAtMs();p.handleDeregistered(gen,503,"duplicate",0,false);
  check(p.mState.retryCount()==1&&p.mState.retryAtMs()==due&&p.mFallback.failures()==1,"duplicate outcome must not spend retries");
  check(!p.mState.onPathResponse(gen,SystemClock.now),"wire error cannot heal dead path");
  p.handleRegistered(gen-1,null);check(p.mState.pathHealth()==RegistrationState.PathHealth.DEAD,"stale 200 cannot heal");
  check(!p.mState.markIwlanPathDead(gen-1,true),"stale failure ignored");
  SystemClock.now=due;p.callActive=true;p.checkRegistration("ALARM");
  check(p.fresh==0&&p.stops==0,"active dialog must hold recovery");
  SystemClock.now=p.mState.freshNotBeforeMs();p.callActive=false;p.checkRegistration("ALARM");
  check(p.fresh==1&&p.mState.pathHealth()==RegistrationState.PathHealth.SUSPECT,"fresh generation resets health");
  check(p.mState.lastPathProofMs()==-1,"proof never carries across generation");
  p.success();check(p.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY&&p.mSnapshot.isUsable(SystemClock.now)&&p.mFrameworkRegistered,"current 200 restores path and framework");
  check(p.mState.lastPathProofMs()==SystemClock.now,"record current successful SIP roundtrip");
  int current=p.mState.generation();check(!p.mState.markIwlanPathDead(current-1,true),"stale failure cannot poison healthy path");check(!p.mState.onPathResponse(current-1,SystemClock.now+1),"old response cannot update proof");
  p.mState.invalidate();check(p.mState.pathHealth()==RegistrationState.PathHealth.SUSPECT&&p.mState.lastPathProofMs()==-1,"teardown resets health");
  p.mState.scheduleLongTail(SystemClock.now);check(p.mState.pathHealth()==RegistrationState.PathHealth.SUSPECT,"long-tail resets generation health");
 }
 static void wireAndLte(){
  IwlanProbe p=new IwlanProbe(true);p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",566,true);
  check(p.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY,"wire 503 proves SIP response");
  check(p.mFrameworkRegistered&&p.mRegImpl.losses==0&&p.mSnapshot.isUsable(SystemClock.now),"wire liveness reply preserves binding");
  check(p.mState.retryAtMs()<0&&p.mFallback.failures()==0,"wire liveness reply never schedules fresh retry");
  check(p.mState.nextRefreshWindow().startMs==SystemClock.now+566000,"liveness Retry-After preserved");
  p=new IwlanProbe(true);SystemClock.now=T0+2400000;p.checkRegistration("ALARM");check(!p.mStack.lastLiveness,"normal renewal must not retain failed handle");p.handleDeregistered(p.mState.generation(),503,"synthetic",566,true);
  check(p.mState.retryAtMs()==SystemClock.now+566000&&p.mState.retryCount()==1,"normal renewal keeps r12/T13 Retry-After fresh recovery");
  check(p.mFrameworkRegistered&&p.mSnapshot.isUsable(SystemClock.now),"normal answered 503 preserves binding");
  SystemClock.now=p.mState.retryAtMs();p.checkRegistration("ALARM");check(p.fresh==1,"normal renewal fresh retry still fires");
  IwlanProbe l=new IwlanProbe(false);l.refresh();l.handleDeregistered(l.mState.generation(),503,"synthetic",0,false);
  check(l.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY&&l.mRegImpl.losses==0&&l.mSnapshot.isUsable(SystemClock.now),"LTE local-failure behavior unchanged");
  p=new IwlanProbe(true);p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",90000,true);
  check(p.mState.nextRefreshWindow().startMs==T0+2400000,"probe Retry-After cannot postpone normal renewal");
  p=new IwlanProbe(true);p.callActive=true;SystemClock.now=T0+2400000;p.checkRegistration("ALARM");p.handleDeregistered(p.mState.generation(),503,"synthetic",566,true);
  long retry=p.mState.retryAtMs();SystemClock.now+=2000;p.callActive=false;p.onCallEnded();
  check(p.fresh==0&&p.mState.retryAtMs()==retry,"normal renewal Retry-After survives call end");
 }
 static void answeredCycles(){
  IwlanProbe p=new IwlanProbe(true);int gen=p.mState.generation();long previous=T0;
  for(int ra:new int[]{105,355,590}){
   long due=p.mState.nextRefreshWindow().startMs;
   check(due-previous>=225000,"liveness probe rate is bounded");
   SystemClock.now=due-1;p.checkRegistration("SCREEN_ON");check(p.mState.inFlight()==RegistrationState.Op.NONE,"early event cannot send probe");
   SystemClock.now=due;p.checkRegistration("ALARM");check(p.mState.inFlight()==RegistrationState.Op.REFRESH,"cycle must send liveness probe");
   SystemClock.now+=1000;p.handleDeregistered(gen,503,"synthetic",ra,true);
   check(p.mState.retryAtMs()<0&&p.mState.retryCount()==0,"answered cycles must never schedule fresh");
   check(p.fresh==0&&p.stops==0&&p.mState.generation()==gen,"three answered cycles: zero fresh, AKA or stack stop");
   check(p.mState.regOkMs()==T0&&p.mState.lapseAtMs()==T0+3570000,"path proof cannot extend lease");
   check(p.mState.nextRefreshWindow().startMs>=SystemClock.now+Math.max(225,ra)*1000L,"probe must honor Retry-After and spacing");
   previous=SystemClock.now;
  }
  check(p.mStack.refreshes==3,"exactly three bounded answered probes");
  for(int code:new int[]{400,403,404,408,423,480,500,600}){
   p=new IwlanProbe(true);p.refresh();p.handleDeregistered(p.mState.generation(),code,"synthetic",0,true);
   check(p.mState.pathHealth()==RegistrationState.PathHealth.HEALTHY&&p.mState.retryAtMs()<0&&p.fresh==0&&p.stops==0,"non-401 liveness response proves path without fresh");
  }
 }
 static void callEnd(){
  IwlanProbe p=new IwlanProbe(true);p.callActive=true;p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  check(p.mState.pathHealth()==RegistrationState.PathHealth.DEAD&&!p.mSnapshot.isUsable(SystemClock.now),"mid-call local failure invalidates MO path");
  check(p.mFrameworkRegistered&&p.mModemBridge.registered&&p.mRegImpl.losses==0&&p.mModemBridge.losses==0,"mid-call loss publication must wait");
  SystemClock.now+=120000;p.checkRegistration("ALARM");check(p.stops==0,"no mid-call stack replacement");
  p.mMmTelFeature.mCalls.count=2;p.mMmTelFeature.onIncomingSessionGone(new HamelinPortsIncomingCallSession());
  check(p.mHandler.posted==1&&p.mRegImpl.losses==0&&p.fresh==0,"first terminal callback posts but another call holds loss");
  p.mMmTelFeature.onCallSessionGone(new HamelinPortsCallSession());
  check(p.mHandler.posted==2&&p.mRegImpl.losses==1&&p.mModemBridge.losses==1,"last MO/MT release publishes deferred framework and modem loss once");
  check(p.fresh==1,"call end rechecks dead path immediately");
  p=new IwlanProbe(true);p.callActive=true;p.refresh();
  for(int i=0;i<3;i++)p.mState.scheduleRetry(SystemClock.now,0,"spent");
  p.mState.beginRefresh(SystemClock.now);int gen=p.mState.generation();p.handleDeregistered(gen,408,"synthetic",0,false);
  check(p.mState.generation()==gen&&p.mState.retryAtMs()<SystemClock.now+1800000,"in-call 408 cannot enter long tail");
  check(p.stops==0&&p.mRegImpl.losses==0,"exhausted 408 preserves active call and registration publication");
  SystemClock.now+=2000;p.callActive=false;p.onCallEnded();
  check(p.fresh==1&&p.mRegImpl.losses==1,"in-call 408 recovers at call end without 30-minute tail");
  p=new IwlanProbe(true);p.callActive=true;p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  p.success();p.callActive=false;p.onCallEnded();
  check(p.mRegImpl.losses==0&&p.mFrameworkRegistered&&p.fresh==0,"new successful registration cancels stale deferred loss");
  p=new IwlanProbe(true);p.callActive=true;p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  p.mState.beginFresh(SystemClock.now);p.callActive=false;p.onCallEnded();check(p.mRegImpl.losses==0,"deferred loss must not cross generation");
  p=new IwlanProbe(true);p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",566,true);long due=p.mState.nextRefreshWindow().startMs;
  p.onCallEnded();check(p.mState.nextRefreshWindow().startMs==due&&p.fresh==0,"healthy call end preserves probe Retry-After");
 }
 static void overdueAndNoHandle(){
  IwlanProbe p=new IwlanProbe(true);p.refresh();SystemClock.now+=40000;p.checkRegistration("ALARM");
  check(p.mState.pathHealth()==RegistrationState.PathHealth.DEAD&&p.mRegImpl.losses==1,"local overdue must invalidate path");
  check(p.mState.retryCount()==1&&p.mFallback.failures()==1,"overdue feeds existing bounded recovery");
  p=new IwlanProbe(true);p.mStack.sent=false;SystemClock.now=T0+225000;p.checkRegistration("ALARM");
  check(p.mState.pathHealth()==RegistrationState.PathHealth.DEAD&&!p.mSnapshot.isUsable(SystemClock.now),"lost live handle is unusable");
  check(p.mState.retryCount()==1,"no-handle recovery bounded");
 }
 static void fallbackAndCallBudget(){
  IwlanProbe p=new IwlanProbe(true);p.refresh();p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  SystemClock.now+=30000;p.startFreshRegistration("retry");p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  check(p.mRegImpl.reason==1402&&p.watchdogCancels==1,"second spaced transport failure requests existing IWLAN fallback");
  p=new IwlanProbe(true);p.callActive=true;p.refresh();
  for(int i=0;i<3;i++)check(p.mState.scheduleRetry(SystemClock.now,0,"spent"),"retry budget setup");
  check(!p.mState.scheduleRetry(SystemClock.now,0,"spent"),"retry budget has a hard bound");
  p.mState.beginRefresh(SystemClock.now);p.handleDeregistered(p.mState.generation(),408,"synthetic",0,false);
  check(p.mState.inFlight()==RegistrationState.Op.NONE,"active call must not schedule P-CSCF replacement");p.mHandler.drain();
  check(p.stops==0&&p.fresh==0,"exhausted 408 failover must not replace active stack or SA");
 }
 static void delayedFailover(){
  IwlanProbe p=new IwlanProbe(true);p.mState.beginFresh(SystemClock.now);
  p.handleDeregistered(p.mState.generation(),408,"synthetic",0,false);
  check(p.fresh==0,"failover is delayed");p.callActive=true;p.mHandler.drain();
  check(p.stops==0&&p.fresh==0,"call starting during failover delay must protect stack and SA");
  IwlanProbe l=new IwlanProbe(false);l.mState.beginFresh(SystemClock.now);l.callActive=true;
  l.handleDeregistered(l.mState.generation(),408,"synthetic",0,false);l.mHandler.drain();
  check(l.fresh==1,"LTE P-CSCF failover behavior unchanged");
 }
 static void privacy(){
  IwlanProbe p=new IwlanProbe(true);SystemClock.now=T0+225000;p.checkRegistration("ALARM");p.handleDeregistered(p.mState.generation(),503,"synthetic",0,false);
  int found=0;for(String line:Log.lines)if(line.startsWith("IWLAN_PATH")){
   found++;check(line.matches("IWLAN_PATH health=(HEALTHY|SUSPECT|DEAD) reason=(REGISTER_OK|NETWORK_RESPONSE|REFRESH_STARTED|LOCAL_TRANSPORT_FAILURE|OUTCOME_TIMEOUT|DUPLICATE_FAILURE|LOSS_DEFERRED|RECOVERY_DEFERRED|CALL_ENDED)"),"new diagnostics are enum-only");
  }check(found>=2,"health transitions must be observable");
 }
 public static void main(String[] args){timing();local();answeredCycles();wireAndLte();callEnd();overdueAndNoHandle();fallbackAndCallBudget();delayedFailover();privacy();System.out.println("PASS IWLAN production liveness/controller: "+checks+" checks");}
}'''

BASE = {p: (SRC / p).read_text() for p in (
    'reg/IwlanKeepaliveState.java', 'reg/RegistrationState.java', 'reg/RegistrationSnapshot.java', 'reg/OutgoingGate.java',
    'reg/RefreshPolicy.java', 'reg/IwlanFallbackTracker.java', 'config/IwlanFallbackPolicy.java',
    'ImsRegistrationController.java', 'HamelinPortsMmTelFeature.java')}
MUTATIONS = {
 'dead-path-usable': ('reg/RegistrationState.java','mRegistered && mPathHealth != PathHealth.DEAD','mRegistered'),
 'no-generation-fence': ('reg/RegistrationState.java','!isCurrent(generation) || !iwlan ||','!iwlan ||'),
 'proof-crosses-generation': ('reg/RegistrationState.java','mLastPathProofMs = -1;','mLastPathProofMs = 0;'),
 'late-response-heals-dead': ('reg/RegistrationState.java','!mIwlan || mPathHealth == PathHealth.DEAD','!mIwlan'),
 'duplicate-retry-spent': ('ImsRegistrationController.java','&& mState.isDuplicateLocalFailure(gen, isIwlanIface(mLastBoundIface))','&& false'),
 'framework-not-notified': ('ImsRegistrationController.java','reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, sipCode, true);','reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, sipCode, false);'),
 'snapshot-published-too-late': ('ImsRegistrationController.java','publishSnapshot(SystemClock.elapsedRealtime());\n        reportDeregistered','reportDeregistered'),
 'wire-503-misclassified': ('reg/IwlanFallbackTracker.java','return !fromWire && (statusCode == 503 || statusCode == 408);','return statusCode == 503 || statusCode == 408;'),
 'RetryAfter-ignored': ('reg/RefreshPolicy.java','retryAfterSec > 0 ? retryAfterSec : DEFAULT_RETRY_AFTER_SEC','DEFAULT_RETRY_AFTER_SEC'),
 'overdue-not-dead': ('ImsRegistrationController.java','markIwlanPathDead(RegistrationState.PathEvent.OUTCOME_TIMEOUT, 0);',';'),
 'handle-loss-not-dead': ('ImsRegistrationController.java','markIwlanPathDead(RegistrationState.PathEvent.LOCAL_TRANSPORT_FAILURE, 0);\n            if (isIwlanIface',';\n            if (isIwlanIface'),
 'active-retry-replaces-stack': ('ImsRegistrationController.java','if (isCallActive()) {\n                    /* Stopping','if (false) {\n                    /* Stopping'),
 'active-408-failover': ('ImsRegistrationController.java','&& (!isIwlanIface(mLastBoundIface) || !isCallActive())) {','&& true) {'),
 'active-delayed-failover': ('ImsRegistrationController.java', 'if (isIwlanIface(mLastBoundIface) && isCallActive()) {\n                    failTerminally(statusCode, "P-CSCF failover held by active call")', 'if (false) {\n                    failTerminally(statusCode, "P-CSCF failover held by active call")'),
 'non-wakeup-alarm': ('ImsRegistrationController.java','mAlarmManager.setWindow(AlarmManager.ELAPSED_REALTIME_WAKEUP,','mAlarmManager.setWindow(0,'),
 'unbounded-refresh-wakelock': ('reg/RefreshPolicy.java','REFRESH_WAKELOCK_MS = 40_000','REFRESH_WAKELOCK_MS = 400_000'),
 'retry-storm': ('reg/RefreshPolicy.java','REG_MAX_RETRIES = 3','REG_MAX_RETRIES = 300'),
 'Java-liveness-flag-lost': ('ImsRegistrationController.java','mStack.refreshRegister(offer.headerValue(), mState.isLivenessRefresh())','mStack.refreshRegister(offer.headerValue(), false)'),
 'answered-probe-enters-fresh': ('ImsRegistrationController.java','if (fromWire && statusCode != 401 && mState.onLivenessResponse(gen, now, retryAfterSec))','if (false && mState.onLivenessResponse(gen, now, retryAfterSec))'),
 'probe-rate-unbounded': ('reg/RefreshPolicy.java','Math.max(period * 750L, floorMs)','0L'),
 'probe-RetryAfter-ignored': ('reg/RefreshPolicy.java','Math.max(0L, retryAfterSec) * 1000L','0L'),
 'probe-extends-lease': ('reg/RegistrationState.java','scheduleProbe(nowMs, retryAfterSec);','mRegOkMs = nowMs; scheduleProbe(nowMs, retryAfterSec);'),
 'probe-marks-suspect': ('reg/RegistrationState.java','mLivenessRefresh = mIwlan && mRegistered','mPathHealth = PathHealth.SUSPECT; mLivenessRefresh = mIwlan && mRegistered'),
 'LTE-renewal-capped': ('reg/RegistrationState.java','mRefreshOverrideSec = refreshOverrideSec;','mRefreshOverrideSec = RefreshPolicy.IWLAN_REFRESH_SEC;'),
 'mid-call-loss-published': ('ImsRegistrationController.java','if (isIwlanIface(mLastBoundIface) && isCallActive()) {\n            mDeferredIwlanLossGen','if (false) {\n            mDeferredIwlanLossGen'),
 'call-end-no-recheck': ('ImsRegistrationController.java','checkRegistration("CALL_ENDED");',';'),
 'call-end-loss-omitted': ('ImsRegistrationController.java','if (mDeferredIwlanLossGen == mState.generation()) {','if (false) {'),
 'deferred-loss-stale-generation': ('ImsRegistrationController.java','if (mDeferredIwlanLossGen == mState.generation()) {','if (mDeferredIwlanLossGen >= 0) {'),
 'in-call-408-long-tail': ('ImsRegistrationController.java','mState.deferRecoveryForCall(now);','mState.scheduleLongTail(now);'),
 'call-end-hold-retained': ('ImsRegistrationController.java','mState.onCallEnded(SystemClock.elapsedRealtime());',';'),
 'MO-call-end-hook-omitted': ('HamelinPortsMmTelFeature.java','void onCallSessionGone(HamelinPortsCallSession s) {\n        mCalls.remove(s);\n        mRegController.onCallEnded();','void onCallSessionGone(HamelinPortsCallSession s) {\n        mCalls.remove(s);'),
 'MT-call-end-hook-omitted': ('HamelinPortsMmTelFeature.java','void onIncomingSessionGone(HamelinPortsIncomingCallSession s) {\n        mCalls.remove(s);\n        mRegController.onCallEnded();','void onIncomingSessionGone(HamelinPortsIncomingCallSession s) {\n        mCalls.remove(s);'),
 'no-path-log': ('ImsRegistrationController.java','Log.i(TAG, "IWLAN_PATH health=" + mState.pathHealth() + " reason=" + event);',';'),
}


def run(case, mutation=None):
    files = dict(BASE)
    if mutation:
        name, old, new = mutation
        assert old in files[name], case + ': missing mutation anchor'
        files[name] = files[name].replace(old, new)
    controller = files.pop('ImsRegistrationController.java')
    feature = files.pop('HamelinPortsMmTelFeature.java')
    program = PROGRAM.replace('// METHODS', '\n'.join(method(controller, m) for m in MARKERS))
    program = program.replace('// FEATURE_METHODS', '\n'.join(method(feature,m) for m in ('void onCallSessionGone(', 'void onIncomingSessionGone(')))
    with tempfile.TemporaryDirectory(prefix='ims-iwlan-host-') as d:
        work = Path(d)
        java = {'org/hamelinports/ims/' + p: text for p, text in files.items()}
        java.update({
            'org/hamelinports/ims/IwlanProbe.java': program,
            'android/os/SystemClock.java': 'package android.os;public class SystemClock{public static long now;public static long elapsedRealtime(){return now;}public static long uptimeMillis(){return now;}}',
            'android/os/SystemProperties.java': 'package android.os;public class SystemProperties{public static String get(String key){return "1800";}}',
            'android/os/RemoteException.java': 'package android.os;public class RemoteException extends Exception{}',
        })
        for name, text in java.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        built = subprocess.run(['javac','-d',str(work)]+[str(work / p) for p in java],capture_output=True,text=True)
        assert built.returncode == 0, case + ': compile error does not count\n' + built.stderr
        result = subprocess.run(['java','-cp',str(work),'org.hamelinports.ims.IwlanProbe'],capture_output=True,text=True,timeout=15)
        if case == 'production':
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip(),flush=True)
        else:
            assert result.returncode != 0 and 'java.lang.AssertionError' in result.stderr,case+': mutant survived or failed without assertion\n'+result.stderr
            print('CAUGHT '+case,flush=True)


if __name__ == '__main__':
    run('production')
    for case, mutation in MUTATIONS.items():run(case,mutation)
    print('PASS IWLAN mutations '+str(len(MUTATIONS))+'/'+str(len(MUTATIONS)),flush=True)
