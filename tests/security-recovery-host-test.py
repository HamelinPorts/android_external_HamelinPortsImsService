#!/usr/bin/env python3
"""Production failure callback + real registration policy, with stack/clock spies."""
from pathlib import Path
import subprocess, tempfile, json

APP=Path(__file__).resolve().parents[1]
source=(APP/'src/org/hamelinports/ims/ImsRegistrationController.java').read_text()
def method(s,marker):
 start=s.index(marker);end=s.index('{',start)+1;depth=1
 while depth:depth+=(s[end]=='{')-(s[end]=='}');end+=1
 return s[start:end]
body=method(source,'private void handleDeregistered(')
program='''package org.hamelinports.ims;
import java.util.*;import java.net.InetAddress;import org.hamelinports.ims.reg.*;import android.os.SystemClock;
public class SecurityRecoveryTest {
 static final String TAG="fixture";static final long STACK_DRAIN_MS=2000;
 static class Log {static void i(String t,String m){}static void w(String t,String m){}}
 static class LogPrivacy {static String mask(String s){return "MASKED";}}
 static class ImsReasonInfo {static final int CODE_LOCAL_SERVICE_UNAVAILABLE=1;}
 static class Handler {void removeCallbacksAndMessages(Object t){}void postDelayed(Runnable r,Object t,long d){}}
 static class Diag {void onDeregistered(int c,String s){}}
 RegistrationState mState=new RegistrationState();RefreshPolicy.SecurityRetryBudget mSecurityRetries=new RefreshPolicy.SecurityRetryBudget();
 IwlanFallbackTracker mFallback=new IwlanFallbackTracker();String mLastBoundIface="ipsec-fixture";
 Handler mHandler=new Handler();Object mDelayedRegWork=new Object();Diag mDiag=new Diag();
 List<java.net.InetAddress> mPcscfs=List.of();int mPcscfAttempt,stops,reports,terminal,arms;boolean active;
 boolean isCallActive(){return active;}boolean isIwlanIface(String s){return true;}
 void markIwlanPathDead(RegistrationState.PathEvent e,int c){}void onTransportFailure(String s){}
 void logIwlanPath(RegistrationState.PathEvent e){}void abandonRefresh(int statusCode){}void releaseWakeLock(String s){}
 void publishSnapshot(long now){}
 void stopStackAndReleaseSa(){stops++;SystemClock.now+=100;}
 void reportDeregistered(int a,int b,boolean c){reports++;}void armNextCheck(){arms++;}void publishState(){}
 void acquireWakeLock(long d,String s){}void startFreshRegistration(String s){}
 void failTerminally(int c,String s){terminal++;if(!active)mState.scheduleLongTail(SystemClock.now);}
 BODY
 static void check(boolean b){if(!b)throw new AssertionError("security callback");}
 SecurityRecoveryTest(){mState.setRunning(true);}
 int start(){return mState.beginFresh(SystemClock.now);}
 public static void main(String[] args){
  SystemClock.now=1000;var p=new SecurityRecoveryTest();long[] delays={2000,8000,30000};
  for(int i=0;i<3;i++){
   int gen=p.start();p.handleDeregistered(gen,401,"SECURITY_SERVER_INVALID",0,true);
   check(p.stops==i+1&&p.terminal==0&&p.mSecurityRetries.attempts()==i+1);
   check(p.mState.retryAtMs()==SystemClock.now+delays[i]);
   // A late callback cannot spend the budget or tear down a replacement stack.
   p.handleDeregistered(gen,401,"SECURITY_SERVER_INVALID",0,true);check(p.stops==i+1);
   check(RefreshPolicy.decide(p.mState,SystemClock.now+delays[i]-1)==RefreshPolicy.Action.REARM);
   SystemClock.now+=delays[i];check(RefreshPolicy.decide(p.mState,SystemClock.now)==RefreshPolicy.Action.FRESH);
  }
  p.handleDeregistered(p.start(),401,"SECURITY_SERVER_INVALID",0,true);
  check(p.terminal==1&&p.stops==3&&p.mState.retryAtMs()==SystemClock.now+1800000);
  var call=new SecurityRecoveryTest();call.active=true;call.handleDeregistered(call.start(),401,"SECURITY_SERVER_INVALID",0,true);
  check(call.stops==0&&call.mSecurityRetries.attempts()==0);
  var badAka=new SecurityRecoveryTest();badAka.handleDeregistered(badAka.start(),401,"Unauthorized",0,true);
  check(badAka.terminal==1&&badAka.mSecurityRetries.attempts()==0);
  var retryAfter=new SecurityRecoveryTest();retryAfter.handleDeregistered(retryAfter.start(),401,"SECURITY_SERVER_INVALID",9,true);
  check(retryAfter.mState.retryAtMs()==SystemClock.now+9000);
  // PDN/fresh generations do not reset the controller's budget.
  retryAfter.mState.invalidate();retryAfter.mState.setRunning(true);retryAfter.start();
  retryAfter.handleDeregistered(retryAfter.mState.generation(),401,"SECURITY_SERVER_INVALID",0,true);
  check(retryAfter.mSecurityRetries.attempts()==2&&retryAfter.mState.retryAtMs()==SystemClock.now+8000);
  System.out.println("PASS security_recovery callback=PRODUCTION fresh=3 stale=FENCED active_call=HELD retry_after=HONOURED pdn_budget=RETAINED");
 }
}'''
def run(candidate):
 with tempfile.TemporaryDirectory(prefix='security-callback-') as td:
  t=Path(td);files={'org/hamelinports/ims/SecurityRecoveryTest.java':program.replace('BODY',candidate),
    'android/os/SystemClock.java':'package android.os;public class SystemClock {public static long now;public static long elapsedRealtime(){return now;}}'}
  for name in ('RegistrationState','RegistrationSnapshot','RefreshPolicy','OutgoingGate','IwlanFallbackTracker'):
   files['org/hamelinports/ims/reg/'+name+'.java']=(APP/'src/org/hamelinports/ims/reg'/(name+'.java')).read_text()
  for name,s in files.items():p=t/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
  built=subprocess.run(['javac','-d',str(t),*[str(t/name) for name in files]],capture_output=True,text=True)
  assert built.returncode==0,built.stderr
  return subprocess.run(['java','-cp',str(t),'org.hamelinports.ims.SecurityRecoveryTest'],capture_output=True,text=True)
ok=run(body);assert ok.returncode==0,ok.stderr;print(ok.stdout,end='')
cases=[('cleanup-omitted','stopStackAndReleaseSa();',''),
       ('active-call-guard-omitted','&& !isCallActive()',''),
       ('stale-generation-guard-omitted','if (!mState.isCurrent(gen))','if (false)'),
       ('ordinary-401-retried','"SECURITY_SERVER_INVALID".equals(reason)','true'),
       ('budget-reset-per-failure','long delay=mSecurityRetries.next(now,retryAfterSec);','mSecurityRetries.success();long delay=mSecurityRetries.next(now,retryAfterSec);')]
for label,before,after in cases:
 assert body.count(before)==1,label
 bad=run(body.replace(before,after));assert bad.returncode!=0,label
print(json.dumps(dict(result='PASS',mutants_killed=len(cases))))
