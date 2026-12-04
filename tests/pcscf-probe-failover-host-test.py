#!/usr/bin/env python3
"""Production registration/probe/fallback methods with deterministic network spies."""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SOURCE = APP / 'src/org/hamelinports/ims/ImsRegistrationController.java'
source = SOURCE.read_text()


def method(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


PROBE = r'''package org.hamelinports.ims;
import java.net.*;
import java.util.*;
import org.hamelinports.ims.reg.*;
import org.hamelinports.ims.config.IwlanFallbackPolicy;
import android.os.SystemClock;
import static org.hamelinports.ims.reg.IwlanFallbackTracker.ProbeResult.*;
public class PcscfProbe {
 static final String TAG="host"; static final int CONNECT_TIMEOUT_MS=10000;
 static final int DEFAULT_REQUESTED_EXPIRES_SEC=3600, MIN_REQUESTED_EXPIRES_SEC=60;
 static int checks;
 static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
 static class Log {
  static List<String> lines=new ArrayList<>();
  static void i(String tag,String value){lines.add(value);} static void e(String tag,String value){lines.add(value);}
  static void w(String tag,String value){lines.add(value);}
 }
 static class OsConstants {static final int ENETUNREACH=101,EHOSTUNREACH=113,ECONNREFUSED=111;}
 static class ErrnoException extends Exception {final int errno;ErrnoException(int value){errno=value;}}
 static class Socket implements AutoCloseable {
  static Deque<IwlanFallbackTracker.ProbeResult> outcomes=new ArrayDeque<>();
  static List<InetAddress> targets=new ArrayList<>();static int opened,closed;
  Socket(){opened++;}
  void connect(InetSocketAddress endpoint,int timeout) throws Exception {
   check(endpoint.getPort()==5060&&timeout==CONNECT_TIMEOUT_MS,"probe port/timeout changed");
   targets.add(endpoint.getAddress());
   switch(outcomes.removeFirst()) {
    case TIMED_OUT: throw new SocketTimeoutException("synthetic");
    case UNREACHABLE: throw new NoRouteToHostException("synthetic");
    case REFUSED: throw (ConnectException)new ConnectException("synthetic").initCause(new ErrnoException(OsConstants.ECONNREFUSED));
    case OTHER: throw new java.io.IOException("synthetic");
    default: break;
   }
  }
  InetAddress getLocalAddress(){return InetAddress.getLoopbackAddress();}
  public void close(){closed++;}
 }
 static class Network {int binds;long getNetworkHandle(){return 42;}void bindSocket(Socket socket){binds++;}}
 static class SipClient {static class Credentials {String imsi="synthetic",domain="example.invalid",imeiUrn="synthetic";}}
 static class SecurityClientOffer {int portC=40000,portS=40001;static SecurityClientOffer fresh(Random r,SecurityClientOffer prev){return new SecurityClientOffer();} SecurityClientOffer withReservedSpis(int c,int s){return this;}String headerValue(){return "synthetic-security";}}
 static class SipUserAgent {static final String PROPERTY="synthetic";static String fromProperty(String v){return v;}}
 static class HamelinPortsAkaProviderImpl {HamelinPortsAkaProviderImpl(Object c,int slot,SecurityClientOffer s,InetAddress p,InetAddress a,String ip,IpsecHelper.IpsecResult reserved){}}
 static class IpsecHelper {static class Spi {int getSpi(){return 50000;}}static class IpsecResult {Spi inSpi=new Spi(),inSpiS=new Spi();void close(){}}static IpsecResult reserveInbound(Object c,InetAddress a,SecurityClientOffer p){return new IpsecResult();}}
 static class Stack {
  int starts,transports,registers;
  void configureIwlanKeepalive(boolean enabled){}
  boolean start(long handle){starts++;return true;}boolean addSipTransports(String ip,int c,int s){transports++;return true;}
  void setAkaProvider(Object provider){}void setRegistrationListener(Object listener){}
  boolean startRegister(String i,String u,String d,int e,String urn,String p,int port,String sec,String ua){registers++;return true;}
 }
 static class TelephonyManager {static final int DATA_CONNECTED=2;}
 static class State {long until;void deferFresh(long value){until=value;}}
 static class Handler {int jobs;void removeCallbacksAndMessages(Object token){}void postAtTime(Runnable task,Object token,long when){jobs++;}}
 Network mImsNetwork=new Network();List<InetAddress> mPcscfs;int mPcscfAttempt;
 IwlanFallbackTracker mFallback=new IwlanFallbackTracker();String mLastBoundIface="rmnet-test";
 int mLastWlanImsState=TelephonyManager.DATA_CONNECTED;boolean callActive,resetOnReport;
 SecurityClientOffer mSecurityOffer;Stack mStack=new Stack();Object mContext=new Object();int mSlotId;
 HamelinPortsAkaProviderImpl mAkaProvider;int mReportedExpiresSec,mRequestedExpiresSec;
 State mState=new State();Handler mHandler=new Handler();Object mFallbackExpiry=new Object();
 int reports,reason,watchdogCancels,pathFailures;
 boolean isCallActive(){return callActive;}void cancelImsPdnWatchdog(){watchdogCancels++;}
 void markIwlanPathDead(RegistrationState.PathEvent event,int code){if(isIwlanIface(mLastBoundIface))pathFailures++;}
 void notifyDeregistered(int value,int extra,boolean force){reports++;reason=value;if(resetOnReport)mPcscfAttempt=0;}
 void checkRegistration(String trigger){throw new AssertionError("unexpected alarm execution");}
 Object newRegistrationListener(int gen){return new Object();}
 // PRODUCTION_METHODS
 PcscfProbe(int count) throws Exception {
  mPcscfs=new ArrayList<>();for(int i=1;i<=count;i++)mPcscfs.add(InetAddress.getByAddress(new byte[]{(byte)192,0,2,(byte)i}));
 }
 boolean attempt(IwlanFallbackTracker.ProbeResult result){
  Socket.outcomes.addLast(result);return attemptRegistration(1,new SipClient.Credentials());
 }
 static void clean(){Log.lines.clear();Socket.outcomes.clear();Socket.targets.clear();Socket.opened=Socket.closed=0;SystemClock.now=100000;android.os.SystemProperties.policy="600";}
 static void privacy(PcscfProbe p){
  for(String line:Log.lines){
   for(InetAddress address:p.mPcscfs)check(!line.contains(address.getHostAddress()),"address leaked in probe log");
   if(line.contains(": switch "))check(line.matches("P-CSCF probe (TIMED_OUT|UNREACHABLE|REFUSED): switch \\(#\\d+/\\d+\\) -> \\(#\\d+/\\d+\\) for next attempt"),"switch log must contain indexes only");
  }
 }
 public static void main(String[] args) throws Exception {
  clean();PcscfProbe p=new PcscfProbe(3);
  check(!p.attempt(TIMED_OUT)&&p.mPcscfAttempt==1,"timeout must advance to second P-CSCF");
  check(p.attempt(CONNECTED),"second P-CSCF must be attempted successfully");
  check(Socket.targets.equals(List.of(p.mPcscfs.get(0),p.mPcscfs.get(1))),"next probe must target P-CSCF #2");
  check(Log.lines.stream().anyMatch(s->s.startsWith("Attempting registration")&&s.endsWith("(#2/3)")),"next attempt must log (#2/3)");
  check(p.mStack.starts==1&&p.mStack.registers==1,"failed probe must not reach native stack");privacy(p);

  clean();p=new PcscfProbe(3);
  for(var outcome:List.of(TIMED_OUT,UNREACHABLE,REFUSED))check(!p.attempt(outcome),"probe failure must return false");
  check(p.mPcscfAttempt==0,"P-CSCF rotation must wrap to first");
  check(p.attempt(CONNECTED)&&Socket.targets.equals(List.of(p.mPcscfs.get(0),p.mPcscfs.get(1),p.mPcscfs.get(2),p.mPcscfs.get(0))),"wrap-around must select #1 again");privacy(p);

  for(var outcome:List.of(TIMED_OUT,UNREACHABLE,REFUSED)){
   clean();p=new PcscfProbe(1);check(!p.attempt(outcome)&&p.mPcscfAttempt==0,"single P-CSCF remains at zero");
   check(p.attempt(CONNECTED)&&Socket.targets.equals(List.of(p.mPcscfs.get(0),p.mPcscfs.get(0))),"single P-CSCF retries same endpoint");
   check(Log.lines.stream().noneMatch(s->s.contains(": switch ")),"single P-CSCF must not log a switch");privacy(p);
  }
  clean();p=new PcscfProbe(3);p.mLastBoundIface="ipsec-test";
  p.attempt(TIMED_OUT);check(p.pathFailures==1,"probe timeout must invalidate IWLAN path");check(p.mFallback.failures()==1&&p.reports==0,"timeout must still count toward IWLAN fallback");
  SystemClock.now+=60000;p.attempt(UNREACHABLE);
  check(p.reports==1&&p.reason==1402&&p.mFallback.isPending(SystemClock.now),"second transport failure must preserve 1402 handover");
  check(p.mState.until==SystemClock.now+IwlanFallbackTracker.PENDING_MS&&p.watchdogCancels==1&&p.mHandler.jobs==1,"fallback must retain retry hold/watchdog/alarm behavior");
  check(p.mFallback.onIfaceChanged(SystemClock.now,false)&&!p.mFallback.isPending(SystemClock.now),"IWLAN-to-cellular handover must still take pending report");

  clean();p=new PcscfProbe(3);p.mLastBoundIface="ipsec-test";p.resetOnReport=true;
  p.attempt(TIMED_OUT);SystemClock.now+=60000;p.attempt(UNREACHABLE);
  check(p.reports==1&&p.mPcscfAttempt==0,"handover reset must win over probe rotation");

  clean();p=new PcscfProbe(3);p.mLastBoundIface="ipsec-test";
  p.attempt(TIMED_OUT);SystemClock.now+=60000;p.attempt(REFUSED);
  check(p.mPcscfAttempt==2&&p.mFallback.failures()==0&&p.reports==0,"refusal must rotate while preserving path-proven behavior");

  clean();p=new PcscfProbe(3);p.mLastBoundIface="ipsec-test";
  p.attempt(TIMED_OUT);SystemClock.now+=60000;p.attempt(OTHER);
  check(p.mPcscfAttempt==1&&p.mFallback.failures()==1&&p.reports==0,"OTHER must not rotate or change transport evidence");
  check(Socket.opened==Socket.closed,"every probe socket must close");
  clean();p=new PcscfProbe(0);check(!p.attemptRegistration(1,new SipClient.Credentials())&&Socket.opened==0,"empty list must fail before probe/modulo");
  clean();p=new PcscfProbe(3);p.mImsNetwork=null;check(!p.attemptRegistration(1,new SipClient.Credentials())&&Socket.opened==0,"missing network must not probe");
  clean();p=new PcscfProbe(3);check(!p.attemptRegistration(1,null)&&Socket.opened==0,"missing credentials must not probe");
  System.out.println("PASS production P-CSCF probe failover: "+checks+" checks");
 }
}'''

markers = ('private boolean attemptRegistration(', 'private static IwlanFallbackTracker.ProbeResult probeResultOf(',
           'private static String stripScope(', 'private static boolean isIwlanIface(',
           'private void onTransportFailure(', 'private void reportIwlanFallback(')
mutations = {
    'probe-health-omitted': ('markIwlanPathDead(RegistrationState.PathEvent.LOCAL_TRANSPORT_FAILURE, 0);\n                onTransportFailure("P-CSCF probe " + result);', 'onTransportFailure("P-CSCF probe " + result);', 'probe timeout must invalidate'),
    'advance-omitted': ('mPcscfAttempt = (mPcscfAttempt + 1) % pcscfs.size();', '', 'timeout must advance'),
    'wrap-omitted': ('(mPcscfAttempt + 1) % pcscfs.size()', 'Math.min(mPcscfAttempt + 1, pcscfs.size() - 1)', 'rotation must wrap'),
    'refused-omitted': ('|| result == IwlanFallbackTracker.ProbeResult.REFUSED', '', 'rotation must wrap'),
    'counter-omitted': ('onTransportFailure("P-CSCF probe " + result);', '', 'timeout must still count'),
    'address-log': ('": switch (#" + (pcscfIdx + 1)', '": " + pcscf.getHostAddress() + " switch (#" + (pcscfIdx + 1)', 'address leaked'),
}
for case in ['production'] + list(mutations):
    candidate = source
    if case != 'production':
        before, after, expected = mutations[case]
        assert candidate.count(before) == 1, case
        candidate = candidate.replace(before, after)
    program = PROBE.replace('// PRODUCTION_METHODS', '\n'.join(method(candidate, marker) for marker in markers))
    with tempfile.TemporaryDirectory(prefix='ims-r12-probe-') as directory:
        work = Path(directory)
        files = {
            'org/hamelinports/ims/PcscfProbe.java': program,
            'android/os/SystemClock.java': 'package android.os; public class SystemClock {public static long now;public static long elapsedRealtime(){return now;}public static long uptimeMillis(){return now;}}',
            'android/os/SystemProperties.java': 'package android.os;public class SystemProperties {public static String policy="600";public static String get(String key){return policy;}public static int getInt(String key,int fallback){return fallback;}}',
        }
        for name in ('reg/AttemptReadiness', 'reg/IwlanFallbackTracker', 'reg/RegistrationState', 'reg/RegistrationSnapshot', 'reg/OutgoingGate', 'reg/RefreshPolicy', 'config/IwlanFallbackPolicy', 'LogPrivacy'):
            files['org/hamelinports/ims/' + name + '.java'] = (APP / ('src/org/hamelinports/ims/' + name + '.java')).read_text()
        for name, text in files.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        built = subprocess.run(['javac', '-d', str(work)] + [str(work / name) for name in files], capture_output=True, text=True)
        assert built.returncode == 0, built.stderr
        ran = subprocess.run(['java', '-cp', str(work), 'org.hamelinports.ims.PcscfProbe'], capture_output=True, text=True, timeout=15)
        if case == 'production':
            assert ran.returncode == 0, ran.stderr
            print(ran.stdout.strip(), flush=True)
        else:
            assert ran.returncode != 0 and expected in ran.stderr, case + ': ' + ran.stderr
            print('CAUGHT at runtime: ' + case, flush=True)
