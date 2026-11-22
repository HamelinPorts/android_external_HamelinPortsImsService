#!/usr/bin/env python3
"""Compile production session admission/close methods with lifecycle/stack spies."""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
MO = (APP/'src/org/hamelinports/ims/HamelinPortsCallSession.java').read_text()
MT = (APP/'src/org/hamelinports/ims/HamelinPortsIncomingCallSession.java').read_text()


def method(source, marker):
    start = source.index(marker)
    opening = source.index('{', start)
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end].replace('@Override ', '')


PROGRAM = r'''import java.util.concurrent.atomic.AtomicBoolean;
import org.hamelinports.ims.call.MtCallState;
public class SessionLifecycleProbe {
 static String TAG="test";
 static int checks;static void check(boolean v){checks++;if(!v)throw new AssertionError("check "+checks);}
 static class Log {static void w(String a,String b){}static void i(String a,String b){}static void e(String a,String b){}}
 static class DeferredRequests {static class Entry {void cancel(){}}}
 static class ImsReasonInfo {
  static final int CODE_LOCAL_CALL_CS_RETRY_REQUIRED=1,EXTRA_CODE_CALL_RETRY_EMERGENCY=2,CODE_USER_TERMINATED=501,CODE_USER_TERMINATED_BY_REMOTE=510,CODE_LOCAL_HO_NOT_FEASIBLE=4,CODE_LOCAL_CALL_DECLINE=5,CODE_LOCAL_INTERNAL_ERROR=6,CODE_SIP_REQUEST_TIMEOUT=7;
  final int code,extra;ImsReasonInfo(int c,int e,String s){code=c;extra=e;}
 }
 static class ImsCallProfile {
  static final int SERVICE_TYPE_EMERGENCY=2;final int type;ImsCallProfile(boolean emergency){type=emergency?2:1;}
  int getServiceType(){return type;}
 }
 static class Listener {int failed,terminated,extra,reason;void callSessionInitiatedFailed(ImsReasonInfo r){failed++;extra=r.extra;}void callSessionTerminated(ImsReasonInfo r){terminated++;reason=r.code;extra=r.extra;}}
 static class Callbacks {void post(Runnable r){r.run();}}
 static class Stack {int detach,end,reject;boolean detachSession(long t){detach++;return true;}boolean endSession(long t){end++;return true;}void rejectIncomingCall(String c,int status){reject++;}}
 static class Controller {Stack sip=new Stack();Stack stack(){return sip;}}
 static class Hold {long token=1;void freeze(boolean value){}}
 static class Coordinator {boolean fail;int requests;void beforeAnswer(Object s,Runnable answer,java.util.function.Consumer<Boolean> failed){requests++;if(fail)failed.accept(false);else answer.run();}}
 static class Base {public void close(){}public void start(String c,ImsCallProfile p){}}
 static class HamelinPortsCallSession extends Base {
  static String TAG="test";Controller mRegController=new Controller();Hold mHold=new Hold();Callbacks mCallbacks=new Callbacks();
  Listener mListener=new Listener();Coordinator mCoordinator=new Coordinator();
  AtomicBoolean mTerminated=new AtomicBoolean(),mTerminalReported=new AtomicBoolean();
  boolean mEmergency,mCapacityRejected,mSrvccStarted,mInviteSent,mEstablished,mMediaStartDeferred;Object mRemoteAudio;Runnable mFrozenActivation;DeferredRequests.Entry mDeferredStart;Integer mDeferredTerminateReason;String mFrozenCallee;int gone,cleanups,started,mediaStarts;boolean resources=true;
  void cleanup(){cleanups++;resources=false;mTerminated.set(true);}
  void fireGoneOnce(){if(gone==0)gone++;}void startAllowed(String callee,ImsCallProfile profile){START_GUARD started++;}
  void startOutgoingCallThread(String callee){started++;}
  void startMediaEngine(){if(mTerminated.get()||mTerminalReported.get())return;MO_MEDIA_GUARD mediaStarts++;}
  MO_METHODS
 }
 static class State {static final int TERMINATED=3;}
 static class ImsCallSessionImplBase {static class State {static final int TERMINATED=3,ESTABLISHING=2;}}
 static class HamelinPortsIncomingCallSession extends Base {
  static class Socket {boolean closed;boolean isClosed(){return closed;}}
  Socket mRtpSocket=new Socket();
  MtCallState mCall=new MtCallState();boolean mSrvccStarted,mFrozenAccept,mCleanedUp,mMediaStartDeferred;Object mRemote;Runnable mFrozenActivation;Integer mDeferredTerminateReason;int mState,cleanups,started,mediaStarts;String mCallId="opaque";Callbacks mCallbacks=new Callbacks();
  Controller mRegController=new Controller();Hold mHold=new Hold();Listener mListener=new Listener();boolean resources=true;
  void cleanup(){CLEANUP_GUARD cleanups++;resources=false;}
  void reject(int reason){mCall.endLocally();cleanup();}void startAcceptThread(){started++;}
  void startMediaEngine(){if(mCall.isTerminated())return;MT_MEDIA_GUARD MT_SOCKET_GUARD mediaStarts++;}
  MT_METHODS
 }
 public static void main(String[] args) {
  HamelinPortsCallSession capacity=new HamelinPortsCallSession();capacity.rejectForCapacity();capacity.mEmergency=true;capacity.start("",new ImsCallProfile(false));
  check(capacity.mListener.failed==1);check(capacity.mListener.extra==ImsReasonInfo.EXTRA_CODE_CALL_RETRY_EMERGENCY);check(capacity.mCoordinator.requests==0);check(capacity.gone==1);
  capacity.start("",new ImsCallProfile(false));check(capacity.mListener.failed==1);
  HamelinPortsCallSession profile=new HamelinPortsCallSession();profile.rejectForCapacity();profile.start("",new ImsCallProfile(true));check(profile.mListener.failed==1);check(profile.mListener.extra==2);
  HamelinPortsCallSession activation=new HamelinPortsCallSession();activation.mCoordinator.fail=true;activation.start("",new ImsCallProfile(true));check(activation.mListener.failed==1);check(activation.mListener.extra==2);check(activation.started==0);
  HamelinPortsCallSession mo=new HamelinPortsCallSession();mo.mSrvccStarted=true;mo.close();check(mo.mRegController.sip.detach==1);check(mo.mRegController.sip.end==0);check(!mo.resources);check(mo.mListener.terminated==1);mo.close();check(mo.mListener.terminated==1);
  HamelinPortsIncomingCallSession mt=new HamelinPortsIncomingCallSession();mt.mCall.accept();mt.mSrvccStarted=true;mt.close();check(mt.mRegController.sip.detach==1);check(mt.mRegController.sip.end==0);check(mt.mRegController.sip.reject==0);check(!mt.resources);check(mt.mListener.terminated==1);mt.close();check(mt.mListener.terminated==1);
  HamelinPortsIncomingCallSession waiting=new HamelinPortsIncomingCallSession();waiting.close();check(waiting.mRegController.sip.reject==1);check(waiting.mRegController.sip.end==0);check(!waiting.resources);
  HamelinPortsIncomingCallSession active=new HamelinPortsIncomingCallSession();active.mCall.accept();active.close();check(active.mRegController.sip.end==1);check(active.mRegController.sip.detach==0);check(!active.resources);
  HamelinPortsCallSession deferredMo=new HamelinPortsCallSession();deferredMo.setSrvccStarted(true);deferredMo.terminate(3);check(deferredMo.mRegController.sip.end==0);check(deferredMo.resources);deferredMo.setSrvccStarted(false);check(deferredMo.mRegController.sip.end==1);check(!deferredMo.resources);check(deferredMo.mListener.terminated==1);
  HamelinPortsIncomingCallSession deferredMt=new HamelinPortsIncomingCallSession();deferredMt.mCall.accept();deferredMt.freezeForSrvcc(true);deferredMt.terminate(3);check(deferredMt.mRegController.sip.end==0);check(deferredMt.resources);deferredMt.freezeForSrvcc(false);check(deferredMt.mRegController.sip.end==1);check(!deferredMt.resources);check(deferredMt.mListener.terminated==1);
  HamelinPortsCallSession submitted=new HamelinPortsCallSession();submitted.mInviteSent=true;submitted.failToCircuitSwitched(true,"activation failed");check(submitted.mListener.failed==0);check(!submitted.mTerminalReported.get());
  HamelinPortsCallSession handingOver=new HamelinPortsCallSession();handingOver.mSrvccStarted=true;handingOver.failToCircuitSwitched(true,"activation failed");check(handingOver.mListener.failed==0);check(!handingOver.mTerminalReported.get());
  HamelinPortsIncomingCallSession answered=new HamelinPortsIncomingCallSession();answered.mCall.accept();answered.activationFailed();check(!answered.mCall.isTerminated());check(answered.cleanups==0);
  HamelinPortsIncomingCallSession transferring=new HamelinPortsIncomingCallSession();transferring.mSrvccStarted=true;transferring.activationFailed();check(!transferring.mCall.isTerminated());check(transferring.cleanups==0);
  HamelinPortsCallSession delayedStart=new HamelinPortsCallSession();delayedStart.mSrvccStarted=true;delayedStart.startAllowed("",new ImsCallProfile(false));check(delayedStart.started==0);delayedStart.setSrvccStarted(false);check(delayedStart.started==1);
  HamelinPortsIncomingCallSession delayedAnswer=new HamelinPortsIncomingCallSession();delayedAnswer.mSrvccStarted=true;delayedAnswer.acceptAllowed();check(!delayedAnswer.mCall.isAccepted());check(delayedAnswer.started==0);delayedAnswer.freezeForSrvcc(false);check(delayedAnswer.mCall.isAccepted()&&delayedAnswer.started==1);
  HamelinPortsCallSession protectedDial=new HamelinPortsCallSession();protectedDial.mSrvccStarted=true;check(!protectedDial.endOutgoingForWaiting());check(protectedDial.resources&&!protectedDial.mTerminalReported.get());protectedDial.mSrvccStarted=false;check(protectedDial.endOutgoingForWaiting());check(protectedDial.isTerminated());
  HamelinPortsIncomingCallSession terminatedOnce=new HamelinPortsIncomingCallSession();terminatedOnce.mCall.accept();terminatedOnce.terminate(3);terminatedOnce.terminate(3);check(terminatedOnce.cleanups==1);check(terminatedOnce.mListener.terminated==1);
  HamelinPortsCallSession frozenMedia=new HamelinPortsCallSession();frozenMedia.mSrvccStarted=true;frozenMedia.mRemoteAudio=new Object();frozenMedia.startMediaEngine();check(frozenMedia.mediaStarts==0&&frozenMedia.mMediaStartDeferred);frozenMedia.setSrvccStarted(false);check(frozenMedia.mediaStarts==1&&!frozenMedia.mMediaStartDeferred);frozenMedia.startDeferredMediaIfReady();check(frozenMedia.mediaStarts==1);
  HamelinPortsCallSession pendingMetadata=new HamelinPortsCallSession();pendingMetadata.mSrvccStarted=true;pendingMetadata.startMediaEngine();pendingMetadata.setSrvccStarted(false);check(pendingMetadata.mediaStarts==0);pendingMetadata.mRemoteAudio=new Object();pendingMetadata.startDeferredMediaIfReady();check(pendingMetadata.mediaStarts==1);
  HamelinPortsIncomingCallSession frozenMtMedia=new HamelinPortsIncomingCallSession();frozenMtMedia.mSrvccStarted=true;frozenMtMedia.mRemote=new Object();frozenMtMedia.startMediaEngine();check(frozenMtMedia.mediaStarts==0);frozenMtMedia.freezeForSrvcc(false);check(frozenMtMedia.mediaStarts==1);frozenMtMedia.startDeferredMediaIfReady();check(frozenMtMedia.mediaStarts==1);
  HamelinPortsIncomingCallSession pendingMtMetadata=new HamelinPortsIncomingCallSession();pendingMtMetadata.mSrvccStarted=true;pendingMtMetadata.startMediaEngine();pendingMtMetadata.freezeForSrvcc(false);check(pendingMtMetadata.mediaStarts==0);pendingMtMetadata.mRemote=new Object();pendingMtMetadata.startDeferredMediaIfReady();check(pendingMtMetadata.mediaStarts==1);
  HamelinPortsIncomingCallSession missingSocket=new HamelinPortsIncomingCallSession();missingSocket.mCall.accept();missingSocket.mRtpSocket=null;missingSocket.startMediaEngine();check(missingSocket.mCall.isTerminated()&&missingSocket.cleanups==1&&missingSocket.mediaStarts==0);
  HamelinPortsIncomingCallSession closedSocket=new HamelinPortsIncomingCallSession();closedSocket.mCall.accept();closedSocket.mRtpSocket.closed=true;closedSocket.startMediaEngine();check(closedSocket.mCall.isTerminated()&&closedSocket.cleanups==1&&closedSocket.mediaStarts==0);
  HamelinPortsCallSession failedMo=new HamelinPortsCallSession();failedMo.terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);check(failedMo.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);failedMo.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(failedMo.mListener.terminated==1&&failedMo.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
  HamelinPortsCallSession userMo=new HamelinPortsCallSession();userMo.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(userMo.mListener.reason==ImsReasonInfo.CODE_USER_TERMINATED);
  HamelinPortsIncomingCallSession failedMt=new HamelinPortsIncomingCallSession();failedMt.mCall.accept();failedMt.terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);check(failedMt.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);failedMt.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(failedMt.mListener.terminated==1&&failedMt.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
  HamelinPortsIncomingCallSession userMt=new HamelinPortsIncomingCallSession();userMt.mCall.accept();userMt.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(userMt.mListener.reason==ImsReasonInfo.CODE_USER_TERMINATED);
  HamelinPortsCallSession frozenFailureMo=new HamelinPortsCallSession();frozenFailureMo.setSrvccStarted(true);frozenFailureMo.terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);check(frozenFailureMo.mListener.terminated==0);frozenFailureMo.setSrvccStarted(false);check(frozenFailureMo.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
  HamelinPortsIncomingCallSession frozenFailureMt=new HamelinPortsIncomingCallSession();frozenFailureMt.mCall.accept();frozenFailureMt.freezeForSrvcc(true);frozenFailureMt.terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);check(frozenFailureMt.mListener.terminated==0);frozenFailureMt.freezeForSrvcc(false);check(frozenFailureMt.mListener.reason==ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
  HamelinPortsCallSession timeoutMo=new HamelinPortsCallSession();timeoutMo.remoteOperationTimeout();check(timeoutMo.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT&&timeoutMo.mListener.terminated==1);timeoutMo.onTerminated(408,"ACK timeout");check(timeoutMo.mListener.terminated==1);
  HamelinPortsIncomingCallSession timeoutMt=new HamelinPortsIncomingCallSession();timeoutMt.mCall.accept();timeoutMt.remoteOperationTimeout();check(timeoutMt.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT&&timeoutMt.mListener.terminated==1);timeoutMt.onTerminated(408,"ACK timeout");check(timeoutMt.mListener.terminated==1);
  HamelinPortsCallSession nativeTimeoutMo=new HamelinPortsCallSession();nativeTimeoutMo.onTerminated(408,"ACK timeout");check(nativeTimeoutMo.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);nativeTimeoutMo.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(nativeTimeoutMo.mListener.terminated==1);
  HamelinPortsIncomingCallSession nativeTimeoutMt=new HamelinPortsIncomingCallSession();nativeTimeoutMt.mCall.accept();nativeTimeoutMt.onTerminated(408,"ACK timeout");check(nativeTimeoutMt.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);nativeTimeoutMt.terminate(ImsReasonInfo.CODE_USER_TERMINATED);check(nativeTimeoutMt.mListener.terminated==1);
  HamelinPortsCallSession nativeByeMo=new HamelinPortsCallSession();nativeByeMo.onTerminated(487,"");check(nativeByeMo.mListener.reason==ImsReasonInfo.CODE_USER_TERMINATED);
  HamelinPortsIncomingCallSession nativeByeMt=new HamelinPortsIncomingCallSession();nativeByeMt.mCall.accept();nativeByeMt.onTerminated(487,"");check(nativeByeMt.mListener.reason==ImsReasonInfo.CODE_USER_TERMINATED);
  HamelinPortsCallSession remoteByeMo=new HamelinPortsCallSession();remoteByeMo.onTerminated(4,"");check(remoteByeMo.mListener.reason==510&&remoteByeMo.mListener.extra==4&&remoteByeMo.mListener.terminated==1);remoteByeMo.terminate(501);check(remoteByeMo.mListener.reason==510&&remoteByeMo.mListener.terminated==1);
  HamelinPortsIncomingCallSession remoteByeMt=new HamelinPortsIncomingCallSession();remoteByeMt.mCall.accept();remoteByeMt.onTerminated(4,"");check(remoteByeMt.mListener.reason==510&&remoteByeMt.mListener.terminated==1);remoteByeMt.terminate(501);check(remoteByeMt.mListener.reason==510&&remoteByeMt.mListener.terminated==1);
  HamelinPortsCallSession localNativeMo=new HamelinPortsCallSession();localNativeMo.onTerminated(3,"");check(localNativeMo.mListener.reason==501);HamelinPortsIncomingCallSession localNativeMt=new HamelinPortsIncomingCallSession();localNativeMt.mCall.accept();localNativeMt.onTerminated(3,"");check(localNativeMt.mListener.reason==501);
  HamelinPortsCallSession localFirstMo=new HamelinPortsCallSession();localFirstMo.terminate(501);localFirstMo.onTerminated(4,"");check(localFirstMo.mListener.reason==501&&localFirstMo.mListener.terminated==1);HamelinPortsIncomingCallSession localFirstMt=new HamelinPortsIncomingCallSession();localFirstMt.mCall.accept();localFirstMt.terminate(501);localFirstMt.onTerminated(4,"");check(localFirstMt.mListener.reason==501&&localFirstMt.mListener.terminated==1);
  HamelinPortsCallSession frozenTimeoutMo=new HamelinPortsCallSession();frozenTimeoutMo.setSrvccStarted(true);frozenTimeoutMo.remoteOperationTimeout();check(frozenTimeoutMo.mListener.terminated==0&&frozenTimeoutMo.mRegController.sip.end==0);frozenTimeoutMo.setSrvccStarted(false);check(frozenTimeoutMo.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);
  HamelinPortsIncomingCallSession frozenTimeoutMt=new HamelinPortsIncomingCallSession();frozenTimeoutMt.mCall.accept();frozenTimeoutMt.freezeForSrvcc(true);frozenTimeoutMt.remoteOperationTimeout();check(frozenTimeoutMt.mListener.terminated==0&&frozenTimeoutMt.mRegController.sip.end==0);frozenTimeoutMt.freezeForSrvcc(false);check(frozenTimeoutMt.mListener.reason==ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);
  System.out.println("production session lifecycle assertions="+checks);
 }
}'''

MO_METHODS = '\n'.join(method(MO, marker) for marker in [
    'synchronized void rejectForCapacity()', 'public synchronized void close()',
    'public synchronized void start(String callee', 'private synchronized void failToCircuitSwitched(',
    'private static boolean isEmergencyProfile(', 'synchronized void setSrvccStarted(',
    'public synchronized void terminate(int reason)', 'public boolean isOutgoingSetup()',
    'public boolean isTerminated()', 'public synchronized boolean endOutgoingForWaiting()',
    'private synchronized void startDeferredMediaIfReady()', 'public void remoteOperationTimeout()',
    '@Override public void onTerminated(int reasonCode'])
MT_METHODS = '\n'.join(method(MT, marker) for marker in ['public synchronized void close()',
    'public synchronized void freezeForSrvcc(', 'public synchronized void terminate(int reason)',
    'private synchronized void activationFailed()', 'private synchronized void acceptAllowed()',
    'private synchronized void startDeferredMediaIfReady()', 'public void remoteOperationTimeout()',
    '@Override public void onTerminated(int reasonCode'])
PROGRAM = PROGRAM.replace('START_GUARD', method(MO, 'if (mSrvccStarted) { mFrozenActivation = () -> startAllowed'))
PROGRAM = PROGRAM.replace('MO_MEDIA_GUARD', method(MO,'if (mSrvccStarted) { mMediaStartDeferred = true; return; }'))
PROGRAM = PROGRAM.replace('MT_MEDIA_GUARD', method(MT,'if (mSrvccStarted) { mMediaStartDeferred = true; return; }'))
PROGRAM = PROGRAM.replace('MT_SOCKET_GUARD', method(MT, 'if (mRtpSocket == null || mRtpSocket.isClosed())'))
cleanup = method(MT, 'private synchronized void cleanup()')
PROGRAM = PROGRAM.replace('CLEANUP_GUARD', cleanup[cleanup.index('{')+1:cleanup.index('mDeferredTerminateReason')])
PROGRAM = PROGRAM.replace('MO_METHODS', MO_METHODS).replace('MT_METHODS', MT_METHODS)
MUTANTS = {
    'capacity-explicit-failure': ('if (mCapacityRejected) { failToCircuitSwitched(mEmergency, "call capacity reached"); return; }', 'if (mCapacityRejected) return;'),
    'emergency-activation-failure': ('failToCircuitSwitched(mEmergency, "call activation failed")', 'failToCircuitSwitched(false, "call activation failed")'),
    'frozen-close-native-detach': ('mRegController.stack().detachSession(mHold.token);', 'mRegController.stack().endSession(mHold.token);'),
    'close-resource-release': ('cleanup();', '{}'),
    'deferred-terminate-drain': ('terminate(reason);\n            mHold.freeze(false);', 'mHold.freeze(false);'),
    'submitted-mo-activation-failure-guard': ('if (mSrvccStarted || mInviteSent) return;', ''),
    'answered-mt-activation-failure-guard': ('if (mSrvccStarted || mCall.isAccepted() || mCall.isTerminated()) return;', ''),
    'frozen-mo-activation-deferred': ('if (mSrvccStarted) { mFrozenActivation = () -> startAllowed(callee, profile); return; }', ''),
    'frozen-mt-answer-deferred': ('if (mSrvccStarted) { mFrozenActivation = this::acceptAllowed; return; }', ''),
    'frozen-outgoing-preemption-guard': ('if (mSrvccStarted || !isOutgoingSetup()) return false;', 'if (!isOutgoingSetup()) return false;'),
    'incoming-terminate-cleans-once': ('if (mCleanedUp) return;', ''),
    'frozen-initial-media-start-guard': ('if (mSrvccStarted) { mMediaStartDeferred = true; return; }', ''),
    'outgoing-media-waits-for-metadata': ('mRemoteAudio == null || ', ''),
    'incoming-media-waits-for-metadata': ('mRemote == null || ', ''),
    'deferred-media-start-completes-once': ('mMediaStartDeferred = false;', ''),
    'missing-incoming-rtp-fails-activation': ('\n            terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);', ''),
    'outgoing-termination-cause': ('\n                            reason, 0, "Call terminated"', '\n                            ImsReasonInfo.CODE_USER_TERMINATED, 0, "Call terminated"'),
    'incoming-termination-cause': ('\n                        reason, 0, "Call terminated"', '\n                        ImsReasonInfo.CODE_USER_TERMINATED, 0, "Call terminated"'),
    'outgoing-backstop-timeout-reason': ('MO', 'terminate(ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);', 'terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);'),
    'incoming-backstop-timeout-reason': ('MT', 'terminate(ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);', 'terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);'),
    'outgoing-native-timeout-reason': ('MO', 'reasonCode == 408 ?', 'false ?'),
    'incoming-native-timeout-reason': ('MT', 'reasonCode == 408 ?', 'false ?'),
    'outgoing-remote-bye-mapping': ('MO', 'reasonCode == 4 ?', 'false ?'),
    'incoming-remote-bye-mapping': ('MT', 'reasonCode == 4 ?', 'false ?'),
    'outgoing-local-as-remote': ('MO', 'reasonCode == 4 ?', 'reasonCode == 3 ?'),
    'incoming-local-as-remote': ('MT', 'reasonCode == 4 ?', 'reasonCode == 3 ?'),
}

with tempfile.TemporaryDirectory(prefix='ims-session-lifecycle-') as directory:
    root = Path(directory)
    for index, (name, replacement) in enumerate([('production', None), *MUTANTS.items()]):
        source = PROGRAM
        if replacement:
            if len(replacement) == 3:
                owner, before, after = replacement
                methods = MO_METHODS if owner == 'MO' else MT_METHODS
                assert methods.count(before) == 1, name
                source = source.replace(methods, methods.replace(before, after))
            else:
                before, after = replacement
                assert before in source, name
                source = source.replace(before, after)
        target = root/'SessionLifecycleProbe.java'
        target.write_text(source)
        compiled = subprocess.run(['javac', '-d', str(root), str(target),
                                   str(APP/'src/org/hamelinports/ims/call/MtCallState.java'),
                                   str(APP/'src/org/hamelinports/ims/call/SipStatus.java')], capture_output=True, text=True)
        assert compiled.returncode == 0, compiled.stderr
        result = subprocess.run(['java', '-cp', str(root), 'SessionLifecycleProbe'], capture_output=True, text=True)
        if index == 0:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
        else:
            assert result.returncode != 0 and 'AssertionError' in result.stderr, name
            print('mutation caught:', name)
print('session lifecycle mutation controls='+str(len(MUTANTS)))
