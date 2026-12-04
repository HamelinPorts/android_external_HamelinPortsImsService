#!/usr/bin/env python3
"""Compile production MmTelFeature/coordinator against explicit framework/session spies."""
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FEATURE = ROOT / 'src/org/hamelinports/ims/HamelinPortsMmTelFeature.java'
COORDINATOR = ROOT / 'src/org/hamelinports/ims/call/CallCoordinator.java'
STUBS = {
'android/content/Context': 'public class Context { public java.util.concurrent.Executor getMainExecutor(){return Runnable::run;} }',
'android/os/Bundle': 'public class Bundle {}',
'android/os/Looper': 'public class Looper { public static Looper getMainLooper(){return null;} }',
'android/os/Handler': '''public class Handler {
 static java.util.List<Runnable> fences=new java.util.ArrayList<>(),watchdogs=new java.util.ArrayList<>(); public Handler(Looper l){}
 public boolean post(Runnable r){r.run();return true;} public void removeCallbacks(Runnable r){fences.remove(r);watchdogs.remove(r);}
 public void postDelayed(Runnable r,long ms){if(ms==1000)fences.add(r);if(ms==15000)watchdogs.add(r);}
 public static void expireFreeze(){java.util.List<Runnable> copy=new java.util.ArrayList<>(fences);fences.clear();for(Runnable r:copy)r.run();}
 public static void expireWatchdog(){java.util.List<Runnable> copy=new java.util.ArrayList<>(watchdogs);watchdogs.clear();for(Runnable r:copy)r.run();} }''',
'android/util/Log': 'public class Log { public static void i(String t,String m){} public static void w(String t,String m){} public static void w(String t,String m,Throwable e){} public static void e(String t,String m,Throwable e){} }',
'android/telephony/PreciseCallState': 'public class PreciseCallState { public static final int PRECISE_CALL_STATE_ACTIVE=1, PRECISE_CALL_STATE_HOLDING=2, PRECISE_CALL_STATE_INCOMING=3, PRECISE_CALL_STATE_DIALING=4; }',
'android/telephony/TelephonyManager': 'public class TelephonyManager { public static final int NETWORK_TYPE_LTE=13; }',
'android/telephony/ims/ImsStreamMediaProfile': 'public class ImsStreamMediaProfile { public int mAudioQuality; }',
'android/telephony/ims/ImsCallProfile': '''public class ImsCallProfile {
 public static final int SERVICE_TYPE_NORMAL=1,CALL_TYPE_VOICE=1,OIR_PRESENTATION_NOT_RESTRICTED=1;
 public static final String EXTRA_OI="",EXTRA_OIR="",EXTRA_CALL_RAT_TYPE="";
 public ImsCallProfile(int a,int b){} public ImsStreamMediaProfile getMediaProfile(){return new ImsStreamMediaProfile();}
 public void setCallExtra(String a,String b){} public void setCallExtraInt(String a,int b){} }''',
'android/telephony/ims/SrvccCall': '''public class SrvccCall { public final int state;
 public SrvccCall(String id,int state,ImsCallProfile profile){this.state=state;} }''',
'android/telephony/ims/stub/ImsCallSessionImplBase': '''public class ImsCallSessionImplBase {
 public String getCallId(){return "";} public android.telephony.ims.ImsCallProfile getCallProfile(){return null;}
 public void close(){}
 }''',
'android/telephony/ims/stub/ImsSmsImplBase': 'public class ImsSmsImplBase {}',
'android/telephony/ims/feature/CapabilityChangeRequest': '''public class CapabilityChangeRequest {
 public java.util.List<CapabilityPair> getCapabilitiesToEnable(){return java.util.Collections.emptyList();}
 public static class CapabilityPair { public int getCapability(){return 0;} public int getRadioTech(){return 0;} } }''',
'android/telephony/ims/feature/MmTelFeature': '''public class MmTelFeature {
 public static final int STATE_READY=1; public static android.telephony.ims.stub.ImsCallSessionImplBase incoming; public static String notifiedId;
 public void setFeatureState(int s){} public void onFeatureReady(){} public void onFeatureRemoved(){}
 public void changeEnabledCapabilities(CapabilityChangeRequest r,CapabilityCallbackProxy c){}
 public boolean queryCapabilityConfiguration(int a,int b){return false;}
 public android.telephony.ims.stub.ImsSmsImplBase getSmsImplementation(){return null;}
 public android.telephony.ims.ImsCallProfile createCallProfile(int a,int b){return null;}
 public android.telephony.ims.stub.ImsCallSessionImplBase createCallSession(android.telephony.ims.ImsCallProfile p){return null;}
 public void notifyIncomingCall(android.telephony.ims.stub.ImsCallSessionImplBase s,String id,android.os.Bundle b){incoming=s;notifiedId=id;}
 public void notifyCapabilitiesStatusChanged(MmTelCapabilities c){}
 public void notifySrvccStarted(java.util.function.Consumer<java.util.List<android.telephony.ims.SrvccCall>> c){}
 public void notifySrvccCompleted(){} public void notifySrvccFailed(){} public void notifySrvccCanceled(){}
 public static class CapabilityCallbackProxy {} public static class MmTelCapabilities {
 public static final int CAPABILITY_TYPE_VOICE=1,CAPABILITY_TYPE_SMS=2,CAPABILITY_TYPE_VIDEO=4; public void addCapabilities(int c){} } }''',
'org/hamelinports/ims/HamelinPortsImsService': 'public class HamelinPortsImsService { public static String TAG=""; }',
'org/hamelinports/ims/ImsRegistrationController': '''public class ImsRegistrationController {
 public void onCallEnded(){}
 final Stack sip=new Stack(); public Stack stack(){return sip;} public void setImsEnabled(boolean b,String s){}
 public boolean refusing; public boolean isRefusingIncomingCalls(){return refusing;}
 public static class Stack { public int rejects,lastStatus; public void rejectIncomingCall(String id,int status){rejects++;lastStatus=status;}
 public void setIncomingCallListener(Object l){} public void clearIncomingCallListenerIfSelf(Object l){} } }''',
'org/hamelinports/ims/HamelinPortsSmsImpl': '''public class HamelinPortsSmsImpl extends android.telephony.ims.stub.ImsSmsImplBase {
 public HamelinPortsSmsImpl(ImsRegistrationController r){} }''',
'org/hamelinports/ims/SrvccMonitor': '''public class SrvccMonitor { public SrvccMonitor(android.content.Context c,int s){}
 public void start(){} public void stop(){} }''',
'org/hamelinports/ims/CarrierConfigInjector': '''public class CarrierConfigInjector {
 static boolean allowed=true; public static boolean isHoldAllowed(android.content.Context c,int s){return allowed;} }''',
'org/hamelinports/ims/Endpoint': '''class Endpoint extends android.telephony.ims.stub.ImsCallSessionImplBase implements org.hamelinports.ims.call.CallCoordinator.Session {
 static boolean deferFreeze; Runnable freezeAck; boolean established,held,frozen,silent,allowed,terminal,closed,deferredTerminate; int lost,canceled,terminateDrains; org.hamelinports.ims.call.CallCoordinator coordinator;
 java.util.function.Consumer<Endpoint> gone; android.telephony.ims.ImsCallProfile profile;
 public boolean isEstablished(){return established;} public boolean isHeld(){return held;}
 public boolean isTerminated(){return terminal;} public void close(){closed=true;terminal=true;gone.accept(this);}
 public void holdForSwap(java.util.function.Consumer<Boolean> done){held=true;done.accept(true);}
 public void resumeForSwap(java.util.function.Consumer<Boolean> done){held=false;done.accept(true);}
 public void freezeForSrvcc(boolean b){frozen=b;if(!b&&deferredTerminate){deferredTerminate=false;terminateDrains++;}} public void silentHandover(){silent=true;gone.accept(this);}
 public void awaitSrvccFreeze(Runnable ready){if(deferFreeze)freezeAck=ready;else ready.run();}
 public android.telephony.ims.ImsCallProfile getCallProfile(){return profile;}
 public void attachCoordinator(org.hamelinports.ims.call.CallCoordinator c){coordinator=c;}
 public void setLocalHoldAllowed(boolean b){allowed=b;} public void handleImsPdnLost(){lost++;gone.accept(this);}
 }''',
'org/hamelinports/ims/HamelinPortsCallSession': '''public class HamelinPortsCallSession extends Endpoint {
 public boolean capacityRejected; public void rejectForCapacity(){capacityRejected=true;}
 public HamelinPortsCallSession(ImsRegistrationController r,android.telephony.ims.ImsCallProfile p,java.util.function.Consumer<HamelinPortsCallSession> cb){profile=p;gone=s->cb.accept(this);}
 public static int audioQualityFor(String c,int rate){return 0;}
 public String getSrvccCallId(){return "";} public boolean hasSentInvite(){return established;} public boolean isEmergency(){return false;}
 }''',
'org/hamelinports/ims/HamelinPortsIncomingCallSession': '''public class HamelinPortsIncomingCallSession extends Endpoint {
 static int constructed; final String id;final byte[] originalOffer;
 public HamelinPortsIncomingCallSession(ImsRegistrationController r,android.telephony.ims.ImsCallProfile p,String id,String from,RemoteAudio a,java.util.function.Consumer<HamelinPortsIncomingCallSession> cb,byte[] offer){constructed++;this.id=id;originalOffer=offer==null?null:offer.clone();profile=p;gone=s->cb.accept(this);}
 public String getCallId(){return "";} public String getNativeCallId(){return id;} public void setRemoteVideo(RemoteAudio a){}
 public void handleRemoteCancel(int reason){canceled++;gone.accept(this);}
 public static class RemoteAudio { public RemoteAudio(String ip,int port,int rtcp,int pt,int rate,String codec,String fmtp){} }
 }''',
}
PROBE = '''package org.hamelinports.ims;
import android.telephony.ims.*;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.PreciseCallState;
public class FeatureProbe {
 static int checks; static void check(boolean b,String label){checks++;if(!b)throw new AssertionError(label);}
 public static void main(String[] args){
  ImsRegistrationController reg=new ImsRegistrationController();
  HamelinPortsMmTelFeature f=new HamelinPortsMmTelFeature(new android.content.Context(),0,reg);
  ImsCallProfile profile=new ImsCallProfile(1,1);
  HamelinPortsCallSession mo=(HamelinPortsCallSession) f.createCallSession(profile); mo.established=true;
  byte[] originalOffer={118,61,48,13,10};f.onIncomingInvite(String.valueOf(1),"","",0,0,0,0,"","",originalOffer);
  HamelinPortsIncomingCallSession mt=(HamelinPortsIncomingCallSession)MmTelFeature.incoming;
  check(mt!=null && !mo.silent && reg.sip.rejects==0,"waiting retained with MO");
  check(MmTelFeature.notifiedId.equals(mt.getCallId()),"incoming framework id opaque");
  check(java.util.Arrays.equals(mt.originalOffer,originalOffer)&&mt.originalOffer!=originalOffer,"incoming raw offer reaches owning session unchanged");
  HamelinPortsCallSession rejected=(HamelinPortsCallSession)f.createCallSession(profile);
  check(rejected!=null&&rejected.capacityRejected&&rejected.coordinator==null,"third MO explicit failure session");
  int constructed=HamelinPortsIncomingCallSession.constructed;
  f.onIncomingInvite(String.valueOf(2),"","",0,0,0,0,"","",null);
  check(reg.sip.rejects==1,"third MT rejected");
  check(HamelinPortsIncomingCallSession.constructed==constructed,"incoming capacity rejects before allocating a third session");
  final int stopStatus=org.hamelinports.ims.reg.Deregistration.INCOMING_CALL_REJECT_STATUS;
  reg.refusing=true;f.onIncomingInvite(String.valueOf(21),"","",0,0,0,0,"","",null);
  check(reg.sip.rejects==2&&reg.sip.lastStatus==stopStatus,"stopping IMS refuses MT before the capacity check");
  reg.refusing=false;
  f.onIncomingCancelled(String.valueOf(1),487);
  check(mt.canceled==1 && mo.coordinator.snapshot().size()==1 && !mo.silent,"waiting cancel preserves MO");
  constructed=HamelinPortsIncomingCallSession.constructed;
  reg.refusing=true;f.onIncomingInvite(String.valueOf(22),"","",0,0,0,0,"","",null);
  check(reg.sip.rejects==3&&reg.sip.lastStatus==stopStatus
        &&HamelinPortsIncomingCallSession.constructed==constructed,"stopping IMS refuses MT with capacity free");
  reg.refusing=false;
  f.onIncomingInvite(String.valueOf(3),"","",0,0,0,0,"","",null);
  mt=(HamelinPortsIncomingCallSession)MmTelFeature.incoming; mt.established=true; mo.held=true;
  final int[] callback={0};
  java.util.List<SrvccCall> exported=new java.util.ArrayList<>();
  f.notifySrvccStarted(calls->{callback[0]++;exported.addAll(calls);});
  check(exported.size()==2,"SRVCC exports MO and MT");
  check(exported.get(0).state==PreciseCallState.PRECISE_CALL_STATE_HOLDING,"SRVCC held MO");
  check(exported.get(1).state==PreciseCallState.PRECISE_CALL_STATE_ACTIVE,"SRVCC active MT");
  check(callback[0]==1 && mo.frozen && mt.frozen,"SRVCC callback once and freezes all");
  f.notifySrvccFailed(); check(!mo.frozen && !mt.frozen && mo.held,"SRVCC failure retains negotiated state");
  f.notifySrvccStarted(calls->{});f.notifySrvccCanceled();check(!mo.frozen&&!mt.frozen,"SRVCC cancellation restores both");
  f.notifySrvccStarted(calls->{});f.notifySrvccCompleted();check(mo.silent&&mt.silent,"SRVCC silent both");
  check(mo.coordinator.snapshot().isEmpty(),"SRVCC releases ownership");
  CarrierConfigInjector.allowed=false;
  HamelinPortsCallSession restricted=(HamelinPortsCallSession)f.createCallSession(profile);
  check(!restricted.allowed,"effective carrier false propagated");
  f.onIncomingInvite(String.valueOf(4),"","",0,0,0,0,"","",null);
  HamelinPortsIncomingCallSession restrictedMt=(HamelinPortsIncomingCallSession)MmTelFeature.incoming;
  check(!restrictedMt.allowed,"effective carrier false MT");
  f.onImsPdnLost();check(restricted.lost==1 && restrictedMt.lost==1,"PDN loss both calls");
  check(!f.hasCallOnStack(),"PDN loss releases ownership");
  HamelinPortsMmTelFeature fence=new HamelinPortsMmTelFeature(new android.content.Context(),0,reg);
  HamelinPortsCallSession fenceMo=(HamelinPortsCallSession)fence.createCallSession(profile);fenceMo.established=true;
  fence.onIncomingInvite(String.valueOf(5),"","",0,0,0,0,"","",null);
  HamelinPortsIncomingCallSession fenceMt=(HamelinPortsIncomingCallSession)MmTelFeature.incoming;
  Endpoint.deferFreeze=true; int[] ackCount={0};java.util.List<SrvccCall> ackList=new java.util.ArrayList<>();
  fence.notifySrvccStarted(calls->{ackCount[0]++;ackList.addAll(calls);});
  check(ackCount[0]==0,"SRVCC waits native freeze fence");
  fenceMo.held=true; fenceMo.freezeAck.run();check(ackCount[0]==0,"SRVCC waits both dialogs");
  fenceMt.freezeAck.run();check(ackCount[0]==1&&ackList.get(0).state==PreciseCallState.PRECISE_CALL_STATE_HOLDING,"SRVCC recomputes acknowledged state");
  fenceMt.freezeAck.run();check(ackCount[0]==1,"SRVCC duplicate ack ignored");
  int[] canceled={0};fence.notifySrvccStarted(calls->{canceled[0]++;check(calls.size()==2,"canceled freeze keeps known calls");});
  Runnable staleMo=fenceMo.freezeAck,staleMt=fenceMt.freezeAck;
  fence.notifySrvccCanceled();staleMo.run();staleMt.run();check(canceled[0]==1,"SRVCC canceled callback once");
  java.util.concurrent.atomic.AtomicReference<java.util.List<SrvccCall>> originalSnapshot=new java.util.concurrent.atomic.AtomicReference<>();
  int[] timeout={0};fence.notifySrvccStarted(calls->{timeout[0]++;originalSnapshot.set(calls);check(calls.size()==2,"timeout keeps best known calls");});
  android.os.Handler.expireFreeze();check(timeout[0]==1&&fenceMo.frozen&&fenceMt.frozen,"SRVCC freeze timeout stays frozen");
  java.util.List<SrvccCall> exportedSnapshot=originalSnapshot.get();SrvccCall exportedMo=exportedSnapshot.get(0),exportedMt=exportedSnapshot.get(1);
  int exportedMoState=exportedMo.state,exportedMtState=exportedMt.state;
  fenceMo.deferredTerminate=true;fenceMt.deferredTerminate=true;
  check(fenceMo.terminateDrains==0&&fenceMt.terminateDrains==0,"terminate remains deferred during short freeze");
  android.os.Handler.expireWatchdog();check(!fenceMo.frozen&&!fenceMt.frozen,"SRVCC watchdog restores local thaw");
  check(fenceMo.terminateDrains==1&&fenceMt.terminateDrains==1,"SRVCC watchdog drains deferred terminate via thaw");
  check(timeout[0]==1&&originalSnapshot.get()==exportedSnapshot,"SRVCC watchdog never calls list consumer again");
  check(exportedSnapshot.size()==2&&exportedSnapshot.get(0)==exportedMo&&exportedSnapshot.get(1)==exportedMt
        &&exportedMo.state==exportedMoState&&exportedMt.state==exportedMtState,"SRVCC watchdog leaves original snapshot unchanged");
  fence.notifySrvccFailed();fenceMt.terminal=true;
  HamelinPortsCallSession replacement=(HamelinPortsCallSession)fence.createCallSession(profile);
  check(!replacement.capacityRejected&&replacement.coordinator!=null&&fenceMo.coordinator.snapshot().size()==2,"prune terminal capacity before admission");
  fence.onFeatureRemoved();check(fenceMo.closed&&replacement.closed&&fenceMo.coordinator.snapshot().isEmpty(),"feature removal closes retained calls");
  HamelinPortsMmTelFeature pendingFence=new HamelinPortsMmTelFeature(new android.content.Context(),0,reg);
  HamelinPortsCallSession pendingMo=(HamelinPortsCallSession)pendingFence.createCallSession(profile);pendingMo.established=true;
  int[] pendingConsumer={0};java.util.List<SrvccCall> pendingSnapshot=new java.util.ArrayList<>();
  pendingFence.notifySrvccStarted(calls->{pendingConsumer[0]++;pendingSnapshot.addAll(calls);});
  check(pendingConsumer[0]==0&&pendingMo.frozen,"pending freeze remains unexported before watchdog");
  android.os.Handler.expireWatchdog();
  check(pendingConsumer[0]==0&&!pendingMo.frozen,"watchdog local thaw cannot complete pending modem list");
  android.os.Handler.expireFreeze();
  check(pendingConsumer[0]==1&&pendingSnapshot.size()==1,"short deadline alone completes pending snapshot");
  check(pendingSnapshot.get(0).state==PreciseCallState.PRECISE_CALL_STATE_ACTIVE,"pending snapshot keeps known active call");
  pendingFence.onFeatureRemoved();
  Endpoint.deferFreeze=false;
  System.out.println("PASS feature integration spies: "+checks+" assertions");
 } }
'''
MUTATIONS = {
    'MT-routing': ('if (callId.equals(incoming.getNativeCallId())) return incoming;', 'if (false) return incoming;'),
    'MO-retention': ('Log.i(TAG, "createCallSession");', 'Log.i(TAG, "createCallSession"); for (CallCoordinator.Session prior : mCalls.snapshot()) prior.silentHandover();'),
    'SRVCC-frozen': ('mCalls.freeze(true);\n        List<CallCoordinator.Session>', 'mCalls.freeze(false);\n        List<CallCoordinator.Session>'),
    'SRVCC-held-state': ('if (endpoint.isHeld()) {', 'if (false) {'),
    'SRVCC-transfer': ('mCalls.handoverCompleted();', ''),
    'carrier-config-MO': ('s.setLocalHoldAllowed(CarrierConfigInjector.isHoldAllowed(mContext, mSlotId));\n        return s;', 's.setLocalHoldAllowed(true);\n        return s;'),
    'SRVCC-fence': ('session.awaitSrvccFreeze(() -> mMainHandler.post(() -> {', '((java.util.function.Consumer<Runnable>)(ready -> ready.run())).accept(() -> mMainHandler.post(() -> {'),
    'incoming-opaque-id': ('notifyIncomingCall(s, s.getCallId(), new Bundle());', 'notifyIncomingCall(s, callId, new Bundle());'),
    'capacity-explicit-rejection': ('s.rejectForCapacity();\n            return s;', 's.rejectForCapacity();\n            return null;'),
    'SRVCC-best-known': ('complete(srvccSnapshot());\n        };', 'complete(new ArrayList<>());\n        };'),
    'SRVCC-stay-frozen': ('complete(srvccSnapshot());\n        };', 'complete(srvccSnapshot()); notifySrvccFailed();\n        };'),
    'SRVCC-watchdog': ('thawSrvccLocally();\n    };', '\n    };'),
    'SRVCC-watchdog-list-isolation': ('thawSrvccLocally();\n    };', 'notifySrvccFailed();\n    };'),
    'feature-release': ('((ImsCallSessionImplBase) endpoint).close();', ''),
    'incoming-capacity-before-allocation': ('mCalls.snapshot().size() >= 2', 'mCalls.snapshot().size() >= 3'),
    'incoming-refused-while-stopping': ('if (mRegController.isRefusingIncomingCalls()) {', 'if (false) {'),
}


def run(source, coordinator=None):
    with tempfile.TemporaryDirectory(prefix='ims-feature-coordination-') as directory:
        work = pathlib.Path(directory)
        for path, body in STUBS.items():
            file = work / (path + '.java')
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('package ' + path.rsplit('/', 1)[0].replace('/', '.') + ';\n' + body)
        (work / 'FeatureProbe.java').write_text(PROBE)
        (work / 'HamelinPortsMmTelFeature.java').write_text(source)
        files = [str(p) for p in work.rglob('*.java')]
        coordinator_path=work/'CallCoordinator.java'
        coordinator_path.write_text(COORDINATOR.read_text() if coordinator is None else coordinator)
        files += [str(coordinator_path), str(ROOT / 'src/org/hamelinports/ims/reg/OutgoingGate.java'),
                  str(ROOT / 'src/org/hamelinports/ims/reg/Deregistration.java'),
                  str(ROOT / 'src/org/hamelinports/ims/reg/RefreshPolicy.java'),
                  str(ROOT / 'src/org/hamelinports/ims/reg/RegistrationState.java'),
                  str(ROOT / 'src/org/hamelinports/ims/reg/RegistrationSnapshot.java'),
                  str(ROOT / 'src/org/hamelinports/ims/sip/IncomingCallListener.java')]
        build = subprocess.run(['javac', '-d', str(work)] + files, capture_output=True, text=True)
        if build.returncode:
            raise RuntimeError(build.stderr)
        return subprocess.run(['java', '-cp', str(work), 'org.hamelinports.ims.FeatureProbe'],
                              capture_output=True, text=True)


def main():
    source = FEATURE.read_text()
    baseline = run(source)
    if baseline.returncode:
        raise RuntimeError(baseline.stderr)
    print(baseline.stdout.strip())
    for name, (before, after) in MUTATIONS.items():
        assert source.count(before) == 1, name
        mutant = run(source.replace(before, after))
        assert mutant.returncode != 0 and 'AssertionError' in mutant.stderr, name
        print('CAUGHT', name, mutant.stderr.split('AssertionError: ')[1].splitlines()[0])
    coordinator=COORDINATOR.read_text()
    assert coordinator.count('mSessions.size() == 2')==1
    mutant=run(source,coordinator.replace('mSessions.size() == 2','mSessions.size() == 3'))
    assert mutant.returncode!=0 and 'AssertionError: third MO explicit failure session' in mutant.stderr
    print('CAUGHT coordinator-capacity-admission third MO explicit failure session')
    print('PASS feature mutations: %d/%d' % (len(MUTATIONS)+1, len(MUTATIONS)+1))


if __name__ == '__main__':
    main()
