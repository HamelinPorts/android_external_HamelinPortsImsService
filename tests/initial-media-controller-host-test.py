#!/usr/bin/env python3
"""Compile the production controller and media wrappers together with framework/SIP spies."""
import ast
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
for name, source in controller_stubs.items():
    name = name.removesuffix('.java')
    STUBS.setdefault(name, source.split(';', 1)[1])
STUBS['org/hamelinports/ims/sip/HamelinPortsSipStack'] = STUBS['org/hamelinports/ims/sip/HamelinPortsSipStack'].replace(
    'public class HamelinPortsSipStack {', 'public class HamelinPortsSipStack { public int endings; public boolean endSession(long token){endings++;return true;}')
STUBS['android/os/Handler'] = '''public class Handler {
 static long now; static class Job {long when;Runnable task;Job(long w,Runnable r){when=w;task=r;}}
 static java.util.List<Job> jobs=new java.util.ArrayList<>();public Handler(Looper looper){}
 public boolean post(Runnable task){task.run();return true;}
 public boolean postDelayed(Runnable task,long delay){if(delay>34000)throw new AssertionError();jobs.add(new Job(now+delay,task));return true;}
 public void removeCallbacks(Runnable task){jobs.removeIf(job->job.task==task);}
 public static void advance(long millis){long target=now+millis;while(true){Job next=null;for(Job job:jobs)if(job.when<=target&&(next==null||job.when<next.when))next=job;if(next==null)break;jobs.remove(next);now=next.when;next.task.run();}now=target;}
 public static int pending(){return jobs.size();}
}'''

SOURCES = dict(MEDIA['SOURCES'])
for name in ['CallHoldController', 'call/CallModification', 'call/DirectionSdp', 'call/SdpNegotiation', 'sip/CallSessionListener']:
    SOURCES[name] = (APP/('src/org/hamelinports/ims/'+name+'.java')).read_text()

PROBE = r'''package org.hamelinports.ims;
import android.os.Handler;import android.telephony.ims.*;import android.telephony.imsmedia.*;
import org.hamelinports.ims.call.DirectionSdp;import org.hamelinports.ims.sip.HamelinPortsSipStack;
import java.util.*;import java.util.function.Consumer;
public class InitialMediaProbe {
 static int checks;static void check(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
 static String SDP="v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=sendrecv\r\n";
 static AudioConfig normalized(int direction){return new AudioConfig.Builder().setMediaDirection(direction).setPtimeMillis((byte)30).build();}
 static ImsAudioSession open(ImsMediaManager manager){manager.connection.onConnected();ImsAudioSession session=new ImsAudioSession();manager.audio.onOpenSessionSuccess(session);return session;}
 static void echo(ImsMediaManager manager,ImsAudioSession session){manager.audio.onModifySessionResponse(normalized(session.sent.get(session.sent.size()-1).getMediaDirection()),0);}
 static class Host implements CallHoldController.Host {
  final HamelinPortsSipStack sip=new HamelinPortsSipStack();final ImsCallProfile profile=new ImsCallProfile();final ImsCallSessionListener listener=new ImsCallSessionListener();
  final HamelinPortsImsMediaSession audio=new HamelinPortsImsMediaSession(new android.content.Context(),null,null,"127.0.0.1",4000,4001,96,16000,"AMR-WB","");
  final CallHoldController controller=new CallHoldController(this,this);final List<CallHoldController.InitialMediaResult> initial=new ArrayList<>();
  int routes,failures,activations;boolean recoverable;
  Host(){controller.setAllowed(true);controller.setSdp(SDP);controller.established();}
  public HamelinPortsSipStack stack(){return sip;}public ImsCallProfile profile(){return profile;}public ImsCallSessionListener listener(){return listener;}
  public boolean hasNativeSession(){return true;}public void updateRoute(int direction){routes++;}
  public void applyDirection(int direction,Consumer<Boolean> done){audio.setDirection(direction,done);}
  public void applyInitialDirection(int direction,Consumer<Boolean> done){audio.setInitialDirection(direction,done);}
  public void expireInitialDirection(){audio.expireInitialDirection();}
  public boolean fenceMediaForRecovery(){return recoverable&&audio.fenceForRecovery();}
  public void mediaFailure(){failures++;sip.endSession(controller.token);controller.end();audio.stop();}
  void start(){audio.start();controller.initialMedia(status->{initial.add(status);if(status==CallHoldController.InitialMediaResult.FAILED)mediaFailure();else activations++;});}
  void close(){controller.end();audio.stop();}
  void hold(){controller.request(true,null);}
  void accepted(){controller.result(sip.op,200,0);}
 }
 public static void main(String[] args){
  Host normalizedInitial=new Host();normalizedInitial.start();ImsMediaManager first=ImsMediaManager.latest();ImsAudioSession firstSession=open(first);
  check(!firstSession.sent.get(0).equals(normalized(3)),"echo differs in non-direction fields");echo(first,firstSession);
  check(normalizedInitial.initial.equals(List.of(CallHoldController.InitialMediaResult.APPLIED)),"normalized initial confirms controller");
  check(normalizedInitial.activations==1,"confirmed initial releases activation");normalizedInitial.hold();check(normalizedInitial.sip.modifies==1,"hold queued after normalized initial");
  normalizedInitial.accepted();echo(first,firstSession);check(normalizedInitial.listener.held==1,"hold confirms after normalized echo");check(normalizedInitial.failures==0,"normalization does not terminate");
  normalizedInitial.close();check(Handler.pending()==0,"confirmed initial cancels deadline");

  Host normalRemote=new Host();normalRemote.recoverable=true;normalRemote.start();ImsMediaManager remoteManager=ImsMediaManager.latest();ImsAudioSession remoteSession=open(remoteManager);echo(remoteManager,remoteSession);
  check(normalRemote.controller.remoteOffer(20,DirectionSdp.withDirection(SDP,1,2)),"remote hold accepted on existing usage");normalRemote.controller.remoteCommitted(20,2);
  check(remoteManager.closes==0&&remoteManager.releases==0,"remote hold keeps audio usage bound");echo(remoteManager,remoteSession);
  check(normalRemote.controller.remoteOffer(21,DirectionSdp.withDirection(SDP,3,3)),"remote resume accepted on existing usage");normalRemote.controller.remoteCommitted(21,3);
  check(remoteManager.closes==0&&remoteManager.releases==0&&ImsMediaManager.latest()==remoteManager,"remote resume keeps both streams in existing usage");echo(remoteManager,remoteSession);
  check(normalRemote.listener.remoteHeld==1&&normalRemote.listener.remoteResumed==1&&remoteSession.sent.size()==3,"remote hold and resume apply directions without reopen");check(normalRemote.failures==0,"remote resume does not end call");normalRemote.close();

  Host lost=new Host();lost.start();ImsMediaManager previous=ImsMediaManager.latest();ImsAudioSession oldSession=open(previous);
  Handler.advance(9999);check(lost.initial.isEmpty(),"initial deadline is long");check(previous.closes==0,"pending initial preserves graph");Handler.advance(1);
  check(lost.initial.equals(List.of(CallHoldController.InitialMediaResult.UNCONFIRMED)),"lost initial is explicitly unconfirmed");
  check(lost.activations==1,"unconfirmed live call releases activation");check(lost.failures==0&&lost.sip.endings==0,"soft deadline leaves call alive");
  check(lost.listener.held==0&&lost.listener.resumed==0,"soft deadline emits no hold success");check(previous.closes==0&&previous.releases==0,"soft deadline preserves existing audio usage");
  previous.audio.onModifySessionResponse(normalized(3),0);check(lost.initial.size()==1,"late initial echo cannot confirm expired setup");
  check(lost.controller.remoteOffer(10,DirectionSdp.withDirection(SDP,1,2)),"remote offer accepted after initial deadline");
  lost.controller.remoteCommitted(10,2);check(previous.closes==1&&previous.releases==0,"retry preserves binding while retiring expired usage");
  check(ImsMediaManager.latest()==previous,"fresh usage waits for close acknowledgement");check(oldSession.sent.size()==1,"expired usage receives no overlapping modify");
  previous.deliverClose();ImsMediaManager fresh=ImsMediaManager.latest();check(fresh!=previous,"new media generation opens");
  ImsAudioSession newSession=open(fresh);previous.audio.onModifySessionResponse(normalized(3),0);
  check(lost.failures==0&&lost.listener.remoteHeld==0,"old reply cannot complete fresh generation");echo(fresh,newSession);
  check(lost.listener.remoteHeld==1,"remote hold applies through fresh usage");check(lost.failures==0&&lost.sip.endings==0,"remote recovery keeps call alive");
  lost.hold();check(lost.sip.modifies==1,"local hold available after expiry recovery");lost.accepted();echo(fresh,newSession);
  check(lost.listener.held==1,"local hold completes on fresh usage");lost.close();

  Host binding=new Host();binding.start();ImsMediaManager staleBinding=ImsMediaManager.latest();Handler.advance(10000);
  check(binding.initial.get(0)==CallHoldController.InitialMediaResult.UNCONFIRMED,"missing bind expires softly");binding.hold();binding.accepted();
  ImsMediaManager rebound=ImsMediaManager.latest();check(rebound!=staleBinding&&staleBinding.releases==1,"unknown open gets a fresh binding");
  staleBinding.connection.onConnected();check(staleBinding.opened==null,"expired binding cannot open media");ImsAudioSession reboundSession=open(rebound);echo(rebound,reboundSession);
  check(binding.listener.held==1&&binding.failures==0,"hold after lost binding succeeds");binding.close();

  Host badDirection=new Host();badDirection.start();ImsMediaManager badManager=ImsMediaManager.latest();ImsAudioSession badSession=open(badManager);echo(badManager,badSession);
  badDirection.hold();badDirection.accepted();badManager.audio.onModifySessionResponse(normalized(2),0);
  check(badDirection.listener.holdFailed==1,"wrong direction fails operation once");check(badDirection.listener.held==0,"wrong direction never reports held");
  check(badDirection.failures==1&&badDirection.sip.endings==1,"accepted signaling with failed media ends explicitly");
  badManager.audio.onModifySessionResponse(normalized(4),0);check(badDirection.listener.held==0,"late media cannot revive failed call");

  Host ended=new Host();ended.start();ImsMediaManager endedManager=ImsMediaManager.latest();ImsAudioSession endedSession=open(endedManager);Handler.advance(10000);ended.close();
  endedManager.audio.onModifySessionResponse(normalized(3),0);check(ended.initial.equals(List.of(CallHoldController.InitialMediaResult.UNCONFIRMED)),"ended expired call cannot become applied");
  check(ended.routes==0&&ended.listener.held==0,"ended callback cannot restore route or hold success");

  Host lostClose=new Host();lostClose.start();ImsMediaManager missingClose=ImsMediaManager.latest();ImsAudioSession missingCloseSession=open(missingClose);Handler.advance(10000);
  lostClose.hold();lostClose.accepted();Handler.advance(3500);check(lostClose.listener.holdFailed==1,"lost retirement acknowledgement fails promptly");
  check(lostClose.failures==1&&missingCloseSession.sent.size()==1,"lost close never overlaps old modification");
  missingClose.deliverClose();check(lostClose.listener.held==0,"late close cannot revive terminated request");

  Host slowAnswer=new Host();slowAnswer.start();ImsMediaManager slowManager=ImsMediaManager.latest();ImsAudioSession slowSession=open(slowManager);echo(slowManager,slowSession);slowAnswer.hold();Handler.advance(4000);slowAnswer.accepted();Handler.advance(2000);
  check(slowAnswer.listener.holdFailed==0&&slowAnswer.failures==0,"SIP deadline stops before media apply");echo(slowManager,slowSession);check(slowAnswer.listener.held==1,"slow answer plus bounded media succeeds");slowAnswer.close();

  Host repair=new Host();repair.recoverable=true;repair.start();ImsMediaManager repairOld=ImsMediaManager.latest();ImsAudioSession repairOldSession=open(repairOld);echo(repairOld,repairOldSession);repair.hold();repair.accepted();
  repairOld.audio.onModifySessionResponse(normalized(4),1);check(repair.listener.holdFailed==1&&repair.listener.held==0,"failed accepted hold reports failure once");
  check(repair.failures==0&&repair.sip.endings==0,"recoverable media failure keeps SIP call");check(repairOld.closes==1&&repairOld.releases==0,"recovery keeps binding until uncertain usage closes");check(repair.sip.recoveries==1,"accepted media failure requests SIP compensation");
  int[] ready={0};repair.controller.whenReady(()->ready[0]++);repair.controller.negotiated(3);repair.controller.result(repair.sip.op,408,3);check(ready[0]==0,"recovery readiness waits for real media confirmation");
  repairOld.deliverClose();ImsMediaManager repairFresh=ImsMediaManager.latest();check(repairFresh!=repairOld,"recovery opens fresh media generation");ImsAudioSession repairSession=open(repairFresh);echo(repairFresh,repairSession);
  check(ready[0]==1&&repair.listener.held==0,"recovery releases ownership without fake held");check(repair.profile.getMediaProfile().mAudioDirection==3,"failed hold restores sendrecv");repair.close();

  Host privateResume=new Host();privateResume.recoverable=true;privateResume.start();ImsMediaManager resumeOld=ImsMediaManager.latest();ImsAudioSession resumeOldSession=open(resumeOld);echo(resumeOld,resumeOldSession);privateResume.hold();privateResume.accepted();echo(resumeOld,resumeOldSession);
  privateResume.controller.request(false,null);privateResume.controller.result(privateResume.sip.op,200,3);resumeOld.audio.onModifySessionResponse(normalized(3),1);
  check(privateResume.listener.resumeFailed==1&&privateResume.listener.resumed==0,"failed accepted resume emits no success");check(privateResume.controller.held()&&resumeOld.closes==1,"failed resume fences possible microphone graph");
  privateResume.controller.negotiated(0);privateResume.controller.result(privateResume.sip.op,408,0);resumeOld.deliverClose();ImsMediaManager resumeFresh=ImsMediaManager.latest();ImsAudioSession resumeSession=open(resumeFresh);echo(resumeFresh,resumeSession);
  check(resumeSession.sent.get(0).getMediaDirection()==4&&privateResume.profile.getMediaProfile().mAudioDirection==0,"failed resume restores inactive media");check(privateResume.failures==0&&privateResume.sip.endings==0,"successful compensation preserves held call");privateResume.close();

  Host missingRecovery=new Host();missingRecovery.recoverable=true;missingRecovery.start();ImsMediaManager recoveryManager=ImsMediaManager.latest();ImsAudioSession recoverySession=open(recoveryManager);echo(recoveryManager,recoverySession);missingRecovery.hold();missingRecovery.accepted();recoveryManager.audio.onModifySessionResponse(normalized(4),1);Handler.advance(8000);
  check(missingRecovery.failures==1&&missingRecovery.listener.holdFailed==1,"failed compensation has bounded terminal fallback");check(missingRecovery.listener.held==0,"expired recovery cannot report held");
  check(Handler.pending()==0,"integration leaves no timer");System.out.println("production initial-media integration assertions="+checks);
 }
}'''

MUTATIONS = {
    'normalized-initial-full-equality-gate': ('HamelinPortsImsMediaSession',
        '|| !mModifyInFlight || mSentConfig == null) return;',
        '|| !mModifyInFlight || mSentConfig == null || !mSentConfig.equals(config)) return;'),
    'controller-initial-soft-deadline': ('CallHoldController', 'handler.postDelayed(initialMediaDeadline, 10000);', ''),
    'expired-usage-fence': ('HamelinPortsImsMediaSession', 'mUsageExpired = true;', 'mUsageExpired = false;'),
    'expired-usage-retirement': ('HamelinPortsImsMediaSession', 'if (mUsageExpired) { retireUsageForRetry(); return; }', 'if (false) { retireUsageForRetry(); return; }'),
    'sip-deadline-stops-at-acceptance': ('CallHoldController', '        cancelSipDeadline();\n        if (ended)', '        if (ended)'),
    'accepted-media-failure-fence': ('CallHoldController', 'boolean fenced = host.fenceMediaForRecovery();', 'boolean fenced = true;'),
    'accepted-media-failure-compensation': ('CallHoldController', 'requestNative && !host.stack().recoverModification(token, op.token)', 'false'),
    'accepted-media-recovery-bounded': ('CallHoldController', 'if (!ended && mediaRecovery) host.mediaFailure();', ''),
    'remote-resume-keeps-existing-usage': ('CallHoldController', 'boolean wasRemoteHeld = remoteHeld;', 'host.fenceMediaForRecovery(); boolean wasRemoteHeld = remoteHeld;'),
}


def run(mutation=None):
    with tempfile.TemporaryDirectory(prefix='ims-initial-controller-') as directory:
        work = pathlib.Path(directory)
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
        (work/'InitialMediaProbe.java').write_text(PROBE)
        built = subprocess.run(['javac','-d',str(work/'classes'),*[str(source) for source in work.rglob('*.java')]],capture_output=True,text=True)
        assert built.returncode == 0, built.stderr
        return subprocess.run(['java','-cp',str(work/'classes'),'org.hamelinports.ims.InitialMediaProbe'],capture_output=True,text=True)


baseline = run()
assert baseline.returncode == 0, baseline.stderr
print(baseline.stdout.strip())
for name, mutation in MUTATIONS.items():
    mutant = run(mutation)
    assert mutant.returncode != 0 and 'AssertionError' in mutant.stderr, name
    print('mutation caught:', name)
print('initial-media integration mutation controls='+str(len(MUTATIONS)))
