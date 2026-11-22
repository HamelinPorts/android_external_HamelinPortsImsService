#!/usr/bin/env python3
"""Exercise the complete remote-operation deadline with a deterministic clock."""
import ast
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
tree = ast.parse((APP / 'tests/call-hold-java-host-test.py').read_text())
STUBS = next(ast.literal_eval(node.value) for node in tree.body
             if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
             and target.id == 'STUBS' for target in node.targets))
STUBS['android/os/Handler.java'] = '''package android.os; import java.util.*; public class Handler {
 static long now; static class Job {long when;Runnable task;Job(long w,Runnable r){when=w;task=r;}}
 static List<Job> jobs=new ArrayList<>(); public Handler(Looper looper){}
 public boolean postDelayed(Runnable task,long delay){jobs.add(new Job(now+delay,task));return true;}
 public void removeCallbacks(Runnable task){jobs.removeIf(job->job.task==task);}
 public static int count(){return jobs.size();}
 public static Runnable task(){if(jobs.size()!=1)throw new AssertionError("one remote deadline");return jobs.get(0).task;}
 public static void advance(long millis){long target=now+millis;while(true){Job next=null;for(Job job:jobs)if(job.when<=target&&(next==null||job.when<next.when))next=job;if(next==null)break;jobs.remove(next);now=next.when;next.task.run();}now=target;}
}'''
STUBS['org/hamelinports/ims/sip/HamelinPortsSipStack.java'] = STUBS[
    'org/hamelinports/ims/sip/HamelinPortsSipStack.java'].replace(
        'public boolean queue=true;', 'public boolean queue=true,throwAnswer;').replace(
        'public boolean answerSession(long t,long o,String s){',
        'public boolean answerSession(long t,long o,String s){if(throwAnswer&&!s.isEmpty())throw new IllegalArgumentException();')
SOURCES = {name: (APP / ('src/org/hamelinports/ims/' + name + '.java')).read_text()
           for name in ['CallHoldController', 'call/CallModification', 'call/DirectionSdp',
                        'call/SdpNegotiation', 'sip/CallSessionListener']}
PROBE = r'''package org.hamelinports.ims;
import android.os.Handler;import android.telephony.ims.*;import org.hamelinports.ims.call.*;
import org.hamelinports.ims.sip.*;import java.util.function.Consumer;
public class RemoteTimeoutProbe {
 static int checks;static void check(boolean ok,String label){checks++;if(!ok)throw new AssertionError(label);}
 static String LOOPBACK=java.net.InetAddress.getLoopbackAddress().getHostAddress();
 static String SDP="v=0\r\no=- 1 1 IN IP4 "+LOOPBACK+"\r\ns=-\r\nc=IN IP4 "+LOOPBACK+"\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=sendrecv\r\n";
 static String HOLD=DirectionSdp.withDirection(SDP,1,2);
 static class Host implements CallHoldController.Host {
  final HamelinPortsSipStack sip=new HamelinPortsSipStack();final ImsCallProfile profile=new ImsCallProfile();final ImsCallSessionListener listener=new ImsCallSessionListener();
  final CallHoldController controller=new CallHoldController(this,this);Consumer<Boolean> apply;int applies,timeouts,failures,fences,routes;
  Host(){check(Handler.count()==0,"previous scenario leaves no deadline");controller.setAllowed(true);controller.setSdp(SDP);controller.established();}
  public HamelinPortsSipStack stack(){return sip;}public ImsCallProfile profile(){return profile;}public ImsCallSessionListener listener(){return listener;}
  public void applyDirection(int direction,Consumer<Boolean> done){applies++;apply=done;}public void updateRoute(int direction){routes++;}
  public boolean hasNativeSession(){return true;}public void mediaFailure(){failures++;}
  public boolean fenceMediaForRecovery(){fences++;return true;}public void remoteOperationTimeout(){timeouts++;}
  void media(){Consumer<Boolean> done=apply;apply=null;done.accept(true);}
  void offer(long operation){check(controller.remoteOffer(operation,HOLD),"valid remote answer submitted");}
  void close(){controller.end();check(Handler.count()==0,"terminal cleanup cancels deadline");}
 }
 public static void main(String[] args){
  Host lost=new Host();lost.offer(1);Runnable expired=Handler.task();int[] ready={0};lost.controller.whenReady(()->ready[0]++);
  Handler.advance(33999);check(lost.timeouts==0&&lost.fences==0&&ready[0]==0,"no timeout before complete 34 seconds");
  Handler.advance(1);check(lost.timeouts==1&&lost.fences==1&&lost.controller.direction()==0,"timeout fences media at 34 seconds");
  check(ready[0]==1&&Handler.count()==0,"timeout releases pending activation and timer");expired.run();lost.controller.remoteCommitted(1,2);
  check(lost.timeouts==1&&lost.applies==0&&lost.listener.remoteHeld==0,"duplicate deadline and late ACK cannot revive call");
  check(!lost.controller.remoteOffer(2,HOLD),"expired controller rejects fresh operation");lost.close();

  Host acknowledged=new Host();acknowledged.offer(3);Runnable canceled=Handler.task();Handler.advance(33999);acknowledged.controller.remoteCommitted(3,2);
  check(Handler.count()==0,"ACK cancels deadline before media reply");acknowledged.media();Handler.advance(34001);canceled.run();
  check(acknowledged.timeouts==0&&acknowledged.fences==0&&acknowledged.listener.remoteHeld==1,"ACK before deadline preserves call");acknowledged.close();

  Host deferred=new Host();deferred.offer(4);deferred.controller.negotiated(3);deferred.controller.remoteCommitted(4,2);
  check(Handler.count()==0,"ACK cancels deadline while media apply is busy");Handler.advance(34000);check(deferred.timeouts==0,"media deferral does not become ACK timeout");
  deferred.media();deferred.media();check(deferred.listener.remoteHeld==1,"deferred ACK commits once");deferred.close();

  Host stale=new Host();stale.offer(5);Runnable previous=Handler.task();stale.controller.remoteCommitted(5,2);stale.media();stale.offer(6);
  previous.run();stale.controller.remoteCommitted(5,2);check(stale.timeouts==0&&Handler.count()==1,"old timeout and old ACK preserve new operation");
  Handler.advance(34000);check(stale.timeouts==1,"old ACK cannot cancel current deadline");stale.close();

  Host reused=new Host();reused.offer(7);Runnable previousGeneration=Handler.task();reused.controller.remoteCommitted(7,2);reused.media();reused.offer(7);
  previousGeneration.run();check(reused.timeouts==0,"canceled generation cannot expire a reused token");Handler.advance(34000);check(reused.timeouts==1,"current generation expires once");reused.close();

  Host busy=new Host();busy.offer(8);Handler.advance(20000);check(!busy.controller.remoteOffer(9,HOLD)&&busy.sip.rejection==491,"busy offer is rejected");
  Handler.advance(13999);check(busy.timeouts==0,"busy rejection preserves original deadline");Handler.advance(1);check(busy.timeouts==1,"rejection cannot extend original deadline");busy.close();

  Host rejected=new Host();rejected.sip.queue=false;check(!rejected.controller.remoteOffer(10,HOLD),"failed enqueue is rejected");
  check(Handler.count()==0,"failed enqueue cancels deadline");Handler.advance(34000);check(rejected.timeouts==0,"rejected answer never expires later");rejected.close();
  Host invalid=new Host();invalid.sip.throwAnswer=true;check(!invalid.controller.remoteOffer(11,HOLD),"failed answer construction is rejected");
  check(Handler.count()==0,"answer exception cancels reserved deadline");invalid.close();
  Host zero=new Host();check(!zero.controller.remoteOffer(0,HOLD)&&Handler.count()==0,"zero operation cannot evade reservation");zero.close();

  Host ended=new Host();ended.offer(12);Runnable endedDeadline=Handler.task();ended.close();endedDeadline.run();Handler.advance(34000);
  check(ended.timeouts==0&&ended.fences==0,"hangup cancels remote timeout without new terminal report");

  Host frozen=new Host();frozen.offer(13);Runnable beforeFreeze=Handler.task();Handler.advance(33999);frozen.controller.freeze(true);
  check(Handler.count()==0,"SRVCC freeze suspends ACK deadline");beforeFreeze.run();Handler.advance(34000);check(frozen.timeouts==0,"deferred native ACK is not timed out while frozen");
  frozen.controller.freeze(false);frozen.media();check(Handler.count()==1,"thaw rearms pending operation");Handler.advance(33000);
  frozen.controller.freeze(false);frozen.media();Handler.advance(999);check(frozen.timeouts==0,"full bound after thaw");Handler.advance(1);
  check(frozen.timeouts==1,"duplicate thaw cannot extend deadline");frozen.close();

  Host frozenAck=new Host();frozenAck.offer(14);frozenAck.controller.freeze(true);frozenAck.controller.remoteCommitted(14,2);Handler.advance(34000);
  frozenAck.controller.freeze(false);frozenAck.media();Handler.advance(34000);check(frozenAck.timeouts==0&&Handler.count()==0,"committed frozen operation is not rearmed");frozenAck.close();
  Host takeover=new Host();takeover.offer(15);takeover.controller.freeze(true);takeover.close();Handler.advance(34000);
  check(takeover.timeouts==0,"completed handover cleanup cancels remote backstop");
  Host queued=new Host();queued.offer(20);queued.controller.remoteCommitted(20,2);
  check(queued.controller.remoteOffer(21,HOLD),"post-commit offer is deferred");Runnable queueDeadline=Handler.task();
  Handler.advance(7999);check(queued.sip.answers==1&&queued.sip.rejection==0,"defer window remains open until 8 seconds");
  queued.media();check(queued.sip.answers==2&&queued.sip.op==21&&Handler.count()==1,"media reply answers next offer and cancels queue deadline");
  queueDeadline.run();check(queued.sip.rejection==0&&Handler.count()==1,"stale queue deadline cannot reject answered offer");
  queued.controller.remoteCommitted(21,2);queued.media();queued.close();
  Host queueExpired=new Host();queueExpired.offer(22);queueExpired.controller.remoteCommitted(22,2);
  check(queueExpired.controller.remoteOffer(23,HOLD),"expiry scenario is deferred");Handler.advance(8000);
  check(queueExpired.sip.rejection==488&&queueExpired.sip.answers==1&&Handler.count()==0,"deferred offer expires at 8 seconds");
  queueExpired.media();check(queueExpired.sip.answers==1&&queueExpired.timeouts==0,"late media reply cannot revive expired offer");queueExpired.close();
  System.out.println("remote-operation timeout assertions="+checks);
 }
}'''
MUTATIONS = {
    'queue-deadline-too-short': ('handler.postDelayed(next.deadline, 8000);', 'handler.postDelayed(next.deadline, 1000);'),
    'queue-deadline-not-canceled': ('handler.removeCallbacks(next.deadline);', ''),
    'deadline-armed': ('handler.postDelayed(remoteDeadline, 34000);', ''),
    'deadline-full-lower-bound': ('handler.postDelayed(remoteDeadline, 34000);', 'handler.postDelayed(remoteDeadline, 33999);'),
    'deadline-full-upper-bound': ('handler.postDelayed(remoteDeadline, 34000);', 'handler.postDelayed(remoteDeadline, 34001);'),
    'deadline-cancels-on-ack': ('if (remoteOperation == operation && !ended) cancelRemoteDeadline();', ''),
    'ack-cancels-before-media-deferral': ('if (remoteOperation == operation && !ended) cancelRemoteDeadline();', 'if (remoteOperation == operation && !ended && !mediaApplying) cancelRemoteDeadline();'),
    'deadline-generation': ('|| remoteDeadlineGeneration != generation', ''),
    'timeout-ends-controller': ('direction = 0;\n            end();', 'direction = 0;'),
    'timeout-fences-media': ('try { host.fenceMediaForRecovery(); }', 'try { }'),
    'timeout-reports-to-host': ('host.remoteOperationTimeout();', ''),
    'freeze-pauses-deadline': ('if (value) cancelRemoteDeadline();', 'if (false) cancelRemoteDeadline();'),
    'thaw-rearms-deadline': ('else if (wasFrozen && !ended && remoteOperation != 0) startRemoteDeadline(remoteOperation);', ''),
    'duplicate-thaw-preserves-deadline': ('wasFrozen && !ended && remoteOperation != 0', '!ended && remoteOperation != 0'),
    'failed-answer-clears-deadline': ('{ clearRemoteOperation(); notifyReady(); return false; }', '{ notifyReady(); return false; }'),
    'answer-exception-clears-deadline': ('} catch (IllegalArgumentException e) {\n            clearRemoteOperation();', '} catch (IllegalArgumentException e) {'),
    'terminal-clears-deadline': ('committedMediaApplying = false;\n        clearRemoteOperation();', 'committedMediaApplying = false;'),
}


def run(mutation=None):
    with tempfile.TemporaryDirectory(prefix='ims-remote-deadline-') as directory:
        work = Path(directory)
        for name, body in STUBS.items():
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body)
        for name, body in SOURCES.items():
            if mutation and name == 'CallHoldController':
                assert body.count(mutation[0]) == 1, mutation[0]
                body = body.replace(*mutation)
            target = work / ('org/hamelinports/ims/' + name + '.java')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body)
        (work / 'RemoteTimeoutProbe.java').write_text(PROBE)
        compiled = subprocess.run(['javac', '-d', str(work / 'classes'),
                                  *map(str, work.rglob('*.java'))], capture_output=True, text=True)
        assert compiled.returncode == 0, compiled.stderr
        return subprocess.run(['java', '-cp', str(work / 'classes'),
                               'org.hamelinports.ims.RemoteTimeoutProbe'], capture_output=True, text=True)


baseline = run()
assert baseline.returncode == 0, baseline.stderr
print(baseline.stdout.strip())
for name, mutation in MUTATIONS.items():
    result = run(mutation)
    assert result.returncode != 0 and 'AssertionError' in result.stderr, name
    print('mutation caught:', name)
print('remote-operation timeout mutation controls=' + str(len(MUTATIONS)))
