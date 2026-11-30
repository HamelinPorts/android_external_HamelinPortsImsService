#!/usr/bin/env python3
"""Production finite DTMF dispatch, accepted SDP metadata and lifecycle controls."""
import ast
from pathlib import Path
import runpy,subprocess,tempfile
APP=Path(__file__).resolve().parents[1]
MEDIA=runpy.run_path(str(APP/'tests/media-direction-host-test.py'),run_name='media_fixtures')
tree=ast.parse((APP/'tests/call-hold-java-host-test.py').read_text())
controller=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='STUBS' for t in n.targets))
STUBS=dict(MEDIA['STUBS'])
STUBS['android/os/Handler']=STUBS['android/os/Handler'].replace('delay>10000','delay>34000')
for n,s in controller.items():STUBS.setdefault(n.removesuffix('.java'),s.split(';',1)[1])
SOURCES=dict(MEDIA['SOURCES'])
for n in ['CallHoldController','call/CallModification','call/DirectionSdp','call/SdpNegotiation','sip/CallSessionListener','sip/SerialCallSessionListener']:
 SOURCES[n]=(APP/('src/org/hamelinports/ims/'+n+'.java')).read_text()
def fragment(s,marker):
 start=s.index(marker);o=s.index('{',start);e=o+1;depth=1
 while depth:depth+=(s[e]=='{')-(s[e]=='}');e+=1
 return s[start:e].replace('@Override ','')
methods={n:'\n'.join(fragment((APP/('src/org/hamelinports/ims/'+n+'.java')).read_text(),m) for m in ['public synchronized void sendDtmf(', 'public synchronized void startDtmf(', 'public void onAnswerWithEvents(']) for n in ['HamelinPortsCallSession','HamelinPortsIncomingCallSession']}
PROBE=r'''package org.hamelinports.ims;
import android.os.*;import android.telephony.ims.*;import android.telephony.imsmedia.*;
import org.hamelinports.ims.call.*;import org.hamelinports.ims.sip.*;
import java.util.concurrent.atomic.AtomicBoolean;
class DtmfProbe {
 static int checks;static void check(boolean b,String m){checks++;if(!b)throw new AssertionError(m);}
 static String loop=java.net.InetAddress.getLoopbackAddress().getHostAddress();
 static String SDP="v=0\r\no=- 1 1 IN IP4 "+loop+"\r\ns=-\r\nc=IN IP4 "+loop+"\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96 97\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:97 telephone-event/16000\r\na=fmtp:97 0-15\r\na=sendrecv\r\n";
 static class Session implements CallHoldController.Host {
  final HamelinPortsSipStack sip=new HamelinPortsSipStack();final ImsCallProfile profile=new ImsCallProfile();
  final CallHoldController mHold=new CallHoldController(this,this);HamelinPortsImsMediaSession mImsMedia;
  AtomicBoolean mTerminated=new AtomicBoolean(),mTerminalReported=new AtomicBoolean();
  Session mCall=this;boolean terminal;boolean isTerminated(){return terminal;}
  ImsMediaManager manager;ImsAudioSession audio;
  Session(){mHold.setAllowed(true);mHold.setSdp(SDP);mHold.established();}
  public HamelinPortsSipStack stack(){return sip;}public ImsCallProfile profile(){return profile;}public ImsCallSessionListener listener(){return null;}
  public boolean hasNativeSession(){return true;}public void updateRoute(int d){}public void mediaFailure(){mHold.end();}
  public void applyDirection(int d,java.util.function.Consumer<Boolean> done){done.accept(true);}
  public void applyInitialDirection(int d,java.util.function.Consumer<Boolean> done){mImsMedia.setInitialDirection(d,done);}
  public void expireInitialDirection(){mImsMedia.expireInitialDirection();}
  void onAnswer(String ip,int r,int c,int p,int rate,String codec,String fmtp){}
  void open(){
   int[] event=SdpNegotiation.telephoneEvent(mHold.sdp());
   mImsMedia=new HamelinPortsImsMediaSession(new android.content.Context(),null,null,loop,4000,4001,96,16000,"AMR-WB","octet-align=1");
   mImsMedia.setDtmfConfiguration(event[0],event[1]);mImsMedia.setDtmfEventMask(SdpNegotiation.telephoneEventMask(mHold.sdp()));
   mImsMedia.start();manager=ImsMediaManager.latest();manager.connection.onConnected();audio=new ImsAudioSession();manager.audio.onOpenSessionSuccess(audio);
  }
  void confirm(){mImsMedia.setInitialDirection(3,ok->check(ok,"initial media accepted"));manager.audio.onModifySessionResponse(audio.sent.get(audio.sent.size()-1),0);}
  void close(){mHold.end();if(mImsMedia!=null)mImsMedia.stop();}
 }
 static class Mo extends Session { MO_METHODS }
 static class Mt extends Session { MT_METHODS }
 static Message reply(){Message m=new Message();m.what=42;m.obj=new Object();m.replyTo=new Messenger();return m;}
 static void send(Session s,char digit,Message m){SystemClock.now+=200;if(s instanceof Mo)((Mo)s).sendDtmf(digit,m);else ((Mt)s).sendDtmf(digit,m);}
 static void metadata(Session s,int pt,int rate,int mask){if(s instanceof Mo)((Mo)s).onAnswerWithEvents(loop,4000,4001,96,16000,"AMR-WB","octet-align=1",pt,rate,mask);else ((Mt)s).onAnswerWithEvents(loop,4000,4001,96,16000,"AMR-WB","octet-align=1",pt,rate,mask);}
 public static void main(String[] args){
  for(int side=0;side<2;side++){
   // An unconfirmed initial apply releases the controller, but the media usage
   // remains expired. No other readiness gate may mask this refusal.
   Session expired=side==0?new Mo():new Mt();metadata(expired,113,16000,0xfff);expired.open();
   java.util.List<CallHoldController.InitialMediaResult> initial=new java.util.ArrayList<>();
   expired.mHold.initialMedia(initial::add);Handler.expire();
   check(initial.equals(java.util.List.of(CallHoldController.InitialMediaResult.UNCONFIRMED)),"initial media is explicitly unconfirmed");
   check(expired.mHold.canSendDtmf(),"controller ready after soft initial deadline");
   Message expiredReply=reply();send(expired,'1',expiredReply);
   check(expired.audio.dtmfCount==0&&expiredReply.replyTo.replies==1,"expired media refuses and completes once");
   expired.close();
   Session s=side==0?new Mo():new Mt();metadata(s,113,8000,0xfff);
   check(SdpNegotiation.telephoneEvent(s.mHold.sdp())[0]==113,"metadata replaces offered PT");
   check(SdpNegotiation.telephoneEvent(s.mHold.sdp())[1]==8000,"metadata supplies event clock");s.open();
   Message before=reply();send(s,'1',before);check(s.audio.dtmfCount==0&&before.replyTo.replies==1,"unconfirmed graph refuses with completion");s.confirm();
   check(s.audio.sent.get(0).getTxDtmfPayloadTypeNumber()==113&&s.audio.sent.get(0).getDtmfSamplingRateKHz()==8,"actual event config matches answer");
   for(char key:"0123456789*#".toCharArray()){
    Message m=reply();Object obj=m.obj;int previous=s.audio.dtmfCount;send(s,key,m);
    check(s.audio.dtmfCount==previous+1&&s.audio.dtmfDigit==key&&s.audio.dtmfDuration==100,"finite twelve-key send");
    check(m.replyTo.replies==1&&m.replyTo.last==m&&m.what==42&&m.obj==obj,"Messenger completes once preserving fields");
   }
   int tapped=s.audio.dtmfCount;
   SystemClock.now+=200;if(s instanceof Mo)((Mo)s).startDtmf('1');else ((Mt)s).startDtmf('1');
   check(s.audio.dtmfCount==tapped+1&&s.audio.dtmfDuration==100,"tap adapter emits one finite event");
   for(char invalid:new char[]{'A','D','F','a','+',0}){int previous=s.audio.dtmfCount;Message m=reply();send(s,invalid,m);check(previous==s.audio.dtmfCount&&m.replyTo.replies==1,"unsupported input refuses and completes");}
   int previous=s.audio.dtmfCount;Message noTarget=new Message();send(s,'1',noTarget);send(s,'1',null);check(s.audio.dtmfCount==previous+2,"null completion is supported");
   Message dead=reply();dead.replyTo.dead=true;send(s,'1',dead);check(dead.replyTo.replies==1,"dead Messenger tried once");
   previous=s.audio.dtmfCount;Message m=reply();s.mHold.freeze(true);send(s,'1',m);check(s.audio.dtmfCount==previous&&m.replyTo.replies==1,"SRVCC fence");s.mHold.freeze(false);
   s.mHold.negotiated(2);previous=s.audio.dtmfCount;send(s,'1',reply());check(s.audio.dtmfCount==previous,"receive-only remote hold forbids TX");s.mHold.negotiated(3);
   s.mHold.remoteOffer(90,SDP);previous=s.audio.dtmfCount;send(s,'1',reply());check(s.audio.dtmfCount==previous,"pending remote ACK forbids send");s.close();send(s,'1',reply());check(s.audio.dtmfCount==previous,"ended graph never sends");
   Session omitted=side==0?new Mo():new Mt();metadata(omitted,0,0,0);check(SdpNegotiation.telephoneEvent(omitted.mHold.sdp())[0]==0&&!omitted.mHold.sdp().contains("RTP/AVP 96 97"),"omitted answer does not retain offer");omitted.open();omitted.confirm();Message rejected=reply();send(omitted,'1',rejected);check(omitted.audio.dtmfCount==0&&rejected.replyTo.replies==1,"missing negotiated event refuses");omitted.close();
   Session mask=side==0?new Mo():new Mt();metadata(mask,113,16000,1<<1);mask.open();mask.confirm();send(mask,'2',reply());check(mask.audio.dtmfCount==0,"event mask refusal");send(mask,'1',reply());check(mask.audio.dtmfCount==1,"event mask admission");
   mask.audio.throwDtmf=true;Message thrown=reply();send(mask,'1',thrown);check(thrown.replyTo.replies==1,"media submission exception completes");mask.close();
  }
  check(SdpNegotiation.telephoneEventMask(SDP.replace("0-15","1,3-5"))==58,"event ranges");
  for(String bad:new String[]{"","7-2","1,","broken","1-999"})check(SdpNegotiation.telephoneEventMask(SDP.replace("0-15",bad))==0,"bad event ranges disabled");
  String absent=SDP.replace("a=fmtp:97 0-15\r\n","");check(SdpNegotiation.telephoneEventMask(absent)==0xfff,"absent event fmtp defaults");
  check(SdpNegotiation.telephoneEvent(SDP.replace("m=audio 4000","m=audio 0"))[0]==0,"rejected medium disabled");
  java.util.List<Runnable> jobs=new java.util.ArrayList<>();int[] events={0};
  SerialCallSessionListener serial=new SerialCallSessionListener(jobs::add,new Object(),new CallSessionListener(){
   public void onProvisional(int c,String r){}public void onConnected(int c,String r){}public void onTerminated(int c,String r){}public void onFailure(int c,String r){}public void onAnswer(String i,int r,int t,int p,int f,String n,String m){}
   public void onAnswerWithEvents(String i,int r,int t,int p,int f,String n,String m,int ep,int ef,int em){events[0]=ep+ef+em;}
  });serial.onAnswerWithEvents(loop,1,2,96,16000,"AMR-WB","",113,8000,3);check(events[0]==0,"metadata joins lifecycle queue");jobs.remove(0).run();check(events[0]==8116,"atomic serialized metadata forwarded");
  System.out.println("PASS finite DTMF Java assertions="+checks);
 }
}'''.replace('MO_METHODS',methods['HamelinPortsCallSession']).replace('MT_METHODS',methods['HamelinPortsIncomingCallSession'])
MUTANTS={
 'expired-media-admitted':('HamelinPortsImsMediaSession','mClosingManager != null || mUsageExpired || mDirectionUncertain','mClosingManager != null || mDirectionUncertain'),
 'lost-invalid-completion':('HamelinPortsImsMediaSession','if (result != null && result.replyTo != null)','if (event(digit) >= 0 && result != null && result.replyTo != null)'),
 'wrong-message-target':('HamelinPortsImsMediaSession','try { result.replyTo.send(result); }\n                catch (android.os.RemoteException ignored) { }','result.sendToTarget();'),
 'wrong-finite-duration':('HamelinPortsImsMediaSession','mSession.sendDtmf(digit, 100)','mSession.sendDtmf(digit, 200)'),
 'event-mask-ignored':('HamelinPortsImsMediaSession','(mDtmfEventMask & (1 << event)) == 0','false'),
 'unconfirmed-media-admitted':('HamelinPortsImsMediaSession','|| mModifyInFlight || mDirectionResult != null',''),
 'held-direction-admitted':('CallHoldController','&& (direction & 1) != 0',''),
 'lifecycle-check-removed':('CallHoldController','return established && !ended && !held && ready() && (direction & 1) != 0;','return true;'),
 'omitted-event-retained':('call/SdpNegotiation','payloads.removeAll(events);','if (enabled) payloads.removeAll(events);'),
 'event-range-defaulted':('call/SdpNegotiation','if (first > last || last > 255) return 0;','if (first > last || last > 255) return 0xfff;'),
 'metadata-not-serialized':('sip/SerialCallSessionListener','eventPt, eventRate, eventMask));','0, 0, 0));'),
 'mo-tap-adapter-omitted':('MO','sendDtmf(digit, null);',';'),
 'mo-send-override-omitted':('MO','DtmfSend.send(digit, result, mHold.canSendDtmf(), mImsMedia);',';'),
 'mt-metadata-dropped':('MT','mHold.sdp(), eventPt, eventRate, eventMask)','mHold.sdp(), 0, 0, 0)'),
}
def run(mutation=None):
 with tempfile.TemporaryDirectory(prefix='ims-dtmf-java-') as tmp:
  d=Path(tmp)
  for n,s in STUBS.items():
   p=d/(n+'.java');p.parent.mkdir(parents=True,exist_ok=True);p.write_text('package '+n.rsplit('/',1)[0].replace('/','.')+';\n'+s)
  for n,s in SOURCES.items():
   if mutation and mutation[0]==n:
    assert mutation[1] in s,'mutation target absent';s=s.replace(mutation[1],mutation[2])
   p=d/(n+'.java');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
  probe=PROBE
  if mutation and mutation[0] in {'MO','MT'}:
   before=methods['HamelinPortsCallSession' if mutation[0]=='MO' else 'HamelinPortsIncomingCallSession'];assert mutation[1] in before
   probe=probe.replace(before,before.replace(mutation[1],mutation[2]),1)
  (d/'DtmfProbe.java').write_text(probe)
  p=subprocess.run(['javac','-d',str(d/'classes'),*map(str,d.rglob('*.java'))],capture_output=True,text=True)
  assert p.returncode==0,p.stderr
  p=subprocess.run(['java','-cp',str(d/'classes'),'org.hamelinports.ims.DtmfProbe'],capture_output=True,text=True)
  assert p.returncode==0 or 'AssertionError' in p.stderr,p.stderr
  return p
p=run();assert p.returncode==0,p.stderr;print(p.stdout.strip())
for n,m in MUTANTS.items():
 p=run(m);assert p.returncode!=0,'mutation survived: '+n;print('CAUGHT:',n)
print('PASS finite DTMF Java mutation controls='+str(len(MUTANTS)))
