#!/usr/bin/env python3
"""Actual Java reservation/provider/retry code with deterministic Android API spies."""
from pathlib import Path
import subprocess,tempfile,json,argparse
r=Path(__file__).resolve().parents[4];app=r/'packages/apps/HamelinPortsImsService'
stubs={
'android/util/Log.java':'''package android.util;public class Log {public static String all="";public static int i(String t,String m){all+=m;return 0;}public static int w(String t,String m){all+=m;return 0;}public static int e(String t,String m){all+=m;return 0;}}''',
'android/os/SystemClock.java':'''package android.os;public class SystemClock {public static long elapsedRealtime(){return 0;}}''',
'android/content/Context.java':'''package android.content;public class Context {public android.net.IpSecManager manager=new android.net.IpSecManager();public <T>T getSystemService(Class<T> c){return c.cast(manager);}}''',
'android/net/IpSecAlgorithm.java':'''package android.net;public class IpSecAlgorithm {public static final String AUTH_HMAC_MD5="md5",AUTH_HMAC_SHA1="sha1";public static IpSecAlgorithm last;public byte[] key,inputKey;public IpSecAlgorithm(String alg,byte[] key,int trunc){if(trunc!=96||key.length!=(alg.equals("sha1")?20:16))throw new AssertionError("algorithm");if(IpSecManager.traceBuilders)IpSecManager.step();this.key=key.clone();inputKey=key;last=this;}}''',
'android/net/IpSecManager.java':'''package android.net;import java.util.*;import java.net.*;public class IpSecManager {public static class ResourceUnavailableException extends Exception {}public static boolean traceBuilders;public static int actions,failAt=-1,closeThrow=-1,serial;public static ArrayList<SecurityParameterIndex> spis=new ArrayList<>();public static ArrayList<IpSecTransform> transforms=new ArrayList<>();public final ArrayList<SecurityParameterIndex> ownedSpis=new ArrayList<>();public static void step(){if(++actions==failAt)throw new IllegalStateException("injected");}public static void reset(){traceBuilders=false;actions=0;failAt=-1;closeThrow=-1;serial=0;spis.clear();transforms.clear();}public static class SecurityParameterIndex implements AutoCloseable {int spi,id;public boolean closed;public final boolean inbound;SecurityParameterIndex(int s,boolean inbound){spi=s;this.inbound=inbound;id=serial++;spis.add(this);}public int getSpi(){return spi;}public void close(){if(closed)throw new AssertionError("closed twice");closed=true;if(id==closeThrow)throw new IllegalStateException("close");}}public SecurityParameterIndex allocateSecurityParameterIndex(InetAddress a){step();var spi=new SecurityParameterIndex(2000000+serial,true);ownedSpis.add(spi);return spi;}public SecurityParameterIndex allocateSecurityParameterIndex(InetAddress a,int requested){step();if(requested==0)throw new AssertionError("zero");var spi=new SecurityParameterIndex(requested,false);ownedSpis.add(spi);return spi;}}''',
'android/net/IpSecTransform.java':'''package android.net;import android.content.Context;import java.net.*;public class IpSecTransform implements AutoCloseable {public boolean closed;public boolean inbound;public void close(){if(closed)throw new AssertionError("closed twice");closed=true;}public static class Builder {public Builder(Context c){if(IpSecManager.traceBuilders)IpSecManager.step();}public Builder setAuthentication(IpSecAlgorithm a){if(IpSecManager.traceBuilders)IpSecManager.step();return this;}public IpSecTransform buildTransportModeTransform(InetAddress a,IpSecManager.SecurityParameterIndex s){IpSecManager.step();IpSecTransform t=new IpSecTransform();t.inbound=s.inbound;IpSecManager.transforms.add(t);return t;}}}''',
'org/hamelinports/ims/auth/AkaHelper.java':'''package org.hamelinports.ims.auth;import android.content.Context;public class AkaHelper {public static class Challenge {public byte[] rand,autn;public int spiC,spiS,portC,portS;public String alg;}public static class AkaResult {public byte[] res=new byte[8],ck=new byte[16],ik=new byte[16];}public static AkaResult runUsimAka(Context c,Challenge h){AkaResult result=new AkaResult();result.ik[0]=42;return result;}}''',
'org/hamelinports/ims/net/EspRoutingFix.java':'''package org.hamelinports.ims.net;public class EspRoutingFix {public static int adds,removes,ruleRemoves;public static boolean fail;public static void addRule(String x){}public static void removeRule(String x){ruleRemoves++;}public static void addXfrmPolicy(int s,String a,String b,int c,int d,int e,int f,int g,int h){adds++;if(fail)throw new IllegalStateException("policy");}public static void removeXfrmPolicy(int s,String a,String b,int c,int d,int e,int f){removes++;}}''',
'org/hamelinports/ims/sip/RefreshIkAccess.java':'''package org.hamelinports.ims.sip;public final class RefreshIkAccess {public static byte[] of(HamelinPortsAkaProviderImpl provider){return provider.retainedRefreshIk();}}'''
}
program='''import org.hamelinports.ims.net.*;import org.hamelinports.ims.sip.*;import org.hamelinports.ims.reg.*;import android.net.*;import android.content.*;import java.net.*;import java.util.*;
public class SecurityRegistrationTest {
 static void check(boolean b){if(!b)throw new AssertionError("security registration");}
 static void closed(){for(var x:IpSecManager.spis)check(x.closed);for(var x:IpSecManager.transforms)check(x.closed);}
 static void pairClosed(int spiIndex,int transformIndex,boolean closed) {
  for(int i=0;i<2;i++) {
   check(IpSecManager.spis.get(spiIndex+i).closed==closed);
   check(IpSecManager.transforms.get(transformIndex+i).closed==closed);
  }
 }
 static void checkInboundPairs(int pairs) {
  check(IpSecManager.spis.stream().filter(s -> s.inbound && !s.closed).count()==2*pairs);
  check(IpSecManager.transforms.stream().filter(t -> t.inbound && !t.closed).count()==2*pairs);
 }
 static void refreshLifecycle(Context ctx,InetAddress local,String algorithm) throws Exception {
  IpSecManager.reset();
  EspRoutingFix.fail=false;
  var reservation=IpsecHelper.reserveInbound(ctx,local,null);
  var base=SecurityClientOffer.initial(new Random(5))
      .withReservedSpis(reservation.inSpi.getSpi(),reservation.inSpiS.getSpi());
  var provider=new HamelinPortsAkaProviderImpl(ctx,0,base,local,local,"synthetic",reservation);
  Random random=new Random(6);
  try {provider.beginRefresh(random);throw new AssertionError("refresh before AKA");}
  catch(IllegalStateException e){check("IPSEC_REFRESH_WITHOUT_SA".equals(e.getMessage()));}
  check(IpSecManager.spis.size()==2 && IpSecManager.transforms.isEmpty());
  check(provider.currentOffer()==base);
  var aka=provider.onAuthChallenge(new byte[16],new byte[16],60000,60001,6200,6201,algorithm);
  check(aka!=null);
  Arrays.fill(aka.ik,(byte)0);
  int policyAdds=EspRoutingFix.adds;
  int actions=IpSecManager.actions;
  check(provider.onAuthChallenge(new byte[16],new byte[16],60002,60003,6202,6203,algorithm)==null);
  check(IpSecManager.actions==actions && EspRoutingFix.adds==policyAdds);
  check(provider.switchToRefresh(50)==-1);
  var first=provider.beginRefresh(random);
  check(IpSecManager.spis.size()==6 && IpSecManager.transforms.size()==4);
  check(first.spiC==IpSecManager.spis.get(4).getSpi() && first.spiS==IpSecManager.spis.get(5).getSpi());
  check(provider.currentOffer()==base);
  check(provider.switchToRefresh(100)==0);
  check(provider.currentOffer()==first);
  check(IpSecManager.spis.size()==6 && IpSecManager.transforms.size()==6);
  boolean md5="hmac-md5-96".equals(algorithm);
  check(IpSecAlgorithm.last.key.length==(md5?16:20) && IpSecAlgorithm.last.key[0]==42);
  // The Android algorithm takes a copy. Inspect the provider's separate retained IK.
  check(Arrays.equals(IpSecAlgorithm.last.inputKey,new byte[md5?16:20]));
  byte[] retainedIk=RefreshIkAccess.of(provider);
  check(provider.nextRefreshRetireAtMs()==-1);
  Random repeatLastPort=new Random() {
   int draws;
   @Override public int nextInt(int bound) {return draws++==0?(first.portC-7101)/2:super.nextInt(bound);}
  };
  var second=provider.beginRefresh(repeatLastPort);
  check(second.portC!=first.portC && second.portC!=base.portC && second.portS==base.portS);
  check(provider.switchToRefresh(200)==0);
  check(provider.currentOffer()==second);
  check(IpSecManager.spis.size()==8 && IpSecManager.transforms.size()==8);
  check(EspRoutingFix.adds==policyAdds);
  long due=200+HamelinPortsAkaProviderImpl.REFRESH_SA_DRAIN_MS;
  check(provider.nextRefreshRetireAtMs()==due);
  check(provider.retireRefreshSas(due-1,false)==0);
  check(provider.retireRefreshSas(due,true)==0);
  pairClosed(4,4,false);
  check(provider.retireRefreshSas(due,false)==1);
  pairClosed(4,4,true);
  pairClosed(0,0,false);
  pairClosed(2,2,false);
  pairClosed(6,6,false);
  check(provider.nextRefreshRetireAtMs()==-1);
  provider.beginRefresh(random);
  provider.beginRefresh(random);
  check(IpSecManager.spis.get(8).closed && IpSecManager.spis.get(9).closed);
  check(provider.abandonRefresh() && !provider.abandonRefresh());
  check(IpSecManager.spis.get(10).closed && IpSecManager.spis.get(11).closed);

  // The algorithm constructor and both builders (construction, auth, transform).
  IpSecManager.traceBuilders=true;
  for(int step=1;step<=7;step++){
   IpSecManager.failAt=-1;
   int spiIndex=IpSecManager.spis.size(), transformIndex=IpSecManager.transforms.size();
   provider.beginRefresh(random);
   IpSecManager.failAt=IpSecManager.actions+step;
   check(provider.switchToRefresh(due+1)==-1);
   check(provider.currentOffer()==second);
   check(!provider.abandonRefresh());
   check(IpSecManager.spis.get(spiIndex).closed && IpSecManager.spis.get(spiIndex+1).closed);
   for(var transform:IpSecManager.transforms.subList(transformIndex,IpSecManager.transforms.size()))
    check(transform.closed);
   pairClosed(6,6,false);
   check(provider.nextRefreshRetireAtMs()==-1);
  }
  IpSecManager.failAt=-1;
  int spiIndex=IpSecManager.spis.size();
  try {
   provider.beginRefresh(new Random() {
    @Override public int nextInt(int bound){return (base.portC-7101)/2;}
   });
   throw new AssertionError("port selection must fail");
  } catch(IllegalStateException e){check("SECURITY_PORT_SELECTION_EXHAUSTED".equals(e.getMessage()));}
  check(IpSecManager.spis.get(spiIndex).closed && IpSecManager.spis.get(spiIndex+1).closed);

  long now=due+2;
  for(int i=0;i<5;i++,now+=HamelinPortsAkaProviderImpl.REFRESH_SA_DRAIN_MS){
   check(provider.retireRefreshSas(now,true)==0);
   provider.beginRefresh(random);
   int retired=provider.switchToRefresh(now);
   checkInboundPairs(3);
   check(retired==(i==0?0:1));
  }
  check(provider.nextRefreshRetireAtMs()==now);
  check(provider.retireRefreshSas(now-1,false)==0);
  check(provider.retireRefreshSas(now,true)==0);
  checkInboundPairs(3);
  check(provider.retireRefreshSas(now,false)==1);
  checkInboundPairs(2);

  // Close while there are pending, active and retiring resources.
  provider.beginRefresh(random);
  check(provider.switchToRefresh(now+1)==0);
  provider.beginRefresh(random);
  int policyRemoves=EspRoutingFix.removes, ruleRemoves=EspRoutingFix.ruleRemoves;
  check(retainedIk[0]==42);
  provider.close(false);
  check(Arrays.equals(retainedIk,new byte[16]));
  closed();
  check(provider.switchToRefresh(now+2)==-1 && provider.nextRefreshRetireAtMs()==-1);
  provider.close();
  check(EspRoutingFix.removes==policyRemoves+1 && EspRoutingFix.ruleRemoves==ruleRemoves);
  for(var spi:IpSecManager.spis)
   check(!android.util.Log.all.contains(Integer.toUnsignedString(spi.getSpi())));
 }

 public static void main(String[] args)throws Exception {
  Context ctx=new Context();InetAddress local=InetAddress.getLoopbackAddress();
  SecurityClientOffer prev=null;
  for(int cycle=0;cycle<5;cycle++){IpSecManager.reset();var reserved=IpsecHelper.reserveInbound(ctx,local,prev);var offer=SecurityClientOffer.fresh(new Random(cycle),prev).withReservedSpis(reserved.inSpi.getSpi(),reserved.inSpiS.getSpi());check(offer.spiC!=offer.spiS);if(prev!=null){check(offer.portC!=prev.portC&&offer.portS!=prev.portS);check(!prev.usesSpi(offer.spiC)&&!prev.usesSpi(offer.spiS));}prev=offer;reserved.close();closed();}
  check(prev.withReservedSpis(Integer.MIN_VALUE,-1).headerValue().contains("spi-c=2147483648;spi-s=4294967295"));
  for(int fail=1;fail<=8;fail++) {IpSecManager.reset();IpSecManager.failAt=fail;IpsecHelper.IpsecResult reserved=null;
   try{reserved=IpsecHelper.reserveInbound(ctx,local,null);IpsecHelper.setupTransportMode(ctx,local,local,60001,60000,reserved.inSpi.getSpi(),reserved.inSpiS.getSpi(),new byte[16],IntegrityAlgorithm.HMAC_MD5_96,reserved);}
   catch(Exception expected){
    // A failed set-up leaves exactly the reservation, which stays with its owner.
    for(var x:IpSecManager.transforms)check(x.closed);
    for(var x:IpSecManager.spis)check(x.closed!=(reserved!=null&&(x==reserved.inSpi||x==reserved.inSpiS)));
    if(reserved!=null)reserved.close();closed();}
   if(reserved!=null)reserved.close();closed();}
  for(int kind=0;kind<3;kind++) {
   IpSecManager.reset();var bound=IpsecHelper.reserveInbound(ctx,local,null);boolean rejected=false;
   try{IpsecHelper.setupTransportMode(ctx,local,local,kind==0?0:60001,60000,bound.inSpi.getSpi()+(kind==1?123:0),bound.inSpiS.getSpi(),new byte[16],kind==2?null:IntegrityAlgorithm.HMAC_MD5_96,bound);}catch(IllegalArgumentException e){rejected=true;}
   check(rejected);check(IpSecManager.actions==2);bound.close();closed();
  }
  IpSecManager.reset();var reservation=IpsecHelper.reserveInbound(ctx,local,null);int c=reservation.inSpi.getSpi(),s=reservation.inSpiS.getSpi();
  var result=IpsecHelper.setupTransportMode(ctx,local,local,60001,60000,c,s,new byte[16],IntegrityAlgorithm.HMAC_SHA_1_96,reservation);IpSecManager.closeThrow=0;result.close();closed();result.close();
  IpSecManager.reset();reservation=IpsecHelper.reserveInbound(ctx,local,null);var offer=SecurityClientOffer.initial(new Random(4)).withReservedSpis(reservation.inSpi.getSpi(),reservation.inSpiS.getSpi());
  var provider=new HamelinPortsAkaProviderImpl(ctx,0,offer,local,local,"synthetic",reservation);EspRoutingFix.fail=true;
  check(provider.onAuthChallenge(new byte[16],new byte[16],60000,60001,6200,6201,"hmac-md5-96")==null);closed();check(EspRoutingFix.removes==1);provider.close();
  refreshLifecycle(ctx,local,"hmac-md5-96");
  refreshLifecycle(ctx,local,"hmac-sha-1-96");
  var budget=new RefreshPolicy.SecurityRetryBudget();RegistrationState state=new RegistrationState();state.setRunning(true);long now=1000;state.beginFresh(now);long[] delays={2000,8000,30000};
  for(long delay:delays){check(budget.next(now,0)==delay);state.scheduleSecurityRetry(now,delay);check(RefreshPolicy.decide(state,now+delay-1)==RefreshPolicy.Action.REARM);check(RefreshPolicy.decide(state,now+delay)==RefreshPolicy.Action.FRESH);now+=delay;state.beginFresh(now);}
  check(budget.next(now,0)==-1);state.scheduleLongTail(now);check(RefreshPolicy.decide(state,now+1000)==RefreshPolicy.Action.REARM);check(RefreshPolicy.decide(state,now+1800000)==RefreshPolicy.Action.FRESH);
  budget.success();check(budget.next(now,9)==9000);check(budget.attempts()==1);
  check(!android.util.Log.all.contains("60000")&&!android.util.Log.all.contains("2000000"));
  System.out.println("PASS security_registration reservations=OWNED rollback=ALL_FAILURE_STEPS retry=2_8_30 bounded=3 unsigned=VALID logs=ENUM_COUNTS refresh=SWITCH_RETIRE_ABANDON_CLOSE");
 }
}'''
files=['net/IntegrityAlgorithm.java','net/IpsecHelper.java','net/SaParameters.java','net/SaTransaction.java','sip/SecurityClientOffer.java','sip/HamelinPortsAkaProviderImpl.java','sip/AkaProvider.java','sip/AkaResult.java','reg/RefreshPolicy.java','reg/RegistrationState.java','reg/RegistrationSnapshot.java','reg/OutgoingGate.java']
sources={str(app/'src/org/hamelinports/ims'/f):(app/'src/org/hamelinports/ims'/f).read_text() for f in files}
def run(mutation=None):
 with tempfile.TemporaryDirectory(prefix='r25-security-java-') as td:
  t=Path(td)
  for name,text in stubs.items():p=t/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
  for name,text in sources.items():
   if mutation and name.endswith(mutation[0]):assert text.count(mutation[1])==1;text=text.replace(mutation[1],mutation[2])
   p=t/Path(name).relative_to(app/'src');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
  (t/'SecurityRegistrationTest.java').write_text(program)
  s=subprocess.run(['javac','-d',str(t/'classes'),*[str(p) for p in t.rglob('*.java')]],capture_output=True,text=True);assert s.returncode==0,s.stderr
  return subprocess.run(['java','-cp',str(t/'classes'),'SecurityRegistrationTest'],capture_output=True,text=True)
if __name__ == "__main__":
 p=argparse.ArgumentParser();p.add_argument('--mutants',action='store_true');a=p.parse_args()
 s=run();assert s.returncode==0,s.stderr;print(s.stdout,end='')
 if a.mutants:
  cases=[('reservation-leak','IpsecHelper.java','try (SaTransaction tx = new SaTransaction()) {\n                IpSecManager.SecurityParameterIndex spiC =','SaTransaction tx = new SaTransaction(); {\n                IpSecManager.SecurityParameterIndex spiC ='),('partial-sa-leak','IpsecHelper.java','try (SaTransaction tx = new SaTransaction()) {\n            // Outbound','SaTransaction tx = new SaTransaction(); {\n            // Outbound'),('close-skip-rest','SaTransaction.java','failures++;','failures++;\n                break;'),('reservation-unbound','IpsecHelper.java','reservation.inSpi.getSpi() != ueSpiC','false'),('retry-infinite','RefreshPolicy.java','if(used>=DELAYS.length)return -1;','if(used>=DELAYS.length)used=0;'),('retry-floor-restored','RegistrationState.java','mSecurityRetryPending?0:RefreshPolicy.freshFloorMs(mLastFreshMs)','RefreshPolicy.freshFloorMs(mLastFreshMs)'),('unsigned-signed','SecurityClientOffer.java','Integer.toUnsignedString(spiC)','Integer.toString(spiC)')]
  cases += [
   ('abandon-leaks','HamelinPortsAkaProviderImpl.java','mPendingRefresh.close();',''),
   ('retire-during-call','HamelinPortsAkaProviderImpl.java','if (callActive) return 0;',''),
   ('drain-ignored','HamelinPortsAkaProviderImpl.java','if (nowMs >= refresh.notBeforeMs)','if (true)'),
   ('switch-skips-retirement','HamelinPortsAkaProviderImpl.java',
    'mRetiringRefreshes.add(new RetiringRefresh(mActiveRefresh, nowMs + REFRESH_SA_DRAIN_MS));',''),
   ('close-leaks-active','HamelinPortsAkaProviderImpl.java','mActiveRefresh.close();',''),
   ('close-leaks-retiring','HamelinPortsAkaProviderImpl.java',
    'for (RetiringRefresh refresh : mRetiringRefreshes) refresh.pair.close();',''),
   ('install-leaks-partial-pair','IpsecHelper.java','try (SaTransaction tx = new SaTransaction()) {\n            IpSecTransform inTransform = tx.add(','SaTransaction tx = new SaTransaction(); {\n            IpSecTransform inTransform = tx.add('),
   ('install-failure-leaks-pending','HamelinPortsAkaProviderImpl.java','pending.close();\n            return -1;','return -1;'),
   ('current-offer-stale','HamelinPortsAkaProviderImpl.java','mActiveRefreshOffer = offer;',''),
   ('close-skips-ik-wipe','HamelinPortsAkaProviderImpl.java','Arrays.fill(mRefreshIk, (byte) 0);',''),
   ('second-aka-accepted','HamelinPortsAkaProviderImpl.java',' || mRefreshIk != null',''),
   ('no-early-close','HamelinPortsAkaProviderImpl.java','mRetiringRefreshes.size() > 1','false && mRetiringRefreshes.size() > 1'),
   ('keeps-two-previous-pairs','HamelinPortsAkaProviderImpl.java','mRetiringRefreshes.size() > 1','mRetiringRefreshes.size() > 2'),
   ('key-aliased','HamelinPortsAkaProviderImpl.java','mRefreshIk = aka.ik.clone();','mRefreshIk = aka.ik;'),
  ]
  for label,file,before,after in cases:
   # second-aka-accepted: the reservation's "SAs already built" guard throws and closes the provider.
   s=run((file,before,after));assert s.returncode!=0 and ("AssertionError" in s.stderr or label in ("close-skip-rest","second-aka-accepted")),(label,s.stderr)
  print(json.dumps(dict(result='PASS',mutants_killed=len(cases))))
