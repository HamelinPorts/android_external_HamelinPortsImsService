#!/usr/bin/env python3
"""Actual Java reservation/provider/retry code with deterministic Android API spies."""
from pathlib import Path
import subprocess,tempfile,json,argparse
r=Path(__file__).resolve().parents[4];app=r/'packages/apps/HamelinPortsImsService'
p=argparse.ArgumentParser();p.add_argument('--mutants',action='store_true');a=p.parse_args()
stubs={
'android/util/Log.java':'''package android.util;public class Log {public static String all="";public static int i(String t,String m){all+=m;return 0;}public static int w(String t,String m){all+=m;return 0;}public static int e(String t,String m){all+=m;return 0;}}''',
'android/content/Context.java':'''package android.content;public class Context {public android.net.IpSecManager manager=new android.net.IpSecManager();public <T>T getSystemService(Class<T> c){return c.cast(manager);}}''',
'android/net/IpSecAlgorithm.java':'''package android.net;public class IpSecAlgorithm {public static final String AUTH_HMAC_MD5="md5",AUTH_HMAC_SHA1="sha1";public byte[] key;public IpSecAlgorithm(String alg,byte[] key,int trunc){if(trunc!=96||key.length!=(alg.equals("sha1")?20:16))throw new AssertionError("algorithm");this.key=key.clone();}}''',
'android/net/IpSecManager.java':'''package android.net;import java.util.*;import java.net.*;public class IpSecManager {public static int actions,failAt=-1,closeThrow=-1,serial;public static ArrayList<SecurityParameterIndex> spis=new ArrayList<>();public static ArrayList<IpSecTransform> transforms=new ArrayList<>();public static void step(){if(++actions==failAt)throw new IllegalStateException("injected");}public static void reset(){actions=0;failAt=-1;closeThrow=-1;serial=0;spis.clear();transforms.clear();}public static class SecurityParameterIndex implements AutoCloseable {int spi,id;public boolean closed;SecurityParameterIndex(int s){spi=s;id=serial++;spis.add(this);}public int getSpi(){return spi;}public void close(){closed=true;if(id==closeThrow)throw new IllegalStateException("close");}}public SecurityParameterIndex allocateSecurityParameterIndex(InetAddress a){step();return new SecurityParameterIndex(2000000+serial);}public SecurityParameterIndex allocateSecurityParameterIndex(InetAddress a,int requested){step();if(requested==0)throw new AssertionError("zero");return new SecurityParameterIndex(requested);}}''',
'android/net/IpSecTransform.java':'''package android.net;import android.content.Context;import java.net.*;public class IpSecTransform implements AutoCloseable {public boolean closed;public void close(){closed=true;}public static class Builder {public Builder(Context c){}public Builder setAuthentication(IpSecAlgorithm a){return this;}public IpSecTransform buildTransportModeTransform(InetAddress a,IpSecManager.SecurityParameterIndex s){IpSecManager.step();IpSecTransform t=new IpSecTransform();IpSecManager.transforms.add(t);return t;}}}''',
'org/hamelinports/ims/auth/AkaHelper.java':'''package org.hamelinports.ims.auth;import android.content.Context;public class AkaHelper {public static class Challenge {public byte[] rand,autn;public int spiC,spiS,portC,portS;public String alg;}public static class AkaResult {public byte[] res=new byte[8],ck=new byte[16],ik=new byte[16];}public static AkaResult runUsimAka(Context c,Challenge h){return new AkaResult();}}''',
'org/hamelinports/ims/net/EspRoutingFix.java':'''package org.hamelinports.ims.net;public class EspRoutingFix {public static int adds,removes;public static boolean fail;public static void addRule(String x){}public static void removeRule(String x){}public static void addXfrmPolicy(int s,String a,String b,int c,int d,int e,int f,int g,int h){adds++;if(fail)throw new IllegalStateException("policy");}public static void removeXfrmPolicy(int s,String a,String b,int c,int d,int e,int f){removes++;}}'''
}
program='''import org.hamelinports.ims.net.*;import org.hamelinports.ims.sip.*;import org.hamelinports.ims.reg.*;import android.net.*;import android.content.*;import java.net.*;import java.util.*;
public class SecurityRegistrationTest {
 static void check(boolean b){if(!b)throw new AssertionError("security registration");}
 static void closed(){for(var x:IpSecManager.spis)check(x.closed);for(var x:IpSecManager.transforms)check(x.closed);}
 public static void main(String[] args)throws Exception {
  Context ctx=new Context();InetAddress local=InetAddress.getLoopbackAddress();
  SecurityClientOffer prev=null;
  for(int cycle=0;cycle<5;cycle++){IpSecManager.reset();var reserved=IpsecHelper.reserveInbound(ctx,local,prev);var offer=SecurityClientOffer.fresh(new Random(cycle),prev).withReservedSpis(reserved.inSpi.getSpi(),reserved.inSpiS.getSpi());check(offer.spiC!=offer.spiS);if(prev!=null){check(offer.portC!=prev.portC&&offer.portS!=prev.portS);check(!prev.usesSpi(offer.spiC)&&!prev.usesSpi(offer.spiS));}prev=offer;reserved.close();closed();}
  check(prev.withReservedSpis(Integer.MIN_VALUE,-1).headerValue().contains("spi-c=2147483648;spi-s=4294967295"));
  for(int fail=1;fail<=8;fail++) {IpSecManager.reset();IpSecManager.failAt=fail;IpsecHelper.IpsecResult reserved=null;
   try{reserved=IpsecHelper.reserveInbound(ctx,local,null);IpsecHelper.setupTransportMode(ctx,local,local,60001,60000,reserved.inSpi.getSpi(),reserved.inSpiS.getSpi(),new byte[16],IntegrityAlgorithm.HMAC_MD5_96,reserved);}catch(Exception expected){closed();}closed();}
  for(int kind=0;kind<3;kind++) {
   IpSecManager.reset();var bound=IpsecHelper.reserveInbound(ctx,local,null);boolean rejected=false;
   try{IpsecHelper.setupTransportMode(ctx,local,local,kind==0?0:60001,60000,bound.inSpi.getSpi()+(kind==1?123:0),bound.inSpiS.getSpi(),new byte[16],kind==2?null:IntegrityAlgorithm.HMAC_MD5_96,bound);}catch(IllegalArgumentException e){rejected=true;}
   check(rejected);closed();check(IpSecManager.actions==2);
  }
  IpSecManager.reset();var reservation=IpsecHelper.reserveInbound(ctx,local,null);int c=reservation.inSpi.getSpi(),s=reservation.inSpiS.getSpi();
  var result=IpsecHelper.setupTransportMode(ctx,local,local,60001,60000,c,s,new byte[16],IntegrityAlgorithm.HMAC_SHA_1_96,reservation);IpSecManager.closeThrow=0;result.close();closed();result.close();
  IpSecManager.reset();reservation=IpsecHelper.reserveInbound(ctx,local,null);var offer=SecurityClientOffer.initial(new Random(4)).withReservedSpis(reservation.inSpi.getSpi(),reservation.inSpiS.getSpi());
  var provider=new HamelinPortsAkaProviderImpl(ctx,0,offer,local,local,"synthetic",reservation);EspRoutingFix.fail=true;
  check(provider.onAuthChallenge(new byte[16],new byte[16],60000,60001,6200,6201,"hmac-md5-96")==null);closed();check(EspRoutingFix.removes==1);provider.close();
  var budget=new RefreshPolicy.SecurityRetryBudget();RegistrationState state=new RegistrationState();state.setRunning(true);long now=1000;state.beginFresh(now);long[] delays={2000,8000,30000};
  for(long delay:delays){check(budget.next(now,0)==delay);state.scheduleSecurityRetry(now,delay);check(RefreshPolicy.decide(state,now+delay-1)==RefreshPolicy.Action.REARM);check(RefreshPolicy.decide(state,now+delay)==RefreshPolicy.Action.FRESH);now+=delay;state.beginFresh(now);}
  check(budget.next(now,0)==-1);state.scheduleLongTail(now);check(RefreshPolicy.decide(state,now+1000)==RefreshPolicy.Action.REARM);check(RefreshPolicy.decide(state,now+1800000)==RefreshPolicy.Action.FRESH);
  budget.success();check(budget.next(now,9)==9000);check(budget.attempts()==1);
  check(!android.util.Log.all.contains("60000")&&!android.util.Log.all.contains("2000000"));
  System.out.println("PASS security_registration reservations=OWNED rollback=ALL_FAILURE_STEPS retry=2_8_30 bounded=3 unsigned=VALID logs=ENUM_COUNTS");
 }
}'''
files=['net/IntegrityAlgorithm.java','net/IpsecHelper.java','sip/SecurityClientOffer.java','sip/HamelinPortsAkaProviderImpl.java','sip/AkaProvider.java','sip/AkaResult.java','reg/RefreshPolicy.java','reg/RegistrationState.java','reg/RegistrationSnapshot.java','reg/OutgoingGate.java']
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
s=run();assert s.returncode==0,s.stderr;print(s.stdout,end='')
if a.mutants:
 cases=[('reservation-leak','IpsecHelper.java','if(!keep)result.close();','if(false)result.close();'),('partial-sa-leak','IpsecHelper.java','if(!committed)result.close();','if(false)result.close();'),('close-skip-rest','IpsecHelper.java','Log.w(TAG,"IPSEC_CLEANUP outcome=RESOURCE_CLOSE_FAILED");','throw new IllegalStateException();'),('reservation-unbound','IpsecHelper.java','result.inSpi.getSpi()!=ueSpiC','false'),('retry-infinite','RefreshPolicy.java','if(used>=DELAYS.length)return -1;','if(used>=DELAYS.length)used=0;'),('retry-floor-restored','RegistrationState.java','mSecurityRetryPending?0:RefreshPolicy.freshFloorMs(mLastFreshMs)','RefreshPolicy.freshFloorMs(mLastFreshMs)'),('unsigned-signed','SecurityClientOffer.java','Integer.toUnsignedString(spiC)','Integer.toString(spiC)')]
 for label,file,before,after in cases:
  s=run((file,before,after));assert s.returncode!=0,label
 print(json.dumps(dict(result='PASS',mutants_killed=len(cases))))
