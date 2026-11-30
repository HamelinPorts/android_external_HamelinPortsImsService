#!/usr/bin/env python3
"""Hardware-free production allocator/meter/session-key controls and isolated mutants."""
from pathlib import Path
import subprocess,tempfile,os,re,json,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path(__file__).resolve().parents[4]
APP=ROOT/'packages/apps/HamelinPortsImsService'
MEDIA=ROOT/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia'
checks=0;mutants=[]
def run(args,cwd=None):
 return subprocess.run([str(x) for x in args],cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def good(p):
 global checks
 assert p.returncode==0,p.stderr[-3000:];checks+=1
JAVA=r'''
package org.hamelinports.ims;
import java.net.*;import java.io.*;import java.util.*;
public class PairTest {
 static void check(boolean b){if(!b)throw new AssertionError();}
 static class S extends DatagramSocket {
  int port;boolean closed=false;
  S(int p)throws Exception{super((SocketAddress)null);port=p;}
  public int getLocalPort(){return port;}
  public void close(){closed=true;super.close();}
 }
 static class F implements AudioSocketPair.Factory {
  List<S> opened=new ArrayList<>();int calls=0,collisions=0;boolean odd=false;
  public DatagramSocket open(InetAddress address,int port)throws IOException{
   calls++;
   if(port!=0 && collisions-->0)throw new BindException();
   try{S s=new S(port==0?(odd?4001:4000):port);opened.add(s);return s;}catch(Exception e){throw new IOException(e);}
  }
 }
 public static void main(String[] args)throws Exception{
  InetAddress address=InetAddress.getLoopbackAddress();
  F f=new F();List<DatagramSocket> bound=new ArrayList<>();
  AudioSocketPair a=AudioSocketPair.allocate(address,bound::add,f);
  check(a.rtcp.getLocalPort()==a.rtp.getLocalPort()+1);check(bound.equals(Arrays.asList(a.rtp,a.rtcp)));
  check(!((S)a.rtp).closed && !((S)a.rtcp).closed);a.rtp.close();a.rtcp.close();
  check(((S)a.rtp).closed && ((S)a.rtcp).closed);
  F c=new F();c.collisions=2;AudioSocketPair b=AudioSocketPair.allocate(address,s->{},c);
  check(c.calls==6 && c.opened.get(0).closed && c.opened.get(1).closed);
  check(!((S)b.rtp).closed);b.rtp.close();b.rtcp.close();
  F exhausted=new F();exhausted.collisions=1000;
  try{AudioSocketPair.allocate(address,s->{},exhausted);throw new AssertionError();}catch(IOException expected){}
  check(exhausted.calls==2*AudioSocketPair.MAX_ATTEMPTS && exhausted.opened.stream().allMatch(s->s.closed));
  F odd=new F();odd.odd=true;
  try{AudioSocketPair.allocate(address,s->{},odd);throw new AssertionError();}catch(IOException expected){}
  check(odd.calls==AudioSocketPair.MAX_ATTEMPTS && odd.opened.stream().allMatch(s->s.closed));
  for(int fail=1;fail<=2;++fail){F fault=new F();int[] n={0};final int at=fail;
   try{AudioSocketPair.allocate(address,s->{if(++n[0]==at)throw new IOException();},fault);throw new AssertionError();}catch(IOException expected){}
   check(fault.calls==2 && fault.opened.stream().allMatch(s->s.closed));
  }
  try{AudioSocketPair.allocate(null,address);throw new AssertionError();}catch(IOException expected){}
  F own=new F();AudioSocketPair p=AudioSocketPair.allocate(address,s->{},own),q=AudioSocketPair.allocate(address,s->{},own);
  p.rtp.close();p.rtcp.close();check(!((S)q.rtp).closed && !((S)q.rtcp).closed);q.rtp.close();q.rtcp.close();
  android.net.Network net=new android.net.Network();AudioSocketPair real=AudioSocketPair.allocate(net,address);
  check(net.count==2 && real.rtcp.getLocalPort()==real.rtp.getLocalPort()+1);real.rtp.close();real.rtcp.close();
  System.out.println("allocator adjacency, binding, collision, exhaustion, ownership PASS");
 }
}'''
with tempfile.TemporaryDirectory(prefix='ims-r20-host-') as d:
 t=Path(d); (t/'android/net').mkdir(parents=True)
 (t/'android/net/Network.java').write_text('package android.net; public class Network {public int count=0;public void bindSocket(java.net.DatagramSocket s)throws java.io.IOException{count++;}}')
 (t/'PairTest.java').write_text(JAVA)
 alloc=(APP/'src/org/hamelinports/ims/AudioSocketPair.java').read_text()
 def java_test(body):
  (t/'AudioSocketPair.java').write_text(body)
  p=run(['javac','-d',t,t/'android/net/Network.java',t/'AudioSocketPair.java',t/'PairTest.java'])
  assert p.returncode==0,p.stderr[-2000:]
  return run(['java','-ea','-cp',t,'org.hamelinports.ims.PairTest'])
 good(java_test(alloc))
 for label,old,new in [
  ('adjacency','factory.open(address, port + 1)','factory.open(address, 0)'),
  ('bind-rtp','binder.bind(rtp);',''),('bind-rtcp','binder.bind(rtcp);',''),
  ('close-rtp','if (rtp != null) rtp.close();',''),('close-rtcp','if (rtcp != null) rtcp.close();',''),
  ('retry-bound','attempt < MAX_ATTEMPTS','attempt < MAX_ATTEMPTS - 1'),
  ('parity','(port & 1) != 0','false')]:
  assert alloc.count(old)==1,label
  assert java_test(alloc.replace(old,new)).returncode!=0,label;mutants.append(label)
 header=(MEDIA/'core/include/AudioUplinkMeter.h').read_text()
 test=APP/'tests/host/native/audio_uplink_meter_test.cpp'
 def native(body):
  (t/'AudioUplinkMeter.h').write_text(body.replace('private:', 'public:'))
  p=run(['g++','-std=c++17','-O1','-pthread','-Wall','-Wextra','-Werror','-I',t,test,'-o',t/'meter'])
  assert p.returncode==0,p.stderr[-2000:]
  return run([t/'meter'])
 good(native(header))
 for label,old,new in [
  ('pcm','capture.frames.fetch_add(frames)','capture.frames.fetch_add(0)'),('energy','energy += sample * sample','energy += 0'),
  ('zeros','z += sample == 0','z += sample != 0'),('histogram','capture.types[ft].fetch_add(1)','capture.types[1].fetch_add(1)'),
  ('encoder-bytes','capture.bytes.fetch_add(size)','capture.bytes.fetch_add(0)'),('writer-count','++w.packets','w.packets += 0'),
  ('payload-octets','w.payloadOctets += size - offset - padding','w.payloadOctets += size'),
  ('rtp-csrc-length','size_t offset = 12 + 4 * (data[0] & 15)','size_t offset = 12'),
  ('rtp-extension-length','offset += extension','offset += 4'),
  ('rtp-padding-length','? data[size-1] : 0','? 0 : 0'),
  ('mute-state','route = device; muted = mute','route = device; muted = mute == 1 ? 0 : mute'),
  ('writer-failure','if (result < 0 || size != static_cast<size_t>(result))','if (false)'),
  ('sr-source','hasSource && u32(p+4) == localSource','hasSource'),
  ('rr-source','hasSource && u32(b) == localSource','hasSource'),
  ('sr-growth','w.srPackets += uint32_t(packets - srPackets)','w.srPackets += 0'),
  ('rr-growth','w.rrSequence += uint32_t(seq - rrSeq)','w.rrSequence += 0'),
  ('report-bounds','if (n < 4 || n > size - pos) return','if (n < 4) return'),
  ('generation-reset','srBaseline = rrBaseline = false','srBaseline = rrBaseline = true'),
  ('rate-limit','now - last < 5000','now - last < 1000'),
  ('window-reset','w = Window{}','/* no reset */'),
  ('capture-counter-delta','previousCapture = totals','/* no baseline */'),
  ('capture-mutex','CaptureActivity activity(*this);\n        capture.frames','std::lock_guard<std::mutex> guard(lock);\n        CaptureActivity activity(*this);\n        capture.frames'),
  ('encoder-mutex','CaptureActivity activity(*this);\n        if (config)','std::lock_guard<std::mutex> guard(lock);\n        CaptureActivity activity(*this);\n        if (config)'),
  ('evs-histogram','if (codec == UNSUPPORTED)','if (false)'),
  ('rr-delta-valid','unsigned(w.rrDeltas != 0)','unsigned(w.rrMatch != 0)')]:
  assert header.count(old)==1,label
  result=native(header.replace(old,new));assert result.returncode!=0,label;mutants.append(label)
 # Compile the actual production key selection and reference lifecycle, with only the RTP service stubbed.
 (t/'AudioUplinkMeter.h').write_text(header)
 source=(MEDIA/'core/IRtpSession.cpp').read_text()
 def function(start,end):return source[source.index(start):source.index(end,source.index(start))]
 keycode=function('IRtpSession* IRtpSession::GetInstance(', 'IRtpSession::IRtpSession(')
 match=function('bool IRtpSession::isSameInstance(', 'void IRtpSession::SetRtpEncoderListener')
 stub='''#include <list>\n#include <cassert>\n#define IMLOGD1(...)\n#define IMLOGD2(...)\n#define IMLOGI0(...)\nusing ImsMediaType=int;struct RtpAddress{int port;bool operator==(const RtpAddress&o)const{return port==o.port;}};void IMS_RtpSvc_Initialize(){}void IMS_RtpSvc_Deinitialize(){}\nclass IRtpSession{public:static std::list<IRtpSession*>mListRtpSession;int mMediaType;RtpAddress mLocalAddress,mPeerAddress;unsigned refs=0;IRtpSession(int t,RtpAddress l,RtpAddress p):mMediaType(t),mLocalAddress(l),mPeerAddress(p){}static IRtpSession*GetInstance(ImsMediaType,const RtpAddress&,const RtpAddress&);static void ReleaseInstance(IRtpSession*);bool isSameInstance(ImsMediaType,const RtpAddress&,const RtpAddress&);void increaseRefCounter(){++refs;}void decreaseRefCounter(){--refs;}unsigned getRefCounter(){return refs;}int getMediaType(){return mMediaType;}};std::list<IRtpSession*>IRtpSession::mListRtpSession;\n'''
 main='''int main(){auto*a=IRtpSession::GetInstance(0,{4000},{5000});auto*old=IRtpSession::GetInstance(0,{4101-1},{5000});assert(a!=old);IRtpSession::ReleaseInstance(old);auto*b=IRtpSession::GetInstance(0,{4001-1},{5000});assert(a==b);auto*c=IRtpSession::GetInstance(0,{4000},{5000});assert(a==c);IRtpSession::ReleaseInstance(b);b=IRtpSession::GetInstance(0,{4001-1},{5000});assert(a==b);auto*other=IRtpSession::GetInstance(0,{4200},{5000});assert(a!=other);IRtpSession::ReleaseInstance(a);IRtpSession::ReleaseInstance(b);IRtpSession::ReleaseInstance(c);IRtpSession::ReleaseInstance(other);assert(IRtpSession::mListRtpSession.empty());}'''
 graph=(MEDIA/'core/audio/AudioStreamGraphRtcp.cpp').read_text()
 base=re.search(r'RtpAddress localAddress\(localIp, (.+)\);',graph).group(1)
 assert 'SetLocalAddress(localAddress)' in graph
 main=main.replace('4101-1','rtcpBase(4101)').replace('4001-1','rtcpBase(4001)')
 def keytest(expression):
  (t/'key.cpp').write_text(stub+keycode+match+'int rtcpBase(int localPort){return '+expression+';}'+main)
  p=run(['g++','-std=c++17',t/'key.cpp','-o',t/'key'])
  return p if p.returncode else run([t/'key'])
 good(keytest(base))
 assert keytest('localPort').returncode!=0;mutants.append('rtcp-base-not-minus-one')


 # Execute the production sender-count/header population and RTP statistics updates.
 protocol=(MEDIA/'protocol/rtp/core/RtpSession.cpp').read_text()
 srbody=protocol[protocol.index('eRTP_STATUS_CODE RtpSession::populateSrpacket('):protocol.index('RtpDt_Void RtpSession::cleanUtlReceiverList()')]
 report=protocol[protocol.index('eRTP_STATUS_CODE RtpSession::populateReportPacket('):protocol.index('    std::list<RtpReceiverInfo*>* pobjTmpRcvrList')]
 report+='    return RTP_FAILURE;\n}\n'
 count=protocol[protocol.index('    // update statistics\n    m_uiRtpSendPktCount++;'):protocol.index('    return RTP_SUCCESS;\n}  // createRtpPacket')]
 prefix=r'''#include <AudioUplinkMeter.h>
#include <list>
#include <cassert>
#define IN
#define OUT
using RtpDt_UInt32=uint32_t;using RtpDt_UChar=uint8_t;using eRtp_Bool=bool;using eRTP_STATUS_CODE=int;
constexpr int RTP_SUCCESS=0,RTP_FAILURE=1,RTP_ZERO=0,RTP_TWO=2,RTCP_RR=201,RTCP_SR=200;
constexpr bool eRTP_TRUE=true,eRTP_FALSE=false;
struct tRTP_NTP_TIME{uint32_t m_uiNtpHigh32Bits=0,m_uiNtpLow32Bits=0;};
struct RtcpHeader{uint32_t source=0;void populateRtcpHeader(uint8_t,uint8_t,uint32_t s){source=s;}};
struct RtcpReportBlock{};
struct RtcpRrPacket{RtcpHeader hdr;std::list<RtcpReportBlock*> blocks;auto getRtcpHdrInfo(){return &hdr;}auto& getReportBlockList(){return blocks;}};
struct RtcpSrPacket{tRTP_NTP_TIME time;RtcpRrPacket rr;uint32_t packets=0,octets=0;auto getNtpTime(){return &time;}void setRtpTimestamp(uint32_t){}void setSendPktCount(uint32_t n){packets=n;}void setSendOctetCount(uint32_t n){octets=n;}auto getRrPktInfo(){return &rr;}};
struct Payload{uint32_t getLength(){return 28;}};
struct Timer{void setWeSent(int){}};
class RtpSession{public:uint32_t m_uiSsrc=42,m_uiRtpSendPktCount=0,m_uiRtpSendOctCount=0,m_curRtcpTimestamp=0;tRTP_NTP_TIME m_stCurNtpRtcpTs;Timer m_objTimerInfo;bool m_bRtpSendPkt=false;
eRTP_STATUS_CODE populateSrpacket(RtcpSrPacket*,RtpDt_UInt32);eRTP_STATUS_CODE populateReportPacket(RtcpRrPacket*,eRtp_Bool,RtpDt_UInt32);
void send(){Payload p;Payload*pobjPayload=&p;
'''
 suffix=r'''}};
static void put(uint8_t*p,uint32_t v){p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v;}
int main(){AudioUplinkMeter meter(0);RtpSession rtp;uint8_t packet[40]={0x80};put(packet+8,rtp.m_uiSsrc);
for(int i=0;i<2;++i){rtp.send();assert(rtp.m_bRtpSendPkt);meter.write(packet,40,40,0);RtcpSrPacket sr;assert(rtp.populateSrpacket(&sr,0)==RTP_SUCCESS);
assert(sr.rr.hdr.source==42);assert(sr.packets==unsigned(i+1) && sr.octets==unsigned((i+1)*28));uint8_t wire[28]={0x80,200,0,6};put(wire+4,sr.rr.hdr.source);put(wire+20,sr.packets);put(wire+24,sr.octets);meter.rtcp(wire,28,true);
uint8_t rr[32]={0x81,201,0,7};put(rr+8,42);put(rr+16,100+i);meter.rtcp(rr,32,false);}
auto s=meter.poll(5000);assert(s.find("sr_match=2 ")!=std::string::npos && s.find("sr_pkts=1 ")!=std::string::npos && s.find("sr_bytes=28 ")!=std::string::npos && s.find("rr_seq_delta=1")!=std::string::npos);}
'''
 def sender(srpart,reportpart,countpart):
  (t/'sender.cpp').write_text(prefix+countpart+suffix+srpart+reportpart)
  p=run(['g++','-std=c++17','-O0','-pthread','-I',t,t/'sender.cpp','-o',t/'sender'])
  return p if p.returncode else run([t/'sender'])
 good(sender(srbody,report,count))
 for label,part,old,new in [('sr-counter-source',0,'setSendPktCount(m_uiRtpSendPktCount)','setSendPktCount(0)'),('sr-octet-source',0,'setSendOctetCount(m_uiRtpSendOctCount)','setSendOctetCount(0)'),('sr-ssrc-source',1,'(RtpDt_UChar)RTCP_SR, m_uiSsrc','(RtpDt_UChar)RTCP_SR, 0'),('rtp-stats-growth',2,'m_uiRtpSendPktCount++','m_uiRtpSendPktCount += 0'),('rtp-octet-growth',2,'m_uiRtpSendOctCount += pobjPayload->getLength()','m_uiRtpSendOctCount += 0')]:
  parts=[srbody,report,count];assert parts[part].count(old)==1;parts[part]=parts[part].replace(old,new)
  assert sender(*parts).returncode!=0,label;mutants.append(label)
 # Integration controls: production MO/MT allocate once, advertise actual ports and retain call cleanup.
 for name in ['HamelinPortsCallSession','HamelinPortsIncomingCallSession']:
  s=(APP/f'src/org/hamelinports/ims/{name}.java').read_text()
  for anchor in ['AudioSocketPair.allocate(imsNet, bindAddr)','mRtpSocket = audioPair.rtp','mRtcpSocket = audioPair.rtcp','mRtpPort = mRtpSocket.getLocalPort()','mRtcpPort = mRtcpSocket.getLocalPort()','mRtpSocket.close()','mRtcpSocket.close()']:
   assert anchor in s,(name,anchor);checks+=1
  assert s.count('AudioSocketPair.allocate(')==1;checks+=1
 # Each real metering boundary must remain attached, without packet-category logging.
 for rel,anchor in [('core/audio/nodes/IAudioSourceNode.cpp','SetUplinkMeter(callback->GetAudioUplinkMeter())'),('core/audio/android/ImsMediaAudioSource.cpp','mUplinkMeter->pcm(buffer, readSize)'),('core/audio/android/ImsMediaAudioSource.cpp','mUplinkMeter->encoded(buf + info.offset'),('core/nodes/SocketWriterNode.cpp','meter->write(pData, nDataSize, result, error)'),('core/nodes/SocketWriterNode.cpp','meter->rtcp(pData, nDataSize, true)'),('core/nodes/RtcpDecoderNode.cpp','meter->rtcp(pData, nDataSize, false)'),('core/nodes/RtcpEncoderNode.cpp','meter->poll()')]:
  s=(MEDIA/rel).read_text();assert anchor in s;checks+=1
  # A removed production boundary must fail this independent wiring control.
  def attached(body):
   assert anchor in body
  try: attached(s.replace(anchor,'/* MUTATED_BOUNDARY */'))
  except AssertionError: mutants.append('boundary-'+rel.rsplit('/',1)[-1]+'-'+str(checks))
  else: raise AssertionError('boundary mutant survived')
 # Compile the actual socket-writer metering block with a real-format fake socket.
 writer=(MEDIA/'core/nodes/SocketWriterNode.cpp').read_text()
 block=writer[writer.index('    int result = mSocket->SendTo'):writer.index('\n}\n\nvoid SocketWriterNode::SetLocalFd')]
 before='''#include <AudioUplinkMeter.h>
#include <cerrno>
#include <cassert>
#include <memory>
struct Sock{int n=40;int err=0;int SendTo(uint8_t*,uint32_t){errno=err;return n;}};
struct Callback{std::shared_ptr<AudioUplinkMeter> meter=std::make_shared<AudioUplinkMeter>(0);auto GetAudioUplinkMeter(){return meter;}};
constexpr int kProtocolRtp=1,kProtocolRtcp=2;
struct Writer{Sock* mSocket;Callback* mCallback;int mProtocolType;void send(uint8_t* pData,uint32_t nDataSize){
'''
 after='''}};
int main(){Sock sock;Callback callback;Writer writer{&sock,&callback,kProtocolRtp};uint8_t p[40]={0x80};p[11]=42;
writer.send(p,40);sock.n=-1;sock.err=EAGAIN;writer.send(p,40);sock.err=ENETUNREACH;writer.send(p,40);sock.err=EACCES;writer.send(p,40);sock.err=EINVAL;writer.send(p,40);sock.n=1;writer.send(p,40);
auto s=callback.meter->poll(5000);assert(s.find("rtp_pkts=1 ")!=std::string::npos);assert(s.find("err_block=1 err_route=1 err_permission=1 err_other=1 err_short=1")!=std::string::npos);
writer.mProtocolType=kProtocolRtcp;sock.n=28;uint8_t sr[28]={0x80,200,0,6};sr[7]=42;sr[23]=1;sr[27]=28;writer.send(sr,28);sr[23]=2;sr[27]=56;writer.send(sr,28);
s=callback.meter->poll(10000);assert(s.find("sr_match=2 ")!=std::string::npos && s.find("sr_pkts=1 ")!=std::string::npos);}
'''
 (t/'writer.cpp').write_text(before+block+after)
 good(run(['g++','-std=c++17','-pthread','-I',t,t/'writer.cpp','-o',t/'writer']))
 good(run([t/'writer']))
 # Fail closed if the real capture path or its metering helpers acquire new blocking work.
 def body(text, marker):
  start=text.index('{',text.index(marker));depth=1;end=start+1
  while depth:
   depth += (text[end]=='{')-(text[end]=='}');end+=1
  return text[start:end]
 source=(MEDIA/'core/audio/android/ImsMediaAudioSource.cpp').read_text()
 capture_body=body(source,'ImsMediaAudioSource::run()')
 def capture_safe(text):
  assert not re.search(r'AudioSystem::|listAudioPorts|isMicrophoneMuted|SampleAudioUplinkInputState|std::vector|\bnew\b|\b(?:malloc|calloc|realloc)\s*\(',text)
  assert 'mUplinkMeter->pcm(buffer, readSize)' in text
 def meter_safe(text,marker):
  fragment=body(text,marker)
  assert not re.search(r'lock_guard|unique_lock|std::mutex|\.lock\(|std::vector|\bnew\b|\b(?:malloc|calloc|realloc)\s*\(',fragment)
 capture_safe(capture_body);meter_safe(header,'void pcm(');meter_safe(header,'void encoded(');checks+=3
 for label,changed in [('capture-binder-call',capture_body.replace('mUplinkMeter->pcm','android::AudioSystem::isMicrophoneMuted(nullptr); mUplinkMeter->pcm')),('capture-allocation',capture_body.replace('mUplinkMeter->pcm','std::vector<int> scratch(64); mUplinkMeter->pcm'))]:
  try: capture_safe(changed)
  except AssertionError: mutants.append(label)
  else: raise AssertionError(label)
 assert source.count('mUplinkMeter->inputStream(')==2
 timer=(MEDIA/'core/nodes/RtcpEncoderNode.cpp').read_text()
 assert 'SampleAudioUplinkInputState(*meter)' in body(timer,'void RtcpEncoderNode::ProcessTimer()')
 sampler=(MEDIA/'core/include/AudioUplinkInputState.h').read_text()
 assert not re.search(r'std::vector|\bnew\b|\b(?:malloc|calloc|realloc)\s*\(|mMutexUplink',sampler)
 checks+=3
 # Execute the real sampler against a fixed-capacity fake AudioSystem, with heap allocation denied.
 (t/'media').mkdir(exist_ok=True)
 (t/'media/AudioSystem.h').write_text(r'''
#pragma once
using audio_devices_t=int;
constexpr int AUDIO_PORT_ROLE_SOURCE=1,AUDIO_PORT_TYPE_DEVICE=2;
constexpr int AUDIO_DEVICE_IN_BLUETOOTH_SCO_HEADSET=3,AUDIO_DEVICE_IN_BUILTIN_MIC=4,AUDIO_DEVICE_IN_BACK_MIC=5,AUDIO_DEVICE_IN_WIRED_HEADSET=6,AUDIO_DEVICE_IN_USB_DEVICE=7,AUDIO_DEVICE_IN_USB_HEADSET=8;
struct audio_port_v7 {int id;struct{struct{audio_devices_t type;} device;} ext;};
namespace android {struct AudioSystem {
 inline static int muteCalls=0,portCalls=0,fail=0,capacity=1;
 inline static AudioUplinkMeter* change=nullptr;
 static int isMicrophoneMuted(bool* mute){++muteCalls;*mute=false;return fail;}
 static int listAudioPorts(int role,int type,unsigned* count,audio_port_v7* ports,unsigned* gen){
  if(role!=AUDIO_PORT_ROLE_SOURCE || type!=AUDIO_PORT_TYPE_DEVICE || *count!=16 || !ports) std::abort();
  ++portCalls;*count=capacity;*gen=1;
  if(capacity<=16){ports[0].id=8;ports[0].ext.device.type=AUDIO_DEVICE_IN_BLUETOOTH_SCO_HEADSET;}
  if(change)change->inputStream(7,9);
  return fail;
 }
};}
''')
 sampletest=r'''
#include <AudioUplinkInputState.h>
#include <cassert>
#include <cstdlib>
#include <new>
#include <regex>
static bool deny=false;
void* operator new(std::size_t n){if(deny)std::abort();if(void*p=std::malloc(n))return p;throw std::bad_alloc();}
void operator delete(void*p)noexcept{std::free(p);}void operator delete(void*p,std::size_t)noexcept{std::free(p);}
static int field(const std::string&s,const std::string&key){std::smatch m;assert(std::regex_search(s,m,std::regex("(?:^| )"+key+"=([0-9]+)")));return std::stoi(m[1]);}
int main(){using A=android::AudioSystem;AudioUplinkMeter m(0);m.inputStream(7,8);
 deny=true;int16_t pcm[4]={0,0,0,1};uint8_t amr[18]={4};
 m.pcm(pcm,4);m.encoded(amr,18,AudioUplinkMeter::AMR_WB,false);
 SampleAudioUplinkInputState(m,4999);assert(A::muteCalls==0 && A::portCalls==0);
 SampleAudioUplinkInputState(m,5000);assert(A::muteCalls==1 && A::portCalls==1);
 SampleAudioUplinkInputState(m,5001);assert(A::muteCalls==1 && A::portCalls==1);deny=false;
 auto s=m.poll(5000);assert(field(s,"source")==7 && field(s,"device")==2 && field(s,"mute")==0);
 A::capacity=17;deny=true;SampleAudioUplinkInputState(m,10000);deny=false;s=m.poll(10000);assert(field(s,"device")==0);
 A::capacity=1;A::fail=1;deny=true;SampleAudioUplinkInputState(m,15000);deny=false;s=m.poll(15000);assert(field(s,"device")==0 && field(s,"mute")==2);
 A::fail=0;A::change=&m;deny=true;SampleAudioUplinkInputState(m,20000);deny=false;s=m.poll(20000);assert(field(s,"device")==0 && field(s,"mute")==2);
 A::change=nullptr;m.inputStream(7,8);deny=true;SampleAudioUplinkInputState(m,25000);deny=false;s=m.poll(25000);assert(field(s,"device")==2);
 m.inputStream(7,9);s=m.poll(30000);assert(field(s,"device")==0 && field(s,"mute")==2);
}
'''
 (t/'sampler.cpp').write_text(sampletest)
 def sample_run(meter_source,sample_source):
  (t/'AudioUplinkMeter.h').write_text(meter_source)
  (t/'AudioUplinkInputState.h').write_text(sample_source)
  p=run(['g++','-std=c++17','-pthread','-I',t,t/'sampler.cpp','-o',t/'sampler'])
  assert p.returncode==0,p.stderr[-2000:]
  return run([t/'sampler'])
 good(sample_run(header,sampler))
 for label,old,new in [('sample-rate','now >= expected &&','true &&'),('sample-route-fence','identity == sampledIdentity','true'),('capture-helper-allocation','meter.captureWriters.fetch_add(1);','void* temporary = ::operator new(8); ::operator delete(temporary); meter.captureWriters.fetch_add(1);')]:
  assert old in header
  assert sample_run(header.replace(old,new),sampler).returncode!=0,label;mutants.append(label)
 print(json.dumps({'result':'PASS','controls':checks,'mutants_killed':len(mutants),'mutants':mutants}))
