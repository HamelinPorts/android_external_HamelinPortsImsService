#!/usr/bin/env python3
"""Compile real finite encoder, pacer, RTP boundary and parcel decode fragments."""
from pathlib import Path
import subprocess,tempfile
APP=Path(__file__).resolve().parents[1];ROOT=APP.parents[2]
CORE=ROOT/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core'
def fragment(s,marker):
 start=s.index(marker);o=s.index('{',start);e=o+1;depth=1
 while depth:depth+=(s[e]=='{')-(s[e]=='}');e+=1
 return s[start:e]
enc=(CORE/'audio/nodes/DtmfEncoderNode.cpp').read_text();sender=(CORE/'audio/nodes/DtmfSenderNode.cpp').read_text();rtp=(CORE/'nodes/RtpEncoderNode.cpp').read_text();manager=(CORE/'audio/AudioManager.cpp').read_text()
methods='\n'.join(fragment(enc,m) for m in ['uint32_t DtmfEncoderNode::calculateDtmfDuration','bool DtmfEncoderNode::SendDTMFEvent','bool DtmfEncoderNode::convertSignal','uint32_t DtmfEncoderNode::MakeDTMFPayload'])
methods+='\n'+fragment(sender,'void DtmfSenderNode::ProcessData()')+'\n'+fragment(rtp,'void RtpEncoderNode::ProcessAudioData(')
parcel=fragment(manager,'case kAudioSendDtmf:')
prefix=r'''
#include <cstdint>
#include <vector>
#include <deque>
#include <list>
#include <mutex>
#include <stdexcept>
#include <iostream>
#include <cstring>
#define IMLOGD0(...) do{}while(0)
#define IMLOGD1(...) do{}while(0)
#define IMLOGE0(...) do{}while(0)
#define IMLOGE1(...) do{}while(0)
#define IMLOGD_PACKET3(...) do{}while(0)
#define BUNDLE_DTMF_DATA_MAX 32
#define DTMF_MINIMUM_DURATION 40
using ImsMediaSubType=int;
enum {MEDIASUBTYPE_DTMFSTART,MEDIASUBTYPE_DTMFEND,MEDIASUBTYPE_DTMF_PAYLOAD,MEDIASUBTYPE_RTPPAYLOAD,kRtpDataTypeNormal,kCollectPacketInfo,kStreamRtpTx};
int checks=0;void check(bool b){checks++;if(!b)throw std::runtime_error("packet contract assertion "+std::to_string(checks));}
struct ImsMediaTimer{static uint32_t now;static uint32_t GetTimeInMilliSeconds(){return now;}};uint32_t ImsMediaTimer::now=1000;
struct Payload{int subtype;std::vector<uint8_t> bytes;uint32_t timestamp;bool mark;};std::deque<Payload> queue;
struct DtmfEncoderNode {
 uint32_t mPtime=20,mAudioFrameDuration,mRetransmitDuration=40,mVolume=10;
 uint32_t calculateDtmfDuration(uint32_t);bool SendDTMFEvent(uint8_t,uint32_t);bool convertSignal(uint8_t,uint8_t&);uint32_t MakeDTMFPayload(uint8_t*,uint8_t,bool,uint8_t,uint32_t);
 void SendDataToRearNode(int sub,uint8_t* p,uint32_t n,uint32_t ts,bool mark,uint32_t){queue.push_back({sub,p?std::vector<uint8_t>(p,p+n):std::vector<uint8_t>{},ts,mark});}
};
struct Captured{uint32_t pt,ts,diff,at;bool marker;std::vector<uint8_t> bytes;};
struct RtpSink{std::vector<Captured> packets;void SendRtpPacket(uint32_t pt,uint8_t* p,uint32_t n,uint32_t ts,bool mark,uint32_t diff,void* ext=nullptr){packets.push_back({pt,ts,diff,ImsMediaTimer::now,mark,{p,p+n}});}};
struct RtpPacket{int rtpDataType;};struct Callback{void SendEvent(int,int,uint64_t p){delete reinterpret_cast<RtpPacket*>(p);}};
struct RtpEncoderNode{
 std::mutex mMutex;bool mDtmfMode=false,mMark=false;uint32_t mDtmfTimestamp=0,mPrevTimestamp=980,mSamplingRate=16,mRtpTxDtmfPayload=113,mRtpPayloadTx=96;
 std::list<int> mListRtpExtension;Callback cb;Callback* mCallback=&cb;RtpSink sink;RtpSink* mRtpSession=&sink;
 void ProcessAudioData(ImsMediaSubType,uint8_t*,uint32_t,uint32_t);
};
struct DtmfSenderNode{
 uint32_t mNextTime=0,mPrevTime=0,mPtime=20;RtpEncoderNode* rear;
 bool GetData(int* s,uint8_t** p,uint32_t* n,uint32_t* ts,bool* mark,void*,void* =nullptr){if(queue.empty())return false;auto& q=queue.front();*s=q.subtype;*p=q.bytes.data();*n=q.bytes.size();*ts=q.timestamp;*mark=q.mark;return true;}
 void DeleteData(){queue.pop_front();}void ProcessData();
 void SendDataToRearNode(int s,uint8_t* p,uint32_t n,uint32_t ts,bool mark,uint32_t){rear->ProcessAudioData(s,p,n,ts);}
};
struct Parcel{std::vector<int> fields;size_t pos=0;char readByte(){return fields.at(pos++);}int32_t readInt32(){return fields.at(pos++);}};
struct EventParamDtmf{char digit;int duration;EventParamDtmf(char c,int d):digit(c),duration(d){}};
struct ImsMediaEventHandler{static EventParamDtmf* received;static void SendEvent(const char*,int,int,uint64_t p){received=reinterpret_cast<EventParamDtmf*>(p);}};EventParamDtmf* ImsMediaEventHandler::received=nullptr;
void decode(Parcel& parcel){int nMsg=107,sessionId=1;PARCEL}
'''
main=r'''
int main(){try{
 for(int speechRate:{8,16})for(int rate:{8,16})for(char digit:std::string("0123456789*#")){
  DtmfEncoderNode e;e.mAudioFrameDuration=rate*20;RtpEncoderNode r;DtmfSenderNode pacer;pacer.rear=&r;
  // Characterize unchanged r16: the event starts 20 ms after prior speech.
  // The header step uses the speech clock; payload duration uses the event clock.
  const uint32_t eventStartMs=ImsMediaTimer::now;
  r.mSamplingRate=speechRate;r.mPrevTimestamp=eventStartMs-20;
  const uint32_t expectedStartStep=speechRate==8?160:320;
  uint8_t code;check(e.convertSignal(digit,code));check(code==(digit>='0'&&digit<='9'?digit-'0':digit=='*'?10:11));
  e.SendDataToRearNode(MEDIASUBTYPE_DTMFSTART,nullptr,0,0,false,0);check(e.SendDTMFEvent(code,100));e.SendDataToRearNode(MEDIASUBTYPE_DTMFEND,nullptr,0,0,false,0);
  while(!queue.empty()){pacer.ProcessData();ImsMediaTimer::now+=5;}
  check(!r.mDtmfMode);check(r.sink.packets.size()==7);
  const auto& first=r.sink.packets.front();
  check(first.ts==eventStartMs&&first.diff==expectedStartStep);
  int finals=0;uint32_t duration=0;auto ts=first.ts;
  for(size_t i=0;i<r.sink.packets.size();i++){
   const auto& p=r.sink.packets[i];check(p.pt==113&&p.bytes.size()==4&&p.bytes[0]==code);check(p.ts==ts&&p.marker==(i==0));
   check((p.bytes[1]&0x40)==0&&(p.bytes[1]&0x3f)==10);uint32_t ticks=(p.bytes[2]<<8)|p.bytes[3];check(ticks>=duration&&ticks<=100*rate);
   if(p.bytes[1]&0x80){++finals;check(ticks==100*rate);}else check(ticks>duration);duration=ticks;
   if(i){check(p.diff==0);check(p.at-r.sink.packets[i-1].at==20);}
  }
  check(finals==3&&duration==100*rate);
  uint8_t speech[1]={0};r.ProcessAudioData(MEDIASUBTYPE_RTPPAYLOAD,speech,1,ImsMediaTimer::now);check(r.sink.packets.back().pt==96);
 }
 for(char key:std::string("0123456789*#")){
  Parcel p{{int(key),100}};decode(p);auto* event=ImsMediaEventHandler::received;check(p.pos==2&&event->digit==key&&event->duration==100);delete event;
 }
 std::cout<<"PASS finite payload/pacer/RTP-boundary and parcel assertions="<<checks<<"\n";
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
'''
# The parcel block's case label is removed; its production reads/dispatch remain.
parcel=parcel[parcel.index('{'):]
mutants={
 'event-start-step-zero':('methods','mPrevTimestamp = timestamp;\n            timestampDiff = timeDiff * mSamplingRate;','mPrevTimestamp = timestamp;\n            timestampDiff = 0;'),
 'event-start-step-doubled':('methods','mPrevTimestamp = timestamp;\n            timestampDiff = timeDiff * mSamplingRate;','mPrevTimestamp = timestamp;\n            timestampDiff = 2 * timeDiff * mSamplingRate;'),
 'duration-uses-wrong-clock':('methods','mAudioFrameDuration / mPtime','8'),
 'end-bit-omitted':('methods','pbPayload[1] = 0x80;','pbPayload[1] = 0;'),
 'final-redundancy-lost':('methods','nPeriod <= nDTMFRetransmitDuration','nPeriod < nDTMFRetransmitDuration'),
 'duration-byte-order-swapped':('methods','pbPayload[2] = (nPeriod >> 8) & 0xFF;','pbPayload[2] = nPeriod & 0xFF;'),
 'pacer-ignored':('methods','if (mNextTime &&','if (false && mNextTime &&'),
 'rtp-uses-speech-payload':('methods','mRtpTxDtmfPayload, data','mRtpPayloadTx, data'),
 'event-timestamp-advances':('methods','mDtmfTimestamp, mMark, timestampDiff','timestamp, mMark, timestampDiff'),
 'speech-not-restored':('methods','mDtmfMode = false;','mDtmfMode = true;'),
 'parcel-read-order-reversed':('parcel','const char digit = parcel.readByte();\n            const int32_t duration = parcel.readInt32();','const int32_t duration = parcel.readInt32();\n            const char digit = parcel.readByte();'),
}
def run(m=None):
 with tempfile.TemporaryDirectory(prefix='dtmf-packets-') as tmp:
  d=Path(tmp);parts=dict(methods=methods,parcel=parcel)
  if m:assert m[1] in parts[m[0]];parts[m[0]]=parts[m[0]].replace(m[1],m[2])
  (d/'probe.cpp').write_text(prefix.replace('PARCEL',parts['parcel'])+parts['methods']+main)
  p=subprocess.run(['g++','-std=c++17','-O0',str(d/'probe.cpp'),'-o',str(d/'probe')],capture_output=True,text=True);assert p.returncode==0,p.stderr
  p=subprocess.run([str(d/'probe')],capture_output=True,text=True);assert p.returncode in [0,1],p.stderr;return p
p=run();assert p.returncode==0,p.stderr;print(p.stdout.strip())
for n,m in mutants.items():
 p=run(m);assert p.returncode==1,'mutation survived: '+n;print('CAUGHT:',n)
print('PASS finite packet/parcel mutation controls='+str(len(mutants)))
