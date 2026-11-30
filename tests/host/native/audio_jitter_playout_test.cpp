#include <AudioJitterBuffer.h>
#include <AudioPlayout.h>
#include <AmrWbPlayout.h>
#include <cassert>
#include <iostream>
#include <vector>
class Events : public BaseSessionCallback {
 void onEvent(int32_t type,uint64_t a,uint64_t b) override {
    if(type==kCollectPacketInfo)delete reinterpret_cast<RtpPacket*>(b);
    if(type==kCollectRxRtpStatus || type==kCollectOptionalInfo)delete reinterpret_cast<SessionCallbackParameter*>(a);
 }
};
struct Slot { ImsMediaSubType sub=MEDIASUBTYPE_UNDEFINED,type=MEDIASUBTYPE_UNDEFINED;uint8_t* data=nullptr;uint32_t size=0,ts=0,seq=0;bool mark=false; };
static bool get(AudioJitterBuffer& jb,Slot& s,uint32_t now) {return jb.Get(&s.sub,&s.data,&s.size,&s.ts,&s.mark,&s.seq,now,&s.type);}
int main(){
 Events events;AudioJitterBuffer jb;jb.SetSessionCallback(&events);jb.SetCodecType(kAudioCodecAmrWb);jb.SetJitterBufferSize(3,3,9);
 AmrWbPlayout decoder;assert(decoder.prepare());AudioPlayout fill;
 uint8_t speech[18]={4},mode2[33]={20},sid[6]={0x4c,0,0,0,0,0x18};
 jb.Add(MEDIASUBTYPE_REFRESHED,nullptr,1,0,false,0,MEDIASUBTYPE_UNDEFINED,1000);
 unsigned slots=0,missing=0,real=0,cng=0,plc=0;
 for(unsigned i=0;i<100;++i){
  unsigned now=1000+i*20;
  if(i<10 || i==10 || (i>=40 && i<50) || i>=65){
   auto packet=i==10?sid:i>=65?mode2:speech;unsigned bytes=i==10?6:i>=65?33:18;
   auto type=i==10?MEDIASUBTYPE_AUDIO_SID:MEDIASUBTYPE_AUDIO_NORMAL;
   jb.Add(MEDIASUBTYPE_RTPPAYLOAD,packet,bytes,1000+i*20,false,i+1,type,now);
  }
  Slot s;bool got=get(jb,s,now);auto kind=AudioPlayout::Decoded;
  unsigned ft=0;
  if(s.sub==MEDIASUBTYPE_REFRESHED){decoder.reset();kind=AudioPlayout::Cng;ft=3;}
  else if(!got){++missing;kind=s.type==MEDIASUBTYPE_AUDIO_NORMAL?AudioPlayout::Plc:AudioPlayout::Cng;ft=kind==AudioPlayout::Plc?2:3;}
  else if(s.type==MEDIASUBTYPE_AUDIO_SID){kind=AudioPlayout::Cng;ft=1;}
  const auto decoded=decoder.decode(got?s.data:nullptr,got?s.size:0,ft);
  assert(fill.render(decoded,decoded?320:0,kind,320));++slots;
  cng+=kind==AudioPlayout::Cng;plc+=kind==AudioPlayout::Plc;real+=kind==AudioPlayout::Decoded;
  if(got && s.sub!=MEDIASUBTYPE_REFRESHED)jb.Delete();
 }
 assert(slots==100 && real>10 && cng>10 && plc>5 && missing>20);
 // Flush between Get and Delete: copy must outlive the old queue, acknowledgement must not remove new audio.
 jb.ClearBuffer();jb.Reset();jb.Add(MEDIASUBTYPE_REFRESHED,nullptr,2,0,false,0,MEDIASUBTYPE_UNDEFINED,4000);
 Slot control;assert(get(jb,control,4000) && control.sub==MEDIASUBTYPE_REFRESHED);
 for(unsigned i=0;i<4;++i)jb.Add(MEDIASUBTYPE_RTPPAYLOAD,speech,18,4000+i*20,false,201+i,MEDIASUBTYPE_AUDIO_NORMAL,4000+i*20);
 Slot old;assert(get(jb,old,4080));assert(old.size==18 && old.data[0]==4);
 jb.Add(MEDIASUBTYPE_REFRESHED,nullptr,3,0,false,0,MEDIASUBTYPE_UNDEFINED,4080);
 jb.Add(MEDIASUBTYPE_RTPPAYLOAD,mode2,33,0,false,1,MEDIASUBTYPE_AUDIO_NORMAL,4080);
 assert(old.data[0]==4);jb.Delete();assert(jb.GetCount()==1);
 Slot reset;assert(get(jb,reset,4080) && reset.sub==MEDIASUBTYPE_REFRESHED);
 assert(jb.GetCount()==1);Slot fresh;assert(get(jb,fresh,4160));assert(fresh.size==33 && fresh.seq==1);jb.Delete();
 // A player-only resume with the same SSRC must still refill, without a REFRESHED marker.
 jb.ClearBuffer();jb.Reset();
 jb.Add(MEDIASUBTYPE_RTPPAYLOAD,speech,18,9000,false,500,MEDIASUBTYPE_AUDIO_NORMAL,9000);
 Slot waiting;assert(!get(jb,waiting,9020));assert(waiting.type==MEDIASUBTYPE_AUDIO_NODATA);
 Slot resumed;assert(get(jb,resumed,9080));assert(resumed.seq==500);jb.Delete();
 // External A/V delay cannot grow the voice queue beyond the small adaptive target.
 jb.SetAdditionalDelay(1000);assert(jb.GetCurrentSize()<=4);
 jb.SetAdditionalDelay(-1000);assert(jb.GetCurrentSize()>=2);
 std::cout<<"PASS production_jitter slots="<<slots<<" decoded="<<real<<" cng="<<cng<<" plc="<<plc<<" epoch_borrow_safe=1\n";
}
