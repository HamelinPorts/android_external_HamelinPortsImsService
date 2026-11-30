#include <AmrWbPlayout.h>
#include <AudioPlayout.h>
#include <AudioDownlinkMeter.h>
#include <RtpPlayoutEpoch.h>
#include <SidFixture.h>
#include <cassert>
#include <cmath>
#include <iostream>
int main(){
 AmrWbPlayout wb;assert(wb.prepare());AudioPlayout fill;int rawPeak=0,peak=0,updates=0;
 int16_t speech[320];for(int i=0;i<320;++i)speech[i]=int16_t(8000*std::sin(i*.4));
 fill.render(speech,320,AudioPlayout::Decoded,320);
 // Real encoder SID frames, sparse SID updates and ten-second NO_DATA runs.
 for(unsigned slot=0;slot<10000;++slot){
  bool sid=slot%500==0 || (slot<2000 && slot%8==0);
  const uint8_t* data=sid?sidFrames[(slot/8)%sidCount]:nullptr;
  auto decoded=wb.decode(data,sid?6:0,sid?1:3);assert(decoded);
  if(sid){
   assert(wb.comfortNoise());
   int expected=(data[5]&16)?RX_SID_UPDATE:RX_SID_FIRST;
   assert(wb.receiveType()==expected);updates+=expected==RX_SID_UPDATE;
   int energy=0;for(int bit=28;bit<34;++bit)energy=(energy<<1)+bool(data[1+bit/8]&(128>>(bit%8)));
   assert(wb.sidEnergy()==energy);
  }
  for(int i=0;i<320;++i)rawPeak=std::max(rawPeak,std::abs(int(decoded[i])));
  const auto pcm=fill.render(decoded,320,AudioPlayout::Cng,320);double sum=0;
  for(int i=0;i<320;++i){peak=std::max(peak,std::abs(int(pcm[i])));assert(std::abs(int(pcm[i]))<=184);sum+=double(pcm[i])*pcm[i];}
  assert(std::sqrt(sum/320)<=58.01);
 }
 assert(updates>100);
 // Exhaust energy-index tail bits; regression for the helper's discarded last byte.
 for(unsigned e=0;e<64;++e){uint8_t sid[6]={76,227,223,61,224,24};
  for(unsigned j=0;j<6;++j){unsigned bit=28+j,mask=128>>(bit%8);sid[1+bit/8]=(sid[1+bit/8]&~mask)|((e&(32>>j))?mask:0);}
  assert(wb.decode(sid,6,1));assert(wb.receiveType()==RX_SID_UPDATE);assert(wb.sidEnergy()==int(e));
 }
 // LOST and Q=0 after SID synthesize CN, even though transport classified PLC.
 assert(wb.decode(sidFrames[0],6,1));assert(wb.comfortNoise());
 for(int i=0;i<50;++i){
  auto cn=wb.decode(nullptr,0,2);assert(cn && wb.comfortNoise());
  auto bounded=fill.render(cn,320,wb.comfortNoise()?AudioPlayout::Cng:AudioPlayout::Plc,320);
  for(int j=0;j<320;++j)assert(std::abs(int(bounded[j]))<=184);
 }
 uint8_t badSpeech[18]={0};assert(wb.decode(badSpeech,18,0));assert(wb.comfortNoise());
 uint8_t goodSpeech[18]={4};assert(wb.decode(goodSpeech,18,0));assert(!wb.comfortNoise());
 int16_t quiet[320],huge[320];for(int i=0;i<320;++i){quiet[i]=4;huge[i]=i%80==0?30000:0;}
 fill.reset();fill.render(quiet,320,AudioPlayout::Decoded,320);
 auto bounded=fill.render(huge,320,AudioPlayout::Cng,320);
 for(int i=0;i<320;++i)assert(std::abs(int(bounded[i]))<=4);
 AudioPlayout meterFill;AudioDownlinkMeter meter;
 auto cn=meterFill.render(huge,320,AudioPlayout::Cng,320);int cp=0;
 for(int i=0;i<320;++i)cp=std::max(cp,std::abs(int(cn[i])));
 meter.pcm(cn,320,16000,1,16000,1,0,0);meter.slot(2,0,false,0);meter.depth(60,3,640);meter.written(320,320,0);meter.finish(1000);
 auto report=meter.poll([](int){return 2;});
 assert(cp>0);assert(report.find("cng_peak_ppm="+std::to_string(cp*1000000/32768)+" ")!=std::string::npos);
 assert(report.find("jitter_target_ms_max=60 ")!=std::string::npos);
 assert(report.find("sink_pending_frames_max=640")!=std::string::npos);
 RtpPlayoutEpoch epoch;assert(epoch.packet(1,1,0,0,16)==RtpPlayoutEpoch::Reset);
 assert(epoch.packet(2,2,320,20,16)==RtpPlayoutEpoch::Reset);
 assert(epoch.packet(1,3,640,40,16)==RtpPlayoutEpoch::Drop);
 assert(epoch.packet(1,104,32960,2060,16)==RtpPlayoutEpoch::Reset);
 std::cout<<"PASS real_sid slots=10000 updates="<<updates<<" raw_peak="<<rawPeak<<" bounded_peak="<<peak<<" rms_ceiling=58 ssrc_return=1\n";
}
