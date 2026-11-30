#include <AudioPlayout.h>
#include <AudioEpochPayload.h>
#include <AudioDownlinkMeter.h>
#include <RtpPlayoutEpoch.h>
#include <AmrWbPlayout.h>
#include <cassert>
#include <cmath>
#include <iostream>
#include <string>
static long energy(const int16_t* p, size_t n) { assert(p);long x=0;for(size_t i=0;i<n;++i)x+=std::abs(int(p[i]));return x; }
int main() {
    AudioEpochPayload payload;
    uint8_t packet[]={1,2,3,4};auto owned=payload.borrow(packet,4,1,320);
    packet[0]=9;assert(owned[0]==1);payload.resetEpoch();assert(owned[0]==1);
    assert(!payload.acknowledge(1,320));
    assert(payload.borrow(packet,4,2,640));assert(!payload.acknowledge(3,960));
    assert(payload.borrow(packet,4,2,640));assert(payload.acknowledge(2,640));
    assert(!payload.borrow(packet,1501,2,640));
    AudioPlayout fill;std::array<int16_t,320> speech{},silence{};
    for(size_t i=0;i<speech.size();++i)speech[i]=int(9000*std::sin(i*.39));
    assert(energy(fill.render(speech.data(),320,AudioPlayout::Decoded,320),320)>100000);
    long prev=energy(fill.render(nullptr,0,AudioPlayout::Plc,320),320);
    for(int i=0;i<12;++i){long now=energy(fill.render(nullptr,0,AudioPlayout::Plc,320),320);assert(now<prev);prev=now;}
    assert(energy(fill.render(silence.data(),320,AudioPlayout::Cng,320),320)>0);
    fill.reset(); assert(energy(fill.render(nullptr,0,AudioPlayout::Cng,320),320)>0);
    assert(!fill.render(nullptr,0,AudioPlayout::Plc,480));
    // Real WB codec: SID/update, DTX gaps, loss bursts, then a mode change, no persisted PCM.
    AmrWbPlayout wb;assert(wb.prepare());
    uint8_t sid[6]={0x4c,0,0,0,0,0x18}; // synthetic SID_UPDATE, WB mode 0
    assert(energy(wb.decode(sid,6,1),320)>0);
    for(int i=0;i<50;++i)assert(wb.decode(nullptr,0,3));
    uint8_t wb0[18]={4},wb2[33]={20};
    assert(wb.decode(wb0,sizeof(wb0),0));
    for(int i=0;i<8;++i)assert(wb.decode(nullptr,0,2));
    assert(wb.decode(wb2,sizeof(wb2),0));
    assert(!wb.decode(wb2,2,0));wb.reset();assert(wb.decode(nullptr,0,3));
    // Synthetic RTP (raw timestamps) normal cadence, SID-sparse DTX, reordering, wraps.
    RtpPlayoutEpoch epoch;
    assert(epoch.packet(1,65534,0xfffffe00,1000,16)==RtpPlayoutEpoch::Reset);
    assert(epoch.packet(1,65535,0xffffff40,1020,16)==RtpPlayoutEpoch::Continue);
    assert(epoch.packet(1,0,0x80,1040,16)==RtpPlayoutEpoch::Continue);
    assert(epoch.packet(1,1,0x80+16000,2040,16)==RtpPlayoutEpoch::Continue);
    assert(epoch.packet(1,0,0x80,2041,16)==RtpPlayoutEpoch::Continue);
    // A ten-second hold with a reset media clock needs probation, then one reset.
    assert(epoch.packet(1,300,0,12040,16)==RtpPlayoutEpoch::Drop);
    assert(epoch.packet(1,301,320,12060,16)==RtpPlayoutEpoch::Reset);
    assert(epoch.packet(1,2,16448,12070,16)==RtpPlayoutEpoch::Drop);
    assert(epoch.packet(1,3,16768,12075,16)==RtpPlayoutEpoch::Drop);
    assert(epoch.packet(1,302,640,12080,16)==RtpPlayoutEpoch::Continue);
    assert(epoch.packet(2,1,16000,12100,16)==RtpPlayoutEpoch::Reset);
    assert(epoch.packet(1,303,960,12120,16)==RtpPlayoutEpoch::Drop);
    // Every 20 ms slot fills a full frame even through packet loss and DTX.
    AudioDownlinkMeter meter;
    for(unsigned slot=0;slot<100;++slot){
        unsigned type=slot<10?0:slot<20?2:slot<80?3:0;
        if(slot==20)assert(wb.decode(sid,6,1));
        auto kind=type==0?AudioPlayout::Decoded:type==2?AudioPlayout::Plc:AudioPlayout::Cng;
        auto decoded=wb.decode(type==0?wb0:nullptr,type==0?sizeof(wb0):0,type);
        auto pcm=fill.render(decoded,decoded?320:0,kind,320);assert(pcm);
        meter.pcm(pcm,320,16000,1,16000,1,0,slot*20);
        meter.slot(kind,slot==12, type==2,0);meter.written(320,320,0);
        if(slot==49){meter.finish(1000);auto line=meter.poll([](int){return 2;});
            assert(line.find("frames=16000 ")!=std::string::npos);
            assert(line.find("plc=10 ")!=std::string::npos);
            assert(line.find("cng=30 ")!=std::string::npos);
            assert(line.find("slots_missed=0")!=std::string::npos);
        }
    }
    std::cout<<"PASS playout fixed_slots=100 dtx=60 loss=10 epoch_resets=3 mode_changes=1\n";
}
