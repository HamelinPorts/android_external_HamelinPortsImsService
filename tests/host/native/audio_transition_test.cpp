#include <AudioPlayout.h>
#include <cassert>
#include <cmath>
#include <iostream>
#include <random>
struct AudioPlayoutTestAccess {
    static void assertFreshSilence(const AudioPlayout& p) {
        assert(p.hpX1==0 && p.hpX2==0 && p.hpY1==0 && p.hpY2==0);
    }
    static void assertCappedMemory(const AudioPlayout& p) {
        assert(std::abs(p.hpX1)<=184 && std::abs(p.hpX2)<=184);
        assert(std::abs(p.hpY1)<=736 && std::abs(p.hpY2)<=736);
    }
};
int main() {
    // Every ordered source switch, at both rates. Legitimate speech retains gain;
    // all quiet/CNG transitions must obey the noise cap, including huge/DC input.
    unsigned switches=0;int quietPeak=0;
    for(size_t q:{160,320}) for(int from=0;from<3;++from) for(int to=0;to<3;++to) {
        if(from==to)continue;
        AudioPlayout p;int16_t quiet[320],bad[320];
        for(size_t i=0;i<q;++i){quiet[i]=int16_t(40*std::sin(i*.7));bad[i]=int16_t(20000+10000*std::sin(i*.05));}
        p.render(quiet,q,AudioPlayout::Decoded,q);
        p.render(quiet,q,AudioPlayout::Kind(from),q);
        auto out=p.render(to==AudioPlayout::Cng?bad:quiet,q,AudioPlayout::Kind(to),q);
        for(size_t i=0;i<q;++i){
            quietPeak=std::max(quietPeak,std::abs(int(out[i])));
            assert(std::abs(int(out[i]))<=184);
            if(to==AudioPlayout::Cng)assert(std::abs(int(out[i]))<=40);
        }
        ++switches;
    }
    // PLC switches used to have NO fade. A final-sample impulse is a synthetic
    // worst-case end-of-spurt discontinuity; the first switched sample must follow it.
    for(auto to:{AudioPlayout::Plc,AudioPlayout::Decoded}){
        AudioPlayout p;int16_t a[320]={},zero[320]={};a[319]=100;
        auto from=to==AudioPlayout::Plc?AudioPlayout::Decoded:AudioPlayout::Plc;
        int prev=p.render(a,320,from,320)[319];assert(std::abs(prev)>80);
        auto out=p.render(zero,320,to,320);
        assert(std::abs(int(out[0])-prev)<std::abs(prev)/2);
    }
    // Review B1: loud underlying CN must not escape when LEAVING CNG.
    // Noise and 61/100 Hz at -21/-10/-3 dBFS, NB/WB, all samples in and
    // after transitions, including lost decode (nullptr) and PLC->speech.
    unsigned exits=0;int exitPeak=0;
    for(size_t q:{160,320}) for(double level:{-21.,-10.,-3.}) for(int hz:{0,61,100})
      for(auto dest:{AudioPlayout::Decoded,AudioPlayout::Plc}) for(bool missing:{false,true}) {
        AudioPlayout p;int16_t frame[320],zero[320]={};std::mt19937 rng(77);
        const double amplitude=32767*std::pow(10.,level/20);
        for(int slot=0;slot<10;++slot){
            for(size_t i=0;i<q;++i)frame[i]=int16_t(8000*std::sin(i*.4));
            p.render(frame,q,AudioPlayout::Decoded,q);
        }
        for(int slot=0;slot<20;++slot){
            for(size_t i=0;i<q;++i)frame[i]=int16_t(hz?
                amplitude*std::sin(2*3.141592653589793*hz*(slot*q+i)/(q*50)):
                amplitude*(double(rng())/std::mt19937::max()*2-1));
            auto out=p.render(frame,q,AudioPlayout::Cng,q);
            for(size_t i=0;i<q;++i)assert(std::abs(int(out[i]))<=184);
            double energy=0;for(size_t i=0;i<q;++i)energy+=double(out[i])*out[i];
            assert(std::sqrt(energy/q)<=58.01);
            AudioPlayoutTestAccess::assertCappedMemory(p);
        }
        for(int slot=0;slot<4;++slot){
            auto kind=slot==0?dest:AudioPlayout::Decoded;
            const auto out=p.render(missing && slot==0?nullptr:zero,missing && slot==0?0:q,kind,q);
            if(!missing && slot==0)AudioPlayoutTestAccess::assertFreshSilence(p);
            for(size_t i=0;i<q;++i){exitPeak=std::max(exitPeak,std::abs(int(out[i])));assert(std::abs(int(out[i]))<=184);}
        }
        ++exits;
    }
    // Any old loud PLC endpoint is capped throughout a new quiet speech frame.
    {
        AudioPlayout p;int16_t loud[320]={},zero[320]={};loud[319]=9000;
        p.render(loud,320,AudioPlayout::Plc,320);
        auto out=p.render(zero,320,AudioPlayout::Decoded,320);
        for(int i=0;i<320;++i)assert(std::abs(int(out[i]))<=184);
    }
    // Persistent telephone-band HPF: reproduce a 0.0575-FS 61 Hz transient train.
    for(auto kind:{AudioPlayout::Decoded,AudioPlayout::Plc}){
        AudioPlayout p;int peak=0;int16_t a[320];
        for(int slot=0;slot<150;++slot){
            for(int i=0;i<320;++i)a[i]=int16_t(.0575*32768*std::sin(2*3.141592653589793*61*(slot*320+i)/16000));
            auto out=p.render(a,320,kind,320);
            if(slot>50)for(int i=0;i<320;++i)peak=std::max(peak,std::abs(int(out[i])));
        }
        assert(peak<=184);
    }
    // Repeated synthetic talk spurts, PLC and DTX (including adversarial LF/DC CN).
    // Quiet output is capped on EVERY CNG sample, including the transition ramp.
    for(size_t q:{160,320}) {
        AudioPlayout fill;int16_t frame[320];
        for(int slot=0;slot<1600;++slot) {
            const int phase=slot%80;
            auto kind=phase<50?AudioPlayout::Decoded:phase<60?AudioPlayout::Plc:AudioPlayout::Cng;
            for(size_t i=0;i<q;++i)frame[i]=int16_t(kind==AudioPlayout::Cng?
                20000+10000*std::sin(i*.04):8000*std::sin(2*3.141592653589793*1000*i/(q*50))+600);
            auto out=fill.render(frame,q,kind,q);
            if(kind==AudioPlayout::Cng)for(size_t i=0;i<q;++i)assert(std::abs(int(out[i]))<=184);
        }
    }
    // Speech is not capped as noise: a settled 1 kHz tone retains >95% amplitude.
    AudioPlayout p;int16_t a[320];int peak=0;
    for(int slot=0;slot<50;++slot){
        for(int i=0;i<320;++i)a[i]=int16_t(8000*std::sin(2*3.141592653589793*1000*(slot*320+i)/16000));
        auto out=p.render(a,320,AudioPlayout::Decoded,320);
        if(slot>5)for(int i=0;i<320;++i)peak=std::max(peak,std::abs(int(out[i])));
    }
    assert(peak>7600);
    std::cout<<"PASS transitions="<<switches<<" cn_exits="<<exits<<" exit_peak="<<exitPeak<<" quiet_peak="<<quietPeak<<" lf_peak_cap=184 speech_1khz_peak="<<peak<<"\n";
}
