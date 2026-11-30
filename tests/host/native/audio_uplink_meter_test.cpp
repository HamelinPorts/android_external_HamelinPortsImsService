#include <AudioUplinkMeter.h>
#include <cassert>
#include <vector>
#include <regex>
#include <iostream>
#include <thread>
#include <chrono>
static void put(std::vector<uint8_t>& b,size_t p,uint32_t v) {
    b[p]=v>>24;b[p+1]=v>>16;b[p+2]=v>>8;b[p+3]=v;
}
static std::vector<uint8_t> rtp(uint32_t source=42) {
    std::vector<uint8_t> p(40); p[0]=0x80;put(p,8,source);return p;
}
static std::vector<uint8_t> sr(uint32_t n,uint32_t bytes,uint32_t source=42) {
    std::vector<uint8_t> p(28);p[0]=0x80;p[1]=200;p[3]=6;
    put(p,4,source);put(p,20,n);put(p,24,bytes);return p;
}
static std::vector<uint8_t> rr(uint32_t seq,uint32_t source=42,bool sender=false) {
    std::vector<uint8_t> p(sender?52:32);p[0]=0x81;p[1]=sender?200:201;p[3]=p.size()/4-1;
    size_t base=sender?28:8; put(p,base,source);p[base+4]=4;p[base+7]=2;put(p,base+8,seq);return p;
}
static long long field(const std::string& s,const std::string& key) {
    std::smatch m;assert(std::regex_search(s,m,std::regex("(?:^| )"+key+"=(-?[0-9]+)")));
    return std::stoll(m[1]);
}
static void feed(AudioUplinkMeter& meter,int n) {
    int16_t pcm[]={0,0,0,16384};meter.pcm(pcm,4);meter.inputStream(7,8);meter.inputState(meter.inputIdentity(),2,0);
    uint8_t amr[18]={0x04};meter.encoded(amr,sizeof(amr),AudioUplinkMeter::AMR_WB,false);
    auto p=rtp();meter.write(p.data(),p.size(),p.size(),0);
    auto s=sr(n,n*28);meter.rtcp(s.data(),s.size(),true);
    auto r=rr(n*10);meter.rtcp(r.data(),r.size(),false);
}
int main() {
    AudioUplinkMeter m(0);assert(m.poll(4999).empty());feed(m,1);feed(m,2);
    auto s=m.poll(5000);assert(s.size()<950);
    assert(field(s,"frames")==8 && field(s,"zero_ppm")==750000 && field(s,"nonzero_ppm")==250000);
    assert(field(s,"rms_ppm")>=249999 && field(s,"rms_ppm")<=250001);
    assert(field(s,"source")==7 && field(s,"device")==2 && field(s,"mute")==0 && field(s,"silenced")==2);
    assert(field(s,"enc_frames")==2 && field(s,"enc_bytes")==36 && field(s,"enc_min")==18 && field(s,"enc_max")==18);
    assert(s.find("ft=2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0")!=std::string::npos);
    assert(field(s,"rtp_pkts")==2 && field(s,"rtp_bytes")==80 && field(s,"rtp_payload_bytes")==56);
    assert(field(s,"sr_match")==2 && field(s,"sr_valid")==1 && field(s,"sr_pkts")==1 && field(s,"sr_bytes")==28);
    assert(field(s,"rr_match")==2 && field(s,"rr_source_match")==1 && field(s,"rr_delta_valid")==1 && field(s,"rr_seq_delta")==10 && field(s,"rr_fraction")==4);
    assert(m.poll(5001).empty());assert(m.poll(9999).empty());
    s=m.poll(10000);assert(field(s,"frames")==0 && field(s,"pcm_valid")==0 && field(s,"rtp_pkts")==0 && field(s,"rr_delta_valid")==0);
    // A hold does not replace the session/meter; resume grows the same SR/RR source.
    feed(m,3);s=m.poll(15000);assert(field(s,"sr_pkts")==1 && field(s,"rr_seq_delta")==10);
    AudioUplinkMeter other(0);s=other.poll(5000);assert(field(s,"rtp_pkts")==0 && field(s,"gen")!=field(m.poll(20000),"gen"));
    // Independent RTCP session is reproduced as a mismatching SR, never as TX proof.
    auto p=rtp();m.write(p.data(),p.size(),p.size(),0);auto wrong=sr(100,100,43);m.rtcp(wrong.data(),wrong.size(),true);
    auto r=rr(100,43);m.rtcp(r.data(),r.size(),false);s=m.poll(25000);
    assert(field(s,"sr_match")==0 && field(s,"sr_miss")==1 && field(s,"sr_valid")==0 && field(s,"sr_pkts")==0);
    assert(field(s,"rr_match")==0 && field(s,"rr_miss")==1 && field(s,"rr_delta_valid")==0 && field(s,"rr_seq_delta")==0);
    // On source replacement, old source reports do not attach to a resumed/new stream.
    p=rtp(44);m.write(p.data(),p.size(),p.size(),0);auto a=sr(300,3000,44);m.rtcp(a.data(),a.size(),true);
    r=rr(200,42);m.rtcp(r.data(),r.size(),false);s=m.poll(30000);
    assert(field(s,"sr_valid")==0 && field(s,"sr_pkts")==0 && field(s,"rr_match")==0);
    a=sr(301,3028,44);m.rtcp(a.data(),a.size(),true);r=rr(201,44,true);m.rtcp(r.data(),r.size(),false);
    s=m.poll(35000);assert(field(s,"sr_pkts")==1 && field(s,"rr_match")==1);
    // Errors and short writes never count as successfully sent RTP; hist excludes config.
    for(int e=1;e<=4;++e)m.write(p.data(),p.size(),-1,e);
    m.write(p.data(),p.size(),1,0);
    uint8_t config[18]={0};m.encoded(config,18,AudioUplinkMeter::AMR_WB,true);
    uint8_t bad[1]={0x04};m.encoded(bad,1,AudioUplinkMeter::AMR_WB,false);
    s=m.poll(40000);assert(field(s,"rtp_pkts")==0 && field(s,"enc_frames")==0 && field(s,"enc_bad")==1 && field(s,"config")==1);
    assert(s.find("err_block=1 err_route=1 err_permission=1 err_other=1 err_short=1")!=std::string::npos);
    // Malformed/truncated compound packets must not manufacture reception evidence.
    r=rr(220,44);r.push_back(0);m.rtcp(r.data(),r.size(),false);
    for(size_t n=0;n<32;++n)m.rtcp(r.data(),n,false);
    r=rr(250,44);m.rtcp(r.data(),r.size(),false);r=rr(240,44);m.rtcp(r.data(),r.size(),false);
    s=m.poll(45000);assert(field(s,"rr_seq_delta")==49 && field(s,"rr_match")==2);
    AudioUplinkMeter silent(0);int16_t zeros[320]={};silent.pcm(zeros,320);silent.inputStream(7,8);silent.inputState(silent.inputIdentity(),1,1);
    auto zero=silent.poll(5000);assert(field(zero,"rms_ppm")==0 && field(zero,"zero_ppm")==1000000 && field(zero,"mute")==1);
    // RTP payload octets exclude CSRC, extension and padding without inspecting content.
    AudioUplinkMeter headers(0);auto h=rtp();h[0]=0x81;headers.write(h.data(),h.size(),h.size(),0);
    h=rtp();h[0]=0x90;h[15]=1;headers.write(h.data(),h.size(),h.size(),0);
    h=rtp();h[0]=0xa0;h.back()=4;headers.write(h.data(),h.size(),h.size(),0);
    h=rtp();h[0]=0xb1;h[19]=1;h.back()=4;headers.write(h.data(),h.size(),h.size(),0);
    auto valid=headers.poll(5000);assert(field(valid,"rtp_pkts")==4 && field(valid,"rtp_payload_bytes")==80);
    h=rtp();h[0]=0x90;h[15]=20;headers.write(h.data(),h.size(),h.size(),0);
    h=rtp();h[0]=0xa0;headers.write(h.data(),h.size(),h.size(),0);
    auto invalid=headers.poll(10000);assert(field(invalid,"rtp_pkts")==0 && field(invalid,"bad")==2);
    // Numeric output only; no bytes from arbitrary PCM/encoded payloads are serialized.
    assert(std::regex_match(s,std::regex("UL_PATH [a-zA-Z0-9_=, .-]+")));
    std::vector<std::thread> threads;
    for(int i=0;i<4;++i)threads.emplace_back([&]{for(int j=0;j<1000;++j){int16_t v=1;m.pcm(&v,1);}});
    for(auto& t:threads) { t.join(); }
    s=m.poll(50000);assert(field(s,"frames")==4000);
    // Capture and encoder telemetry must finish even while the poll/socket mutex is held.
    AudioUplinkMeter realtime(0);std::atomic<bool> finished{false};
    std::unique_lock<std::mutex> held(realtime.lock);
    std::thread capture([&]{int16_t v[4]={0,0,0,16384};uint8_t amr[18]={4};
        realtime.pcm(v,4);realtime.encoded(amr,18,AudioUplinkMeter::AMR_WB,false);finished.store(true);});
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
    while(!finished.load() && std::chrono::steady_clock::now()<deadline) std::this_thread::yield();
    bool completedBeforeUnlock=finished.load();held.unlock();capture.join();assert(completedBeforeUnlock);
    auto realtimeReport=realtime.poll(5000);assert(field(realtimeReport,"frames")==4 && field(realtimeReport,"enc_frames")==1);
    // Unsupported EVS output is counted without inventing an AMR histogram or framing error.
    AudioUplinkMeter evs(0);uint8_t evsData[18]={4};evs.encoded(evsData,18,AudioUplinkMeter::UNSUPPORTED,false);
    auto evsReport=evs.poll(5000);assert(field(evsReport,"enc_buf")==1 && field(evsReport,"enc_bytes")==18);
    assert(field(evsReport,"enc_unsupported")==1 && field(evsReport,"enc_frames")==0 && field(evsReport,"enc_bad")==0);
    assert(evsReport.find("ft=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0")!=std::string::npos);
    assert(evsReport.find(" err=")==std::string::npos && evsReport.find(" rr_valid=")==std::string::npos);
    // The first matching RR proves association, while a second establishes progress deltas.
    AudioUplinkMeter first(0);feed(first,1);auto firstReport=first.poll(5000);
    assert(field(firstReport,"rr_source_match")==1 && field(firstReport,"rr_delta_valid")==0);
    feed(first,2);auto secondReport=first.poll(10000);
    assert(field(secondReport,"rr_source_match")==1 && field(secondReport,"rr_delta_valid")==1);
    std::cout<<"numeric uplink boundaries, lock-free capture, SR/RR association and isolation PASS\n";
}
