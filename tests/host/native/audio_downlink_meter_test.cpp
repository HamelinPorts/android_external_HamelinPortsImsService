#include <AudioDownlinkMeter.h>
#include <cassert>
#include <cmath>
#include <regex>
#include <thread>
#include <vector>

static uint64_t number(const std::string& s, const std::string& key) {
    std::smatch m; assert(std::regex_search(s, m, std::regex("(?:^| )" + key + "=([0-9]+)(?: |$)")));
    return std::stoull(m[1]);
}
static std::vector<int16_t> signal(int rate, int frequency) {
    std::vector<int16_t> x(rate);
    for (int i = 0; i < rate; ++i) x[i] = std::lround(8192 * std::sin(2 * 3.141592653589793 * frequency * i / rate));
    return x;
}
int main() {
    for (int rate : {8000, 16000, 48000}) for (int hz : {500, 1000, 2000}) {
        AudioDownlinkMeter m; auto x = signal(rate, hz);
        m.pcm(x.data(), x.size(), rate, 1, 48000, 1, 12345, 0);
        m.written(rate, rate, 4); m.finish(1000);
        auto s = m.poll([](int port) { assert(port == 12345); return 2; });
        assert(std::regex_match(s, std::regex("DL_PATH [a-zA-Z0-9_= .]+")));
        assert(s.find("12345") == std::string::npos);
        assert(number(s, "pcm_valid") == 1 && number(s, "complete") == 1);
        assert(number(s, "frames") == unsigned(rate) && number(s, "written") == unsigned(rate));
        assert(number(s, "tone_present") == 1);
        assert(std::abs(double(number(s, "tone_millihz")) - hz * 1000) < 100);
        assert(number(s, "rms_ppm") > 176000 && number(s, "rms_ppm") < 177000);
        assert(number(s, "zero_ppm") > 0 && number(s, "zero_ppm") < 600000);
        assert(number(s, "stream_rate_hz") == 48000 && number(s, "device") == 2);
        assert(m.poll([](int) { return 0; }).empty());
    }
    AudioDownlinkMeter m; std::vector<int16_t> silence(8000);
    m.pcm(silence.data(), silence.size(), 8000, 1, 8000, 1, 0, 0);
    m.written(8000, 7999, 3); m.finish(1000);
    auto s = m.poll([](int) { return 0; });
    assert(number(s,"zero_ppm") == 1000000 && number(s,"rms_ppm") == 0);
    assert(number(s,"tone_present") == 0 && number(s,"tone_millihz") == 0 && number(s,"short") == 1);
    m.restart(); auto x = signal(8000,1000);
    m.pcm(x.data(), x.size(), 8000, 1, 8000, 1, 0, 1000);
    m.written(8000,-1,1); m.written(0,0,3); m.invalid(); m.finish(2000);
    s = m.poll([](int) { return 0; });
    assert(number(s,"gen") == 2 && number(s,"errors") == 1 && number(s,"underruns") == 2);
    assert(number(s,"pcm_valid") == 0 && number(s,"tone_present") == 0 && number(s,"bad") == 1);
    m.pcm(x.data(), x.size(),8000,2,8000,2,0,2000);m.finish(2500);
    s=m.poll([](int){return 0;});assert(number(s,"pcm_valid")==0 && number(s,"complete")==0);
    // Concurrent producer/consumer of production queue; no PCM leaves the producer.
    AudioDownlinkMeter concurrent; std::atomic<bool> done{false}; unsigned observed=0;
    std::thread reader([&] { while (!done.load()) {
        auto row=concurrent.poll([](int){return 2;});
        if (!row.empty()) { assert(number(row,"frames")==8000); ++observed; }
    }});
    for (unsigned i=0;i<5000;++i) {
        concurrent.pcm(x.data(),x.size(),8000,1,8000,1,0,i*1000);
        concurrent.written(8000,8000,0);concurrent.finish((i+1)*1000);
    }
    done.store(true);reader.join();assert(observed>0);
}
