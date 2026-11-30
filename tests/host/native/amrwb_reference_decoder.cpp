#include <AmrWbPlayout.h>
#include <algorithm>
extern "C" {
void* dec_new() { auto* p=new AmrWbPlayout; if(!p->prepare()){delete p;return nullptr;}return p; }
int dec_frame(void* h,const unsigned char* data,int count,short* output) {
    auto* p=static_cast<AmrWbPlayout*>(h);int ft=(data[0]>>3)&15;
    auto pcm=p->decode(data,count,ft==9?1:ft>=14?3:0);
    if(!pcm)return 0;std::copy_n(pcm,320,output);return 320;
}
void dec_free(void* h) {delete static_cast<AmrWbPlayout*>(h);}
}
