#include <voAMRWB.h>
#include <cmnMemory.h>
#include <stdlib.h>
#include <string.h>
typedef struct { VO_AUDIO_CODECAPI api; VO_HANDLE handle; VO_MEM_OPERATOR mem; } Encoder;
void* enc_new(int mode){ Encoder* e=calloc(1,sizeof(*e)); voGetAMRWBEncAPI(&e->api);
 e->mem.Alloc=cmnMemAlloc;e->mem.Copy=cmnMemCopy;e->mem.Free=cmnMemFree;e->mem.Set=cmnMemSet;e->mem.Check=cmnMemCheck;
 VO_CODEC_INIT_USERDATA u={0};u.memflag=VO_IMF_USERMEMOPERATOR;u.memData=&e->mem;
 if(e->api.Init(&e->handle,VO_AUDIO_CodingAMRWB,&u))abort();
 int format=VOAMRWB_RFC3267,dtx=1;
 e->api.SetParam(e->handle,VO_PID_AMRWB_FRAMETYPE,&format);e->api.SetParam(e->handle,VO_PID_AMRWB_MODE,&mode);e->api.SetParam(e->handle,VO_PID_AMRWB_DTX,&dtx);return e;
}
int enc_frame(void* p,short* pcm,unsigned char* out){Encoder* e=p;VO_CODECBUFFER in={0},output={0};VO_AUDIO_OUTPUTINFO info={0};
 in.Buffer=(VO_PBYTE)pcm;in.Length=640;output.Buffer=out;output.Length=64;
 if(e->api.SetInputData(e->handle,&in))return -1;
 if(e->api.GetOutputData(e->handle,&output,&info))return -2;return output.Length;}
void enc_free(void* p){Encoder* e=p;e->api.Uninit(e->handle);free(e);}
