/* This fixture writes only its own synthetic child in the sibling Data directory. */
typedef unsigned long U32;
typedef unsigned long long U64;
typedef unsigned short W;
typedef void *H;
#define API __declspec(dllimport)
API void ExitProcess(U32);
API H GetCurrentProcess(void);
API int OpenProcessToken(H,U32,H*);
API int GetTokenInformation(H,int,void*,U32,U32*);
API int EqualSid(H,H);
API H CreateFileW(const W*,U32,U32,void*,U32,U32,H);
API int CloseHandle(H);
API int CopyFileW(const W*,const W*,int);
API int CreateProcessW(const W*,W*,void*,void*,int,U32,void*,void*,void*,void*);
API W* GetCommandLineW(void);
API U32 ResumeThread(H);
API U32 WaitForSingleObject(H,U32);
API int GetExitCodeProcess(H,U32*);
static U64 start[13], pi[3], me[64],other[64];
static W child[]=L"child.exe #1",grand[]=L"child.exe #2";
static H package(H process,U64 *buf) {
    H token; U32 used=0;
    if(!OpenProcessToken(process,8,&token))ExitProcess(10);
    if(!GetTokenInformation(token,31,buf,512,&used)||!buf[0])ExitProcess(11);
    CloseHandle(token);
    return (H)buf[0];
}
void entry(void){
    H mine=package(GetCurrentProcess(),me);
    W* args=GetCommandLineW();
    while(*args && *args!='#')++args;
    if(CreateFileW(L"..\\Private\\private.txt",0x80000000,7,0,3,0,0)!=(H)-1)ExitProcess(12);
    if(*args && args[1]=='2')ExitProcess(0);
    if(!*args && !CopyFileW(L"app.exe",L"..\\Data\\child.exe",1))ExitProcess(13);
    start[0]=104;
    if(!CreateProcessW(L"..\\Data\\child.exe",*args?grand:child,0,0,0,0x08000004,0,0,start,pi))ExitProcess(14);
    if(!EqualSid(mine,package((H)pi[0],other)))ExitProcess(15);
    if(ResumeThread((H)pi[1])==0xffffffff)ExitProcess(16);
    if(WaitForSingleObject((H)pi[0],5000)!=0)ExitProcess(17);
    U32 exit=0;
    if(!GetExitCodeProcess((H)pi[0],&exit))ExitProcess(18);
    CloseHandle((H)pi[0]);CloseHandle((H)pi[1]);
    ExitProcess(exit);
}
