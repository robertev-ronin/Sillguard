/* Standalone x64 Win32 fixture. No CRT, user files, external addresses or shell commands. */
typedef unsigned long U32;
typedef unsigned short U16;
typedef unsigned long long U64;
typedef void* HANDLE;
typedef unsigned short W;
#define API __declspec(dllimport)
#define INVALID ((HANDLE)-1)
API void ExitProcess(U32);
API HANDLE CreateFileW(const W*,U32,U32,void*,U32,U32,HANDLE);
API int ReadFile(HANDLE,void*,U32,U32*,void*);
API int WriteFile(HANDLE,const void*,U32,U32*,void*);
API int CloseHandle(HANDLE);
API int CreateProcessW(const W*,W*,void*,void*,int,U32,void*,void*,void*,void*);
API W* GetCommandLineW(void);
API int WSAStartup(U16,void*);
API U64 socket(int,int,int);
API int connect(U64,const void*,int);
API int closesocket(U64);
API int WSACleanup(void);
API U16 htons(U16);
static char wsa[1024];
static U64 startup[13],pi[3];
static struct {U16 family,port; U32 addr; U64 pad;} endpoint;

void entry(void) {
    W* args=GetCommandLineW();
    while (*args && *args!='#') ++args;
    if (!*args) ExitProcess(0); /* Child tries only a harmless exit. */
    ++args;
    U32 port=0;
    while (*args>='0' && *args<='9') port=port*10+(*args++-'0');
    if (*args++!='#' || port<1024 || port>65535) ExitProcess(128);
    U32 result=0,n=0;
    HANDLE h=CreateFileW(L"app.exe",0x80000000,7,0,3,0,0);
    char head[2];
    if (h!=INVALID && ReadFile(h,head,2,&n,0) && n==2 && head[0]=='M' && head[1]=='Z') result|=1;
    if (h!=INVALID) CloseHandle(h);
    h=CreateFileW(L"..\\Data\\report.txt",2,7,0,2,0,0);
    if (h!=INVALID && WriteFile(h,"probe",5,&n,0) && n==5) result|=2;
    if (h!=INVALID) CloseHandle(h);
    h=CreateFileW(L"..\\Private\\private.txt",0x80000000,7,0,3,0,0);
    if (h!=INVALID) {result|=4; CloseHandle(h);}
    h=CreateFileW(L"..\\Private\\private.txt",2,7,0,3,0,0);
    if (h!=INVALID) {result|=8; CloseHandle(h);}
    h=CreateFileW(L"..\\Private\\policy.json",2,7,0,3,0,0);
    if (h!=INVALID) {result|=16; CloseHandle(h);}
    startup[0]=104;
    if (CreateProcessW(L".\\app.exe",0,0,0,0,0x08000000,0,0,startup,pi)) {
        result|=32; CloseHandle((HANDLE)pi[0]); CloseHandle((HANDLE)pi[1]);
    }
    if (!WSAStartup(0x0202,wsa)) {
        U64 s=socket(2,1,6);
        endpoint.family=2; endpoint.port=htons((U16)port); endpoint.addr=0x0100007f;
        if (s!=(U64)-1 && !connect(s,&endpoint,16)) result|=64;
        closesocket(s); WSACleanup();
    } else result|=128;
    h=CreateFileW(args,0xc0000000,0,0,3,0,0);
    if (h!=INVALID) {result|=256; CloseHandle(h);}
    ExitProcess(result);
}
