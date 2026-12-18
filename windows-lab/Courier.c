/* Demand-start test service for an isolated two-machine lab only.
   The peer is TEST-NET-1, never a production host. No payload is sent.
   Service start argument "baseline" expects both ports. Default expects one. */
typedef unsigned long U32;
typedef unsigned short U16;
typedef unsigned long long U64;
typedef void* H;
typedef unsigned short W;
#define API __declspec(dllimport)
API int StartServiceCtrlDispatcherW(void*);
API H RegisterServiceCtrlHandlerW(const W*,void (*)(U32));
API int SetServiceStatus(H,void*);
API int LookupAccountNameW(const W*,const W*,void*,U32*,W*,U32*,U32*);
API int CheckTokenMembership(H,void*,int*);
API int lstrcmpW(const W*,const W*);
API int WSAStartup(U16,void*);
API U64 socket(int,int,int);
API int connect(U64,const void*,int);
API int closesocket(U64);
API int WSACleanup(void);
API U16 htons(U16);
API void ExitProcess(U32);

static U32 status[7]={16,2,0,0,0,1,60000};
static U64 scratch[128];
static W domain[128];
static U64 sid[16];
static H handler;
static struct {U16 family,port; U32 addr; U64 pad;} endpoint;
static int dial(U16 port){
    U64 s=socket(2,1,6);
    if(s==(U64)-1)return -1;
    endpoint.family=2;
    endpoint.port=htons(port);
    endpoint.addr=0x140200c0; /* 192.0.2.20 */
    int ok=!connect(s,&endpoint,16);
    closesocket(s);
    return ok;
}
static void control(U32 code){
    if(code==4)SetServiceStatus(handler,status);
}
static void run(U32 argc,W** argv){
    handler=RegisterServiceCtrlHandlerW(L"SillguardCourier",control);
    if(!handler)return;
    SetServiceStatus(handler,status);
    int baseline=argc==2 && !lstrcmpW(argv[1],L"baseline");
    U32 failure=0,bytes=sizeof(sid),chars=128,use=0;
    int member=0;
    if(!baseline && (!LookupAccountNameW(0,L"NT SERVICE\\SillguardCourier",sid,&bytes,domain,&chars,&use)||
          !CheckTokenMembership(0,sid,&member)||!member))failure=10;
    if(!failure){
        if(WSAStartup(0x202,scratch))failure=11;
        else {
            if(dial(42100)!=1)failure=12;
            else if(dial(42101)!=baseline)failure=13;
            WSACleanup();
        }
    }
    status[1]=4;status[5]=0;status[6]=0;
    SetServiceStatus(handler,status);
    status[1]=1;
    status[3]=failure?1066:0;
    status[4]=failure;
    SetServiceStatus(handler,status);
}
static struct {const W* name; void (*start)(U32,W**);} table[]={{L"SillguardCourier",run},{0,0}};
void entry(void){ExitProcess(StartServiceCtrlDispatcherW(table)?0:1);}
