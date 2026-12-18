/* A single-file toy app. Only writes the report in the sibling Data folder from inside an AppContainer. */
typedef void *HANDLE;
typedef unsigned long DWORD;
#define API __declspec(dllimport)
API void ExitProcess(DWORD);
API HANDLE GetCurrentProcess(void);
API int OpenProcessToken(HANDLE,DWORD,HANDLE*);
API int GetTokenInformation(HANDLE,int,void*,DWORD,DWORD*);
API HANDLE CreateFileW(const unsigned short*,DWORD,DWORD,void*,DWORD,DWORD,HANDLE);
API int WriteFile(HANDLE,const void*,DWORD,DWORD*,void*);
API int CloseHandle(HANDLE);
void entry(void) {
    static const char message[]="Hello from Sillguard Note. The approved output is writable.\r\n";
    DWORD length=0,container=0;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(),8,&token)) ExitProcess(1);
    if (!GetTokenInformation(token,29,&container,4,&length) || !container) ExitProcess(2);
    CloseHandle(token);
    HANDLE out=CreateFileW(L"..\\Data\\note.txt",2,0,0,2,0,0);
    if (out==(HANDLE)-1) ExitProcess(3);
    if (!WriteFile(out,message,sizeof(message)-1,&length,0) || length!=sizeof(message)-1) ExitProcess(4);
    CloseHandle(out);
    ExitProcess(0);
}
