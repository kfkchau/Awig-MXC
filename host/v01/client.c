/* Fixed two-client test. Only synthetic decisions travel back to clients.
   The parent consumes both bootstrap keys before it starts its child. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    char magic[4];
    uint32_t role, pid, seq, document, status;
    unsigned char tag[32];
} Frame;
_Static_assert(sizeof(Frame)==56, "wrong wire format");
typedef struct { unsigned char key[32]; DWORD parent; } Child;
static BCRYPT_ALG_HANDLE mac;
static unsigned char key[32];

static void stop(int code) {
    SecureZeroMemory(key, sizeof(key));
    ExitProcess(code);
}
static void receive(HANDLE h, void *data, DWORD n) {
    unsigned char *p=data;
    while(n) {
        DWORD got;
        if(!ReadFile(h,p,n,&got,NULL) || !got) stop(11);
        p+=got; n-=got;
    }
}
static void send_all(HANDLE h, const void *data, DWORD n) {
    DWORD sent;
    if(!WriteFile(h,data,n,&sent,NULL) || sent!=n) stop(12);
}
static void sign_frame(Frame *f) {
    if(BCryptHash(mac,key,32,(PUCHAR)f,offsetof(Frame,tag),f->tag,32)!=0) stop(13);
}
static void request(DWORD role,DWORD pid,DWORD seq,DWORD doc) {
    Frame f={{'A','W','Q','1'},role,pid,seq,doc,0,{0}};
    sign_frame(&f);
    send_all(GetStdHandle(STD_OUTPUT_HANDLE),&f,sizeof(f));
}
static void wait_path(const wchar_t *path) {
    ULONGLONG start=GetTickCount64();
    while(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES) {
        if(GetTickCount64()-start>19000) stop(14);
        Sleep(15);
    }
}
static void answer(const wchar_t *path,DWORD role,DWORD seq,DWORD doc,DWORD status) {
    Frame expected={{'A','W','R','1'},role,GetCurrentProcessId(),seq,doc,status,{0}},got;
    sign_frame(&expected);
    wait_path(path);
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(h==INVALID_HANDLE_VALUE || GetFileSize(h,NULL)!=sizeof(got)) stop(15);
    receive(h,&got,sizeof(got)); CloseHandle(h);
    volatile unsigned int diff=0;
    for(size_t i=0;i<sizeof(got);i++) diff|=((unsigned char*)&got)[i]^((unsigned char*)&expected)[i];
    if(diff) stop(16);
}
static HANDLE marker(const wchar_t *path) {
    HANDLE h=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_NEW,0,NULL);
    if(h==INVALID_HANDLE_VALUE) stop(17);
    return h;
}
static HANDLE spawn_child(Child *bootstrap) {
    SECURITY_ATTRIBUTES attrs={sizeof(attrs),NULL,TRUE};
    HANDLE r,w;
    if(!CreatePipe(&r,&w,&attrs,0) || !SetHandleInformation(w,HANDLE_FLAG_INHERIT,0)) stop(18);
    send_all(w,bootstrap,sizeof(*bootstrap)); CloseHandle(w);
    SecureZeroMemory(bootstrap,sizeof(*bootstrap));
    STARTUPINFOW si={0};
    PROCESS_INFORMATION proc={0};
    si.cb=sizeof(si); si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdInput=r;
    si.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError=GetStdHandle(STD_ERROR_HANDLE);
    if(!SetHandleInformation(si.hStdOutput,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT) ||
       !SetHandleInformation(si.hStdError,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)) stop(19);
    wchar_t cmd[]=L"awig-client.exe child";
    if(!CreateProcessW(L".\\awig-client.exe",cmd,NULL,NULL,TRUE,CREATE_NO_WINDOW,NULL,NULL,&si,&proc)) stop(20);
    CloseHandle(r); CloseHandle(proc.hThread);
    return proc.hProcess;
}
int main(int argc, char **argv) {
    if(argc!=2 || (strcmp(argv[1],"parent") && strcmp(argv[1],"child"))) return 21;
    if(BCryptOpenAlgorithmProvider(&mac,BCRYPT_SHA256_ALGORITHM,NULL,BCRYPT_ALG_HANDLE_HMAC_FLAG)!=0) return 22;
    DWORD pid=GetCurrentProcessId();
    HANDLE in=GetStdHandle(STD_INPUT_HANDLE),live;
    Child c;
    if(!strcmp(argv[1],"parent")) {
        receive(in,key,32); receive(in,c.key,32); c.parent=pid;
        CloseHandle(in); SetStdHandle(STD_INPUT_HANDLE,NULL);
        live=marker(L"..\\requests\\parent.live");
        HANDLE child=spawn_child(&c);
        wait_path(L"..\\answers\\go");
        request(41,pid,1,1);
        answer(L"..\\answers\\p1",41,1,1,1);
        wait_path(L"..\\answers\\c2");
        request(41,pid,2,1);
        answer(L"..\\answers\\p2",41,2,1,2);
        DWORD code=1;
        if(WaitForSingleObject(child,10000)!=WAIT_OBJECT_0 || !GetExitCodeProcess(child,&code) || code) stop(23);
        CloseHandle(child);
    } else {
        receive(in,&c,sizeof(c)); CloseHandle(in);
        memcpy(key,c.key,32); SecureZeroMemory(c.key,32);
        live=marker(L"..\\requests\\child.live");
        wait_path(L"..\\answers\\p1");
        request(41,c.parent,2,1);  /* parent identity on the shared handle, wrong key */
        request(42,pid,1,1);
        answer(L"..\\answers\\c1",42,1,1,0);
        request(42,pid,1,1);       /* duplicate of an authentic request */
        request(42,pid,2,0);
        answer(L"..\\answers\\c2",42,2,0,1);
        wait_path(L"..\\answers\\p2");
    }
    CloseHandle(live); BCryptCloseAlgorithmProvider(mac,0);
    stop(0);
}
