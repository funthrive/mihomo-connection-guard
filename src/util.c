#include "guard.h"
#include <bcrypt.h>
#include <shlobj.h>
#include <ctype.h>
#include <limits.h>

const char *cg_providers[3]={"user-direct","user-proxy","app-exempt"};
J *jg(const J *o,const char *k){return cJSON_GetObjectItemCaseSensitive(o,k);}
const char *js(const J *o,const char *k){J *v=jg(o,k);return cJSON_IsString(v)&&v->valuestring?v->valuestring:"";}
double jn(const J *o,const char *k,double fallback){J *v=jg(o,k);return cJSON_IsNumber(v)&&isfinite(v->valuedouble)?v->valuedouble:fallback;}
bool jb(const J *o,const char *k){return cJSON_IsTrue(jg(o,k));}
void jput(J *o,const char *k,J *v){cJSON_DeleteItemFromObjectCaseSensitive(o,k);if(v)cJSON_AddItemToObject(o,k,v);}
void jstr(J *o,const char *k,const char *s){J *v=jg(o,k);if(cJSON_IsString(v)&&!strcmp(v->valuestring,s?s:""))return;jput(o,k,cJSON_CreateString(s?s:""));}
void jnum(J *o,const char *k,double d){J *v=jg(o,k);if(cJSON_IsNumber(v)&&v->valuedouble==d)return;jput(o,k,cJSON_CreateNumber(d));}
void jbool(J *o,const char *k,bool b){J *v=jg(o,k);if(cJSON_IsBool(v)&&cJSON_IsTrue(v)==b)return;jput(o,k,cJSON_CreateBool(b));}
J *jcopy(const J *v){return v?cJSON_Duplicate(v,1):NULL;}
static bool json_unique(const J *v,unsigned depth){
    if(!v||depth>64)return false;
    if(cJSON_IsObject(v))for(const J *a=v->child;a;a=a->next){
        if(!a->string)return false;
        for(const J *b=a->next;b;b=b->next)if(b->string&&!strcmp(a->string,b->string))return false;
    }
    for(const J *a=v->child;a;a=a->next)if(!json_unique(a,depth+1))return false;
    return !cJSON_IsNumber(v)||isfinite(v->valuedouble);
}
J *jparse(const char *s,size_t n){
    if(!s||n>CG_MAX_JSON)return NULL;
    if(n>=3&&(unsigned char)s[0]==0xef&&(unsigned char)s[1]==0xbb&&(unsigned char)s[2]==0xbf){s+=3;n-=3;}
    const char *end=NULL;J *v=cJSON_ParseWithLengthOpts(s,n+1,&end,1);
    if(!v||!json_unique(v,0)){cJSON_Delete(v);return NULL;}return v;
}
bool hex_id(const char *s,size_t n){if(!s||strlen(s)!=n)return false;for(size_t i=0;i<n;i++)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return false;return true;}
uint64_t cg_filetime(FILETIME f){return ((uint64_t)f.dwHighDateTime<<32)|f.dwLowDateTime;}
double cg_now(void){FILETIME f;GetSystemTimePreciseAsFileTime(&f);return (cg_filetime(f)-116444736000000000ULL)/10000000.0;}
static void hex_bytes(const unsigned char *b,size_t n,char *s){static const char h[]="0123456789abcdef";for(size_t i=0;i<n;i++){s[i*2]=h[b[i]>>4];s[i*2+1]=h[b[i]&15];}s[n*2]=0;}
void cg_random(char s[33]){unsigned char b[16];if(BCryptGenRandom(NULL,b,sizeof b,BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0){memset(b,0,sizeof b);ULONGLONG t=GetTickCount64();memcpy(b,&t,sizeof t);DWORD p=GetCurrentProcessId();memcpy(b+8,&p,sizeof p);}hex_bytes(b,sizeof b,s);}
bool cg_sha256(const void *s,size_t n,char out[65]){
    if(n>ULONG_MAX)return false;BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;unsigned char result[32];bool ok=false;
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0)goto done;
    if(BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0)goto done;
    if(BCryptHashData(hash,(PUCHAR)s,(ULONG)n,0)<0||BCryptFinishHash(hash,result,32,0)<0)goto done;
    hex_bytes(result,32,out);ok=true;
done:if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);return ok;
}
wchar_t *cg_wide(const char *s){if(!s)return NULL;int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s,-1,NULL,0);if(!n||n>CG_PATH)return NULL;wchar_t *p=calloc((size_t)n,sizeof *p);if(p&&!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s,-1,p,n)){free(p);p=NULL;}return p;}
char *cg_utf8(const wchar_t *s){if(!s)return NULL;int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,NULL,0,NULL,NULL);if(!n)return NULL;char *p=malloc((size_t)n);if(p&&!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,p,n,NULL,NULL)){free(p);p=NULL;}return p;}
char *cg_lower(const char *s){
    if(!s)return NULL;size_t size=strlen(s),i=0;
    while(i<size&&(unsigned char)s[i]<128)i++;
    if(i==size){
        if(size>=CG_PATH)return NULL;char *r=malloc(size+1);if(!r)return NULL;
        for(i=0;i<size;i++)r[i]=s[i]>='A'&&s[i]<='Z'?(char)(s[i]+('a'-'A')):s[i];r[size]=0;return r;
    }
    wchar_t *w=cg_wide(s);if(!w)return NULL;int n=LCMapStringEx(LOCALE_NAME_INVARIANT,LCMAP_LOWERCASE,w,-1,NULL,0,NULL,NULL,0);wchar_t *l=n?calloc((size_t)n,sizeof *l):NULL;char *r=NULL;if(l&&LCMapStringEx(LOCALE_NAME_INVARIANT,LCMAP_LOWERCASE,w,-1,l,n,NULL,NULL,0))r=cg_utf8(l);free(l);free(w);return r;
}
bool cg_same_path(const char *a,const char *b){
    if(!a||!b)return false;size_t i=0;
    /* Most observed paths are ASCII. Avoid four allocations and repeated
       UTF conversions for every catalog/history pair, preserving the exact
       Unicode path comparison for any non-ASCII byte. */
    for(;i<CG_PATH;i++){
        unsigned char x=(unsigned char)a[i],y=(unsigned char)b[i];
        if(x>=128||y>=128)break;
        if(x>='A'&&x<='Z')x=(unsigned char)(x+('a'-'A'));
        if(y>='A'&&y<='Z')y=(unsigned char)(y+('a'-'A'));
        if(x!=y)return false;if(!x)return true;
    }
    if(i>=CG_PATH)return false;
    wchar_t *wa=cg_wide(a),*wb=cg_wide(b);bool eq=wa&&wb&&!_wcsicmp(wa,wb);free(wa);free(wb);return eq;
}
const char *cg_basename(const char *s){const char *p=strrchr(s,'\\');return p?p+1:s;}
bool cg_join(wchar_t *out,const wchar_t *root,const wchar_t *name){size_t a=wcslen(root),b=wcslen(name);if(a+b+2>=CG_PATH)return false;memcpy(out,root,a*sizeof *out);if(a&&out[a-1]!=L'\\'&&out[a-1]!=L'/')out[a++]=L'\\';memcpy(out+a,name,(b+1)*sizeof *out);return true;}
bool cg_mkdir(const wchar_t *path){int r=SHCreateDirectoryExW(NULL,path,NULL);return r==ERROR_SUCCESS||r==ERROR_FILE_EXISTS||r==ERROR_ALREADY_EXISTS;}
bool cg_exists(const wchar_t *p){DWORD a=GetFileAttributesW(p);return a!=INVALID_FILE_ATTRIBUTES&&!(a&FILE_ATTRIBUTE_DIRECTORY);}
bool cg_file_stamp(HANDLE h,FileStamp *stamp){
    BY_HANDLE_FILE_INFORMATION info;FILE_BASIC_INFO basic;
    if(!GetFileInformationByHandle(h,&info)||!GetFileInformationByHandleEx(h,FileBasicInfo,&basic,sizeof basic)||(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return false;
    *stamp=(FileStamp){info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow,info.nFileSizeHigh,info.nFileSizeLow,basic.ChangeTime.QuadPart,basic.LastWriteTime.QuadPart};return true;
}
bool cg_same_stamp(const FileStamp *a,const FileStamp *b){return a->volume==b->volume&&a->index_high==b->index_high&&a->index_low==b->index_low&&a->size_high==b->size_high&&a->size_low==b->size_low&&a->changed==b->changed&&a->written==b->written;}
char *cg_read_handle(HANDLE h,size_t max,size_t *size){
    if(size)*size=0;
    LARGE_INTEGER n;char *s=NULL;DWORD got=0;
    if(!GetFileSizeEx(h,&n)||n.QuadPart<0||(uint64_t)n.QuadPart>max)goto done;
    s=malloc((size_t)n.QuadPart+1);if(!s)goto done;
    if(!ReadFile(h,s,(DWORD)n.QuadPart,&got,NULL)||got!=(DWORD)n.QuadPart){free(s);s=NULL;goto done;}
    s[got]=0;if(size)*size=got;
done:return s;
}
char *cg_read(const wchar_t *p,size_t max,size_t *size){
    if(size)*size=0;HANDLE h=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,NULL);if(h==INVALID_HANDLE_VALUE)return NULL;
    char *s=cg_read_handle(h,max,size);CloseHandle(h);return s;
}
static bool atomic_write(const wchar_t *path,const void *s,size_t n,bool durable){
    if(n>MAXDWORD)return false;
    if(durable){size_t old_n=0;char *old=cg_read(path,n+1,&old_n);bool same=old&&old_n==n&&!memcmp(old,s,n);free(old);if(same)return true;}
    wchar_t temp[CG_PATH];char id[33];cg_random(id);wchar_t *wid=cg_wide(id);if(!wid)return false;
    int len=swprintf(temp,CG_PATH,L"%ls.%ls.tmp",path,wid);free(wid);if(len<0||len>=CG_PATH)return false;
    HANDLE h=CreateFileW(temp,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);if(h==INVALID_HANDLE_VALUE)return false;
    DWORD written=0;bool ok=WriteFile(h,s,(DWORD)n,&written,NULL)&&written==n&&(!durable||FlushFileBuffers(h));CloseHandle(h);
    if(ok){for(int i=0;i<12;i++){if(MoveFileExW(temp,path,MOVEFILE_REPLACE_EXISTING|(durable?MOVEFILE_WRITE_THROUGH:0))){ok=true;goto done;}if(GetLastError()!=ERROR_ACCESS_DENIED&&GetLastError()!=ERROR_SHARING_VIOLATION)break;Sleep(20);}ok=false;}
done:if(!ok)DeleteFileW(temp);return ok;
}
bool cg_atomic(const wchar_t *path,const void *s,size_t n){return atomic_write(path,s,n,true);}
bool cg_save(const wchar_t *p,const J *o){char *s=cJSON_PrintUnformatted(o);if(!s)return false;bool ok=cg_atomic(p,s,strlen(s));cJSON_free(s);return ok;}
J *cg_load(const wchar_t *p){size_t n;char *s=cg_read(p,CG_MAX_JSON,&n);J *j=s?jparse(s,n):NULL;free(s);return j;}
bool cg_root_save(Guard *g,const wchar_t *name,const J *o){wchar_t p[CG_PATH];return cg_join(p,g->root,name)&&cg_save(p,o);}
bool cg_root_status(Guard *g,const wchar_t *name,const J *o){
    /* Heartbeats are disposable observations, not durable permission/config state.
       Atomic rename still prevents torn JSON; a stale heartbeat fails closed. */
    wchar_t p[CG_PATH];if(!cg_join(p,g->root,name))return false;char *s=cJSON_PrintUnformatted(o);if(!s)return false;
    bool ok=atomic_write(p,s,strlen(s),false);cJSON_free(s);return ok;
}
J *cg_root_load(Guard *g,const wchar_t *name){wchar_t p[CG_PATH];return cg_join(p,g->root,name)?cg_load(p):NULL;}
bool cg_exact_executable(const char *s){
    if(!s)return false;wchar_t *w=cg_wide(s);if(!w)return false;size_t n=wcslen(w);bool ok=n>=7&&n<CG_PATH&&((w[0]>=L'A'&&w[0]<=L'Z')||(w[0]>=L'a'&&w[0]<=L'z'))&&w[1]==L':'&&w[2]==L'\\'&&!_wcsicmp(w+n-4,L".exe");
    for(size_t i=3;ok&&i<n;i++)if(w[i]<32||wcschr(L"*?\"<>|/:",w[i]))ok=false;
    const wchar_t *p=w+3;while(ok&&*p){const wchar_t *end=wcschr(p,L'\\');size_t size=end?(size_t)(end-p):wcslen(p);if(!size||p[size-1]==L'.'||p[size-1]==L' '||(size==2&&p[0]==L'.'&&p[1]==L'.'))ok=false;if(!end)break;p=end+1;}
    free(w);return ok;
}
bool cg_has_executable(const char *s){if(!cg_exact_executable(s))return false;wchar_t *w=cg_wide(s);bool exists=w&&cg_exists(w);free(w);return exists;}
void buf_init(Buffer *b){memset(b,0,sizeof *b);b->ok=true;}
void buf_add(Buffer *b,const char *s){if(!b->ok||!s)return;size_t n=strlen(s);if(n>CG_MAX_JSON-b->len){b->ok=false;return;}if(b->len+n+1>b->cap){size_t cap=(b->len+n+1)*2;char *p=realloc(b->text,cap);if(!p){b->ok=false;return;}b->text=p;b->cap=cap;}memcpy(b->text+b->len,s,n+1);b->len+=n;}
void buf_char(Buffer *b,char c){char s[2]={c,0};buf_add(b,s);}
void buf_free(Buffer *b){free(b->text);memset(b,0,sizeof *b);}
void cg_error(Guard *g,const char *s){snprintf(g->error,sizeof g->error,"%s",s?s:"");}
static bool queue_message(Guard *g,const char *text,bool command){
    Message *message=calloc(1,sizeof *message);
    if(!message)return false;
    message->text=_strdup(text);
    if(!message->text){free(message);return false;}
    EnterCriticalSection(&g->queue_lock);
    Message **head=command?&g->command_head:&g->head, **tail=command?&g->command_tail:&g->tail;
    unsigned *count=command?&g->commands_queued:&g->queued;
    bool accepted=*count<(command?16u:256u);
    if(accepted){
        if(*tail)(*tail)->next=message;else *head=message;
        *tail=message;(*count)++;
    }
    LeaveCriticalSection(&g->queue_lock);
    if(accepted)SetEvent(g->wake);else{free(message->text);free(message);}
    return accepted;
}
void cg_queue(Guard *g,const char *text){queue_message(g,text,false);}
bool cg_queue_command(Guard *g,const char *text){return queue_message(g,text,true);}
char *cg_pop(Guard *g){
    EnterCriticalSection(&g->queue_lock);
    bool command=g->command_head!=NULL;
    Message **head=command?&g->command_head:&g->head, **tail=command?&g->command_tail:&g->tail;
    Message *message=*head;
    if(message){
        *head=message->next;
        if(!*head)*tail=NULL;
        if(command)g->commands_queued--;else g->queued--;
    }
    LeaveCriticalSection(&g->queue_lock);
    if(!message)return NULL;
    char *text=message->text;free(message);return text;
}
char *cg_clean_text(const char *input){
    /* Reject retention of secrets by replacing URL authority/query and credential
       tokens, rather than trying to record full HTTP errors or source lines. */
    Buffer b;buf_init(&b);const char *p=input?input:"";
    while(*p&&b.len<4000){
        if(!_strnicmp(p,"https://",8)||!_strnicmp(p,"http://",7)){
            const char *end=p;while(*end&&!isspace((unsigned char)*end)&&*end!='<'&&*end!='>')end++;
            const char *authority=strstr(p,"://")+3,*path=authority;while(path<end&&*path!='/'&&*path!='?'&&*path!='#')path++;
            const char *host=authority;for(const char *q=authority;q<path;q++)if(*q=='@')host=q+1;
            for(const char *q=p;q<authority;q++)buf_char(&b,*q);
            for(const char *q=host;q<end&&*q!='?'&&*q!='#';q++)buf_char(&b,*q);
            p=end;continue;
        }
        bool secret=false;const char *words[]={"bearer ","password","passwd","secret","authorization","cookie","access_token","access-token","refresh_token","api_key","api-key","sk-","ghp_","github_pat_","AKIA"};
        if(p==input||!isalnum((unsigned char)p[-1]))for(size_t i=0;i<sizeof words/sizeof *words;i++)if(!_strnicmp(p,words[i],strlen(words[i]))){secret=true;break;}
        if(secret){buf_add(&b,"[redacted]");while(*p&&*p!='\n')p++;continue;}
        unsigned char c=(unsigned char)*p++;if(c>=32||c=='\n'||c=='\t')buf_char(&b,(char)c);
    }
    if(!b.text)return _strdup("");return b.text;
}
void cg_audit(Guard *g,const char *event,const J *entry,const char *evidence){
    J *row=entry?jcopy(entry):cJSON_CreateObject();jstr(row,"event",event);jnum(row,"time",cg_now());if(evidence)jstr(row,"result_evidence",evidence);
    /* Audit rotation keeps a bounded current file. Historical files remain
       recoverable and are never automatically purged. */
    wchar_t path[CG_PATH];cg_join(path,g->root,L"agent-access.redacted.jsonl");WIN32_FILE_ATTRIBUTE_DATA a;
    if(GetFileAttributesExW(path,GetFileExInfoStandard,&a)&&(((uint64_t)a.nFileSizeHigh<<32)|a.nFileSizeLow)>8u*1024u*1024u){char id[33];cg_random(id);wchar_t *w=cg_wide(id),backup[CG_PATH];swprintf(backup,CG_PATH,L"%ls.%ls",path,w);free(w);MoveFileExW(path,backup,0);}
    char *s=cJSON_PrintUnformatted(row);if(s){HANDLE f=CreateFileW(path,FILE_APPEND_DATA,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);if(f!=INVALID_HANDLE_VALUE){DWORD n;WriteFile(f,s,(DWORD)strlen(s),&n,NULL);WriteFile(f,"\n",1,&n,NULL);FlushFileBuffers(f);CloseHandle(f);}cJSON_free(s);}cJSON_Delete(row);
}
