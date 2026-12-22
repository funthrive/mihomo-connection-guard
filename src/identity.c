#include "guard.h"
#include <bcrypt.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <float.h>
#include <appmodel.h>

static char *process_path(DWORD pid){
    HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);if(!p)return NULL;
    wchar_t *path=malloc(CG_PATH*sizeof *path);DWORD n=CG_PATH;char *s=NULL;
    if(path&&QueryFullProcessImageNameW(p,0,path,&n))s=cg_utf8(path);
    free(path);CloseHandle(p);if(s&&!cg_exact_executable(s)){free(s);s=NULL;}return s;
}
J *cg_process_catalog(void){
    DWORD ids[8192],used=0;unsigned count=0;J *a=cJSON_CreateArray();
    if(!EnumProcesses(ids,sizeof ids,&used))return a;
    for(DWORD i=0;i<used/sizeof *ids&&count<CG_MAX_APPS;i++){
        char *s=process_path(ids[i]);if(!s)continue;bool duplicate=false;
        for(J *v=a->child;v;v=v->next)if(cg_same_path(v->valuestring,s)){duplicate=true;break;}
        if(!duplicate){cJSON_AddItemToArray(a,cJSON_CreateString(s));count++;}free(s);
    }return a;
}
static void owner_add(DWORD *ids,unsigned *count,DWORD pid){
    for(unsigned i=0;i<*count;i++)if(ids[i]==pid)return;
    if(*count<32)ids[(*count)++]=pid;
}
static char *live_socket_path(J *event,bool *owner_seen){
    *owner_seen=false;
    const char *network=js(event,"network"),*source=js(event,"source_ip");unsigned port=(unsigned)jn(event,"source_port",0),destination_port=(unsigned)jn(event,"port",0);
    if(!port||port>65535||!destination_port||destination_port>65535||!*source||(strcmp(network,"TCP")&&strcmp(network,"UDP")))return NULL;
    DWORD ids[32];unsigned count=0;bool overflow=false;
    for(int family_i=0;family_i<2;family_i++){
        ULONG family=family_i?AF_INET6:AF_INET,size=0;DWORD r;
        unsigned char source_bytes[16];if(InetPtonA(family,source,source_bytes)!=1)continue;
        if(!strcmp(network,"TCP"))r=GetExtendedTcpTable(NULL,&size,FALSE,family,TCP_TABLE_OWNER_PID_ALL,0);
        else r=GetExtendedUdpTable(NULL,&size,FALSE,family,UDP_TABLE_OWNER_PID,0);
        if(r!=ERROR_INSUFFICIENT_BUFFER||size>16u*1024u*1024u)continue;
        void *table=malloc(size);if(!table)continue;
        if(!strcmp(network,"TCP"))r=GetExtendedTcpTable(table,&size,FALSE,family,TCP_TABLE_OWNER_PID_ALL,0);
        else r=GetExtendedUdpTable(table,&size,FALSE,family,UDP_TABLE_OWNER_PID,0);
        if(r==NO_ERROR){
            DWORD rows=*(DWORD *)table;size_t row_size=!strcmp(network,"TCP")?(family==AF_INET?sizeof(MIB_TCPROW_OWNER_PID):sizeof(MIB_TCP6ROW_OWNER_PID)):(family==AF_INET?sizeof(MIB_UDPROW_OWNER_PID):sizeof(MIB_UDP6ROW_OWNER_PID));
            if(size<sizeof(DWORD)||rows>(size-sizeof(DWORD))/row_size){free(table);continue;}
            for(DWORD i=0;i<rows;i++){
                DWORD local=0,pid=0;unsigned remote_port=0;unsigned char local_ip[16]={0},remote_ip[16]={0};bool tcp=!strcmp(network,"TCP");
                if(tcp&&family==AF_INET){MIB_TCPROW_OWNER_PID *row=&((MIB_TCPTABLE_OWNER_PID *)table)->table[i];local=row->dwLocalPort;pid=row->dwOwningPid;memcpy(local_ip,&row->dwLocalAddr,4);memcpy(remote_ip,&row->dwRemoteAddr,4);remote_port=ntohs((u_short)row->dwRemotePort);}
                else if(tcp){MIB_TCP6ROW_OWNER_PID *row=&((MIB_TCP6TABLE_OWNER_PID *)table)->table[i];local=row->dwLocalPort;pid=row->dwOwningPid;memcpy(local_ip,row->ucLocalAddr,16);memcpy(remote_ip,row->ucRemoteAddr,16);remote_port=ntohs((u_short)row->dwRemotePort);}
                else if(family==AF_INET){MIB_UDPROW_OWNER_PID *row=&((MIB_UDPTABLE_OWNER_PID *)table)->table[i];local=row->dwLocalPort;pid=row->dwOwningPid;memcpy(local_ip,&row->dwLocalAddr,4);}
                else {MIB_UDP6ROW_OWNER_PID *row=&((MIB_UDP6TABLE_OWNER_PID *)table)->table[i];local=row->dwLocalPort;pid=row->dwOwningPid;memcpy(local_ip,row->ucLocalAddr,16);}
                if(ntohs((u_short)local)!=port||!pid||(tcp&&remote_port!=destination_port))continue;
                unsigned char expected[16],zero[16]={0};size_t ip_size=family==AF_INET?4:16;
                memcpy(expected,source_bytes,ip_size);
                /* A wildcard UDP bind can own this source address. Collect all
                   matching binds; differing executable owners remain ambiguous. */
                if(memcmp(expected,local_ip,ip_size)&&(tcp||memcmp(zero,local_ip,ip_size)))continue;
                if(tcp&&InetPtonA(family,js(event,"host"),expected)==1&&memcmp(expected,remote_ip,ip_size))continue;
                if(count>=32)overflow=true;owner_add(ids,&count,pid);
            }
        }free(table);
    }
    *owner_seen=count!=0;
    if(overflow)return NULL;char *unique=NULL;
    for(unsigned i=0;i<count;i++){
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,ids[i]);FILETIME created,ended,kernel,user;DWORD code=0;
        double observed=jn(event,"observed_at",0);
        if(!process||!GetProcessTimes(process,&created,&ended,&kernel,&user)||!GetExitCodeProcess(process,&code)||code!=STILL_ACTIVE||
           observed<=0||((double)cg_filetime(created)-116444736000000000.0)/10000000.0>observed){if(process)CloseHandle(process);free(unique);return NULL;}
        wchar_t *wide=malloc(CG_PATH*sizeof *wide);DWORD length=CG_PATH;
        char *p=wide&&QueryFullProcessImageNameW(process,0,wide,&length)?cg_utf8(wide):NULL;free(wide);
        if(p&&!cg_exact_executable(p)){free(p);p=NULL;}
        if(!GetExitCodeProcess(process,&code)||code!=STILL_ACTIVE){free(p);p=NULL;}
        if(count==1&&p){char stamp[32];snprintf(stamp,sizeof stamp,"%llu",(unsigned long long)cg_filetime(created));jstr(event,"capture_process_created_filetime",stamp);}
        CloseHandle(process);if(!p){free(unique);return NULL;}
        if(unique&&!cg_same_path(unique,p)){free(unique);free(p);return NULL;}
        if(!unique)unique=p;else free(p);
    }if(unique){jnum(event,"capture_pid_count",count);if(count==1)jnum(event,"capture_pid",ids[0]);}return unique;
}
char *cg_socket_path(J *event){bool found;return live_socket_path(event,&found);}
/* ---------- owner ring: recover ownership of fast-dying connections ----------
 * Rejected connections often close before the core log line arrives, so the
 * live socket table no longer has the tuple. The backend samples the same
 * owner tables on its 250–500 ms loop into this bounded ring; a log-time miss falls back
 * to the most recent sample of that exact tuple. This is still tuple evidence
 * sampled while the socket existed, never a name-based guess. */
typedef struct {DWORD pid;uint64_t created,last_use;char *path;} PidOwner;
typedef struct {
    unsigned char family,network;unsigned short sport,dport;
    unsigned char src[16],dst[16];bool has_dst;
    DWORD pid;uint64_t created;double seen,previous,first;unsigned owner;
} RingEntry;
#define RING_SIZE 8192u
#define RING_PROBE 8u
#define RING_BUCKETS (RING_SIZE/RING_PROBE)
#define RING_TTL_S 60.0
#define PIDMAP_SIZE 256u
static SRWLOCK ring_lock=SRWLOCK_INIT;
static RingEntry ring[RING_SIZE];
static double incomplete_until[RING_BUCKETS];
static PidOwner pidmap[PIDMAP_SIZE];
static uint64_t owner_sequence;

static unsigned ring_bucket(const RingEntry *e){
    /* A domain log does not contain the destination IP. Both address and
       domain observations use the same bucket, then verify the full tuple. */
    unsigned h=2166136261u;
    for(size_t i=0;i<offsetof(RingEntry,dst);i++)h=(h^((const unsigned char*)e)[i])*16777619u;
    return h&(RING_BUCKETS-1);
}
static bool same_sample(const RingEntry *a,const RingEntry *b){
    return a->family==b->family&&a->network==b->network&&a->sport==b->sport&&a->dport==b->dport&&
           !memcmp(a->src,b->src,16)&&!memcmp(a->dst,b->dst,16)&&a->pid==b->pid&&a->created==b->created;
}
/* path ownership transfers to the slot. Readers only resolve an index when
   both PID and process creation time still match under the same lock. */
static unsigned store_owner(DWORD pid,uint64_t created,char *path){
    AcquireSRWLockExclusive(&ring_lock);
    unsigned slot=0;
    for(unsigned i=0;i<PIDMAP_SIZE;i++){
        if(pidmap[i].pid==pid){slot=i;break;}
        if(pidmap[i].last_use<pidmap[slot].last_use)slot=i;
    }
    PidOwner *owner=&pidmap[slot];
    free(owner->path);*owner=(PidOwner){pid,created,++owner_sequence,path};
    ReleaseSRWLockExclusive(&ring_lock);return slot;
}
static bool resolve_owner_handle(RingEntry *e,HANDLE p){
    FILETIME created,ended,kernel,user;DWORD code=0;
    bool alive=GetProcessTimes(p,&created,&ended,&kernel,&user)&&GetExitCodeProcess(p,&code)&&code==STILL_ACTIVE;
    if(alive)e->created=cg_filetime(created);
    if(!alive||!e->created||((double)e->created-116444736000000000.0)/10000000.0>e->seen)return false;
    AcquireSRWLockExclusive(&ring_lock);
    for(unsigned i=0;i<PIDMAP_SIZE;i++)if(pidmap[i].pid==e->pid&&pidmap[i].created==e->created){
        e->owner=i;pidmap[i].last_use=++owner_sequence;ReleaseSRWLockExclusive(&ring_lock);return true;
    }
    ReleaseSRWLockExclusive(&ring_lock);
    wchar_t *wide=malloc(CG_PATH*sizeof *wide);DWORD length=CG_PATH;
    char *path=wide&&QueryFullProcessImageNameW(p,0,wide,&length)?cg_utf8(wide):NULL;
    alive=GetExitCodeProcess(p,&code)&&code==STILL_ACTIVE;free(wide);
    if(!alive||!cg_exact_executable(path)){free(path);return false;}
    e->owner=store_owner(e->pid,e->created,path);return true;
}
static bool pid_owner(RingEntry *e){
    HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,e->pid);if(!p)return false;
    bool found=resolve_owner_handle(e,p);CloseHandle(p);return found;
}
static void ring_put(const RingEntry *e){
    unsigned bucket=ring_bucket(e);RingEntry *entries=&ring[bucket*RING_PROBE],*victim=entries;
    AcquireSRWLockExclusive(&ring_lock);
    for(unsigned i=0;i<RING_PROBE;i++){
        RingEntry *r=&entries[i];
        if(!r->seen){*r=*e;r->first=e->seen;ReleaseSRWLockExclusive(&ring_lock);return;}
        if(same_sample(r,e)){
            /* The regular and retry samplers can finish in the opposite order.
               Keep a time from before log receipt if a newer sample arrives
               during the logger's live lookup. */
            if(e->seen>=r->seen){
                if(e->seen>r->seen){r->previous=r->seen;r->seen=e->seen;}
                r->owner=e->owner;
            }else if(e->seen>r->previous)r->previous=e->seen;
            if(e->seen<r->first)r->first=e->seen;
            ReleaseSRWLockExclusive(&ring_lock);return;
        }
        if(r->seen<victim->seen)victim=r;
    }
    /* A recently discarded contender can make even the sole retained owner
       ambiguous. The bucket becomes usable as soon as that evidence expires. */
    if(victim->seen+RING_TTL_S>incomplete_until[bucket])incomplete_until[bucket]=victim->seen+RING_TTL_S;
    *victim=*e;victim->first=e->seen;ReleaseSRWLockExclusive(&ring_lock);
}
static bool ring_parse_event(const J *event,RingEntry *e){
    const char *network=js(event,"network"),*source=js(event,"source_ip"),*host=js(event,"host");
    memset(e,0,sizeof *e);
    double sport=jn(event,"source_port",0),dport=jn(event,"port",0);
    if(sport<1||sport>65535||dport<1||dport>65535)return false;
    e->sport=(unsigned short)sport;e->dport=(unsigned short)dport;
    if(!strcmp(network,"TCP"))e->network='T';else if(!strcmp(network,"UDP"))e->network='U';else return false;
    if(InetPtonA(AF_INET,source,e->src)==1)e->family=AF_INET;
    else if(InetPtonA(AF_INET6,source,e->src)==1)e->family=AF_INET6;else return false;
    if(e->network=='U')e->dport=0;
    else if(InetPtonA(AF_INET,host,e->dst)==1){if(e->family!=AF_INET)return false;e->has_dst=true;}
    else if(InetPtonA(AF_INET6,host,e->dst)==1){if(e->family!=AF_INET6)return false;e->has_dst=true;}
    return true;
}
static bool ring_match(const RingEntry *r,const RingEntry *key){
    return r->family==key->family&&r->network==key->network&&r->sport==key->sport&&r->dport==key->dport&&
           !memcmp(r->src,key->src,16)&&(!key->has_dst||!memcmp(r->dst,key->dst,16));
}
static char *ring_lookup(const J *event,uint64_t *created,DWORD *pid){
    RingEntry key;if(!ring_parse_event(event,&key))return NULL;
    double observed=jn(event,"observed_at",0),now=cg_now();
    if(observed<=0||observed>now+1||now-observed>RING_TTL_S)return NULL;
    PidOwner *only=NULL;bool ambiguous=false,fresh=false;char *path=NULL;
    AcquireSRWLockShared(&ring_lock);
    for(unsigned v=0;v<2&&!ambiguous;v++){
        if(v){unsigned char zero[16]={0};if(key.network!='U'||!memcmp(key.src,zero,16))break;memset(key.src,0,16);}
        unsigned bucket=ring_bucket(&key);
        if(incomplete_until[bucket]>=observed){ambiguous=true;break;}
        for(unsigned i=0;i<RING_PROBE;i++){
            const RingEntry *r=&ring[bucket*RING_PROBE+i];
            if(!r->seen||r->first>observed||observed-r->seen>RING_TTL_S||!ring_match(r,&key))continue;
            if(r->owner>=PIDMAP_SIZE){ambiguous=true;break;}
            const PidOwner *owner=&pidmap[r->owner];
            if(!owner->path||owner->pid!=r->pid||owner->created!=r->created||(only&&only!=owner)){ambiguous=true;break;}
            only=&pidmap[r->owner];
            double before=r->seen<=observed?r->seen:r->previous;
            if(before>0&&before<=observed&&(key.network!='T'||observed-before<=0.5))fresh=true;
        }
    }
    if(!ambiguous&&fresh&&only){path=_strdup(only->path);*pid=only->pid;*created=only->created;}
    ReleaseSRWLockShared(&ring_lock);return path;
}

static void read_tcp_owner(const void *table,ULONG family,DWORD i,RingEntry *e){
    e->family=(unsigned char)family;e->network='T';
    if(family==AF_INET){
        const MIB_TCPROW_OWNER_PID *row=&((const MIB_TCPTABLE_OWNER_PID*)table)->table[i];
        e->pid=row->dwOwningPid;e->sport=ntohs((u_short)row->dwLocalPort);e->dport=ntohs((u_short)row->dwRemotePort);
        memcpy(e->src,&row->dwLocalAddr,4);memcpy(e->dst,&row->dwRemoteAddr,4);
    }else{
        const MIB_TCP6ROW_OWNER_PID *row=&((const MIB_TCP6TABLE_OWNER_PID*)table)->table[i];
        e->pid=row->dwOwningPid;e->sport=ntohs((u_short)row->dwLocalPort);e->dport=ntohs((u_short)row->dwRemotePort);
        memcpy(e->src,row->ucLocalAddr,16);memcpy(e->dst,row->ucRemoteAddr,16);
    }
}
/* One Windows snapshot can feed the existing owner ring and a read-only
   presentation. No DNS resolution, network requests or disk writes. */
typedef struct {DWORD pid;unsigned index;uint64_t created;} ProcessSample;
static void display_socket(J *view,const RingEntry *e,unsigned state,const char *path){
    char src[80]={0},dst[80]={0},key[256];bool tcp=e->network=='T';
    if(!InetNtopA(e->family,(void *)e->src,src,sizeof src))return;
    if(tcp&&!InetNtopA(e->family,(void *)e->dst,dst,sizeof dst))return;
    snprintf(key,sizeof key,"%c|%lu|%llu|%s|%u|%s|%u",e->network,(unsigned long)e->pid,
        (unsigned long long)e->created,src,e->sport,dst,e->dport);
    char id[65];if(!cg_sha256(key,strlen(key),id))return;
    J *r=cJSON_CreateObject();jstr(r,"id",id);jstr(r,"network",tcp?"TCP":"UDP");
    jstr(r,"process_path",path);jstr(r,"process",path&&*path?cg_basename(path):"");
    jnum(r,"pid",e->pid);jstr(r,"source_ip",src);jnum(r,"source_port",e->sport);
    if(tcp){jnum(r,"tcp_state",state);jstr(r,"host",dst);jnum(r,"port",e->dport);}
    cJSON_AddItemToArray(jg(view,"items"),r);
}

static void sample_windows(J *view,bool retain){
    unsigned displayed=0,skipped=0,failed=0;

    for(int net_i=0;net_i<2;net_i++){
        bool tcp=net_i==0;
        for(int fam_i=0;fam_i<2;fam_i++){
            ULONG family=fam_i?AF_INET6:AF_INET,size=0;DWORD r;
            if(tcp) r=GetExtendedTcpTable(NULL,&size,FALSE,family,TCP_TABLE_OWNER_PID_ALL,0);
            else r=GetExtendedUdpTable(NULL,&size,FALSE,family,UDP_TABLE_OWNER_PID,0);
            if(r!=ERROR_INSUFFICIENT_BUFFER||size>16u*1024u*1024u){failed++;continue;}
            size+=4096;
            void *table=malloc(size);if(!table){failed++;continue;}
            double sampled=cg_now();
            if(tcp) r=GetExtendedTcpTable(table,&size,FALSE,family,TCP_TABLE_OWNER_PID_ALL,0);
            else r=GetExtendedUdpTable(table,&size,FALSE,family,UDP_TABLE_OWNER_PID,0);
            if(r!=NO_ERROR)failed++;
            if(r==NO_ERROR){
                /* A PID is resolved once per table, never reused across
                   snapshots. Ring readers verify PID and creation time again. */
                ProcessSample cache[256]={0};
                double finished=cg_now();
                DWORD rows=*(DWORD*)table;
                size_t row_size=tcp?(family==AF_INET?sizeof(MIB_TCPROW_OWNER_PID):sizeof(MIB_TCP6ROW_OWNER_PID))
                                   :(family==AF_INET?sizeof(MIB_UDPROW_OWNER_PID):sizeof(MIB_UDP6ROW_OWNER_PID));
                if(size>=sizeof(DWORD)&&rows<=(size-sizeof(DWORD))/row_size){
                    for(DWORD i=0;i<rows;i++){
                        RingEntry e;memset(&e,0,sizeof e);
                        e.family=(unsigned char)family;e.network=tcp?'T':'U';
                        if(tcp)read_tcp_owner(table,family,i,&e);
                        else if(family==AF_INET){
                            const MIB_UDPROW_OWNER_PID *row=&((MIB_UDPTABLE_OWNER_PID*)table)->table[i];
                            e.sport=ntohs((u_short)row->dwLocalPort);e.pid=row->dwOwningPid;memcpy(e.src,&row->dwLocalAddr,4);
                        }else{
                            const MIB_UDP6ROW_OWNER_PID *row=&((MIB_UDP6TABLE_OWNER_PID*)table)->table[i];
                            e.sport=ntohs((u_short)row->dwLocalPort);e.pid=row->dwOwningPid;memcpy(e.src,row->ucLocalAddr,16);
                        }
                        if(!e.pid||(tcp&&!e.dport))continue;
                        if(!e.sport)continue;
                        ProcessSample *cached=&cache[e.pid%256];
                        e.seen=sampled;
                        if(cached->pid!=e.pid){
                            bool ok=pid_owner(&e);
                            *cached=(ProcessSample){e.pid,ok?e.owner:PIDMAP_SIZE,e.created};
                        }
                        e.owner=cached->index;e.created=cached->created;e.seen=finished;
                        if(retain)ring_put(&e);
                        if(view){
                            if(displayed>=CG_MAX_SOCKETS){skipped++;continue;}
                            unsigned state=0;
                            if(tcp)state=family==AF_INET?((MIB_TCPTABLE_OWNER_PID *)table)->table[i].dwState:
                                ((MIB_TCP6TABLE_OWNER_PID *)table)->table[i].dwState;
                            char *path=NULL;
                            AcquireSRWLockShared(&ring_lock);
                            if(e.owner<PIDMAP_SIZE&&pidmap[e.owner].pid==e.pid&&pidmap[e.owner].created==e.created&&pidmap[e.owner].path)
                                path=_strdup(pidmap[e.owner].path);
                            ReleaseSRWLockShared(&ring_lock);
                            display_socket(view,&e,state,path);free(path);displayed++;
                        }
                    }
                }
            }
            free(table);
        }
    }
    if(view){jnum(view,"more",skipped);jnum(view,"failed",failed);}
}
void cg_sample_owners(void){sample_windows(NULL,true);}
J *cg_windows_connections(void){
    J *view=cJSON_CreateObject();jput(view,"items",cJSON_CreateArray());
    sample_windows(view,false);
    return view;
}
/* A single, short-lived retry sampler. Only the address family, local source
   address and remote port from the existing block are inspected. The log
   still has to supply the new source port and actual blocked destination. */
enum { PROBE_INTERVAL_MS=7, PROBE_MAX_SECONDS=25, PROBE_MAX_PIDS=128, PROBE_TABLE_LIMIT=2*1024*1024 };
typedef struct {
    DWORD pid;HANDLE handle;uint64_t created;unsigned owner,last_pass;bool alive;
} ProbePid;
typedef struct {
    HANDLE stop,timer;ULONGLONG deadline;bool automatic;
    ULONG family;unsigned char source[16];unsigned port;
    void *table;DWORD capacity;unsigned pass,pid_count;ProbePid pids[PROBE_MAX_PIDS];
} OwnerProbe;
static SRWLOCK probe_lock=SRWLOCK_INIT;
static CONDITION_VARIABLE probe_done=CONDITION_VARIABLE_INIT;
static OwnerProbe *active_probe;
static unsigned probe_stop_waiters;

static void probe_identify(OwnerProbe *probe,RingEntry *e){
    e->owner=PIDMAP_SIZE;
    unsigned i=0;
    while(i<probe->pid_count&&probe->pids[i].pid!=e->pid)i++;
    if(i==PROBE_MAX_PIDS)return;
    ProbePid *p=&probe->pids[i];
    if(i==probe->pid_count){
        probe->pid_count++;
        p->pid=e->pid;p->owner=PIDMAP_SIZE;
        p->handle=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,e->pid);
        if(p->handle&&resolve_owner_handle(e,p->handle)){
            p->created=e->created;p->owner=e->owner;p->alive=true;
        }
        p->last_pass=probe->pass;
    }else if(p->last_pass!=probe->pass&&p->alive){
        /* Keep the actual process handle for this window. Reconfirm liveness
           once per PID per table, irrespective of its number of sockets. */
        DWORD code;
        p->alive=GetExitCodeProcess(p->handle,&code)&&code==STILL_ACTIVE;
        p->last_pass=probe->pass;
    }
    if(p->alive){e->created=p->created;e->owner=p->owner;}
}
static bool probe_sample(OwnerProbe *probe){
    DWORD bytes=probe->capacity,result;double started=0;
    for(unsigned attempt=0;;attempt++){
        started=cg_now();
        result=GetExtendedTcpTable(probe->table,&bytes,FALSE,probe->family,TCP_TABLE_OWNER_PID_CONNECTIONS,0);
        if(result==NO_ERROR&&probe->table)break;
        if(result!=ERROR_INSUFFICIENT_BUFFER||bytes<sizeof(DWORD)||bytes>PROBE_TABLE_LIMIT||attempt>=2)return false;
        /* Leave room for the next few new sockets; ordinary ticks reuse the
           same allocation and make just one table call. */
        DWORD capacity=bytes>PROBE_TABLE_LIMIT-4096?PROBE_TABLE_LIMIT:bytes+4096;
        void *grown=realloc(probe->table,capacity);if(!grown)return false;
        probe->table=grown;probe->capacity=capacity;bytes=capacity;
    }
    double finished=cg_now();
    DWORD rows=*(DWORD*)probe->table;
    size_t row_size=probe->family==AF_INET?sizeof(MIB_TCPROW_OWNER_PID):sizeof(MIB_TCP6ROW_OWNER_PID);
    if(bytes<sizeof(DWORD)||bytes>probe->capacity||rows>(bytes-sizeof(DWORD))/row_size)return false;
    probe->pass++;
    for(DWORD i=0;i<rows;i++){
        RingEntry e={0};read_tcp_owner(probe->table,probe->family,i,&e);
        if(!e.pid||e.dport!=probe->port||memcmp(e.src,probe->source,sizeof e.src))continue;
        e.seen=started;probe_identify(probe,&e);e.seen=finished;ring_put(&e);
    }
    return true;
}
static void free_probe(OwnerProbe *probe){
    for(unsigned i=0;i<probe->pid_count;i++)if(probe->pids[i].handle)CloseHandle(probe->pids[i].handle);
    if(probe->timer)CloseHandle(probe->timer);
    if(probe->stop)CloseHandle(probe->stop);
    free(probe->table);free(probe);
}
static DWORD WINAPI owner_probe_thread(void *context){
    OwnerProbe *probe=context;
    HANDLE waits[2]={probe->stop,probe->timer};
    while(GetTickCount64()<probe->deadline){
        if(WaitForMultipleObjects(2,waits,FALSE,50)!=WAIT_OBJECT_0+1)break;
        if(GetTickCount64()>=probe->deadline||!probe_sample(probe))break;
    }
    AcquireSRWLockExclusive(&probe_lock);
    free_probe(probe);active_probe=NULL;WakeAllConditionVariable(&probe_done);
    ReleaseSRWLockExclusive(&probe_lock);
    return 0;
}
bool cg_prepare_owner_probe(const char *source_ip,unsigned port,unsigned seconds){
    if(!source_ip||!port||port>65535||!seconds||seconds>PROBE_MAX_SECONDS)return false;
    unsigned char source[16]={0},zero[16]={0};ULONG family=AF_INET;
    if(InetPtonA(family,source_ip,source)!=1){
        family=AF_INET6;if(InetPtonA(family,source_ip,source)!=1)return false;
    }
    if(!memcmp(source,zero,sizeof source))return false;
    bool ready=false;
    AcquireSRWLockExclusive(&probe_lock);
    if(active_probe&&seconds>1&&active_probe->automatic){
        /* A manual retry or the existing tool may preempt an opportunistic burst. */
        SetEvent(active_probe->stop);
        while(active_probe&&active_probe->automatic)
            SleepConditionVariableSRW(&probe_done,&probe_lock,INFINITE,0);
    }
    if(active_probe||probe_stop_waiters)goto done;
    OwnerProbe *probe=calloc(1,sizeof *probe);if(!probe)goto done;
    memcpy(probe->source,source,sizeof source);probe->family=family;probe->port=port;probe->automatic=seconds==1;
    probe->stop=CreateEventW(NULL,TRUE,FALSE,NULL);
    probe->timer=CreateWaitableTimerExW(NULL,NULL,CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,SYNCHRONIZE|TIMER_MODIFY_STATE);
    LARGE_INTEGER due;due.QuadPart=-PROBE_INTERVAL_MS*10000LL;
    if(probe->stop&&probe->timer&&probe_sample(probe)&&SetWaitableTimer(probe->timer,&due,PROBE_INTERVAL_MS,NULL,NULL,FALSE)){
        probe->deadline=GetTickCount64()+seconds*1000ULL;
        HANDLE thread=CreateThread(NULL,0,owner_probe_thread,probe,0,NULL);
        if(thread){active_probe=probe;CloseHandle(thread);ready=true;}
    }
    if(!ready)free_probe(probe);
done:
    ReleaseSRWLockExclusive(&probe_lock);return ready;
}
void cg_stop_owner_probe(void){
    AcquireSRWLockExclusive(&probe_lock);
    probe_stop_waiters++;
    if(active_probe)SetEvent(active_probe->stop);
    while(active_probe)SleepConditionVariableSRW(&probe_done,&probe_lock,INFINITE,0);
    probe_stop_waiters--;ReleaseSRWLockExclusive(&probe_lock);
}
void cg_ring_reset(void){
    cg_stop_owner_probe();
    AcquireSRWLockExclusive(&ring_lock);
    for(unsigned i=0;i<PIDMAP_SIZE;i++)free(pidmap[i].path);
    memset(pidmap,0,sizeof pidmap);owner_sequence=0;
    memset(incomplete_until,0,sizeof incomplete_until);
    memset(ring,0,sizeof ring);
    ReleaseSRWLockExclusive(&ring_lock);
}

void cg_capture_event(J *event){
    if(!event)return;
    cJSON_DeleteItemFromObjectCaseSensitive(event,"capture_pid");
    cJSON_DeleteItemFromObjectCaseSensitive(event,"capture_pid_count");
    cJSON_DeleteItemFromObjectCaseSensitive(event,"capture_process_created_filetime");
    cJSON_DeleteItemFromObjectCaseSensitive(event,"owner_issue");
    bool live_owner=false;char *path=live_socket_path(event,&live_owner);const char *name=js(event,"process");
    if(path&&*name&&!cg_same_path(cg_basename(path),cg_basename(name))){free(path);path=NULL;jstr(event,"owner_issue","name_mismatch");}
    const char *evidence="socket_tuple_at_log_receipt";
    bool from_ring=false;uint64_t created=0;DWORD pid=0;
    if(!path&&!live_owner){
        /* Socket already gone at log time: fall back to the most recent sample
         * of this exact tuple. Same basename cross-check applies. */
        path=ring_lookup(event,&created,&pid);
        if(path&&*name&&!cg_same_path(cg_basename(path),cg_basename(name))){free(path);path=NULL;jstr(event,"owner_issue","name_mismatch");}
        if(path){evidence="socket_tuple_recent_history";from_ring=true;}
    }
    if(path){
        jstr(event,"process_path",path);
        jstr(event,"process_evidence",evidence);
        if(from_ring){ /* ring hit carries its own capture identity */
            jnum(event,"capture_pid",pid);jnum(event,"capture_pid_count",1);
            char stamp[32];snprintf(stamp,sizeof stamp,"%llu",(unsigned long long)created);jstr(event,"capture_process_created_filetime",stamp);
        }
        free(path);
    }
    else{
        jstr(event,"process_path","");jstr(event,"process_evidence","socket_gone_or_owner_ambiguous");
        if(!*js(event,"owner_issue"))jstr(event,"owner_issue",live_owner?"no_unique_readable_owner":"no_recent_socket");
    }
    jnum(event,"captured_at",cg_now());
}
static J *file_stamp(HANDLE h){
    BY_HANDLE_FILE_INFORMATION info;FILE_BASIC_INFO basic;
    if(!GetFileInformationByHandle(h,&info)||!GetFileInformationByHandleEx(h,FileBasicInfo,&basic,sizeof basic)||(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return NULL;
    J *j=cJSON_CreateObject();char s[80];
    snprintf(s,sizeof s,"%08lx:%08lx%08lx",(unsigned long)info.dwVolumeSerialNumber,(unsigned long)info.nFileIndexHigh,(unsigned long)info.nFileIndexLow);jstr(j,"file_id",s);
    snprintf(s,sizeof s,"%llu",(unsigned long long)basic.ChangeTime.QuadPart);jstr(j,"change_time",s);
    snprintf(s,sizeof s,"%llu",(unsigned long long)basic.LastWriteTime.QuadPart);jstr(j,"write_time",s);
    snprintf(s,sizeof s,"%llu",(unsigned long long)(((uint64_t)info.nFileSizeHigh<<32)|info.nFileSizeLow));jstr(j,"size",s);return j;
}
static bool same_stamp(const J *a,const J *b){return a&&b&&!strcmp(js(a,"file_id"),js(b,"file_id"))&&!strcmp(js(a,"change_time"),js(b,"change_time"))&&!strcmp(js(a,"write_time"),js(b,"write_time"))&&!strcmp(js(a,"size"),js(b,"size"));}
static bool hash_handle(HANDLE file,char out[65]){
    BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;unsigned char result[32];unsigned char *buffer=NULL;bool ok=false;DWORD got;
    LARGE_INTEGER zero={0};if(!SetFilePointerEx(file,zero,NULL,FILE_BEGIN))goto done;
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0)goto done;
    buffer=malloc(1024u*1024u);if(!buffer)goto done;
    for(;;){if(!ReadFile(file,buffer,1024u*1024u,&got,NULL))goto done;if(!got)break;if(BCryptHashData(hash,buffer,got,0)<0)goto done;}
    if(BCryptFinishHash(hash,result,sizeof result,0)<0)goto done;
    static const char hex[]="0123456789abcdef";for(int i=0;i<32;i++){out[i*2]=hex[result[i]>>4];out[i*2+1]=hex[result[i]&15];}out[64]=0;ok=true;
done:free(buffer);if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);return ok;
}
static char *version_string(void *blob,const wchar_t *field){
    struct Translation {WORD language,codepage;} *table=NULL;UINT bytes=0;wchar_t key[128],*value=NULL;UINT length=0;
    if(VerQueryValueW(blob,L"\\VarFileInfo\\Translation",(void **)&table,&bytes)&&bytes>=sizeof *table){
        swprintf(key,128,L"\\StringFileInfo\\%04x%04x\\%ls",table[0].language,table[0].codepage,field);
        if(VerQueryValueW(blob,key,(void **)&value,&length)&&length>1&&length<=512)return cg_utf8(value);
    }return _strdup("");
}
/* An installation key is a display hint. A rule may only follow it when a
   separate, freshly verified executable identity also matches. Keep runtime
   copies in separate installation roots, even when all use identical bytes. */
static bool version_directory(const char *s,size_t n,size_t *prefix){
    size_t start=0;
    if(n>4&&!memcmp(s,"app-",4))start=4;
    else if(n>1&&s[0]=='v')start=1;
    unsigned parts=0;
    for(size_t i=start;i<n;){
        size_t first=i;
        while(i<n&&s[i]>='0'&&s[i]<='9')i++;
        if(i==first||i-first>10||++parts>4)return false;
        if(i==n)break;
        if(s[i++]!='.'||i==n)return false;
    }
    *prefix=start;
    return parts>=2;
}
/* Only the immediate child of a Store package root may be a package full
   name. Check the Windows parser's canonical spelling before removing the
   version. Files inside the package keep their complete relative path. */
static void normalize_store_version(char *package){
    const char *slash=strchr(package,'\\');
    size_t n=slash?(size_t)(slash-package):0;
    if(!n||n>=MAX_PATH)return;
    wchar_t name[MAX_PATH],canonical[MAX_PATH];
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)package[i];if(c>127)return;
        name[i]=(wchar_t)c;
    }
    name[n]=0;
    union { PACKAGE_ID id; BYTE bytes[sizeof(PACKAGE_ID)+sizeof(name)*2]; } parsed;
    UINT32 bytes=sizeof parsed,chars=(UINT32)(sizeof canonical/sizeof *canonical);
    if(PackageIdFromFullName(name,PACKAGE_INFORMATION_BASIC,&bytes,parsed.bytes)!=ERROR_SUCCESS||
       PackageFullNameFromId(&parsed.id,&chars,canonical)!=ERROR_SUCCESS||wcscmp(canonical,name))return;
    char *first=strchr(package,'_'),*second=first?strchr(first+1,'_'):NULL;
    if(!second||second>=slash)return;
    first[1]='*';memmove(first+2,second,strlen(second)+1);
}
char *cg_installation_key(const char *path){
    if(!cg_exact_executable(path))return NULL;
    char *lower=cg_lower(path);if(!lower)return NULL;
    static const char *const stores[]={"program files\\windowsapps\\","windowsapps\\"};
    for(unsigned i=0;i<sizeof stores/sizeof *stores;i++){
        size_t n=strlen(stores[i]);if(strncmp(lower+3,stores[i],n))continue;
        normalize_store_version(lower+3+n);
        char hash[65];bool ok=cg_sha256(lower,strlen(lower),hash);
        free(lower);return ok?_strdup(hash):NULL;
    }
    Buffer b;buf_init(&b);
    const char *next,*part=lower;unsigned parents=0;
    while((next=strchr(part,'\\'))!=NULL){
        size_t n=(size_t)(next-part),prefix=0;
        if(parents>=2&&version_directory(part,n,&prefix)){
            for(size_t i=0;i<prefix;i++)buf_char(&b,part[i]);
            buf_add(&b,"<version>");
        }else for(size_t i=0;i<n;i++)buf_char(&b,part[i]);
        parents++;buf_char(&b,'\\');part=next+1;
    }
    buf_add(&b,part);char hash[65];bool ok=b.ok&&cg_sha256(b.text,b.len,hash);
    buf_free(&b);free(lower);return ok?_strdup(hash):NULL;
}
static void signed_product(HANDLE file,const wchar_t *path,J *result){
    WINTRUST_FILE_INFO info={0};info.cbStruct=sizeof info;info.pcwszFilePath=path;info.hFile=file;
    WINTRUST_DATA trust={0};trust.cbStruct=sizeof trust;trust.dwUIChoice=WTD_UI_NONE;trust.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice=WTD_CHOICE_FILE;trust.pFile=&info;trust.dwStateAction=WTD_STATEACTION_VERIFY;
    trust.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status=WinVerifyTrust((HWND)INVALID_HANDLE_VALUE,&action,&trust);
    bool verified=false;char signer[65]={0};
    if(status==ERROR_SUCCESS&&trust.hWVTStateData){
        HMODULE lib=GetModuleHandleW(L"wintrust.dll");
        typedef CRYPT_PROVIDER_DATA *(WINAPI *ProvData)(HANDLE);
        typedef CRYPT_PROVIDER_SGNR *(WINAPI *ProvSigner)(CRYPT_PROVIDER_DATA *,DWORD,BOOL,DWORD);
        ProvData get_data=lib?(ProvData)(void *)GetProcAddress(lib,"WTHelperProvDataFromStateData"):NULL;
        ProvSigner get_signer=lib?(ProvSigner)(void *)GetProcAddress(lib,"WTHelperGetProvSignerFromChain"):NULL;
        CRYPT_PROVIDER_DATA *data=get_data?get_data(trust.hWVTStateData):NULL;
        CRYPT_PROVIDER_SGNR *signature=data&&get_signer?get_signer(data,0,FALSE,0):NULL;
        if(signature&&signature->csCertChain&&signature->pasCertChain&&signature->pasCertChain[0].pCert){
            PCCERT_CONTEXT cert=signature->pasCertChain[0].pCert;
            verified=cg_sha256(cert->pbCertEncoded,cert->cbCertEncoded,signer);
            BYTE *der=NULL;DWORD length=0;char spki[65];
            if(verified&&CryptEncodeObjectEx(X509_ASN_ENCODING,X509_PUBLIC_KEY_INFO,
               &cert->pCertInfo->SubjectPublicKeyInfo,CRYPT_ENCODE_ALLOC_FLAG,NULL,&der,&length)){
                if(cg_sha256(der,length,spki))jstr(result,"signer_spki_sha256",spki);
                LocalFree(der);
            }
        }
    }
    trust.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust((HWND)INVALID_HANDLE_VALUE,&action,&trust);
    jbool(result,"signature_verified",verified);jstr(result,"signer_sha256",signer);
    if(!verified)return;
    DWORD unused=0,size=GetFileVersionInfoSizeW(path,&unused);if(!size||size>1024u*1024u)return;
    void *blob=malloc(size);if(!blob)return;
    if(GetFileVersionInfoW(path,0,size,blob)){
        char *product=version_string(blob,L"ProductName"),*original=version_string(blob,L"OriginalFilename");
        jstr(result,"product",product);jstr(result,"original_filename",original);free(product);free(original);
    }free(blob);
}
static J *fingerprint_open(HANDLE file,const wchar_t *path,J *stamp){
    LARGE_INTEGER size;if(!GetFileSizeEx(file,&size)||size.QuadPart<0||size.QuadPart>1024LL*1024LL*1024LL){cJSON_Delete(stamp);return NULL;}
    char digest[65];if(!hash_handle(file,digest)){cJSON_Delete(stamp);return NULL;}
    J *result=cJSON_CreateObject();jnum(result,"version",2);jstr(result,"sha256",digest);jnum(result,"checked_at",cg_now());jput(result,"file",stamp);
    signed_product(file,path,result);
    Buffer key;buf_init(&key);
    if(jb(result,"signature_verified")&&*js(result,"product")){
        char *p=cg_lower(js(result,"product")),*o=cg_lower(js(result,"original_filename"));
        if(o&&!*o){
            const wchar_t *base=wcsrchr(path,L'\\');
            char *name=cg_utf8(base?base+1:path);free(o);o=name?cg_lower(name):NULL;free(name);
            if(o)jstr(result,"image_basename",o);
        }
        if(!p||!o){free(p);free(o);buf_free(&key);cJSON_Delete(result);return NULL;}
        buf_add(&key,"signed-product-v3:");buf_add(&key,*js(result,"signer_spki_sha256")?js(result,"signer_spki_sha256"):js(result,"signer_sha256"));
        buf_char(&key,'|');buf_add(&key,p);buf_add(&key,*js(result,"original_filename")?"|original|":"|basename|");
        buf_add(&key,o);free(p);free(o);
        char family[65];if(key.ok&&cg_sha256(key.text,key.len,family)){jstr(result,"kind","signed_product");jstr(result,"key",family);}
    }
    if(!*js(result,"key")){jstr(result,"kind","content");jstr(result,"key",digest);}buf_free(&key);
    J *after=file_stamp(file);if(!same_stamp(jg(result,"file"),after)){cJSON_Delete(result);result=NULL;}cJSON_Delete(after);return result;
}
J *cg_fingerprint(const char *path){
    if(!cg_exact_executable(path))return NULL;wchar_t *w=cg_wide(path);if(!w)return NULL;
    HANDLE h=CreateFileW(w,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    J *result=NULL;if(h!=INVALID_HANDLE_VALUE){J *stamp=file_stamp(h);if(stamp)result=fingerprint_open(h,w,stamp);CloseHandle(h);}free(w);return result;
}
bool cg_path_identity_matches(const J *expected,const char *old_path,const J *actual,const char *new_path){
    if(!expected||!actual)return false;
    const char *expected_hash=js(expected,"sha256"),*actual_hash=js(actual,"sha256");
    if(strcmp(expected_hash,actual_hash)&&
       (strcmp(js(expected,"kind"),"signed_product")||strcmp(js(actual,"kind"),"signed_product")))return false;
    if(!hex_id(expected_hash,64)||!hex_id(actual_hash,64))return false;
    if(!strcmp(js(expected,"sha256"),js(actual,"sha256")))return true;
    if(strcmp(js(expected,"kind"),"signed_product")||strcmp(js(actual,"kind"),"signed_product")||
       !jb(expected,"signature_verified")||!jb(actual,"signature_verified"))return false;
    const char *cert=js(expected,"signer_sha256"),*spki=js(expected,"signer_spki_sha256");
    bool same_signer=(hex_id(cert,64)&&!strcmp(cert,js(actual,"signer_sha256")))||
                     (hex_id(spki,64)&&!strcmp(spki,js(actual,"signer_spki_sha256")));
    if(!same_signer||!*js(expected,"product")||!cg_same_path(js(expected,"product"),js(actual,"product")))return false;
    const char *eo=js(expected,"original_filename"),*ao=js(actual,"original_filename");
    if(*eo||*ao)return *eo&&*ao&&cg_same_path(eo,ao);
    /* Older stored identities may lack a filename. Recover that component
       from their *own* observed path, never from the candidate. */
    const char *eb=js(expected,"image_basename"),*ab=js(actual,"image_basename");
    if(!*eb&&old_path)eb=cg_basename(old_path);
    if(!*ab&&new_path)ab=cg_basename(new_path);
    return (*eb&&*ab&&cg_same_path(eb,ab))||(!*eb&&!*ab&&jn(expected,"version",1)<2&&jn(actual,"version",1)<2);
}
bool cg_identity_matches(const J *expected,const J *actual){return cg_path_identity_matches(expected,NULL,actual,NULL);}
/* A cheap negative screen only. It cannot grant a permission. Bytes and
   signatures are still checked by cg_identity and verified_paths. A byte
   identical copy must have the same size. A re-signed product must have
   the same original file name (or image basename) and product. */
bool cg_discovery_needed(Guard *g,const J *entry){
    const char *path=js(entry,"process_path"),*name=cg_basename(path);
    if(!*name)return false;
    if(InterlockedCompareExchange(&g->show_apps,0,0))return true;
    for(J *r=g->pending?g->pending->child:NULL;r;r=r->next)
        if(cg_same_path(name,js(r,"process"))||cg_same_path(path,js(r,"process_path")))return true;
    bool check_size=false,check_original=false;
    for(J *e=g->leases?g->leases->child:NULL;e;e=e->next){
        const char *base=js(e,"process_path");
        if(!*base)continue;
        if(cg_same_path(name,cg_basename(base)))return true;
        if(strcmp(js(e,"scope"),"application"))continue;
        J *fp=jg(e,"application_identity");
        if(!fp)continue;
        if(!*js(jg(fp,"file"),"size"))return true;
        check_size=true;
        if(!strcmp(js(fp,"kind"),"signed_product")){
            if(*js(fp,"original_filename"))check_original=true;
            else if(cg_same_path(name,js(fp,"image_basename")))return true;
        }
    }
    if(!check_size)return false;
    wchar_t *w=cg_wide(path);if(!w)return true;
    WIN32_FILE_ATTRIBUTE_DATA attr;
    if(!GetFileAttributesExW(w,GetFileExInfoStandard,&attr)){free(w);return true;}
    char size[48];snprintf(size,sizeof size,"%llu",(unsigned long long)(((uint64_t)attr.nFileSizeHigh<<32)|attr.nFileSizeLow));
    char *original=NULL;
    if(check_original){
        DWORD unused=0,n=GetFileVersionInfoSizeW(w,&unused);
        if(n&&n<=1024u*1024u){
            void *buf=malloc(n);
            if(buf&&GetFileVersionInfoW(w,0,n,buf))original=version_string(buf,L"OriginalFilename");
            free(buf);
        }
        if(!original){free(w);return true;}
    }
    free(w);
    bool possible=false;
    for(J *e=g->leases?g->leases->child:NULL;e;e=e->next){
        if(strcmp(js(e,"scope"),"application"))continue;
        J *fp=jg(e,"application_identity");
        if(!strcmp(size,js(jg(fp,"file"),"size"))||
           (original&&*original&&cg_same_path(original,js(fp,"original_filename")))){
            possible=true;break;
        }
    }
    free(original);return possible;
}
static J *catalog_entry(Guard *g,const char *path){for(J *v=g->catalog->child;v;v=v->next)if(cg_same_path(js(v,"process_path"),path))return v;return NULL;}
static bool catalog_protected(Guard *g,const J *entry,double now){
    const char *path=js(entry,"process_path");
    if(jb(entry,"running"))return true;
    for(J *row=g->pending?g->pending->child:NULL;row;row=row->next)
        if(now-jn(row,"last_seen",0)<=7*86400&&
           (cg_same_path(path,js(row,"process_path"))||
            (!*js(row,"process_path")&&!jb(entry,"missing")&&cg_same_path(cg_basename(path),js(row,"process")))))return true;
    for(J *lease=g->leases?g->leases->child:NULL;lease;lease=lease->next){
        if(cg_deadline(lease)<=now)continue;
        if(cg_same_path(path,js(lease,"process_path")))return true;
        if(!strcmp(js(lease,"scope"),"application")&&
           cg_path_identity_matches(jg(entry,"fingerprint"),path,jg(lease,"application_identity"),js(lease,"process_path")))return true;
        J *paths=jg(lease,"materialized_paths");
        for(J *p=paths?paths->child:NULL;p;p=p->next)
            if(cJSON_IsString(p)&&cg_same_path(path,p->valuestring))return true;
    }
    return false;
}
/* Called for a missing path by the single backend writer, outside rule builds. */
J *cg_catalog_admit(Guard *g,const char *path,bool discovery){
    J *victim=NULL;double now=cg_now();
    if(cJSON_GetArraySize(g->catalog)>=CG_MAX_APPS){
        double oldest=DBL_MAX;int best=4;
        for(J *e=g->catalog->child;e;e=e->next){
            double seen=jn(e,"last_observed",0);
            int rank=jb(e,"missing")?0:!jg(e,"fingerprint")&&!jb(e,"tracking_review")?1:2;
            if(rank>best||(rank==best&&seen>=oldest)||(discovery&&seen>now-60)||catalog_protected(g,e,now))continue;
            victim=e;oldest=seen;best=rank;if(rank==0&&seen<=0)break;
        }
        if(!victim)return NULL;
    }
    J *entry=cJSON_CreateObject();if(!entry)return NULL;
    jstr(entry,"process_path",path);jstr(entry,"process",cg_basename(path));jnum(entry,"last_observed",now);
    if(!*js(entry,"process_path")||!cJSON_AddItemToArray(g->catalog,entry)){cJSON_Delete(entry);return NULL;}
    if(victim)cJSON_Delete(cJSON_DetachItemViaPointer(g->catalog,victim));
    g->state_dirty|=CG_DIRTY_CATALOG;return entry;
}
J *cg_identity(Guard *g,const char *path,bool force){
    if(!cg_exact_executable(path))return NULL;J *entry=catalog_entry(g,path);
    if(!entry){
        g->identity_probes++;
        J *fresh=cg_fingerprint(path);if(!fresh)return NULL;
        entry=cg_catalog_admit(g,path,false);
        if(!entry){
            /* Only immediate callers borrow this slot. Rule builds keep
               independently verified uncatalogued identities in their pass. */
            cJSON_Delete(g->uncatalogued_identity);g->uncatalogued_identity=fresh;return fresh;
        }
        jstr(entry,"last_verified_sha256",js(fresh,"sha256"));jput(entry,"fingerprint",fresh);jbool(entry,"available",true);return fresh;
    }
    double now=cg_now();if(now-jn(entry,"last_observed",0)>=60){jnum(entry,"last_observed",now);g->state_dirty|=CG_DIRTY_CATALOG;}wchar_t *w=cg_wide(path);if(!w)return NULL;
    g->identity_probes++;
    HANDLE h=CreateFileW(w,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    J *result=NULL;if(h!=INVALID_HANDLE_VALUE){
        J *stamp=file_stamp(h),*previous=jg(entry,"fingerprint");
        if(!force&&stamp&&jn(previous,"version",0)>=2&&same_stamp(stamp,jg(previous,"file"))&&cg_now()-jn(previous,"checked_at",0)<600){cJSON_Delete(stamp);result=previous;}
        else if(stamp){J *fresh=fingerprint_open(h,w,stamp);if(fresh){
            const char *last=previous?js(previous,"sha256"):js(entry,"last_verified_sha256");
            if(hex_id(last,64)&&strcmp(last,js(fresh,"sha256")))
                jbool(entry,"tracking_review",!cg_path_identity_matches(previous,path,fresh,path));
            jstr(entry,"last_verified_sha256",js(fresh,"sha256"));jput(entry,"fingerprint",fresh);result=fresh;g->state_dirty|=CG_DIRTY_CATALOG;}else if(previous){cJSON_DeleteItemFromObjectCaseSensitive(entry,"fingerprint");g->state_dirty|=CG_DIRTY_CATALOG;}}
        CloseHandle(h);
    }else if(jg(entry,"fingerprint")){cJSON_DeleteItemFromObjectCaseSensitive(entry,"fingerprint");g->state_dirty|=CG_DIRTY_CATALOG;}
    if(result)cJSON_DeleteItemFromObjectCaseSensitive(entry,"missing");
    free(w);if(!cJSON_IsBool(jg(entry,"available"))||jb(entry,"available")!=(result!=NULL)){jbool(entry,"available",result!=NULL);g->state_dirty|=CG_DIRTY_CATALOG;}return result;
}
void cg_refresh_catalog_file(Guard *g,J *entry){
    const char *path=js(entry,"process_path");J *identity=jg(entry,"fingerprint");
    if(!identity||!cg_exact_executable(path))return;
    wchar_t *wide=cg_wide(path);if(!wide)return;
    HANDLE h=CreateFileW(wide,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    free(wide);
    J *stamp=NULL;
    if(h!=INVALID_HANDLE_VALUE){stamp=file_stamp(h);CloseHandle(h);}
    bool unchanged=same_stamp(stamp,jg(identity,"file"));cJSON_Delete(stamp);
    if(!unchanged)cg_identity(g,path,false);
}
void cg_catalog_observe(Guard *g,const char *path){(void)cg_identity(g,path,false);}
#ifdef CG_TESTING
#include "../tests/test_owner_ring_slots.h"
#endif
J *cg_rule_identity(Guard *g,const char *path,bool *owned){
    *owned=!catalog_entry(g,path);
    if(!*owned)return cg_identity(g,path,false);
    g->identity_probes++;return cg_fingerprint(path);
}
