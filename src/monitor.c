/* On-demand Windows IP Helper observer. In --monitor mode this is the
   only worker: no Mihomo client, file inbox, saved permissions or startup. */
#include "guard.h"

bool cg_monitor_init(Guard *g){
    g->monitor_only=true;g->pid=GetCurrentProcessId();
    InitializeCriticalSection(&g->queue_lock);InitializeSRWLock(&g->snapshot_lock);
    InitializeSRWLock(&g->config_lock);InitializeSRWLock(&g->websocket_lock);
    g->stop=CreateEventW(NULL,TRUE,FALSE,NULL);
    g->wake=CreateEventW(NULL,FALSE,FALSE,NULL);
    return g->stop&&g->wake;
}

void cg_update_connections(Guard *g){
    bool visible=InterlockedCompareExchange(&g->show_sockets,0,0)!=0;
    if(!visible&&!g->socket_view)return;
    ULONGLONG now=GetTickCount64();
    if(visible&&g->socket_view&&now-g->last_socket_view<1000)return;
    J *next=visible?cg_windows_connections():NULL;
    g->last_socket_view=now;
    if(!InterlockedCompareExchange(&g->show_sockets,0,0)){cJSON_Delete(next);next=NULL;}
    if(next&&g->socket_view&&cJSON_Compare(g->socket_view,next,true)){cJSON_Delete(next);return;}
    AcquireSRWLockExclusive(&g->snapshot_lock);
    J *old=g->socket_view;g->socket_view=next;g->socket_revision++;
    ReleaseSRWLockExclusive(&g->snapshot_lock);
    cJSON_Delete(old);
    if(g->window&&next)PostMessageW(g->window,CG_CHANGED,0,0);
}

J *cg_ui_connections(Guard *g,uint64_t *revision){
    J *copy=NULL;AcquireSRWLockShared(&g->snapshot_lock);
    if(*revision!=g->socket_revision){
        copy=g->socket_view?jcopy(g->socket_view):cJSON_CreateObject();
        if(copy)*revision=g->socket_revision;
    }
    ReleaseSRWLockShared(&g->snapshot_lock);
    return copy;
}

DWORD WINAPI cg_monitor_thread(void *opaque){
    Guard *g=opaque;
    HANDLE events[2]={g->stop,g->wake};
    for(;;){
        cg_update_connections(g);
        DWORD wait=WaitForMultipleObjects(2,events,FALSE,
            InterlockedCompareExchange(&g->show_sockets,0,0)?1000:INFINITE);
        if(wait==WAIT_OBJECT_0||wait==WAIT_FAILED)break;
    }
    if(g->window)PostMessageW(g->window,WM_APP+42,0,0);
    return 0;
}
