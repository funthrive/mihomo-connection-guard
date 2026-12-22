#include "guard.h"
#include <shellapi.h>
#include <winhttp.h>
#include "ui_metrics.h"

static void output(const J *object){
    char *json=cJSON_PrintUnformatted(object);if(!json)return;
    HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);DWORD written;
    if(out&&out!=INVALID_HANDLE_VALUE){WriteFile(out,json,(DWORD)strlen(json),&written,NULL);WriteFile(out,"\n",1,&written,NULL);}cJSON_free(json);
}
static int inspect_config(bool core,bool route){
    Guard *g=calloc(1,sizeof *g);if(!g)return 2;
    InitializeSRWLock(&g->config_lock);InitializeSRWLock(&g->websocket_lock);
    InitializeCriticalSection(&g->queue_lock);InitializeSRWLock(&g->snapshot_lock);g->stop=CreateEventW(NULL,TRUE,FALSE,NULL);g->wake=CreateEventW(NULL,FALSE,FALSE,NULL);
    wchar_t appdata[CG_PATH];DWORD n=GetEnvironmentVariableW(L"APPDATA",appdata,CG_PATH);
    DWORD custom=GetEnvironmentVariableW(L"MIHOMO_HOME",g->config.app,CG_PATH);
    bool valid=(custom?custom<CG_PATH:n&&n<CG_PATH&&cg_join(g->config.app,appdata,L"com.follow\\clash"))&&cg_join(g->config.config,g->config.app,L"config.yaml")&&cg_load_config(g);
    J *r=cJSON_CreateObject();jbool(r,"reviewed",valid);jstr(r,"error",g->error);jbool(r,"read_only",true);jbool(r,"gui_started",false);jstr(r,"configuration_sha256",g->config.digest);
    if((core||route)&&valid){g->inspect_routes=route;g->api=cg_http;g->api_context=g;J *health=cg_verify_core(g);valid=jb(health,"healthy");jput(r,"core_health",health);
        jnum(r,"controller_requests",(double)g->controller_requests);jnum(r,"controller_sessions",(double)g->controller_sessions);
        /* The routing inspector reads configuration and policy only: no connection log. */
        if(!route){
            g->logs=CreateThread(NULL,0,cg_log_thread,g,0,NULL);ULONGLONG start=GetTickCount64();while(g->logs&&!g->log_connected&&GetTickCount64()-start<5000)Sleep(20);
            bool connected=g->log_connected!=0;jbool(r,"log_connected",connected);valid=valid&&connected;SetEvent(g->stop);
            AcquireSRWLockExclusive(&g->websocket_lock);if(g->websocket){WinHttpCloseHandle(g->websocket);g->websocket=NULL;}ReleaseSRWLockExclusive(&g->websocket_lock);if(g->logs)WaitForSingleObject(g->logs,INFINITE);
        }
    }
    output(r);cJSON_Delete(r);cg_backend_destroy(g);SecureZeroMemory(g,sizeof *g);free(g);return valid?0:1;
}
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE previous,LPWSTR command,int show){
    (void)instance;(void)previous;(void)command;(void)show;
    int argc=0;wchar_t **argv=CommandLineToArgvW(GetCommandLineW(),&argc);if(!argv)return 2;
    wchar_t *root=NULL,*resume=NULL;bool monitor=false,visible=false,inspect=false,core=false,route=false,inspect_ui=false;char *fingerprint=NULL;int result=2;
    for(int i=1;i<argc;i++){
        if(!wcscmp(argv[i],L"--runtime")&&i+1<argc)root=argv[++i];
        else if(!wcscmp(argv[i],L"--resume")&&i+1<argc)resume=argv[++i];
        else if(!wcscmp(argv[i],L"--monitor"))monitor=true;
        else if(!wcscmp(argv[i],L"--show"))visible=true;
        else if(!wcscmp(argv[i],L"--inspect-config"))inspect=true;
        else if(!wcscmp(argv[i],L"--inspect-route")){inspect=true;route=true;}
        else if(!wcscmp(argv[i],L"--inspect-ui"))inspect_ui=true;
        else if(!wcscmp(argv[i],L"--inspect-core")){inspect=true;core=true;}
        else if(!wcscmp(argv[i],L"--fingerprint")&&i+1<argc)fingerprint=cg_utf8(argv[++i]);
        else goto done;
    }
    if(monitor){
        if(argc!=2)goto done;
        Guard *observer=calloc(1,sizeof *observer);if(!observer)goto done;
        if(cg_monitor_init(observer))result=cg_ui(observer,true);
        cg_backend_destroy(observer);cg_ring_reset();free(observer);goto done;
    }
    if(inspect){result=inspect_config(core,route);goto done;}
    if(inspect_ui){J *r=cg_ui_inspect();output(r);result=jb(r,"valid")?0:1;cJSON_Delete(r);goto done;}
    if(fingerprint){J *r=cg_fingerprint(fingerprint);output(r);result=r?0:1;cJSON_Delete(r);goto done;}
    wchar_t local[CG_PATH],state[CG_PATH];
    if(!root){
        DWORD len=GetEnvironmentVariableW(L"LOCALAPPDATA",local,CG_PATH);
        if(!len||len>=CG_PATH||!cg_join(state,local,L"MihomoConnectionGuard"))goto done;
        root=state;
    }
    Guard *g=calloc(1,sizeof *g);if(!g)goto done;
    if(!cg_backend_init(g,root,resume)){
        if(!strcmp(g->error,"backend_already_running")){
            if(visible){wchar_t path[CG_PATH];if(cg_join(path,g->root,L"show-prompt.request"))cg_atomic(path,"show",4);}
            result=0;
        }
    }else result=cg_ui(g,visible);
    cg_backend_destroy(g);free(g);
done:free(fingerprint);LocalFree(argv);return result;
}
