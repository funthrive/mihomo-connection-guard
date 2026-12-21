#include "guard.h"
#include <winhttp.h>
#include <ctype.h>

static char *trim(char *s){while(*s==' '||*s=='\t')s++;size_t n=strlen(s);while(n&&(s[n-1]==' '||s[n-1]=='\t'||s[n-1]=='\r'))s[--n]=0;return s;}
static char *scalar(char *s){
    s=trim(s);size_t n=strlen(s);
    if(!n)return _strdup("");
    if(*s=='"'){J *v=jparse(s,n);char *out=cJSON_IsString(v)?_strdup(v->valuestring):NULL;cJSON_Delete(v);return out;}
    if(*s=='\''){if(n<2||s[n-1]!='\'')return NULL;Buffer b;buf_init(&b);for(size_t i=1;i<n-1;i++){if(s[i]=='\''){if(i+1>=n-1||s[i+1]!='\''){buf_free(&b);return NULL;}i++;}buf_char(&b,s[i]);}return b.text?b.text:_strdup("");}
    if(strpbrk(s,"&*!{}[]|>\r\n\t"))return NULL;
    char *comment=strstr(s," #");if(comment)*comment=0;s=trim(s);return _strdup(s);
}
/* Rules are block-sequence strings: regex metacharacters within a plain
   value (e.g. (A|B) and [^\\]) are not YAML flow syntax. Keep the strict
   scalar parser for controller credentials, provider fields and paths. */
static char *rule_scalar(char *s){
    s=trim(s);
    if(*s=='"'||*s=='\'')return scalar(s);
    if(!(*s>='A'&&*s<='Z')||strpbrk(s,"\r\n\t")||strstr(s,": ")||strstr(s," #"))return NULL;
    return _strdup(s);
}
bool cg_load_config(Guard *g){
    bool reviewed=g->config_reviewed;g->config_reviewed=false;
    /* Check file identity and NTFS ChangeTime on every pass. Hold one read handle
       excluding writers/deletion while checking and reading; mtime alone is not
       trusted. Also re-read/hash at least every 3s, independently of metadata. */
    HANDLE config_file=CreateFileW(g->config.config,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    FileStamp stamp,after;ULONGLONG tick=GetTickCount64();
    if(config_file==INVALID_HANDLE_VALUE||!cg_file_stamp(config_file,&stamp)){if(config_file!=INVALID_HANDLE_VALUE)CloseHandle(config_file);cg_error(g,"configuration_read_failed");return false;}
    if(reviewed&&g->config.valid&&cg_same_stamp(&stamp,&g->config_stamp)&&tick-g->config_checked<3000){CloseHandle(config_file);g->config_reuses++;g->config_reviewed=true;return true;}
    size_t size=0;g->config_reads++;char *raw=cg_read_handle(config_file,8u*1024u*1024u,&size);
    bool stable=raw&&cg_file_stamp(config_file,&after)&&cg_same_stamp(&stamp,&after);CloseHandle(config_file);
    if(!stable){free(raw);cg_error(g,"configuration_read_failed");return false;}
    char digest[65];if(!cg_sha256(raw,size,digest)){free(raw);cg_error(g,"configuration_hash_failed");return false;}
    if(g->config.valid&&!strcmp(g->config.digest,digest)){free(raw);g->config_stamp=stamp;g->config_checked=tick;g->config_reviewed=true;return true;}
    Config *next=calloc(1,sizeof *next);if(!next){free(raw);return false;}
    wcscpy(next->app,g->config.app);wcscpy(next->config,g->config.config);
    bool mode=false,controller=false,secret=false,provider_section=false,rule_section=false;int section=0,current=-1;bool file[3]={0},classical[3]={0},paths[3]={0},provider_seen[3]={0};
    J *rules=cJSON_CreateArray();bool ok=true;char *context=NULL;
    for(char *line=strtok_s(raw,"\n",&context);line;line=strtok_s(NULL,"\n",&context)){
        unsigned indent=0;while(line[indent]==' ')indent++;if(line[indent]=='\t'){ok=false;break;}
        char *text=trim(line+indent);if(!*text||*text=='#')continue;
        if(!indent){
            section=0;current=-1;char *colon=strchr(text,':');if(!colon)continue;*colon=0;char *key=trim(text),*value=colon+1;
            if(!strcmp(key,"mode")||!strcmp(key,"external-controller")||!strcmp(key,"secret")){
                char *v=scalar(value);if(!v){ok=false;break;}
                if(!strcmp(key,"mode")){if(mode){ok=false;}/* Persisted profile defaults are not live controller mode. */mode=!strcmp(v,"rule")||!strcmp(v,"global")||!strcmp(v,"direct");if(!mode)ok=false;}
                else if(!strcmp(key,"external-controller")){if(controller)ok=false;controller=!strcmp(v,"127.0.0.1:9090")||!strcmp(v,"localhost:9090");if(!controller)ok=false;}
                else{if(secret||strlen(v)>1024||strpbrk(v,"\r\n"))ok=false;secret=true;wchar_t *w=cg_wide(v);if(!w)ok=false;else{if(*w)swprintf(next->authorization,2048,L"Authorization: Bearer %ls\r\n",w);free(w);}}
                free(v);
            }else if(!strcmp(key,"rule-providers")){if(provider_section||*trim(value))ok=false;provider_section=true;section=1;}
            else if(!strcmp(key,"rules")){if(rule_section||*trim(value))ok=false;rule_section=true;section=2;}
            continue;
        }
        if(section==1&&indent==2){char *colon=strchr(text,':');current=-1;if(!colon){ok=false;break;}*colon=0;for(int i=0;i<3;i++)if(!strcmp(trim(text),cg_providers[i]))current=i;if(current>=0){if(provider_seen[current]||*trim(colon+1)){ok=false;break;}provider_seen[current]=true;}}
        else if(section==1&&current>=0){
            if(indent!=4){ok=false;break;}char *colon=strchr(text,':');if(!colon){ok=false;break;}*colon=0;char *key=trim(text),*v=scalar(colon+1);if(!v){ok=false;break;}
            if(!strcmp(key,"type")){if(file[current])ok=false;file[current]=!strcmp(v,"file");if(!file[current])ok=false;}
            else if(!strcmp(key,"behavior")){if(classical[current])ok=false;classical[current]=!strcmp(v,"classical");if(!classical[current])ok=false;}
            else if(!strcmp(key,"path")){
                char expected[96];snprintf(expected,sizeof expected,"./ruleset/%s.yaml",cg_providers[current]);
                bool legacy=!strcmp(v,expected),bounded=false;
                /* FlClash 0.9.4 normalizes file-provider paths to absolute files
                   under profiles/providers/<id>/rules/<hash>. Accept those, but
                   only inside the profile rules directory: this path is written
                   to later, so an arbitrary location must stay refused. */
                if(strlen(v)>=3&&isalpha((unsigned char)v[0])&&v[1]==':'&&(v[2]=='\\'||v[2]=='/')){
                    char *norm=_strdup(v);
                    if(norm){for(char *p=norm;*p;p++)if(*p=='/')*p='\\';
                        const char *pp=strstr(norm,"\\profiles\\providers\\"),*rr=pp?strstr(pp,"\\rules\\"):NULL;
                        bounded=pp&&rr&&!strpbrk(norm,"\r\n")&&strlen(norm)<CG_PATH;free(norm);}
                }
                if(paths[current]||!(legacy||bounded))ok=false;
                paths[current]=legacy||bounded;
                if(legacy){
                    wchar_t *w=cg_wide(v+2);if(w){for(wchar_t *p=w;*p;p++)if(*p==L'/')*p=L'\\';if(!cg_join(next->provider[current],next->app,w))ok=false;free(w);}else ok=false;
                }else if(bounded){
                    wchar_t *w=cg_wide(v);if(w){for(wchar_t *p=w;*p;p++)if(*p==L'/')*p=L'\\';if(!*w||wcslen(w)>=CG_PATH)ok=false;else wcscpy(next->provider[current],w);free(w);}else ok=false;
                }else ok=false;
            }else if(strcmp(key,"format")){/* Unknown supported-provider settings are refused. */ok=false;}
            else if(strcmp(v,"yaml"))ok=false;
            free(v);
        }else if(section==2){
            if(indent!=2||text[0]!='-'||text[1]!=' '){ok=false;break;}
            char *v=rule_scalar(text+2);if(!v){ok=false;break;}cJSON_AddItemToArray(rules,cJSON_CreateString(v));free(v);
        }
        if(!ok)break;
    }
    int n=cJSON_GetArraySize(rules),direct=0,proxy=0;
    for(J *v=rules->child;v;v=v->next){if(!strcmp(v->valuestring,"RULE-SET,user-direct,DIRECT"))direct++;if(!strcmp(v->valuestring,"RULE-SET,user-proxy,Select"))proxy++;}
    ok=ok&&mode&&controller&&direct==1&&proxy==1&&n>=3;
    if(ok)ok=!strcmp(cJSON_GetArrayItem(rules,n-1)->valuestring,"MATCH,ASK-UNKNOWN")&&!strcmp(cJSON_GetArrayItem(rules,n-2)->valuestring,"RULE-SET,app-exempt,Select")&&!strcmp(cJSON_GetArrayItem(rules,n-3)->valuestring,"AND,((RULE-SET,app-exempt),(RULE-SET,cncidr)),DIRECT");
    for(int i=0;i<3;i++)ok=ok&&file[i]&&classical[i]&&paths[i];
    if(ok){
        wchar_t directory[CG_PATH];cg_join(directory,next->app,L"ruleset");DWORD attr=GetFileAttributesW(directory);
        if(attr==INVALID_FILE_ATTRIBUTES||!(attr&FILE_ATTRIBUTE_DIRECTORY)||(attr&FILE_ATTRIBUTE_REPARSE_POINT))ok=false;
        for(int i=0;i<3;i++){attr=GetFileAttributesW(next->provider[i]);if(attr!=INVALID_FILE_ATTRIBUTES&&(attr&FILE_ATTRIBUTE_REPARSE_POINT))ok=false;}
    }
    if(ok){bool reconnect=wcscmp(next->authorization,g->config.authorization)!=0;strcpy(next->digest,digest);next->valid=true;AcquireSRWLockExclusive(&g->config_lock);memcpy(&g->config,next,sizeof *next);ReleaseSRWLockExclusive(&g->config_lock);g->config_reviewed=true;g->config_stamp=stamp;g->config_checked=tick;if(reconnect){AcquireSRWLockExclusive(&g->websocket_lock);if(g->websocket){WinHttpCloseHandle(g->websocket);g->websocket=NULL;}ReleaseSRWLockExclusive(&g->websocket_lock);}}
    else cg_error(g,"configuration_not_reviewed_fail_closed");
    SecureZeroMemory(next->authorization,sizeof next->authorization);free(next);free(raw);cJSON_Delete(rules);return ok;
}
static void authorization(Guard *g,wchar_t out[2048]){AcquireSRWLockShared(&g->config_lock);wcscpy(out,g->config.authorization);ReleaseSRWLockShared(&g->config_lock);}
void cg_http_close(Guard *g){
    if(g->http_connection){WinHttpCloseHandle(g->http_connection);g->http_connection=NULL;}
    if(g->http_session){WinHttpCloseHandle(g->http_session);g->http_session=NULL;}
}
J *cg_http(void *opaque,const char *path,const char *method){
    /* Only the backend (or a single-threaded read-only inspector) owns this
       bounded pair. The log WebSocket has its own independent handles. */
    Guard *g=opaque;J *result=NULL;HINTERNET request=NULL;wchar_t *wpath=NULL,*wmethod=NULL;Buffer data;buf_init(&data);
    if(!path||path[0]!='/'||strpbrk(path,"\r\n?#")){cg_error(g,"invalid_controller_request");goto done;}
    wpath=cg_wide(path);wmethod=cg_wide(method);if(!wpath||!wmethod)goto done;
    g->controller_requests++;
    if(!g->http_session){g->http_session=WinHttpOpen(L"ConnectionGuard/1.0",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);if(!g->http_session)goto done;g->controller_sessions++;if(!WinHttpSetTimeouts(g->http_session,2000,2000,2000,2000))goto done;}
    if(!g->http_connection){g->http_connection=WinHttpConnect(g->http_session,L"127.0.0.1",9090,0);if(!g->http_connection)goto done;}
    request=WinHttpOpenRequest(g->http_connection,wmethod,wpath,NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,0);if(!request)goto done;
    DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;WinHttpSetOption(request,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof redirect);
    wchar_t auth[2048];authorization(g,auth);if(*auth&&!WinHttpAddRequestHeaders(request,auth,(DWORD)-1L,WINHTTP_ADDREQ_FLAG_ADD|WINHTTP_ADDREQ_FLAG_REPLACE)){SecureZeroMemory(auth,sizeof auth);goto done;}SecureZeroMemory(auth,sizeof auth);
    if(!WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,NULL))goto done;
    DWORD code=0,bytes=sizeof code;if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&code,&bytes,WINHTTP_NO_HEADER_INDEX)||code<200||code>=300)goto done;
    ULONGLONG started=GetTickCount64();for(;;){DWORD available=0;if(!WinHttpQueryDataAvailable(request,&available))goto done;if(!available)break;if(available>CG_MAX_JSON-data.len||GetTickCount64()-started>4000)goto done;
        char *chunk=malloc((size_t)available+1);if(!chunk)goto done;DWORD got=0;bool ok=WinHttpReadData(request,chunk,available,&got);chunk[got]=0;
        if(!ok||memchr(chunk,0,got)){free(chunk);goto done;}buf_add(&data,chunk);free(chunk);if(!data.ok)goto done;
    }
    result=data.len?jparse(data.text,data.len):cJSON_CreateObject();
done:if(request)WinHttpCloseHandle(request);free(wpath);free(wmethod);buf_free(&data);
    /* Never retry PUT/DELETE on an uncertain response: publication/rollback
       must decide the outcome. Discard the pool and let the next call reconnect. */
    if(!result){cg_http_close(g);cg_error(g,"controller_request_failed");}return result;
}
DWORD WINAPI cg_log_thread(void *opaque){
    Guard *g=opaque;
    while(WaitForSingleObject(g->stop,0)!=WAIT_OBJECT_0){
        HINTERNET session=WinHttpOpen(L"ConnectionGuard/1.0",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0),connection=NULL,request=NULL,ws=NULL;
        if(!session)goto retry;WinHttpSetTimeouts(session,2000,2000,2000,2000);
        connection=WinHttpConnect(session,L"127.0.0.1",9090,0);if(!connection)goto retry;
        request=WinHttpOpenRequest(connection,L"GET",L"/logs?level=info",NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,0);if(!request)goto retry;
        DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;WinHttpSetOption(request,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof redirect);
        if(!WinHttpSetOption(request,WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET,NULL,0))goto retry;
        wchar_t auth[2048];authorization(g,auth);if(*auth)WinHttpAddRequestHeaders(request,auth,(DWORD)-1L,WINHTTP_ADDREQ_FLAG_ADD|WINHTTP_ADDREQ_FLAG_REPLACE);SecureZeroMemory(auth,sizeof auth);
        if(!WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,NULL))goto retry;
        ws=WinHttpWebSocketCompleteUpgrade(request,0);if(!ws)goto retry;
        AcquireSRWLockExclusive(&g->websocket_lock);g->websocket=ws;ReleaseSRWLockExclusive(&g->websocket_lock);
        InterlockedExchange(&g->log_connected,1);SetEvent(g->wake);
        Buffer message;buf_init(&message);bool receive_ok=true;
        while(WaitForSingleObject(g->stop,0)!=WAIT_OBJECT_0){
            char chunk[8193];DWORD got=0;WINHTTP_WEB_SOCKET_BUFFER_TYPE type;
            DWORD r=WinHttpWebSocketReceive(ws,chunk,8192,&got,&type);if(r!=NO_ERROR||type==WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE)break;
            if(type!=WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE&&type!=WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE){receive_ok=false;break;}
            if(message.len+got>24000||memchr(chunk,0,got)){receive_ok=false;break;}chunk[got]=0;buf_add(&message,chunk);
            if(type==WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE){
                J *value=jparse(message.text?message.text:"",message.len);const char *payload=js(value,"payload");if(!*payload)payload=js(value,"message");
                J *event=*payload?cg_event_parse(payload):NULL;if(event){cg_capture_event(event);char *encoded=cJSON_PrintUnformatted(event);if(encoded){Buffer queued;buf_init(&queued);buf_char(&queued,0x1e);buf_add(&queued,encoded);if(queued.ok)cg_queue(g,queued.text);buf_free(&queued);cJSON_free(encoded);}cJSON_Delete(event);}cJSON_Delete(value);buf_free(&message);buf_init(&message);
            }
        }buf_free(&message);(void)receive_ok;
retry:InterlockedExchange(&g->log_connected,0);
        AcquireSRWLockExclusive(&g->websocket_lock);if(ws&&g->websocket==ws){g->websocket=NULL;WinHttpCloseHandle(ws);}else if(ws&&g->websocket!=ws){/* stop/config change already closed it */}ReleaseSRWLockExclusive(&g->websocket_lock);
        if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);if(session)WinHttpCloseHandle(session);
        if(WaitForSingleObject(g->stop,1000)==WAIT_OBJECT_0)break;
    }return 0;
}
static bool disabled(const J *rule){return jb(jg(rule,"extra"),"disabled");}
static bool bound(const J *rules,const char *name,const char *route){unsigned count=0;bool good=false;for(J *r=rules?rules->child:NULL;r;r=r->next)if(!strcmp(js(r,"type"),"RuleSet")&&!strcmp(js(r,"payload"),name)){count++;good=!strcmp(js(r,"proxy"),route)&&!disabled(r);}return count==1&&good;}
/* Use the live selector graph, never saved selections, provider order or a
   subscriber's internal addresses. Expose only fixed, non-sensitive labels.
   This describes a policy, not a successful connection or a verified exit IP.
   The authorization boundary resolves the graph afresh; no view is trusted. */
static bool proxy_transport(const char *kind){
    static const char *types[]={"Http","Socks5","Shadowsocks","ShadowsocksR","Snell",
        "Vmess","Vless","Trojan","Hysteria","Hysteria2","WireGuard","Tuic",
        "SSH","Mieru","AnyTLS"};
    for(size_t i=0;i<sizeof types/sizeof *types;i++)if(!_stricmp(kind,types[i]))return true;
    return false;
}
typedef struct {
    Guard *g;
    const J *proxies;
    J *provider_reply;
    bool fetched;
    const char *provider_choice;
} RouteGraph;

static bool listed_once(const J *group,const char *name){
    const J *all=jg(group,"all");
    if(!cJSON_IsArray(all))return false;
    unsigned matches=0;
    for(const J *item=all->child;item;item=item->next)
        if(cJSON_IsString(item)&&item->valuestring&&!strcmp(item->valuestring,name))matches++;
    return matches==1;
}
/* Only resolve an unambiguous provider member advertised by the group. */
static const J *provider_leaf(RouteGraph *graph,const J *group,const char *name){
    if(!listed_once(group,name))return NULL;
    if(!graph->fetched){
        graph->fetched=true;
        graph->provider_reply=graph->g->api(graph->g->api_context,"/providers/proxies","GET");
    }
    const J *providers=jg(graph->provider_reply,"providers"),*found=NULL;
    if(!cJSON_IsObject(providers))return NULL;
    for(const J *source=providers->child;source;source=source->next){
        const J *list=jg(source,"proxies");
        if(!cJSON_IsArray(list))continue;
        for(const J *item=list->child;item;item=item->next){
            if(strcmp(js(item,"name"),name))continue;
            if(found)return NULL;
            found=item;
        }
    }
    return found&&proxy_transport(js(found,"type"))?found:NULL;
}
static bool resolve_select(RouteGraph *graph,J *preview){
    const J *proxies=graph->proxies,*group=NULL;
    graph->provider_choice=NULL;
    const char *name="Select",*seen[16],*end="unknown";
    unsigned count=0;bool automatic=false,ok=false;
    while(count<16){
        bool loop=false;
        for(unsigned i=0;i<count;i++)if(!strcmp(name,seen[i])){loop=true;break;}
        if(loop||!*name||strlen(name)>=512)break;
        seen[count++]=name;
        const J *entry=jg(proxies,name);
        if(!entry&&group){
            entry=provider_leaf(graph,group,name);
            if(entry)graph->provider_choice=name;
        }
        const char *kind=js(entry,"type");
        if(!_stricmp(kind,"direct")||!_stricmp(name,"DIRECT")){end="direct";break;}
        if(!_stricmp(kind,"reject")||!_stricmp(kind,"rejectdrop")||
           !_stricmp(name,"REJECT")||!_stricmp(name,"REJECT-DROP")){end="reject";break;}
        if(!*kind||!_stricmp(name,"COMPATIBLE")||!_stricmp(name,"PASS"))break;
        if(!_stricmp(kind,"selector")||!_stricmp(kind,"urltest")||!_stricmp(kind,"fallback")){
            if(!_stricmp(name,"Auto"))automatic=true;
            group=entry;name=js(entry,"now");continue;
        }
        /* Missing groups, unrecognized adapters, relay/load-balance and
           incomplete responses cannot establish a verified proxy selection. */
        if(count==1||!proxy_transport(kind))break;
        ok=true;
        end="proxy";
        break;
    }
    if(preview){
        jstr(preview,"endpoint",end);jbool(preview,"via_auto",automatic);
        jbool(preview,"proxy_verified",ok);jbool(preview,"from_provider",ok&&graph->provider_choice);
    }
    return ok;
}
J *cg_verify_core(Guard *g){
    J *config=g->api(g->api_context,"/configs","GET"),*all=g->api(g->api_context,"/rules","GET");
    const char *mode=js(config,"mode");
    bool show=!strcmp(mode,"rule")&&(g->inspect_routes||InterlockedCompareExchange(&g->ui_route_visible,0,0)!=0);
    /* While visible, read ASK-UNKNOWN and Select in one controller response.
       Tray-only operation keeps the small, original health check. Do not
       disable explicit direct grants merely because Select is unavailable. */
    J *map=show?g->api(g->api_context,"/proxies","GET"):NULL,*proxies=jg(map,"proxies");
    J *unknown=jg(proxies,"ASK-UNKNOWN"),*single=NULL;
    if(!unknown){single=g->api(g->api_context,"/proxies/ASK-UNKNOWN","GET");unknown=single;}
    J *provider=g->api(g->api_context,"/providers/rules","GET");
    J *rules=jg(all,"rules"),*providers=jg(provider,"providers"),*checks=cJSON_CreateObject(),*health=cJSON_CreateObject();
    bool reachable=config&&all&&unknown&&provider;int n=cJSON_GetArraySize(rules);J *tail=cJSON_GetArrayItem(rules,n-1),*app=cJSON_GetArrayItem(rules,n-2),*and=cJSON_GetArrayItem(rules,n-3);
    jbool(checks,"controller_reachable",reachable);jbool(checks,"mode_rule",!strcmp(js(config,"mode"),"rule"));jbool(checks,"tun_enabled",jb(jg(config,"tun"),"enable"));jbool(checks,"process_detection",!strcmp(js(config,"find-process-mode"),"always"));jbool(checks,"unknown_reject",!strcmp(js(unknown,"now"),"REJECT"));
    jbool(checks,"final_rule_unknown",n>0&&!strcmp(js(tail,"type"),"Match")&&!strcmp(js(tail,"proxy"),"ASK-UNKNOWN")&&!disabled(tail));
    bool unshadowed=true,follows=n>=3;
    /* cJSON arrays are linked lists. Indexed lookup inside a loop makes these
       mandatory health checks quadratic in the number of FlClash rules. */
    int index=0;for(J *r=rules?rules->child:NULL;r;r=r->next,index++){
        if(index<n-1&&!strcmp(js(r,"type"),"Match")&&!disabled(r))unshadowed=false;
        if(index<n-3){const char *p=js(r,"payload");if(strstr(p,"app-exempt")||!strcmp(p,"app-direct")||!strcmp(p,"app-proxy"))follows=false;}
    }
    if(jg(providers,"app-direct")||jg(providers,"app-proxy"))follows=false;
    jbool(checks,"unknown_fallback_unshadowed",unshadowed);jbool(checks,"manual_rules_bound",bound(rules,"user-direct","DIRECT")&&bound(rules,"user-proxy","Select"));
    bool loaded[3];J *counts=cJSON_CreateObject();for(int i=0;i<3;i++){J *p=jg(providers,cg_providers[i]);loaded[i]=!strcmp(js(p,"vehicleType"),"File")&&!strcmp(js(p,"behavior"),"Classical");jnum(counts,cg_providers[i],jn(p,"ruleCount",-1));}
    jbool(checks,"manual_providers_loaded",loaded[0]&&loaded[1]);jbool(checks,"application_providers_loaded",loaded[2]);
    Buffer normalized;buf_init(&normalized);for(const char *p=js(and,"payload");*p;p++){if(*p==' ')continue;if(p[0]=='&'&&p[1]=='&'){buf_char(&normalized,',');p++;}else buf_char(&normalized,*p);}
    jbool(checks,"application_rules_bound",bound(rules,"app-exempt","Select")&&n>=3&&(!_stricmp(js(and,"type"),"AND"))&&!strcmp(js(and,"proxy"),"DIRECT")&&!disabled(and)&&normalized.text&&!strcmp(normalized.text,"((RuleSet,app-exempt),(RuleSet,cncidr))"));buf_free(&normalized);
    jbool(checks,"application_follows_normal_rules",follows&&!strcmp(js(app,"type"),"RuleSet")&&!strcmp(js(app,"payload"),"app-exempt"));
    bool good=true;for(J *v=checks->child;v;v=v->next)if(!cJSON_IsTrue(v))good=false;
    jput(health,"checks",checks);jbool(health,"healthy",good);jnum(health,"checked_at",cg_now());jstr(health,"error_type",reachable?"":"controller_request_failed");jput(health,"provider_counts",counts);
    jstr(health,"live_mode",!strcmp(mode,"rule")?"rule":!strcmp(mode,"global")?"global":!strcmp(mode,"direct")?"direct":"unknown");
    if(show){
        J *preview=cJSON_CreateObject();
        RouteGraph graph={.g=g,.proxies=proxies};resolve_select(&graph,preview);
        cJSON_Delete(graph.provider_reply);jput(health,"route_preview",preview);
    }
    cJSON_Delete(config);cJSON_Delete(all);cJSON_Delete(single);cJSON_Delete(map);cJSON_Delete(provider);return health;
}
bool cg_check_route(Guard *g,const char *action){
    if(!g->enabled||(!g->headless&&(!g->ui_ready||GetTickCount64()-(ULONGLONG)InterlockedCompareExchange64(&g->ui_tick,0,0)>8000))||!g->config.valid||!g->config_reviewed||g->persistence_failed||!jb(g->health,"healthy")||cg_now()-jn(g->health,"checked_at",0)>8||!g->log_connected||!g->publication.verified||GetTickCount64()-g->publication.checked>8000||*g->agent_error){cg_error(g,"live_core_and_permission_health_not_verified");return false;}
    /* Recheck controller mode at the authorization boundary: a mode switch may
       have occurred since the last full core-health sample. */
    J *live=g->api(g->api_context,"/configs","GET");bool live_rule=!strcmp(js(live,"mode"),"rule");cJSON_Delete(live);
    if(!live_rule){cg_error(g,"live_core_and_permission_health_not_verified");return false;}
    if(!strcmp(action,"DIRECT"))return true;
    if(strcmp(action,"PROXY")){cg_error(g,"unknown_action");return false;}
    J *all=g->api(g->api_context,"/proxies","GET");
    RouteGraph graph={.g=g,.proxies=jg(all,"proxies")};
    bool ok=resolve_select(&graph,NULL);
    if(ok&&graph.provider_choice){
        /* A provider lookup adds a second controller round trip. Before a
           grant, reject stale selections or a switch away from Rule. */
        const char *selected=graph.provider_choice,*selection=js(jg(graph.proxies,"Select"),"now");
        J *again=g->api(g->api_context,"/proxies","GET");
        J *mode=g->api(g->api_context,"/configs","GET");
        graph.proxies=jg(again,"proxies");
        ok=!strcmp(js(mode,"mode"),"rule")&&!strcmp(js(jg(graph.proxies,"Select"),"now"),selection)&&
           !strcmp(js(jg(graph.proxies,"ASK-UNKNOWN"),"now"),"REJECT")&&
           resolve_select(&graph,NULL)&&graph.provider_choice&&!strcmp(selected,graph.provider_choice);
        cJSON_Delete(mode);cJSON_Delete(again);
    }
    cJSON_Delete(graph.provider_reply);cJSON_Delete(all);
    if(!ok)cg_error(g,"selected_overseas_route_is_not_verified_proxy");
    return ok;
}
