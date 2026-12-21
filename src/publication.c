#include "guard.h"
#include <time.h>

static const char empty_body[]="payload: []\n";
static bool metadata_valid(const J *m,int count){return m&&!strcmp(js(m,"vehicleType"),"File")&&!strcmp(js(m,"behavior"),"Classical")&&!strcmp(js(m,"format"),"YamlRule")&&jn(m,"ruleCount",-1)==count&&*js(m,"updatedAt");}
static bool metadata_same(const J *a,const J *b){return a&&b&&!strcmp(js(a,"vehicleType"),js(b,"vehicleType"))&&!strcmp(js(a,"behavior"),js(b,"behavior"))&&!strcmp(js(a,"format"),js(b,"format"))&&jn(a,"ruleCount",-1)==jn(b,"ruleCount",-2)&&!strcmp(js(a,"updatedAt"),js(b,"updatedAt"));}
static double stamp(const char *s){
    struct tm t={0};int year,month,day,hour,minute,second,used=0;
    if(sscanf(s,"%d-%d-%dT%d:%d:%d%n",&year,&month,&day,&hour,&minute,&second,&used)!=6||year<1970||month<1||month>12||day<1||day>31||hour>23||minute>59||second>59)return -1;
    t.tm_year=year-1900;t.tm_mon=month-1;t.tm_mday=day;t.tm_hour=hour;t.tm_min=minute;t.tm_sec=second;
    const char *p=s+used;double fraction=0,scale=0.1;if(*p=='.'){p++;if(*p<'0'||*p>'9')return -1;while(*p>='0'&&*p<='9'){fraction+=(*p++-'0')*scale;scale*=0.1;}}
    int offset=0;if(*p=='Z'&&!p[1])p++;else if((*p=='+'||*p=='-')&&strlen(p)==6&&p[3]==':'&&p[1]>='0'&&p[1]<='9'&&p[2]>='0'&&p[2]<='9'&&p[4]>='0'&&p[4]<='9'&&p[5]>='0'&&p[5]<='9'){int h=(p[1]-'0')*10+p[2]-'0',m=(p[4]-'0')*10+p[5]-'0';if(h>23||m>59)return -1;offset=(h*3600+m*60)*(*p=='+'?1:-1);p+=6;}else return -1;
    return (double)_mkgmtime64(&t)+fraction-offset;
}
static char *yaml_body(const J *rules){
    if(!rules||!rules->child)return _strdup(empty_body);Buffer b;buf_init(&b);buf_add(&b,"payload:\n");
    for(J *v=rules->child;v;v=v->next){char *s=cJSON_PrintUnformatted(v);if(!s){buf_free(&b);return NULL;}buf_add(&b,"  - ");buf_add(&b,s);buf_char(&b,'\n');cJSON_free(s);}
    if(!b.ok){buf_free(&b);return NULL;}return b.text;
}
static bool body_matches(const wchar_t *path,const char *body){size_t n;char *s=cg_read(path,CG_MAX_JSON,&n);bool ok=s&&n==strlen(body)&&!memcmp(s,body,n);free(s);return ok;}
static bool subset(const J *a,const J *b){for(J *v=a?a->child:NULL;v;v=v->next){bool found=false;for(J *w=b?b->child:NULL;w;w=w->next)if(!strcmp(v->valuestring,w->valuestring)){found=true;break;}if(!found)return false;}return true;}
/* The counts in the latest provider reply are newer than the periodic full
   health check. Only reconcile these counts; keep all other checks and their
   original observation time. */
static void record_verified_counts(Guard *g){
    J *counts=jg(g->health,"provider_counts");
    if(!cJSON_IsObject(counts))return;
    for(int i=0;i<3;i++)jnum(counts,cg_providers[i],g->publication.items[i].count);
}

static J *read_acknowledgment(Guard *g,const J *before,const J *rules,const bool changed[3],double started){
    static const DWORD delays[]={0,25,75,150};
    for(size_t attempt=0;attempt<sizeof delays/sizeof *delays;attempt++){
        if(attempt&&WaitForSingleObject(g->stop,delays[attempt])!=WAIT_TIMEOUT)return NULL;
        J *reply=g->api(g->api_context,"/providers/rules","GET");
        if(!reply)return NULL;
        bool still_previous=false;
        for(int i=0;i<3;i++){
            const J *prior=jg(jg(before,"providers"),cg_providers[i]);
            const J *current=jg(jg(reply,"providers"),cg_providers[i]);
            int count=cJSON_GetArraySize(cJSON_GetArrayItem(rules,i));
            bool same=metadata_same(prior,current);
            if(changed[i]&&same){still_previous=true;continue;}
            if(!metadata_valid(current,count))goto invalid;
            /* Mihomo's directory watch can reload a sibling provider while our
               PUT is in flight. Accept its new timestamp only in this window;
               its expected count and exact file bytes must still match. */
            if(changed[i]||!same){
                double when=stamp(js(current,"updatedAt"));
                if(!strcmp(js(prior,"updatedAt"),js(current,"updatedAt"))||when<started-1||when>cg_now()+1)goto invalid;
            }
        }
        if(!still_previous)return reply;
        cJSON_Delete(reply);
        continue;
invalid:
        cJSON_Delete(reply);
        return NULL;
    }
    return NULL;
}
void cg_publication_free(Publication *p){cJSON_Delete(p->tracked_scopes);p->tracked_scopes=NULL;for(int i=0;i<3;i++){free(p->items[i].body);cJSON_Delete(p->items[i].metadata);cJSON_Delete(p->items[i].rules);memset(&p->items[i],0,sizeof p->items[i]);}p->verified=false;p->checked=0;}
bool cg_lease_applied(const Guard *g,const J *lease){
    if(!g->enabled||g->stopping||!g->config_reviewed||!g->publication.verified||GetTickCount64()-g->publication.checked>8000||!cg_lease_valid(lease,false)||cg_deadline(lease)<=cg_now())return false;
    int index=!strcmp(js(lease,"scope"),"application")?2:!strcmp(js(lease,"action"),"PROXY")?1:0;
    const J *rules=g->publication.items[index].rules;
    if(index==2||cg_follow_updates(lease)){
        J *paths=jg(lease,"materialized_paths");if(!paths||!paths->child)return false;
        for(J *path=paths->child;path;path=path->next){char *rule=index==2?cg_app_rule(path->valuestring):cg_rule_for_path(lease,path->valuestring);bool found=false;
            for(J *r=rules?rules->child:NULL;r&&rule;r=r->next)if(!strcmp(rule,r->valuestring))found=true;free(rule);if(!found)return false;
        }return true;
    }
    char *rule=cg_rule(lease);bool found=false;for(J *r=rules?rules->child:NULL;r&&rule;r=r->next)if(!strcmp(rule,r->valuestring))found=true;free(rule);return found;
}
static bool contains_path(const J *paths,const char *path){
    for(J *v=paths?paths->child:NULL;v;v=v->next)if(cJSON_IsString(v)&&cg_same_path(v->valuestring,path))return true;
    return false;
}
static void queue_withdrawn_paths(Guard *g,const J *lease,const J *before,const J *after){
    char key[48];snprintf(key,sizeof key,"%.24s:paths",js(lease,"id"));
    J *closure=NULL;
    for(J *c=g->closures->child;c;c=c->next)if(!strcmp(js(c,"id"),key)){closure=c;break;}
    for(J *p=before?before->child:NULL;p;p=p->next){
        if(!cJSON_IsString(p)||contains_path(after,p->valuestring))continue;
        if(!closure){
            closure=jcopy(lease);
            jstr(closure,"id",key);jput(closure,"materialized_paths",cJSON_CreateArray());
            cJSON_AddItemToArray(g->closures,closure);
        }
        J *paths=jg(closure,"materialized_paths");
        if(!contains_path(paths,p->valuestring))cJSON_AddItemToArray(paths,jcopy(p));
    }
}
/* Record only scopes actually published in this process. A proposal that
   does not commit cannot withdraw a running stream. The periodic committed
   publish reconciles shrunken paths into the existing closure retry queue. */
static void sync_tracked_paths(Guard *g,const J *leases){
    bool committed=leases==g->leases;
    if(!g->publication.tracked_scopes)g->publication.tracked_scopes=cJSON_CreateObject();
    J *memo=g->publication.tracked_scopes;if(!memo)return;
    for(const J *lease=leases?leases->child:NULL;lease;lease=lease->next){
        if(strcmp(js(lease,"scope"),"application")&&!cg_follow_updates(lease))continue;
        const char *id=js(lease,"id");J *previous=jg(memo,id),*paths=jg(lease,"materialized_paths");
        if(previous&&(!committed||cJSON_Compare(previous,paths,true)))continue;
        if(paths&&paths->child&&!cg_lease_applied(g,lease))continue;
        if(previous&&committed)queue_withdrawn_paths(g,lease,previous,paths);
        if(cJSON_IsArray(paths))jput(memo,id,jcopy(paths));
    }
    if(!committed)return;
    for(J *entry=memo->child,*next;entry;entry=next){
        next=entry->next;bool present=false;
        for(J *lease=leases->child;lease;lease=lease->next)if(!strcmp(js(lease,"id"),entry->string)){present=true;break;}
        if(!present)cJSON_Delete(cJSON_DetachItemViaPointer(memo,entry));
    }
}
bool cg_publish(Guard *g,const J *leases,bool force){
    if(!g->config.valid){cg_error(g,"provider_paths_not_reviewed");return false;}
    bool ui_live=g->headless||(g->ui_ready&&GetTickCount64()-(ULONGLONG)InterlockedCompareExchange64(&g->ui_tick,0,0)<8000);
    J *rules=cg_rules(g,(g->enabled&&!g->stopping&&ui_live&&g->config_reviewed)?leases:NULL,cg_now());if(!rules)return false;
    char *bodies[3]={0};const char *rollback[3];bool dirty[3],changed[3]={0};J *before=NULL,*after=NULL;bool ok=false,any=false;
    for(int i=0;i<3;i++){
        Published *old=&g->publication.items[i];J *r=cJSON_GetArrayItem(rules,i);bodies[i]=yaml_body(r);if(!bodies[i])goto done;
        dirty[i]=force||!g->publication.verified||!old->body||wcscmp(old->path,g->config.provider[i])||strcmp(old->body,bodies[i])||!body_matches(g->config.provider[i],bodies[i]);any=any||dirty[i];
    }
    if(!any&&g->publication.checked&&GetTickCount64()-g->publication.checked<3000){ok=true;goto done;}
    before=g->api(g->api_context,"/providers/rules","GET");if(!before)goto failure;
    for(int i=0;i<3;i++){
        J *metadata=jg(jg(before,"providers"),cg_providers[i]);int count=cJSON_GetArraySize(cJSON_GetArrayItem(rules,i));
        changed[i]=dirty[i]||!metadata_valid(metadata,count)||!metadata_same(metadata,g->publication.items[i].metadata);
        if(changed[i]){
            Published *old=&g->publication.items[i];
            rollback[i]=old->body&&subset(old->rules,cJSON_GetArrayItem(rules,i))?old->body:empty_body;
        }
    }
    if(!changed[0]&&!changed[1]&&!changed[2]){
        g->publication.checked=GetTickCount64();record_verified_counts(g);ok=true;goto done;
    }
    /* Restore every file before invoking any rollback reload. A first start has
       no trusted on-disk rollback. Revocation never restores a removed grant. */
    for(int i=0;i<3;i++)if(changed[i]&&!cg_atomic(g->config.provider[i],bodies[i],strlen(bodies[i])))goto failure;
    double started=cg_now();
    for(int i=0;i<3;i++)if(changed[i]){char path[96];snprintf(path,sizeof path,"/providers/rules/%s",cg_providers[i]);J *response=g->api(g->api_context,path,"PUT");if(!response)goto failure;cJSON_Delete(response);}
    after=read_acknowledgment(g,before,rules,changed,started);if(!after)goto failure;
    for(int i=0;i<3;i++){
        if(!body_matches(g->config.provider[i],bodies[i]))goto failure;
    }
    for(int i=0;i<3;i++){
        Published *old=&g->publication.items[i];free(old->body);cJSON_Delete(old->metadata);cJSON_Delete(old->rules);
        old->body=bodies[i];bodies[i]=NULL;cg_sha256(old->body,strlen(old->body),old->digest);old->count=cJSON_GetArraySize(cJSON_GetArrayItem(rules,i));wcscpy(old->path,g->config.provider[i]);
        old->metadata=jcopy(jg(jg(after,"providers"),cg_providers[i]));old->rules=jcopy(cJSON_GetArrayItem(rules,i));
    }
    g->publication.verified=true;g->publication.checked=GetTickCount64();record_verified_counts(g);ok=true;goto done;
failure:
    g->publication.verified=false;g->publication.checked=0;
    for(int i=0;i<3;i++)if(changed[i])cg_atomic(g->config.provider[i],rollback[i],strlen(rollback[i]));
    for(int i=0;i<3;i++)if(changed[i]){char path[96];snprintf(path,sizeof path,"/providers/rules/%s",cg_providers[i]);J *response=g->api(g->api_context,path,"PUT");cJSON_Delete(response);}
    cg_error(g,"permission_publication_not_acknowledged");
done:
    if(ok&&g->enabled&&!g->stopping&&ui_live&&g->config_reviewed)sync_tracked_paths(g,leases);
    for(int i=0;i<3;i++)free(bodies[i]);cJSON_Delete(before);cJSON_Delete(after);cJSON_Delete(rules);return ok;
}
static bool entry_path(const J *entry,const char *path){
    if(!*path)return false;
    if(!strcmp(js(entry,"scope"),"application")||cg_follow_updates(entry)){
        J *paths=jg(entry,"materialized_paths");
        for(J *v=paths?paths->child:NULL;v;v=v->next)
            if(cJSON_IsString(v)&&cg_same_path(v->valuestring,path))return true;
        return false;
    }
    return cg_same_path(js(entry,"process_path"),path);
}
static bool connection_matches(const J *entry,const J *connection){
    const char *provider=js(connection,"rulePayload");J *meta=jg(connection,"metadata");
    if(!strcmp(js(entry,"scope"),"application"))return strstr(provider,"app-exempt")&&entry_path(entry,js(meta,"processPath"));
    if(strcmp(provider,!strcmp(js(entry,"action"),"PROXY")?"user-proxy":"user-direct")||
       (!jb(entry,"unbound")&&!entry_path(entry,js(meta,"processPath"))))return false;
    const char *name=js(meta,"host");size_t n=strlen(name);
    while(n&&name[n-1]=='.')n--;
    const char *host=js(entry,"host");
    char clean[512];if(n>=sizeof clean)return false;memcpy(clean,name,n);clean[n]=0;
    bool target=cg_host_matches(entry,clean)||(!jb(entry,"suffix")&&!strcmp(js(meta,"destinationIP"),host));
    J *port=jg(meta,"destinationPort");double number=cJSON_IsNumber(port)?port->valuedouble:strtod(js(meta,"destinationPort"),NULL);
    return target&&number==jn(entry,"port",-1)&&!_stricmp(js(meta,"network"),js(entry,"network"));
}
static bool still_authorized(const Guard *g,const J *removed,const J *connection){
    if(!g->enabled||g->stopping||!g->publication.verified)return false;
    for(const J *lease=g->leases?g->leases->child:NULL;lease;lease=lease->next){
        if(!connection_matches(lease,connection))continue;
        bool withdrawing=false;
        for(const J *e=removed->child;e;e=e->next)if(!strcmp(js(e,"id"),js(lease,"id"))){withdrawing=true;break;}
        if(!withdrawing&&cg_lease_applied(g,lease))return true;
    }
    return false;
}
static bool connections_gone(Guard *g,const J *requested){
    static const DWORD delays[]={0,25,75,150};
    for(size_t attempt=0;attempt<sizeof delays/sizeof *delays;attempt++){
        if(attempt&&WaitForSingleObject(g->stop,delays[attempt])!=WAIT_TIMEOUT)return false;
        J *reply=g->api(g->api_context,"/connections","GET"),*active=jg(reply,"connections");
        /* Mihomo serializes a nil Go slice as an explicit JSON null when idle. */
        bool valid=cJSON_IsArray(active)||cJSON_IsNull(active),found=false;
        for(J *c=active?active->child:NULL;c;c=c->next)if(jg(requested,js(c,"id"))){found=true;break;}
        cJSON_Delete(reply);
        if(!valid)return false;
        if(!found)return true;
    }
    return false;
}
bool cg_close_connections(Guard *g,const J *entries){
    if(!entries||!entries->child)return true;J *response=g->api(g->api_context,"/connections","GET");if(!response)return false;bool ok=true;
    J *list=jg(response,"connections");
    if(cJSON_IsNull(list)){cJSON_Delete(response);return true;}
    if(!cJSON_IsArray(list)){cJSON_Delete(response);return false;}
    J *requested=cJSON_CreateObject();if(!requested){cJSON_Delete(response);return false;}
    for(J *c=list->child;c;c=c->next){
        for(J *e=entries->child;e;e=e->next){
            if(connection_matches(e,c)){
                if(still_authorized(g,entries,c))break;
                const char *id=js(c,"id");size_t n=strlen(id);bool safe=n>0&&n<128;for(size_t i=0;safe&&i<n;i++)if(!((id[i]>='0'&&id[i]<='9')||(id[i]>='a'&&id[i]<='z')||(id[i]>='A'&&id[i]<='Z')||id[i]=='-'))safe=false;
                if(!safe){ok=false;break;}
                jbool(requested,id,true);
                if(!jg(requested,id)){ok=false;break;}
                /* A close response can be lost after the core acted. Verify
                   the original ID against the next snapshots in either case. */
                char path[160];snprintf(path,sizeof path,"/connections/%s",id);J *answer=g->api(g->api_context,path,"DELETE");cJSON_Delete(answer);break;
            }
        }
    }
    cJSON_Delete(response);
    if(requested->child&&!connections_gone(g,requested))ok=false;
    cJSON_Delete(requested);return ok;
}
