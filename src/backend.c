#include "guard.h"
#include <ctype.h>
#include <winhttp.h>

static J *find_id(J *array,const char *id){for(J *v=array?array->child:NULL;v;v=v->next)if(!strcmp(js(v,"id"),id))return v;return NULL;}
static void delete_id(J *array,const char *id){for(J *v=array?array->child:NULL,*next;v;v=next){next=v->next;if(!strcmp(js(v,"id"),id)){cJSON_DetachItemViaPointer(array,v);cJSON_Delete(v);}}}
static J *answer_error(const char *error){J *r=cJSON_CreateObject();jbool(r,"ok",false);jstr(r,"error",error);return r;}
static J *answer_ok(const char *status){J *r=cJSON_CreateObject();jbool(r,"ok",true);if(status)jstr(r,"status",status);return r;}
static bool same_application(const J *lease,const char *path,const J *fingerprint){
    if(strcmp(js(lease,"scope"),"application"))return false;
    J *expected=jg(lease,"application_identity");
    if(expected)return cg_path_identity_matches(expected,js(lease,"process_path"),fingerprint,path);
    return cg_same_path(js(lease,"process_path"),path);
}
static bool path_is_materialized(const J *lease,const char *path){
    for(J *v=jg(lease,"materialized_paths")?jg(lease,"materialized_paths")->child:NULL;v;v=v->next)if(cJSON_IsString(v)&&cg_same_path(v->valuestring,path))return true;return false;
}
static J *public_lease(const J *entry){
    J *copy=jcopy(entry);jnum(copy,"effective_deadline",cg_deadline(entry));jbool(copy,"persistent",jb(entry,"persistent"));
    jstr(copy,"policy_status",!strcmp(js(entry,"scope"),"application")?"不参与未知阻断":jb(entry,"unbound")?"连接例外（未绑定应用）":"连接例外");jbool(copy,"shadowed_by_application",false);return copy;
}
static void pending_bound(Guard *g){
    double now=cg_now();for(J *e=g->pending->child,*next;e;e=next){next=e->next;if(now-jn(e,"last_seen",0)>7*86400){cJSON_DetachItemViaPointer(g->pending,e);cJSON_Delete(e);g->state_dirty|=CG_DIRTY_HISTORY;}}
    while(cJSON_GetArraySize(g->pending)>CG_MAX_HISTORY){cJSON_DeleteItemFromArray(g->pending,cJSON_GetArraySize(g->pending)-1);g->state_dirty|=CG_DIRTY_HISTORY;}
}
/* Raw observations and action IDs remain separate. Group only their display:
   a missing path can have one plausible owner, never two different owners. */
typedef struct {
    J *row;
    const char *host,*network,*path,*name;
    double port;
    unsigned parent;
} PendingItem;

static bool same_endpoint(const PendingItem *a,const PendingItem *b){
    return *a->host && a->port>0 && *a->network && a->port==b->port &&
           !strcmp(a->network,b->network) && !strcmp(a->host,b->host);
}
static unsigned pending_layout(J *pending,PendingItem items[CG_MAX_HISTORY]){
    unsigned count=0;
    for(J *row=pending->child;row&&count<CG_MAX_HISTORY;row=row->next){
        const char *path=js(row,"process_path");
        items[count]=(PendingItem){row,js(row,"host"),js(row,"network"),path,
            cg_basename(*path?path:js(row,"process")),jn(row,"port",0),count};
        count++;
    }
    /* Resolve named hints before evaluating completely anonymous ones. */
    for(unsigned phase=0;phase<2;phase++){
        bool named=phase==0;
        for(unsigned i=0;i<count;i++){
            const PendingItem *hint=&items[i];
            if(*hint->path || named!=(*hint->name!='\0'))continue;
            unsigned only=count;
            for(unsigned j=0;j<count;j++){
                const PendingItem *owner=&items[j];
                if(owner->parent!=j || !*owner->name || !same_endpoint(hint,owner))continue;
                if(named && (!*owner->path || !cg_same_path(hint->name,owner->name)))continue;
                if(only!=count){only=count;break;}
                only=j;
            }
            if(only<count)items[i].parent=only;
        }
    }
    return count;
}
static bool human_record_current(const J *row,double now){
    double age=now-jn(row,"last_seen",0);
    return age>=0 && age<=7*86400;
}
/* This extra grouping runs only on the copied human-facing view. A recent
   raw ID always identifies its own original path, including after a refresh.
   Resolve name-only hints first: two seen versions do not prove which one
   owned an anonymous connection. */
static void project_versions(PendingItem *items,unsigned count){
    unsigned order[CG_MAX_HISTORY],used=0;char *install[CG_MAX_HISTORY]={0};
    double now=cg_now();
    for(unsigned i=0;i<count;i++){
        J *row=items[i].row;
        bool identified=jb(row,"can_allow")||jb(row,"observed_file_missing");
        if(items[i].parent!=i || !*items[i].path || !identified ||
           !jg(row,"executable_identity") || !human_record_current(row,now))continue;
        double when=jn(row,"last_seen",0);unsigned at=used++;
        while(at && when>jn(items[order[at-1]].row,"last_seen",0)){
            order[at]=order[at-1];at--;
        }
        order[at]=i;
    }
    for(unsigned n=1;n<used;n++){
        unsigned i=order[n],only=count;
        for(unsigned k=0;k<n;k++){
            unsigned j=order[k];J *a=items[i].row,*b=items[j].row;
            if(items[j].parent!=j || !jb(b,"can_allow") || !same_endpoint(&items[i],&items[j]) ||
               !cg_same_path(items[i].name,items[j].name) ||
               jb(a,"rejected_after_grant")!=jb(b,"rejected_after_grant"))continue;
            if(!install[i])install[i]=cg_installation_key(items[i].path);
            if(!install[j])install[j]=cg_installation_key(items[j].path);
            if(!install[i] || !install[j] || strcmp(install[i],install[j]) ||
               !cg_path_identity_matches(jg(a,"executable_identity"),items[i].path,
                                         jg(b,"executable_identity"),items[j].path))continue;
            if(only!=count){only=count;break;}
            only=j;
        }
        if(only<count)for(unsigned k=0;k<count;k++)if(items[k].parent==i)items[k].parent=only;
    }
    for(unsigned i=0;i<count;i++)free(install[i]);
}
static bool pending_covered(Guard *g,const J *row,bool verified){
    const char *path=js(row,"process_path");
    if(!*path || !g->enabled || !verified)return false;
    char *lower=cg_lower(path);bool covered=false;
    for(J *lease=g->leases->child;lease&&lower;lease=lease->next){
        if(!strcmp(js(lease,"scope"),"application") && path_is_materialized(lease,path) &&
           jn(row,"last_seen",0)<=jn(jg(lease,"applied_path_times"),lower,0)){covered=true;break;}
    }
    free(lower);return covered;
}
static bool target_pending_base(Guard *g,const J *row,double now){
    return human_record_current(row,now) &&
           jn(g->denials,js(row,"id"),0)<=now && cg_valid_target(row) &&
           strcmp(js(row,"scope"),"application");
}
/* Both projection and execution choose the same raw observation. Preserve its
   owner even if the executable is gone; an exact destination is independent. */
static unsigned target_representative(const PendingItem *items,unsigned count,unsigned root,const bool eligible[]){
    if(eligible[root])return root;
    unsigned chosen=root;
    for(unsigned i=0;i<count;i++)if(items[i].parent==root && eligible[i] &&
       (chosen==root || (!*items[chosen].name && *items[i].name)))chosen=i;
    return chosen;
}
static bool target_pending_available(Guard *g,const J *entry,double now){
    if(!target_pending_base(g,entry,now))return false;
    PendingItem items[CG_MAX_HISTORY];bool eligible[CG_MAX_HISTORY];
    unsigned count=pending_layout(g->pending,items),selected=count;
    for(unsigned i=0;i<count;i++){
        if(items[i].row==entry)selected=i;
        eligible[i]=target_pending_base(g,items[i].row,now);
    }
    if(selected==count)return false;
    unsigned root=items[selected].parent;
    return jn(g->denials,js(items[root].row,"id"),0)<=now &&
           target_representative(items,count,root,eligible)==selected;
}
static void project_pending(J *pending){
    PendingItem items[CG_MAX_HISTORY];bool eligible[CG_MAX_HISTORY];
    unsigned count=pending_layout(pending,items);
    project_versions(items,count);
    for(unsigned i=0;i<count;i++)eligible[i]=jb(items[i].row,"can_allow_target");
    for(unsigned root=0;root<count;root++){
        if(items[root].parent!=root)continue;
        bool muted=jb(items[root].row,"muted");
        unsigned visible=muted?root:target_representative(items,count,root,eligible);
        bool unique=true;
        double attempts=0,last=0,unattributed=0;unsigned versions=0;
        for(unsigned i=0;i<count;i++){
            if(i!=root && items[i].parent==i && same_endpoint(&items[i],&items[root]))unique=false;
            if(items[i].parent!=root)continue;
            J *row=items[i].row;
            double n=jn(row,"attempts",1);
            attempts+=n;
            last=fmax(last,jn(row,"last_seen",0));
            if(!*items[i].path)unattributed+=n;
            else versions++;
            if(i!=visible || muted)jbool(row,"can_allow_target",false);
        }
        J *row=items[visible].row;
        if(visible!=root && !*items[visible].name && *items[root].name)
            jstr(row,"display_process_hint",items[root].name);
        if(unique && *items[root].host){
            /* Only used to anchor native list selection. Never authorizes an action. */
            char endpoint[600],digest[65];
            int len=snprintf(endpoint,sizeof endpoint,"%s|%.0f|%s",items[root].host,items[root].port,items[root].network);
            if(len>0 && len<150)jstr(row,"display_id",endpoint);
            else if(len>0 && (size_t)len<sizeof endpoint && cg_sha256(endpoint,(size_t)len,digest)){
                digest[24]=0;jstr(row,"display_id",digest);
            }
        }
        jnum(row,"display_last_seen",last);jnum(row,"display_attempts",attempts);
        jnum(row,"display_unattributed_attempts",unattributed);
        if(versions>1)jnum(row,"display_verified_versions",versions);
        for(unsigned i=0;i<count;i++)if(i!=visible && items[i].parent==root)
            jstr(items[i].row,"display_parent_id",js(row,"id"));
    }
}
static bool matching_target(const J *a,const J *b){
    return !strcmp(js(a,"network"),js(b,"network")) && jn(a,"port",0)==jn(b,"port",-1) &&
           cg_host_matches(a,js(b,"host"));
}
static bool lease_covers_event(const J *lease,const J *event,const char *id){
    if(jb(lease,"unbound"))return matching_target(lease,event);
    if(!strcmp(js(lease,"id"),id))return true;
    const char *path=js(event,"process_path");
    return *path && matching_target(lease,event) &&
        (path_is_materialized(lease,path) || (jb(lease,"suffix") && cg_same_path(path,js(lease,"process_path"))));
}
static void dismiss_target(Guard *g,const J *lease){
    for(J *row=g->pending->child,*next;row;row=next){
        next=row->next;
        if(matching_target(lease,row)){cJSON_DetachItemViaPointer(g->pending,row);cJSON_Delete(row);}
    }
}
static void dismiss_pending(Guard *g,const char *id){
    PendingItem items[CG_MAX_HISTORY];
    unsigned count=pending_layout(g->pending,items),root=count;
    for(unsigned i=0;i<count;i++)if(!strcmp(js(items[i].row,"id"),id)){root=items[i].parent;break;}
    double muted_until=jn(g->denials,id,0);
    for(unsigned i=0;i<count;i++)if(items[i].parent==root){
        if(muted_until>0)jnum(g->denials,js(items[i].row,"id"),muted_until);
        cJSON_DetachItemViaPointer(g->pending,items[i].row);
        cJSON_Delete(items[i].row);
    }
    /* A temporary, exact-path grant leaves the separately actionable older
       versions intact. Dismiss them only when this specific long-term rule
       actually materialized and covers their verified paths too. */
    J *lease=find_id(g->leases,id);
    if(muted_until>0 || !cg_follow_updates(lease) || !cg_lease_applied(g,lease))return;
    double now=cg_now();
    for(J *row=g->pending->child,*next;row;row=next){
        next=row->next;const char *path=js(row,"process_path");
        if(!jb(row,"can_allow") || !human_record_current(row,now) ||
           jn(row,"last_seen",0)>jn(lease,"last_seen",0) || jn(g->denials,js(row,"id"),0)>now ||
           jb(row,"rejected_after_grant")!=jb(lease,"rejected_after_grant") ||
           !matching_target(lease,row) || !path_is_materialized(lease,path) ||
           !cg_path_identity_matches(jg(lease,"executable_identity"),js(lease,"process_path"),jg(row,"executable_identity"),path))continue;
        cJSON_DetachItemViaPointer(g->pending,row);cJSON_Delete(row);
    }
}
static bool queued_before_grant(Guard *g,const J *event,const char *id,double observed){
    for(J *lease=g->leases->child;lease;lease=lease->next){
        if(observed>jn(lease,"granted_at",0) || cg_deadline(lease)<=cg_now())continue;
        bool matches=lease_covers_event(lease,event,id);
        if(!matches && matching_target(lease,event)){
            /* Without a path, target equality alone cannot identify the application. */
            if(!*js(event,"process_path") && observed==jn(lease,"observed_at",0) &&
               *js(event,"source_ip") && !strcmp(js(event,"source_ip"),js(lease,"source_ip")) &&
               jn(event,"source_port",0)>0 && jn(event,"source_port",0)==jn(lease,"source_port",0) &&
               (!*js(event,"process") || cg_same_path(js(event,"process"),js(lease,"process"))))matches=true;
        }
        if(matches && cg_lease_applied(g,lease))return true;
    }
    return false;
}
void cg_process_event(Guard *g,J *e){
    if(!e)return;if(!g->enabled){cJSON_Delete(e);return;}
    double now=jn(e,"observed_at",0);if(now<=0||now>cg_now()+1||cg_now()-now>180){cJSON_Delete(e);return;}
    char *path=cg_exact_executable(js(e,"process_path"))?_strdup(js(e,"process_path")):NULL;
    cJSON_DeleteItemFromObjectCaseSensitive(e,"executable_identity");
    if(path){jstr(e,"process",cg_basename(path));if(!*js(e,"process_evidence"))jstr(e,"process_evidence","socket_tuple_at_log_receipt");J *identity=cg_identity(g,path,false);if(identity)jput(e,"executable_identity",jcopy(identity));}
    else{
        jstr(e,"process_path","");
        /* A path printed as a log hint has no socket or file identity. Keep
           it out of the ID namespace used by verified executable paths. */
        jstr(e,"process",cg_basename(js(e,"process")));
        if(!*js(e,"process_evidence"))jstr(e,"process_evidence","unresolved_or_ambiguous");
    }
    char id[65];bool hashed=cg_observation_id(path?path:js(e,"process"),e,id);free(path);
    if(!hashed){cJSON_Delete(e);return;}id[24]=0;jstr(e,"id",id);
    if(jn(g->denials,id,0)>now || queued_before_grant(g,e,id,now)){cJSON_Delete(e);return;}
    J *old=find_id(g->pending,id);
    /* One short, filtered burst on a missed named TCP observation. Leave
       the explicit retry sampler available; do not run scans continuously. */
    ULONGLONG tick=GetTickCount64();
    if(!g->headless&&g->log_connected&&!g->stopping&&tick>=g->probe_after&&
       !*js(e,"process_path")&&*js(e,"process")&&!strcmp(js(e,"network"),"TCP")&&
       !strcmp(js(e,"process_evidence"),"socket_gone_or_owner_ambiguous")){
        g->probe_after=tick+30000;
        if(cg_prepare_owner_probe(js(e,"source_ip"),(unsigned)jn(e,"port",0),1))g->hint_probes++;
    }
    double first=fmin(now,jn(old,"first_seen",now)),attempts=jn(old,"attempts",0)+1;
    if(old && jn(old,"last_seen",0)>now){
        jnum(old,"first_seen",first);jnum(old,"attempts",attempts);
        g->state_dirty|=CG_DIRTY_HISTORY;cJSON_Delete(e);return;
    }
    jnum(e,"first_seen",first);jnum(e,"last_seen",now);jnum(e,"attempts",attempts);
    for(J *lease=g->leases->child;lease;lease=lease->next)
        if(lease_covers_event(lease,e,id)&&jn(lease,"granted_at",0)<now&&cg_lease_applied(g,lease)){
            jbool(e,"rejected_after_grant",true);break;
        }
    jbool(e,"can_allow",*js(e,"process_path")&&jg(e,"executable_identity"));jstr(e,"reason",jb(e,"can_allow")?"未命中可信归属规则，已阻断；功能受影响时再调整":"无法唯一核实应用路径和文件身份；请在受影响应用中重试");
    delete_id(g->pending,id);cJSON_InsertItemInArray(g->pending,0,e);g->state_dirty|=CG_DIRTY_HISTORY;pending_bound(g);
}
static void queue_closures(Guard *g,const J *entries){
    for(J *v=entries?entries->child:NULL;v;v=v->next){delete_id(g->closures,js(v,"id"));cJSON_AddItemToArray(g->closures,jcopy(v));}
    snprintf(g->agent_error,sizeof g->agent_error,"connection_close_pending");
}
bool cg_remove(Guard *g,const J *removed,const char *why,const char *evidence){
    if(!removed||!removed->child)return true;J *remaining=cJSON_CreateArray();
    for(J *e=g->leases->child;e;e=e->next)if(!find_id((J *)removed,js(e,"id")))cJSON_AddItemToArray(remaining,jcopy(e));
    if(!cg_publish(g,remaining,false)){cJSON_Delete(remaining);return false;}
    cJSON_Delete(g->leases);g->leases=remaining;g->state_dirty|=CG_DIRTY_LEASES;bool closed=cg_close_connections(g,removed);if(!closed)queue_closures(g,removed);
    double now=cg_now();
    for(J *e=removed->child;e;e=e->next){
        const char *event=why;
        if(!strcmp(why,"deadline"))event=!strcmp(js(e,"source"),"agent")&&strcmp(js(e,"verification_status"),"helped")&&jn(e,"verification_deadline",0)<=now?"verification_timeout":"expired";
        if(jg(g->denials,js(e,"id"))){cJSON_DeleteItemFromObjectCaseSensitive(g->denials,js(e,"id"));g->state_dirty|=CG_DIRTY_MUTES;}
        cg_audit(g,event,e,evidence);
        if(!strcmp(js(e,"source"),"agent")){
            J *old=find_id(g->pending,js(e,"id"));if(!old){old=jcopy(e);cJSON_AddItemToArray(g->pending,old);}
            jbool(old,"can_allow",false);jstr(old,"reason","自动许可已收回；重试后核实当前连接");
            if(!strcmp(event,"no_benefit")||!strcmp(event,"inconclusive")||!strcmp(event,"verification_timeout")){
                J *outcome=cJSON_CreateObject();jnum(outcome,"time",now);jstr(outcome,"outcome",event);jstr(outcome,"lease_id",js(e,"lease_id"));jput(g->outcomes,js(e,"id"),outcome);
            }
        }
    }g->state_dirty|=CG_DIRTY_HISTORY|CG_DIRTY_OUTCOMES;pending_bound(g);return closed;
}
static bool fresh_file(Guard *g,const J *entry){J *actual=cg_identity(g,js(entry,"process_path"),false),*observed=jg(entry,"executable_identity");return actual&&observed&&hex_id(js(observed,"sha256"),64)&&!strcmp(js(actual,"sha256"),js(observed,"sha256"));}
static bool publish_grant(Guard *g,J *proposed,const J *lease){
    if(cJSON_GetArraySize(proposed)>CG_MAX_LEASES){cg_error(g,"permission_capacity_reached");return false;}
    if(strcmp(js(lease,"scope"),"application")){
        for(J *other=proposed->child;other;other=other->next){
            if(other==lease||!strcmp(js(other,"scope"),"application")||!strcmp(js(other,"action"),js(lease,"action")))continue;
            if(!matching_target(other,lease)&&!matching_target(lease,other))continue;
            bool overlap=jb(other,"unbound")||jb(lease,"unbound")||cg_same_path(js(other,"process_path"),js(lease,"process_path"))||
                         path_is_materialized(other,js(lease,"process_path"));
            /* A dormant executable can reappear while a target rule is live.
               Preserve its already configured route instead of publishing two
               opposite rules that would silently compete on the next refresh. */
            bool target_overlap=(jb(other,"unbound")||jb(lease,"unbound"))&&cg_deadline(other)>cg_now();
            if(overlap&&(target_overlap||cg_lease_applied(g,other))){cg_error(g,"route_conflicts_with_existing_permission");return false;}
        }
    }
    if(!cg_publish(g,proposed,false))return false;
    if(cg_lease_applied(g,lease))return true;
    /* A successful reload can contain zero matching rules, for example if
       the executable disappeared during publication. Keep the old decision. */
    if(cg_publish(g,g->leases,false))cg_error(g,"requested_permission_not_applied");
    return false;
}
static void set_control(Guard *g,bool enabled){
    char revision[33];cg_random(revision);J *v=cJSON_CreateObject();jnum(v,"version",1);jbool(v,"enabled",enabled);jstr(v,"revision",revision);jnum(v,"changed_at_epoch",cg_now());
    if(cg_root_save(g,L"link-control.json",v)){g->enabled=enabled;strcpy(g->revision,revision);}else cg_error(g,"control_state_write_failed");cJSON_Delete(v);
}
static J *human_decision(Guard *g,const J *request,double now,bool from_window){
    if(g->monitor_only)return answer_error("read_only_monitor");
    if(strcmp(js(request,"backend_instance"),g->instance))return answer_error("backend_instance_changed");
    const char *action=js(request,"action"),*id=js(request,"id");
    if(!strcmp(action,"SET_CONTROL")){
        if(!cJSON_IsBool(jg(request,"enabled")))return answer_error("enabled_boolean_required");
        bool enabled=jb(request,"enabled");set_control(g,enabled);if(g->enabled!=enabled)return answer_error(g->error);
        if(!cg_publish(g,g->leases,true))return answer_error(g->error);
        if(!enabled){
            cg_stop_owner_probe();
            if(!cg_close_connections(g,g->leases))queue_closures(g,g->leases);
            J *agents=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(!strcmp(js(e,"source"),"agent"))cJSON_AddItemToArray(agents,jcopy(e));
            cg_remove(g,agents,"manual_backend_disabled",NULL);cJSON_Delete(agents);
        }
        return answer_ok(enabled?"enabled":"disabled_permissions_withdrawn_preferences_preserved");
    }
    if(!strcmp(action,"REVOKE")){
        J *removed=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(!strcmp(js(e,"id"),id)||(!strcmp(id,"ALL")&&strcmp(js(e,"scope"),"application")))cJSON_AddItemToArray(removed,jcopy(e));
        if(!removed->child){cJSON_Delete(removed);return answer_ok("already_absent");}
        bool closed=cg_remove(g,removed,"manual_revoked",NULL);bool done=true;for(J *e=removed->child;e;e=e->next)if(find_id(g->leases,js(e,"id")))done=false;cJSON_Delete(removed);
        if(!done)return answer_error(g->error);J *r=answer_ok("revoked");jbool(r,"connections_closed",closed);return r;
    }
    if(!strcmp(action,"SET_APP_ROUTE")||!strcmp(action,"REVOKE_APP"))return answer_error("application_switch_does_not_override_routing");
    if(!strcmp(action,"SET_APP_PARTICIPATION")){
        const char *path=js(request,"process_path");if(!hex_id(js(request,"request_id"),32)||!cg_exact_executable(path)||!cJSON_IsBool(jg(request,"participates"))||jg(request,"route")||jg(request,"remember"))return answer_error("exact_application_participation_request_required");
        bool participates=jb(request,"participates");J *identity=cg_identity(g,path,true);J *removed=cJSON_CreateArray();
        for(J *e=g->leases->child;e;e=e->next)if(!strcmp(js(e,"scope"),"application")&&(cg_same_path(js(e,"process_path"),path)||same_application(e,path,identity)))cJSON_AddItemToArray(removed,jcopy(e));
        if(participates){bool closed=cg_remove(g,removed,"manual_application_blocking_restored",NULL);bool done=true;for(J *e=removed->child;e;e=e->next)if(find_id(g->leases,js(e,"id")))done=false;cJSON_Delete(removed);if(!done)return answer_error(g->error);J *r=answer_ok("application_participates");jbool(r,"participates",true);jbool(r,"connections_closed",closed);return r;}
        if(!identity){cJSON_Delete(removed);return answer_error("application_fingerprint_could_not_be_verified");}
        if(!cg_check_route(g,"PROXY")){cJSON_Delete(removed);return answer_error(g->error);}
        J *proposed=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(!find_id(removed,js(e,"id")))cJSON_AddItemToArray(proposed,jcopy(e));cJSON_Delete(removed);
        J *lease=cJSON_CreateObject();char digest[65];Buffer key;buf_init(&key);buf_add(&key,"application:");buf_add(&key,js(identity,"kind"));buf_char(&key,':');buf_add(&key,js(identity,"key"));cg_sha256(key.text,key.len,digest);digest[24]=0;buf_free(&key);
        jstr(lease,"id",digest);jstr(lease,"scope","application");jstr(lease,"source","user_application");jstr(lease,"process",cg_basename(path));jstr(lease,"process_path",path);jstr(lease,"host","*");jnum(lease,"port",0);jstr(lease,"network","ALL");jstr(lease,"action","BYPASS");jbool(lease,"persistent",true);jnum(lease,"granted_at",now);jnum(lease,"expires",CG_FOREVER);jput(lease,"application_identity",jcopy(identity));cJSON_AddItemToArray(proposed,lease);
        if(!publish_grant(g,proposed,lease)){cJSON_Delete(proposed);return answer_error(g->error);}cJSON_Delete(g->leases);g->leases=proposed;g->state_dirty|=CG_DIRTY_LEASES;cg_audit(g,"human_application_blocking_exempted",lease,NULL);
        J *r=answer_ok("application_exempted");jbool(r,"participates",false);jput(r,"fingerprint",jcopy(jg(lease,"application_identity")));return r;
    }
    J *entry=find_id(g->pending,id);if(!entry)return answer_error("blocked_connection_not_found");
    if(jb(request,"quick")){
        if(!from_window||!jb(entry,"can_allow")||jb(entry,"rejected_after_grant")||
           (strcmp(action,"DIRECT")&&strcmp(action,"PROXY"))||jb(request,"remember")||
           jg(request,"candidate_path")||jg(request,"candidate_sha256")||jg(request,"suffix_host")||
           !hex_id(js(request,"expected_sha256"),64)||
           strcmp(js(request,"expected_sha256"),js(jg(entry,"executable_identity"),"sha256"))||
           !fresh_file(g,entry))return answer_error("observed_file_changed_or_unavailable");
    }
    if(!strcmp(action,"IDENTIFY")){
        if(!g->enabled||!g->log_connected||g->stopping||!human_record_current(entry,now)||
           strcmp(js(entry,"network"),"TCP")||!cg_prepare_owner_probe(js(entry,"source_ip"),(unsigned)jn(entry,"port",0),15))
            return answer_error("retry_capture_busy_or_unavailable");
        return answer_ok("identifying");
    }
    if(!strcmp(action,"DENY")){jnum(g->denials,id,now+86400);dismiss_pending(g,id);g->state_dirty|=CG_DIRTY_HISTORY|CG_DIRTY_MUTES;return answer_ok("kept_blocked");}
    bool target=!strcmp(action,"DIRECT_UNBOUND")||!strcmp(action,"PROXY_UNBOUND");
    if(!target&&strcmp(action,"DIRECT")&&strcmp(action,"PROXY"))return answer_error("unknown_action");
    bool remember=jb(request,"remember");
    bool chosen=jg(request,"candidate_path")!=NULL||jg(request,"candidate_sha256")!=NULL;
    if(chosen){
        /* Manual program selection is a new scoped preference. Never
           backfill the socket, never let files or agents attest to it. */
        if(!from_window||target||!target_pending_available(g,entry,now)||!cg_candidate(g->catalog,entry))
            return answer_error("candidate_changed");
    }
    const char *route=(!strcmp(action,"PROXY")||!strcmp(action,"PROXY_UNBOUND"))?"PROXY":"DIRECT";
    if(target){
        if(!target_pending_available(g,entry,now))return answer_error("target_only_scope_no_longer_available");
    }else{
        if(pending_covered(g,entry,g->publication.verified))return answer_error("already_covered_by_application");
        if(jn(g->denials,id,0)>now||(!chosen&&!jb(entry,"can_allow"))||!human_record_current(entry,now))
            return answer_error("retry_application_to_observe_fresh_connection");
    }
    const char *suffix=js(request,"suffix_host");
    if(*suffix&&!cg_suffix_allowed(js(entry,"host"),suffix))return answer_error("invalid_parent_domain");
    if(!cg_check_route(g,route))return answer_error(g->error);
    J *lease;
    if(target){
        /* A target permission has its own identity and carries no PID, path,
           source socket, or application fingerprint from the selected row. */
        lease=cJSON_CreateObject();jbool(lease,"unbound",true);
        jstr(lease,"host",js(entry,"host"));jnum(lease,"port",jn(entry,"port",0));
        jstr(lease,"network",js(entry,"network"));jstr(lease,"target_kind",js(entry,"target_kind"));
        if(*suffix){jstr(lease,"source","user");jstr(lease,"host",suffix);jbool(lease,"suffix",true);}
        char *rule=cg_rule(lease),digest[65];
        bool exact=rule&&cg_sha256(rule,strlen(rule),digest);free(rule);
        if(!exact){cJSON_Delete(lease);return answer_error("exact_observed_scope_required");}
        digest[24]=0;jstr(lease,"id",digest);
        /* Older versions keyed a target permission by the selected event.
           Reuse an existing temporary one without duplicating the same rule;
           an already confirmed permanent preference keeps its own lifetime. */
        for(J *old=g->leases->child;old;old=old->next){
            if(!jb(old,"unbound") || jb(old,"suffix")!=jb(lease,"suffix") || _stricmp(js(old,"host"),js(lease,"host")) || !matching_target(old,lease) ||
               strcmp(js(old,"action"),route) || !strcmp(js(old,"source"),"agent"))continue;
            if(jb(old,"persistent")){
                if(!cg_lease_applied(g,old))continue;
                J *r=answer_ok("existing_persistent_target_applied");jstr(r,"permission_id",js(old,"id"));
                dismiss_target(g,old);g->state_dirty|=CG_DIRTY_HISTORY;cJSON_Delete(lease);return r;
            }
            jstr(lease,"id",js(old,"id"));
        }
    }else{
        const char *path=js(chosen?request:entry,chosen?"candidate_path":"process_path");
        J *candidate=chosen?cg_candidate(g->catalog,entry):NULL;
        if(chosen&&(!candidate||strcmp(path,js(candidate,"process_path"))||
           !hex_id(js(request,"candidate_sha256"),64)||
           strcmp(js(request,"candidate_sha256"),js(jg(candidate,"fingerprint"),"sha256"))))
            return answer_error("candidate_changed");
        J *actual=cg_identity(g,path,chosen);
        if(chosen){
            if(!actual||strcmp(js(request,"candidate_sha256"),js(actual,"sha256"))||
               !cg_candidate(g->catalog,entry))return answer_error("candidate_changed");
            char key[65];if(!cg_observation_id(path,entry,key))return answer_error("invalid_application");
            lease=cJSON_CreateObject();
            jstr(lease,"id",key);jstr(lease,"process_path",path);jstr(lease,"process",cg_basename(path));
            jstr(lease,"host",js(entry,"host"));jnum(lease,"port",jn(entry,"port",0));
            jstr(lease,"network",js(entry,"network"));jstr(lease,"target_kind",js(entry,"target_kind"));
            jstr(lease,"process_evidence","user_selected_program");
        }else{
            if(!cg_path_identity_matches(jg(entry,"executable_identity"),path,actual,path))
                return answer_error("observed_file_changed_or_unavailable");
            lease=jcopy(entry);
        }
        jbool(lease,"unbound",false);
        jput(lease,"executable_identity",jcopy(actual));
        if(remember)jbool(lease,"follow_updates",true);
        if(*suffix){
            jstr(lease,"source","user");jstr(lease,"host",suffix);jbool(lease,"suffix",true);
            char *scope_rule=cg_rule(lease),hash[65];
            bool ok=scope_rule&&cg_sha256(scope_rule,strlen(scope_rule),hash);free(scope_rule);
            if(!ok){cJSON_Delete(lease);return answer_error("invalid_parent_domain");}
            hash[24]=0;jstr(lease,"id",hash);
        }
        char *rule=cg_rule(lease);if(!rule){cJSON_Delete(lease);return answer_error("exact_observed_scope_required");}free(rule);
    }
    jstr(lease,"source","user");jstr(lease,"action",route);
    jnum(lease,"granted_at",now);jbool(lease,"persistent",remember);jnum(lease,"expires",remember?CG_FOREVER:now+1800);
    const char *permission=js(lease,"id");J *previous=find_id(g->leases,permission);
    if(previous&&(chosen||jb(request,"quick"))){cJSON_Delete(lease);return answer_error("existing_permission_must_be_revoked_first");}
    if(previous&&(jb(previous,"unbound")!=target || !matching_target(previous,lease) ||
       !strcmp(js(previous,"source"),"agent") || (target&&
       (jb(previous,"persistent")||strcmp(js(previous,"action"),route))))){
        cJSON_Delete(lease);return answer_error("existing_permission_must_be_revoked_first");
    }
    J *proposed=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(e!=previous)cJSON_AddItemToArray(proposed,jcopy(e));cJSON_AddItemToArray(proposed,lease);
    if(!publish_grant(g,proposed,lease)){cJSON_Delete(proposed);return answer_error(g->error);}
    cJSON_Delete(g->leases);g->leases=proposed;
    if(target)dismiss_target(g,lease);
    else if(chosen)delete_id(g->pending,id);
    else{
        dismiss_pending(g,id);
        /* A suffix grant has its own ID. Clear only verified observations
           covered by this process, protocol, port and DNS label boundary. */
        if(jb(lease,"suffix"))for(J *row=g->pending->child,*next;row;row=next){
            next=row->next;
            if(lease_covers_event(lease,row,js(row,"id")) &&
               cg_path_identity_matches(jg(lease,"executable_identity"),js(lease,"process_path"),
                                        jg(row,"executable_identity"),js(row,"process_path"))){
                cJSON_DetachItemViaPointer(g->pending,row);cJSON_Delete(row);
            }
        }
    }
    g->state_dirty|=CG_DIRTY_LEASES|CG_DIRTY_HISTORY;
    cg_audit(g,target?"human_unbound_exception":"human_connection_exception",lease,NULL);
    J *r=answer_ok(chosen?"manual_program_applied":target&&remember?"persistent_target_applied":target?"unbound_exception_applied":"connection_exception_applied");jstr(r,"permission_id",permission);return r;
}

J *cg_user_command(Guard *g,const J *request,double now){
    return human_decision(g,request,now,false);
}
J *cg_window_command(Guard *g,const J *request,double now){
    return human_decision(g,request,now,true);
}
static bool persistent_save(Guard *g){
    J *remembered=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(jb(e,"persistent")&&strcmp(js(e,"source"),"agent"))cJSON_AddItemToArray(remembered,jcopy(e));
    bool ok=cg_root_save(g,L"remembered-permissions.json",remembered);cJSON_Delete(remembered);return ok;
}
bool cg_flush_state(Guard *g,bool force){
    ULONGLONG tick=GetTickCount64();
    /* Preserve presentation invalidations before durable saves clear their bits.
       A periodic disk reconciliation alone is not a new application view. */
    g->view_dirty|=g->state_dirty;
    /* One backend writer; mutations are saved in the same pass. Periodically
       reconcile externally edited/deleted files even when memory is unchanged. */
    if(force||tick-g->last_state_check>=30000){g->state_dirty|=CG_DIRTY_ALL;g->last_state_check=tick;}
    if(g->state_dirty&CG_DIRTY_LEASES){g->state_saves++;bool saved=persistent_save(g);bool temporary=cg_root_save(g,L"temporary-permissions.json",g->leases);if(saved&&temporary)g->state_dirty&=~CG_DIRTY_LEASES;}
    if(g->state_dirty&CG_DIRTY_HISTORY){g->state_saves++;if(cg_root_save(g,L"blocked-history.json",g->pending))g->state_dirty&=~CG_DIRTY_HISTORY;}
    if(g->state_dirty&CG_DIRTY_CATALOG){g->state_saves++;if(cg_root_save(g,L"application-catalog.json",g->catalog))g->state_dirty&=~CG_DIRTY_CATALOG;}
    if(g->state_dirty&CG_DIRTY_OUTCOMES){g->state_saves++;if(cg_root_save(g,L"agent-outcomes.redacted.json",g->outcomes))g->state_dirty&=~CG_DIRTY_OUTCOMES;}
    if(g->state_dirty&CG_DIRTY_MUTES){g->state_saves++;if(cg_root_save(g,L"muted-observations.json",g->denials))g->state_dirty&=~CG_DIRTY_MUTES;}
    g->persistence_failed=g->state_dirty!=0;if(g->persistence_failed){cg_error(g,"state_persistence_failed_retry_pending");return false;}return true;
}
void cg_post_ui_status(Guard *g,J *status){
    AcquireSRWLockExclusive(&g->snapshot_lock);J *old=g->ui_status;g->ui_status=status;ReleaseSRWLockExclusive(&g->snapshot_lock);cJSON_Delete(old);SetEvent(g->wake);
}
bool cg_flush_ui_status(Guard *g){
    AcquireSRWLockExclusive(&g->snapshot_lock);J *status=g->ui_status;g->ui_status=NULL;ReleaseSRWLockExclusive(&g->snapshot_lock);if(!status)return true;
    bool ok=cg_root_status(g,L"ui-state.redacted.json",status);
    if(!ok){AcquireSRWLockExclusive(&g->snapshot_lock);if(!g->ui_status){g->ui_status=status;status=NULL;}ReleaseSRWLockExclusive(&g->snapshot_lock);}cJSON_Delete(status);return ok;
}
static void record_result(Guard *g,const J *request,J *result){
    jstr(result,"request_id",js(request,"request_id"));jnum(result,"processed_at",cg_now());
    jput(result,"action",cJSON_CreateString(js(request,"action")));
    cJSON_Delete(g->last_command_result);g->last_command_result=jcopy(result);
    g->last_snapshot=0; /* User actions should not wait for the periodic refresh. */
    if(!strcmp(js(request,"action"),"SET_APP_PARTICIPATION")){cJSON_Delete(g->last_application_result);g->last_application_result=jcopy(result);}
}
void cg_expire(Guard *g){
    if(g->closures->child&&cg_close_connections(g,g->closures)){cJSON_Delete(g->closures);g->closures=cJSON_CreateArray();g->agent_error[0]=0;}
    J *due=cJSON_CreateArray();double now=cg_now();
    for(J *e=g->leases->child;e;e=e->next)if(cg_deadline(e)<=now)cJSON_AddItemToArray(due,jcopy(e));
    /* Withdraw one batch; retain each entry's original deadline and audit cause. */
    cg_remove(g,due,"deadline",NULL);cJSON_Delete(due);
    J *proxy=cJSON_CreateArray();for(J *e=g->leases->child;e;e=e->next)if(!strcmp(js(e,"source"),"agent")&&!strcmp(js(e,"action"),"PROXY"))cJSON_AddItemToArray(proxy,jcopy(e));
    if(proxy->child&&!cg_check_route(g,"PROXY"))cg_remove(g,proxy,"proxy_route_unavailable","Selected proxy route could no longer be verified.");cJSON_Delete(proxy);
    for(J *v=g->outcomes->child,*next;v;v=next){next=v->next;if(now-jn(v,"time",0)>86400){cJSON_DeleteItemFromObjectCaseSensitive(g->outcomes,v->string);g->state_dirty|=CG_DIRTY_OUTCOMES;}}
    for(J *v=g->denials->child,*next;v;v=next){next=v->next;if(!cJSON_IsNumber(v)||v->valuedouble<=now){cJSON_DeleteItemFromObjectCaseSensitive(g->denials,v->string);g->state_dirty|=CG_DIRTY_MUTES;}}
}
static void application_times(Guard *g){
    if(!g->publication.verified||!g->enabled)return;double now=cg_now();
    for(J *e=g->leases->child;e;e=e->next){if(strcmp(js(e,"scope"),"application"))continue;J *times=jg(e,"applied_path_times");if(!cJSON_IsObject(times)){times=cJSON_CreateObject();jput(e,"applied_path_times",times);}
        for(J *path=jg(e,"materialized_paths")?jg(e,"materialized_paths")->child:NULL;path;path=path->next){char *lower=cg_lower(path->valuestring);if(lower){if(!jg(times,lower)){jnum(times,lower,now);g->state_dirty|=CG_DIRTY_LEASES;}free(lower);}}
        for(J *v=times->child,*next;v;v=next){next=v->next;if(!path_is_materialized(e,v->string)){cJSON_DeleteItemFromObjectCaseSensitive(times,v->string);g->state_dirty|=CG_DIRTY_LEASES;}}
    }
}
static void catalog_scan(Guard *g){
    J *paths=cg_process_catalog(),*entries[CG_MAX_APPS],*missing[CG_MAX_APPS];bool running[CG_MAX_APPS]={0};unsigned count=0,missing_count=0;
    for(J *e=g->catalog->child;e&&count<CG_MAX_APPS;e=e->next)entries[count++]=e;
    for(J *p=paths->child;p;p=p->next){unsigned index=0;for(;index<count;index++)if(cg_same_path(js(entries[index],"process_path"),p->valuestring))break;
        if(index<count)running[index]=true;
        else if(missing_count<CG_MAX_APPS)missing[missing_count++]=p;
    }
    for(unsigned i=0;i<count;i++){J *e=entries[i];
        if(!cJSON_IsBool(jg(e,"running"))||jb(e,"running")!=running[i]){jbool(e,"running",running[i]);g->state_dirty|=CG_DIRTY_CATALOG;}
    }
    /* Finish using the pointer list before admission can evict cold rows.
       Bound background replacements; an observed denial can enter immediately. */
    unsigned replacements=0;
    for(unsigned i=0;i<missing_count;i++){
        if(count>=CG_MAX_APPS&&++replacements>3)break;
        J *entry=cg_catalog_admit(g,missing[i]->valuestring,true);if(!entry)break;
        jbool(entry,"running",true);if(count<CG_MAX_APPS)count++;
    }
    cJSON_Delete(paths);
    /* First resolve a bounded number of named observations from catalog
       paths. Do not turn a log-provided name into a filesystem path. */
    unsigned looked=0;ULONGLONG began=GetTickCount64();
    for(J *r=g->pending->child;r&&looked<2&&GetTickCount64()-began<80;r=r->next){
        if(*js(r,"process_path")||!*js(r,"process"))continue;
        for(J *e=g->catalog->child;e&&looked<2;e=e->next){
            const char *path=js(e,"process_path");
            if(!cg_same_path(js(r,"process"),cg_basename(path))||
               jg(e,"fingerprint")||cg_now()-jn(e,"last_attempt",0)<90)continue;
            looked++;jnum(e,"last_attempt",cg_now());
            wchar_t drive[4]={(wchar_t)(unsigned char)path[0],L':',L'\\',0};
            if(GetDriveTypeW(drive)!=DRIVE_FIXED)continue;
            if(!cg_has_executable(path)){
                wchar_t *w=cg_wide(path);
                if(w&&GetFileAttributesW(w)==INVALID_FILE_ATTRIBUTES){
                    DWORD err=GetLastError();
                    if(err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND)jbool(e,"missing",true);
                }
                free(w);
            }else cg_identity(g,path,false);
            g->state_dirty|=CG_DIRTY_CATALOG;
        }
    }
    /* Avoid retaining dead build directories indefinitely at capacity.
       Mark a few inactive rows each scan; only admission replaces them. */
    if(count==CG_MAX_APPS){
        for(unsigned i=0;i<4;i++){
            unsigned slot=g->cold_cursor++%count;
            J *e=cJSON_GetArrayItem(g->catalog,(int)slot);
            if(!e||jb(e,"running")||jg(e,"fingerprint")||jb(e,"missing")||jb(e,"tracking_review"))continue;
            wchar_t *w=cg_wide(js(e,"process_path"));
            if(w&&wcslen(w)>3){
                wchar_t drive[4]={w[0],L':',L'\\',0};
                if(GetDriveTypeW(drive)==DRIVE_FIXED&&GetFileAttributesW(w)==INVALID_FILE_ATTRIBUTES){
                    DWORD error=GetLastError();
                    if(error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND){jbool(e,"missing",true);g->view_dirty|=CG_DIRTY_CATALOG;}
                }
            }
            free(w);
        }
    }
    /* A tray-only session needs strong identity on demand and on paths
       that might match existing policies. Rotate a bounded set of cheap
       prechecks. Do not suppress later checks when the app view opens. */
    ULONGLONG started=GetTickCount64();unsigned resolved=0,screened=0;
    count=0;
    for(J *e=g->catalog->child;e&&count<CG_MAX_APPS;e=e->next)
        if(jb(e,"running")&&!jg(e,"fingerprint"))entries[count++]=e;
    for(unsigned n=0;n<count&&resolved<3&&screened<16&&GetTickCount64()-started<120;n++){
        g->discovery_cursor%=count;
        J *e=entries[g->discovery_cursor++];
        if(cg_now()-jn(e,"last_attempt",0)<60)continue;
        screened++;g->discovery_checks++;
        if(!cg_discovery_needed(g,e))continue;
        jnum(e,"last_attempt",cg_now());g->state_dirty|=CG_DIRTY_CATALOG;
        cg_identity(g,js(e,"process_path"),false);resolved++;g->discovery_hashes++;
    }
    /* Running programs can update in place. Rotate a bounded number of cheap
       file-stamp checks; file contents are read only after a change. */
    count=0;
    for(J *e=g->catalog->child;e&&count<CG_MAX_APPS;e=e->next)
        if(jb(e,"running")&&jg(e,"fingerprint"))entries[count++]=e;
    unsigned limit=count<3?count:3;
    for(unsigned i=0;i<limit&&GetTickCount64()-started<120;i++){
        g->catalog_cursor%=count;
        cg_refresh_catalog_file(g,entries[g->catalog_cursor++]);
    }
}
typedef struct {J *row,*app;const char *installation;} AppMember;
static const char *display_installation(J *entry){
    if(!jg(entry,"display_installation")){
        char *key=cg_installation_key(js(entry,"process_path"));
        if(key){jstr(entry,"display_installation",key);free(key);}
    }
    return js(entry,"display_installation");
}
static J *installation_group(AppMember members[],unsigned count,const AppMember *member){
    J *group=NULL,*fingerprint=jg(member->row,"fingerprint");
    for(unsigned i=0;i<count;i++){
        J *candidate=members[i].app;
        if(!candidate||strcmp(members[i].installation,member->installation))continue;
        /* Never fold a verified, differently signed component into another
           publisher's row by location. An absent version is only a hint. */
        if(fingerprint&&!strcmp(js(jg(candidate,"fingerprint"),"kind"),"signed_product"))continue;
        if(group&&group!=candidate)return NULL;
        group=candidate;
    }
    return group;
}
static J *applications(Guard *g){
    J *apps=cJSON_CreateArray();AppMember members[CG_MAX_APPS];unsigned count=0;
    for(J *e=g->catalog->child;e&&count<CG_MAX_APPS;e=e->next){
        if(jb(e,"missing")&&!jb(e,"running")&&!jg(e,"fingerprint")&&!jb(e,"tracking_review")){
            bool keep=false;
            for(J *r=g->pending->child;r&&!keep;r=r->next)keep=cg_same_path(js(r,"process_path"),js(e,"process_path"));
            for(J *r=g->leases->child;r&&!keep;r=r->next)keep=cg_same_path(js(r,"process_path"),js(e,"process_path"));
            if(!keep)continue;
        }
        const char *install=display_installation(e);
        if(*install)members[count++]=(AppMember){e,NULL,install};
    }
    /* Attach missing historical paths last, once all verified candidates are known. */
    for(int phase=0;phase<3;phase++)for(unsigned i=0;i<count;i++){
        AppMember *member=&members[i];J *e=member->row,*fp=jg(e,"fingerprint");
        bool signed_product=!strcmp(js(fp,"kind"),"signed_product");
        if(phase!=(signed_product?0:fp?1:2))continue;
        const char *path=js(e,"process_path");char key[160];
        snprintf(key,sizeof key,"%s:%s",signed_product?"signed_product":"installation",signed_product?js(fp,"key"):member->installation);
        J *app=find_id(apps,key);
        if(signed_product){
            if(app&&!cg_path_identity_matches(jg(app,"fingerprint"),js(app,"process_path"),fp,path))app=NULL;
            if(!app)for(J *v=apps->child;v;v=v->next)
                if(cg_path_identity_matches(jg(v,"fingerprint"),js(v,"process_path"),fp,path)){app=v;break;}
        }else if(!app){
            if(fp)for(J *v=apps->child;v;v=v->next)
                if(cg_path_identity_matches(jg(v,"fingerprint"),js(v,"process_path"),fp,path)){app=v;break;}
            if(!app)app=installation_group(members,count,member);
        }
        if(!app){
            app=cJSON_CreateObject();jstr(app,"id",key);jput(app,"paths",cJSON_CreateArray());
            jnum(app,"blocked_count",0);jnum(app,"last_seen",0);cJSON_AddItemToArray(apps,app);
        }
        member->app=app;
        const char *history=js(e,"last_verified_sha256");
        const char *digest=fp?js(fp,"sha256"):history;
        if(!signed_product&&hex_id(digest,64)){
            const char *previous=js(app,"display_content");
            if(*previous&&strcmp(previous,digest))jbool(app,"tracking_review",true);
            else if(!*previous)jstr(app,"display_content",digest);
        }
        if(jb(e,"tracking_review"))jbool(app,"tracking_review",true);
        if(!fp||jb(app,"tracking_review"))jbool(app,"tracking_hint",true);
        int rank=(jb(e,"running")?2:0)+(fp?1:0);
        if(rank>jn(app,"display_rank",-1)||(rank==jn(app,"display_rank",-1)&&jn(e,"last_observed",0)>jn(app,"display_recency",0))){
            jstr(app,"process_path",path);jstr(app,"process",*js(fp,"product")?js(fp,"product"):cg_basename(path));
            if(fp)jput(app,"fingerprint",jcopy(fp));else cJSON_DeleteItemFromObjectCaseSensitive(app,"fingerprint");
            jnum(app,"display_rank",rank);jnum(app,"display_recency",jn(e,"last_observed",0));
        }
        if(jb(e,"running"))jbool(app,"running",true);
        cJSON_AddItemToArray(jg(app,"paths"),cJSON_CreateString(path));
        for(J *record=g->pending->child;record;record=record->next)if(cg_same_path(js(record,"process_path"),path)){
            jnum(app,"blocked_count",jn(app,"blocked_count",0)+1);
            if(jn(record,"last_seen",0)>jn(app,"last_seen",0))jnum(app,"last_seen",jn(record,"last_seen",0));
        }
    }
    for(J *app=apps->child;app;app=app->next){
        const char *path=js(app,"process_path");J *fp=jg(app,"fingerprint");
        jbool(app,"participates",true);
        /* The action operates on the selected executable. A history entry
           grouped only by installation must never transfer an exemption. */
        for(J *lease=g->leases->child;lease;lease=lease->next)if(same_application(lease,path,fp)){
            jbool(app,"participates",false);jbool(app,"applied",cg_lease_applied(g,lease));jstr(app,"permission_id",js(lease,"id"));
        }
        jstr(app,"identity_status",jb(app,"tracking_review")?"安装位置相同，文件已变更":!fp?(jb(app,"running")?"运行中 · 按需核验":"安装位置线索，文件待核实"):
            !strcmp(js(fp,"kind"),"signed_product")?"已核实签名和产品组件":"已核实文件内容");
        cJSON_DeleteItemFromObjectCaseSensitive(app,"display_rank");cJSON_DeleteItemFromObjectCaseSensitive(app,"display_recency");
        cJSON_DeleteItemFromObjectCaseSensitive(app,"display_content");
    }
    return apps;
}
static void jfiletime(J *object,const char *key,uint64_t value){char number[32];snprintf(number,sizeof number,"%llu",(unsigned long long)value);jput(object,key,cJSON_CreateRaw(number));}
static const char *view_names[]={"pending","permissions","configured_permissions","applications"};
static bool view_field(const char *name){for(unsigned i=0;i<4;i++)if(!strcmp(name,view_names[i]))return true;return false;}
static J *view_key(Guard *g,bool stopped,bool ready,bool verified,double now){
    J *key=cJSON_CreateObject();char applied[CG_MAX_LEASES+1],fresh[CG_MAX_HISTORY+1];unsigned count=0;
    for(J *e=g->leases->child;e&&count<CG_MAX_LEASES;e=e->next)applied[count++]=!stopped&&cg_lease_applied(g,e)?'1':'0';applied[count]=0;
    count=0;for(J *e=g->pending->child;e&&count<CG_MAX_HISTORY;e=e->next)
        fresh[count++]=jn(g->denials,js(e,"id"),0)>now?'m':human_record_current(e,now)?'1':'0';
    fresh[count]=0;
    jstr(key,"applied",applied);jstr(key,"fresh",fresh);jbool(key,"stopped",stopped);jbool(key,"enabled",g->enabled);jbool(key,"ready",ready);jbool(key,"verified",verified);return key;
}
static bool view_refresh(Guard *g,bool stopped,bool ready,bool verified,double now,J **retired){
    g->view_dirty|=g->state_dirty;J *key=view_key(g,stopped,ready,verified,now);
    if(g->view.data&&!(g->view_dirty&(CG_DIRTY_LEASES|CG_DIRTY_HISTORY|CG_DIRTY_CATALOG))&&cJSON_Compare(key,g->view.key,true)){
        cJSON_Delete(key);g->view_reuses++;return true;
    }
    J *data=cJSON_CreateObject(),*pending=cJSON_CreateArray();
    for(J *e=g->pending->child;e;e=e->next){
        J *row=jcopy(e);bool covered=pending_covered(g,e,verified),muted=jn(g->denials,js(e,"id"),0)>now;
        jbool(row,"muted",muted);jbool(row,"covered_by_application",covered);jbool(row,"needs_attention",!covered&&!muted);jstr(row,"policy_status",covered?"应用开关已覆盖此记录":muted?"已选择继续阻断":"已阻断");
        if(covered){jbool(row,"can_allow",false);jstr(row,"policy_reason","同一应用的已核实副本已应用开关；此记录早于规则生效，请重试。");}
        else if(muted){jbool(row,"can_allow",false);jstr(row,"policy_reason","此记录已选择继续阻断。");}
        else if(!human_record_current(e,now)){jbool(row,"can_allow",false);jstr(row,"policy_reason","这条记录的时间已超出可操作范围，请在应用中重试。");}
        else if(!ready){jbool(row,"can_allow",false);jstr(row,"policy_reason","阻断器正在核对后台和分流规则，核对完成后可放行。");}
        else if(!cg_valid_target(e)){jbool(row,"can_allow",false);jstr(row,"policy_reason","记录缺少有效的地址、端口或协议，请重新尝试连接。");}
        else if(*js(e,"process_path") && !jb(e,"can_allow"))jstr(row,"policy_reason","无法核实当时的程序文件。可临时放行此目标，或在应用中重试以核实身份。");
        if(jb(row,"can_allow")&&*js(e,"process_path")){
            const char *path=js(e,"process_path");
            for(J *app=g->catalog->child;app;app=app->next){
                if(!cg_same_path(path,js(app,"process_path")))continue;
                J *current=jg(app,"fingerprint");
                if((current&&!cg_path_identity_matches(jg(e,"executable_identity"),path,current,path))||
                   (!current&&cJSON_IsFalse(jg(app,"available")))){
                    if(!current&&cJSON_IsFalse(jg(app,"available")))jbool(row,"observed_file_missing",true);
                    jbool(row,"can_allow",false);jstr(row,"policy_reason","原应用已变更或移除。此记录仍可按目标放行。");
                }
                break;
            }
        }
        jbool(row,"can_allow_target",ready && target_pending_base(g,e,now));
        cJSON_AddItemToArray(pending,row);
    }
    project_pending(pending);cg_project_candidates(g,pending);
    for(J *row=pending->child;row;row=row->next){
        if(*js(row,"display_parent_id")||!jb(row,"rejected_after_grant"))continue;
        bool found=false;
        for(J *lease=g->leases->child;lease;lease=lease->next){
            if(!lease_covers_event(lease,row,js(row,"id"))||cg_deadline(lease)<=now)continue;
            const char *route=!strcmp(js(lease,"action"),"PROXY")?"代理":"直连";
            char why[400];
            snprintf(why,sizeof why,"%s · %s · %s",route,jb(lease,"unbound")?"所有应用":"指定应用",
                cg_lease_applied(g,lease)?"已加载，请检查前置拒绝规则和实际进程。":"未生效，请核对文件是否已变更及规则状态。");
            jstr(row,"retry_reason",why);found=true;break;
        }
        if(!found)jstr(row,"retry_reason","原许可已到期、撤销，或当前路径已不再匹配。");
    }
    jput(data,"pending",pending);
    J *permissions=cJSON_CreateArray(),*configured=cJSON_CreateArray();
    for(J *e=g->leases->child;e;e=e->next){
        J *v=public_lease(e);bool applied=!stopped&&cg_lease_applied(g,e);
        jbool(v,"applied",applied);
        const char *status=applied?"已由核心确认生效":!g->enabled?"许可控制已暂停":"等待核心确认";
        if(!applied&&g->enabled&&verified&&!jb(e,"unbound")){
            const char *path=js(e,"process_path");
            const J *fp=jg(e,!strcmp(js(e,"scope"),"application")?"application_identity":"executable_identity");
            for(J *app=g->catalog->child;app;app=app->next){
                if(!cg_same_path(path,js(app,"process_path")))continue;
                J *actual=jg(app,"fingerprint");
                if(!actual&&cJSON_IsFalse(jg(app,"available")))status="程序文件不可读或已移除";
                else if(fp&&actual&&!cg_path_identity_matches(fp,path,actual,path))status="文件身份已变更，请核实新版";
                else if(!jg(e,"materialized_paths")||!jg(e,"materialized_paths")->child)status="未找到匹配的程序版本";
                break;
            }
        }
        jstr(v,"application_status",status);
        if(applied)cJSON_AddItemToArray(permissions,jcopy(v));
        cJSON_AddItemToArray(configured,v);
    }
    jput(data,"permissions",permissions);jput(data,"configured_permissions",configured);jput(data,"applications",applications(g));
    char *json[4]={0};bool valid=key&&data;
    for(unsigned i=0;i<4;i++){json[i]=cJSON_PrintUnformatted(jg(data,view_names[i]));if(!json[i])valid=false;}
    if(!valid){for(unsigned i=0;i<4;i++)cJSON_free(json[i]);cJSON_Delete(key);cJSON_Delete(data);return false;}
    *retired=g->view.data;g->view.data=data;cJSON_Delete(g->view.key);g->view.key=key;
    for(unsigned i=0;i<4;i++){cJSON_free(g->view.json[i]);g->view.json[i]=json[i];}
    g->view.revision++;g->view_builds++;g->view_dirty=0;return true;
}
bool cg_snapshot_update(Guard *g,bool stopped){
    double now=cg_now();J *s=cJSON_CreateObject(),*health=jcopy(g->health);if(!health)health=cJSON_CreateObject();
    bool ui=g->headless||(g->ui_ready&&GetTickCount64()-(ULONGLONG)InterlockedCompareExchange64(&g->ui_tick,0,0)<=8000);
    bool fresh=now-jn(health,"checked_at",0)>=0&&now-jn(health,"checked_at",0)<=8;
    bool verified=g->publication.verified&&GetTickCount64()-g->publication.checked<=8000;J *publication=cJSON_CreateObject(),*counts=cJSON_CreateObject(),*hashes=cJSON_CreateObject();
    bool match=true;for(int i=0;i<3;i++){int count=g->publication.items[i].count;jnum(counts,cg_providers[i],count);jstr(hashes,cg_providers[i],g->publication.items[i].digest);if(jn(jg(health,"provider_counts"),cg_providers[i],-1)!=count)match=false;}
    jbool(publication,"verified",verified);jnum(publication,"checked_age_seconds",g->publication.checked?(GetTickCount64()-g->publication.checked)/1000.0:-1);jput(publication,"counts",counts);jput(publication,"file_sha256",hashes);
    jbool(health,"fresh",fresh);jbool(health,"log_connected",g->log_connected!=0);jbool(health,"permission_counts_match",match);jbool(health,"permission_rules_verified",verified&&match);jput(health,"permission_publication",publication);jstr(health,"publish_error",g->error);
    bool ready=!stopped&&g->enabled&&g->config.valid&&g->config_reviewed&&ui&&fresh&&g->log_connected&&jb(health,"healthy")&&verified&&match&&!*g->agent_error&&!g->persistence_failed;
    jbool(health,"healthy",ready);
    jnum(s,"retry_capture_version",1);
    jnum(s,"version",3);jnum(s,"pid",g->pid);jnum(s,"heartbeat",now);jstr(s,"runtime","native-c-win32");jstr(s,"runtime_version",CG_VERSION);jstr(s,"backend_instance",g->instance);jfiletime(s,"backend_created_filetime",g->created_filetime);jstr(s,"control_revision",g->revision);jbool(s,"enabled",g->enabled);jbool(s,"stopped",stopped);jput(s,"core_health",health);
    J *link=cJSON_CreateObject();jbool(link,"verified",ui&&!stopped);jnum(link,"ui_pid",g->pid);jstr(link,"ui_instance",g->instance);jbool(link,"single_process",true);jput(s,"ui_link",link);
    jstr(s,"interaction_mode","quiet_on_demand");jbool(s,"automatic_notifications",false);jnum(s,"policy_view_version",4);jnum(s,"application_management_version",5);jnum(s,"application_fingerprint_version",2);jnum(s,"routing_hardening_version",1);jnum(s,"agent_access_version",1);jstr(s,"agent_access_error",g->agent_error);jnum(s,"agent_pending_closures",cJSON_GetArraySize(g->closures));jstr(s,"last_error_type",g->error);jbool(s,"unknown_connections_are_blocked",!stopped&&fresh&&jb(jg(health,"checks"),"mode_rule")&&
        jb(jg(health,"checks"),"unknown_reject")&&jb(jg(health,"checks"),"final_rule_unknown")&&
        jb(jg(health,"checks"),"unknown_fallback_unshadowed"));
    J *retired=NULL;if(!view_refresh(g,stopped,ready,verified,now,&retired)){cJSON_Delete(s);return false;}
    jnum(s,"view_revision",(double)g->view.revision);
    if(g->last_application_result)jput(s,"last_application_result",jcopy(g->last_application_result));if(g->last_command_result)jput(s,"last_command_result",jcopy(g->last_command_result));
    if(g->user_command_result)jput(s,"user_command_result",jcopy(g->user_command_result));
    J *work=cJSON_CreateObject();jnum(work,"hint_probes",g->hint_probes);jnum(work,"discovery_checks",(double)g->discovery_checks);jnum(work,"discovery_hashes",(double)g->discovery_hashes);jnum(work,"rule_builds",(double)g->rule_builds);jnum(work,"identity_probes",(double)g->identity_probes);jnum(work,"identity_reuses",(double)g->identity_reuses);jnum(work,"config_reads",(double)g->config_reads);jnum(work,"config_reuses",(double)g->config_reuses);jnum(work,"state_saves",(double)g->state_saves);jnum(work,"pending_state_flags",g->state_dirty);jnum(work,"controller_requests",(double)g->controller_requests);jnum(work,"controller_sessions",(double)g->controller_sessions);jput(s,"work_counters",work);
    jnum(work,"view_builds",(double)g->view_builds);jnum(work,"view_reuses",(double)g->view_reuses);jnum(work,"snapshot_writes",(double)g->snapshot_writes);
    /* Keep the existing complete, atomic MCP state file and fresh heartbeat.
       Only its small metadata is rebuilt; self-serialized list JSON is reused.
       These cached views are observations, never input to a grant decision. */
    J *disk=jcopy(s);for(unsigned i=0;i<4;i++)jput(disk,view_names[i],cJSON_CreateRaw(g->view.json[i]));
    for(unsigned i=0;i<4;i++)cJSON_AddItemReferenceToObject(s,view_names[i],jg(g->view.data,view_names[i]));
    AcquireSRWLockExclusive(&g->snapshot_lock);J *old=g->snapshot;g->snapshot=s;ReleaseSRWLockExclusive(&g->snapshot_lock);cJSON_Delete(old);
    cJSON_Delete(retired);
    if(g->window)PostMessageW(g->window,CG_CHANGED,0,0);
    bool saved=cg_root_status(g,L"prompt-state.json",disk);cJSON_Delete(disk);if(saved)g->snapshot_writes++;
    return saved;
}
J *cg_snapshot(Guard *g){AcquireSRWLockShared(&g->snapshot_lock);J *copy=jcopy(g->snapshot);ReleaseSRWLockShared(&g->snapshot_lock);return copy;}
J *cg_snapshot_for_ui(Guard *g,uint64_t revision){
    AcquireSRWLockShared(&g->snapshot_lock);J *copy=NULL;
    if(g->snapshot){bool same=revision&&revision==(uint64_t)jn(g->snapshot,"view_revision",0);copy=cJSON_CreateObject();
        for(J *v=g->snapshot->child;v;v=v->next)if(!same||!view_field(v->string))jput(copy,v->string,jcopy(v));
    }ReleaseSRWLockShared(&g->snapshot_lock);return copy;
}
static void control_read(Guard *g){
    J *v=cg_root_load(g,L"link-control.json");if(!v){g->enabled=false;strcpy(g->revision,"invalid-control-file");return;}
    bool enabled=jn(v,"version",0)==1&&jb(v,"enabled");const char *revision=js(v,"revision");if(strlen(revision)<sizeof g->revision){g->enabled=enabled;strcpy(g->revision,revision);}else{g->enabled=false;g->revision[0]=0;}cJSON_Delete(v);
}
static void maintenance_resume(Guard *g,const wchar_t *path){
    if(!path||!*path)return;wchar_t absolute[CG_PATH],prefix[CG_PATH];if(!GetFullPathNameW(path,CG_PATH,absolute,NULL))return;cg_join(prefix,g->root,L"maintenance-resume-");size_t n=wcslen(prefix);if(_wcsnicmp(absolute,prefix,n)||wcslen(absolute)!=n+37||wcscmp(absolute+n+32,L".json"))return;
    char id[33];for(int i=0;i<32;i++)id[i]=(char)absolute[n+i];id[32]=0;if(!hex_id(id,32))return;
    J *resume=cg_load(absolute),*list=jg(resume,"temporary_permissions");double now=cg_now(),created=jn(resume,"created_at",0);if(!created)created=jn(resume,"created",0);
    if(jn(resume,"version",0)==1&&now-created>=0&&now-created<=60&&cJSON_IsArray(list)&&cJSON_GetArraySize(list)<=CG_MAX_LEASES){
        for(J *e=list->child;e;e=e->next)if(!jb(e,"persistent")&&jn(e,"expires",0)<=created+1800&&cg_deadline(e)>now&&cg_lease_valid(e,false)&&!find_id(g->leases,js(e,"id")))cJSON_AddItemToArray(g->leases,jcopy(e));
    }cJSON_Delete(resume);DeleteFileW(absolute);
}
bool cg_backend_init(Guard *g,const wchar_t *root,const wchar_t *resume){
    InitializeCriticalSection(&g->queue_lock);InitializeSRWLock(&g->snapshot_lock);InitializeSRWLock(&g->config_lock);InitializeSRWLock(&g->websocket_lock);
    g->stop=CreateEventW(NULL,TRUE,FALSE,NULL);g->wake=CreateEventW(NULL,FALSE,FALSE,NULL);if(!g->stop||!g->wake)return false;
    if(!GetFullPathNameW(root,CG_PATH,g->root,NULL)||!cg_mkdir(g->root))return false;
    wchar_t path[CG_PATH];
    cg_join(path,g->root,L"prompt.lock");g->lock=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);OVERLAPPED overlap={0};
    if(g->lock==INVALID_HANDLE_VALUE||!LockFileEx(g->lock,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&overlap)){cg_error(g,"backend_already_running");return false;}
    g->pid=GetCurrentProcessId();FILETIME created,exit,kernel,user;if(!GetProcessTimes(GetCurrentProcess(),&created,&exit,&kernel,&user))return false;g->created_filetime=cg_filetime(created);cg_random(g->instance);
    cg_ring_reset();
    DWORD n=GetEnvironmentVariableW(L"APPDATA",path,CG_PATH);DWORD custom=GetEnvironmentVariableW(L"MIHOMO_HOME",g->config.app,CG_PATH);
    if((custom?custom>=CG_PATH:!n||n>=CG_PATH||!cg_join(g->config.app,path,L"com.follow\\clash"))||!cg_join(g->config.config,g->config.app,L"config.yaml"))return false;
    g->api=cg_http;g->api_context=g;
    g->leases=cJSON_CreateArray();g->pending=cJSON_CreateArray();g->catalog=cJSON_CreateArray();g->closures=cJSON_CreateArray();
    g->denials=cg_root_load(g,L"muted-observations.json");
    if(!cJSON_IsObject(g->denials)){cJSON_Delete(g->denials);g->denials=cJSON_CreateObject();}
    g->outcomes=cg_root_load(g,L"agent-outcomes.redacted.json");if(!cJSON_IsObject(g->outcomes)){cJSON_Delete(g->outcomes);g->outcomes=cJSON_CreateObject();}
    g->health=cJSON_CreateObject();control_read(g);
    J *remembered=cg_root_load(g,L"remembered-permissions.json");if(cJSON_IsArray(remembered)&&cJSON_GetArraySize(remembered)<=CG_MAX_LEASES)for(J *e=remembered->child;e;e=e->next){
        if(!strcmp(js(e,"scope"),"application")&&!strcmp(js(e,"source"),"user_application")&&(!strcmp(js(e,"action"),"DIRECT")||!strcmp(js(e,"action"),"PROXY")))jstr(e,"action","BYPASS");
        if(cg_lease_valid(e,true)&&!find_id(g->leases,js(e,"id"))){J *copy=jcopy(e);J *identity=cg_identity(g,js(copy,"process_path"),false);const char *key=!strcmp(js(copy,"scope"),"application")?"application_identity":"executable_identity";if(identity&&!jg(copy,key))jput(copy,key,jcopy(identity));cJSON_AddItemToArray(g->leases,copy);}
    }cJSON_Delete(remembered);maintenance_resume(g,resume);
    J *history=cg_root_load(g,L"blocked-history.json");if(cJSON_IsArray(history))for(J *e=history->child;e&&cJSON_GetArraySize(g->pending)<CG_MAX_HISTORY;e=e->next){if(hex_id(js(e,"id"),24)&&cg_now()-jn(e,"last_seen",0)<=7*86400){J *copy=jcopy(e);jbool(copy,"can_allow",*js(copy,"process_path")&&jg(copy,"executable_identity"));jstr(copy,"reason",jb(copy,"can_allow")?"未命中可信归属规则，已阻断；功能受影响时再调整":"历史阻断；在应用中重试以核实当前连接");cJSON_AddItemToArray(g->pending,copy);}}
    cJSON_Delete(history);
    J *catalog=cg_root_load(g,L"application-catalog.json");unsigned loaded=0;
    if(cJSON_IsArray(catalog))for(J *e=catalog->child;e&&loaded++<CG_MAX_APPS;e=e->next){
        const char *path=js(e,"process_path");if(!cg_exact_executable(path))continue;
        J *entry=NULL;for(J *p=g->catalog->child;p;p=p->next)if(cg_same_path(js(p,"process_path"),path)){entry=p;break;}
        if(!entry){
            if(cJSON_GetArraySize(g->catalog)>=CG_MAX_APPS)continue;
            entry=cJSON_CreateObject();jstr(entry,"process_path",path);jstr(entry,"process",cg_basename(path));cJSON_AddItemToArray(g->catalog,entry);
        }
        /* Persist only a display hint. A loaded permission still requires an
           independent live fingerprint and never trusts the catalog file. */
        const char *prior=js(e,"last_verified_sha256");
        if(!hex_id(prior,64))prior=js(jg(e,"fingerprint"),"sha256");
        if(hex_id(prior,64)){
            J *actual=jg(entry,"fingerprint");
            bool different=actual&&strcmp(js(actual,"sha256"),prior);
            if(!actual)jstr(entry,"last_verified_sha256",prior);
            if(jb(e,"tracking_review")||(different&&!cg_path_identity_matches(jg(e,"fingerprint"),path,actual,path)))
                jbool(entry,"tracking_review",true);
        }
    }
    cJSON_Delete(catalog);
    /* Persistent fingerprints are evidence for human policy, never trusted cache
       entries. Each catalog path starts unverified and is re-opened locally. */
    g->state_dirty=CG_DIRTY_ALL;(void)cg_load_config(g);return true;
}
DWORD WINAPI cg_backend_thread(void *opaque){
    Guard *g=opaque;g->logs=CreateThread(NULL,0,cg_log_thread,g,0,NULL);bool initial=true;
    ULONGLONG last_reconcile=0;
    bool last_enabled=false,last_ui=false;char reviewed_digest[65]={0};
    while(WaitForSingleObject(g->stop,0)!=WAIT_OBJECT_0){
        ULONGLONG tick=GetTickCount64();control_read(g);bool config=cg_load_config(g);
        /* A tray-only snapshot intentionally lacks Select details. Supply
           the first visible preview immediately, using the existing worker,
           not a UI-thread request or another polling loop. */
        bool first_preview=InterlockedCompareExchange(&g->ui_route_visible,0,0)&&
            !strcmp(js(g->health,"live_mode"),"rule")&&!jg(g->health,"route_preview");
        if(initial||first_preview||tick-g->last_health>=3000){
            cJSON_Delete(g->health);g->health=cg_verify_core(g);g->last_health=GetTickCount64();
            if(first_preview)g->last_snapshot=0;
        }
        cg_update_connections(g);
        /* Keep the owner ring fresh so fast-dying rejected connections stay attributable. */
        if(tick-g->last_owner_sample>=250){cg_sample_owners();g->last_owner_sample=tick;}
        if(!config){reviewed_digest[0]=0;J *empty=cJSON_CreateArray();cg_publish(g,empty,false);cJSON_Delete(empty);cg_error(g,"configuration_not_reviewed_fail_closed");}
        else{
            /* Never stretch the original idle loop (500 ms). Coalesce
               repeated log/GUI wakes only. Publish/revoke commands, expiry,
               UI liveness and profile changes bypass throttling. */
            ULONGLONG now=GetTickCount64();
            bool active_ui=g->ui_ready&&now-(ULONGLONG)InterlockedCompareExchange64(&g->ui_tick,0,0)<8000;
            if(initial||!g->publication.verified||*g->error||now-last_reconcile>=500||
               last_enabled!=g->enabled||last_ui!=active_ui||strcmp(reviewed_digest,g->config.digest)){
                if(cg_publish(g,g->leases,initial)){
                    last_reconcile=now;last_enabled=g->enabled;last_ui=active_ui;
                    strcpy(reviewed_digest,g->config.digest);g->error[0]=0;
                }
            }
        }
        cg_expire(g);
        for(unsigned count=0;count<32;count++){
            char *message=cg_pop(g);if(!message)break;
            if(message[0]==0x1e)cg_process_event(g,jparse(message+1,strlen(message+1)));
            else if(message[0]=='{'){
                J *request=jparse(message,strlen(message));
                J *result=request?cg_window_command(g,request,cg_now()):answer_error("invalid_local_command");
                bool saved=cg_flush_state(g,false);
                if(!saved&&jb(result,"ok"))jstr(result,"status","state_save_pending");
                record_result(g,request,result);
                cJSON_Delete(g->user_command_result);g->user_command_result=jcopy(result);
                cJSON_Delete(request);cJSON_Delete(result);
                cg_snapshot_update(g,false);g->last_snapshot=GetTickCount64();
            }
            else cg_process_event(g,cg_event_parse(message));free(message);
            if(count==31)SetEvent(g->wake);
        }
        /* Public builds accept interactive UI decisions only. */
        if(tick-g->last_catalog>=3000){catalog_scan(g);g->last_catalog=GetTickCount64();}
        /* Commands publish synchronously. Only newly discovered application
           identities can change their rules again within this iteration. */
        if(config&&(g->state_dirty&CG_DIRTY_CATALOG))cg_publish(g,g->leases,false);
        application_times(g);
        cg_flush_state(g,false);cg_flush_ui_status(g);
        if(initial||GetTickCount64()-g->last_snapshot>=900){cg_snapshot_update(g,false);g->last_snapshot=GetTickCount64();}
        initial=false;wchar_t stop_path[CG_PATH];cg_join(stop_path,g->root,L"stop-prompt.request");if(cg_exists(stop_path)){DeleteFileW(stop_path);SetEvent(g->stop);break;}
        WaitForSingleObject(g->wake,500);
    }
    g->stopping=true;cg_flush_state(g,true);cg_flush_ui_status(g);J *empty=cJSON_CreateArray();bool cleared=false;
    for(unsigned i=0;i<3&&!cleared;i++){cleared=cg_publish(g,empty,true);if(!cleared)Sleep(100);}
    bool closed=cg_close_connections(g,g->leases);if(!cleared||!closed)cg_error(g,"shutdown_permission_cleanup_incomplete");cg_root_save(g,L"temporary-permissions.json",empty);cJSON_Delete(empty);cg_root_save(g,L"blocked-history.json",g->pending);
    AcquireSRWLockExclusive(&g->websocket_lock);if(g->websocket){WinHttpCloseHandle(g->websocket);g->websocket=NULL;}ReleaseSRWLockExclusive(&g->websocket_lock);
    /* Closing the WebSocket releases Receive. Never free Guard while its
       reader can still publish into the queue. */
    if(g->logs)WaitForSingleObject(g->logs,INFINITE);cg_snapshot_update(g,true);if(g->window)PostMessageW(g->window,WM_APP+42,0,0);return 0;
}
void cg_backend_destroy(Guard *g){
    if(g){cJSON_Delete(g->socket_view);cg_stop_owner_probe();cJSON_Delete(g->user_command_result);cJSON_Delete(g->uncatalogued_identity);}
    if(!g)return;cg_http_close(g);cg_publication_free(&g->publication);cJSON_Delete(g->leases);cJSON_Delete(g->pending);cJSON_Delete(g->catalog);cJSON_Delete(g->outcomes);cJSON_Delete(g->health);cJSON_Delete(g->closures);cJSON_Delete(g->denials);cJSON_Delete(g->snapshot);cJSON_Delete(g->view.data);cJSON_Delete(g->view.key);for(unsigned i=0;i<4;i++)cJSON_free(g->view.json[i]);cJSON_Delete(g->last_application_result);cJSON_Delete(g->last_command_result);cJSON_Delete(g->ui_status);
    char *s;while((s=cg_pop(g))!=NULL)free(s);if(g->lock&&g->lock!=INVALID_HANDLE_VALUE)CloseHandle(g->lock);if(g->logs)CloseHandle(g->logs);if(g->worker)CloseHandle(g->worker);if(g->wake)CloseHandle(g->wake);if(g->stop)CloseHandle(g->stop);DeleteCriticalSection(&g->queue_lock);SecureZeroMemory(g->config.authorization,sizeof g->config.authorization);
}
