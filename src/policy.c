#include "guard.h"
#include <ctype.h>

double cg_deadline(const J *e){double expires=jn(e,"expires",0);if(!strcmp(js(e,"source"),"agent")&&strcmp(js(e,"verification_status"),"helped"))return fmin(expires,jn(e,"verification_deadline",0));return expires;}
static char *escaped_path(const char *path){
    if(!cg_exact_executable(path))return NULL;Buffer b;buf_init(&b);buf_add(&b,"(?i)^");
    for(const unsigned char *p=(const unsigned char *)path;*p;p++){
        if(*p==','){buf_add(&b,"\\x2c");continue;}
        if(strchr("\\.^$|()[]{}*+?- ",*p))buf_char(&b,'\\');buf_char(&b,(char)*p);
    }buf_char(&b,'$');if(!b.ok){buf_free(&b);return NULL;}return b.text;
}
char *cg_app_rule(const char *path){char *pattern=escaped_path(path);if(!pattern)return NULL;Buffer b;buf_init(&b);buf_add(&b,"PROCESS-PATH-REGEX,");buf_add(&b,pattern);free(pattern);if(!b.ok){buf_free(&b);return NULL;}return b.text;}
static bool canonical_host(const char *input,char out[512],bool *ip){
    size_t n=strlen(input);if(!n||n>511)return false;char host[512];memcpy(host,input,n+1);
    if(host[0]=='['&&n>2&&host[n-1]==']'){memmove(host,host+1,n-2);host[n-2]=0;n-=2;}
    while(n&&host[n-1]=='.')host[--n]=0;for(size_t i=0;i<n;i++)host[i]=(char)tolower((unsigned char)host[i]);
    unsigned char bytes[16];if(InetPtonA(AF_INET,host,bytes)==1){*ip=true;return InetNtopA(AF_INET,bytes,out,512)!=NULL;}
    if(InetPtonA(AF_INET6,host,bytes)==1){*ip=true;return InetNtopA(AF_INET6,bytes,out,512)!=NULL;}
    if(n>253)return false;bool dot=false,label=false;
    for(size_t i=0;i<n;i++){unsigned char c=(unsigned char)host[i];if(c=='.'){if(!label)return false;dot=true;label=false;}else{if(!isalnum(c)&&c!='_'&&c!='-')return false;label=true;}}
    if(!dot||!label)return false;*ip=false;strcpy(out,host);return true;
}
static bool listed(const char *s){
    static const char *const rules[]={
#include "suffixes.inc"
    };
    size_t lo=0,hi=sizeof rules/sizeof *rules;
    while(lo<hi){size_t mid=(lo+hi)/2;int c=strcmp(s,rules[mid]);if(!c)return true;if(c<0)hi=mid;else lo=mid+1;}
    return false;
}
static bool within(const char *host,const char *base){
    size_t a=strlen(host),b=strlen(base);
    return b && a>=b && (a==b||host[a-b-1]=='.') && !_stricmp(host+a-b,base);
}
bool cg_suffix_allowed(const char *host,const char *suffix){
    char h[512],s[512],key[516];bool ip;
    if(!canonical_host(host,h,&ip)||ip||!canonical_host(suffix,s,&ip)||ip||
       strcmp(s,suffix)||!within(h,s)||!strpbrk(s,"abcdefghijklmnopqrstuvwxyz"))return false;
    for(const char *p=s;p;p=strchr(p,'.')?strchr(p,'.')+1:NULL){
        snprintf(key,sizeof key,"!%s",p);if(listed(key))return true;
        if(listed(p))return p!=s;
        const char *dot=strchr(p,'.');if(!dot)break;
        snprintf(key,sizeof key,"*%s",dot);if(listed(key))return p!=s;
    }
    return false;
}
bool cg_host_matches(const J *e,const char *name){
    return jb(e,"suffix")?within(name,js(e,"host")):!_stricmp(name,js(e,"host"));
}
static bool rule_target(const J *e,char host[512],bool *ip){
    const char *network=js(e,"network");double port=jn(e,"port",0);
    return (!strcmp(network,"TCP")||!strcmp(network,"UDP")) && port>=1 && port<=65535 &&
           port==floor(port) && canonical_host(js(e,"host"),host,ip);
}
bool cg_valid_target(const J *e){char host[512];bool ip;return rule_target(e,host,&ip);}
char *cg_rule_for_path(const J *e,const char *path){
    if(!strcmp(js(e,"scope"),"application"))return NULL;
    const char *network=js(e,"network");double port=jn(e,"port",0);char host[512];bool ip;
    if(!rule_target(e,host,&ip))return NULL;
    if(jb(e,"suffix")&&(strcmp(js(e,"source"),"user")||!cg_suffix_allowed(host,host)))return NULL;
    /* Unbound leases keep the exact target/port/protocol scope and only drop
       the process conjunct; everything else is unchanged strict behavior. */
    bool unbound=jb(e,"unbound");char *pattern=unbound?NULL:escaped_path(path);if(!unbound&&!pattern)return NULL;
    Buffer b;buf_init(&b);char number[16];snprintf(number,sizeof number,"%.0f",port);
    buf_add(&b,"AND,((");
    if(pattern){buf_add(&b,"PROCESS-PATH-REGEX,");buf_add(&b,pattern);free(pattern);buf_add(&b,"),(");}
    if(ip){buf_add(&b,strchr(host,':')?"IP-CIDR6,":"IP-CIDR,");buf_add(&b,host);buf_add(&b,strchr(host,':')?"/128,no-resolve":"/32,no-resolve");}
    else{buf_add(&b,jb(e,"suffix")?"DOMAIN-SUFFIX,":"DOMAIN,");buf_add(&b,host);}
    buf_add(&b,"),(DST-PORT,");buf_add(&b,number);buf_add(&b,"),(NETWORK,");buf_add(&b,network);buf_add(&b,"))");
    if(!b.ok){buf_free(&b);return NULL;}return b.text;
}
char *cg_rule(const J *e){return cg_rule_for_path(e,js(e,"process_path"));}
bool cg_follow_updates(const J *e){
    return jb(e,"follow_updates")&&jb(e,"persistent")&&!jb(e,"unbound")&&
           !strcmp(js(e,"source"),"user")&&strcmp(js(e,"scope"),"application")&&
           hex_id(js(jg(e,"executable_identity"),"sha256"),64);
}
bool cg_lease_valid(const J *e,bool persistent_only){
    bool unbound=jb(e,"unbound");
    /* Unbound is the human fallback for unattributable connections: exact
       target scope with an empty path. Agents and application scopes never
       qualify; every other lease keeps requiring an exact executable. */
    if(!cJSON_IsObject(e)||!hex_id(js(e,"id"),24)||jn(e,"expires",0)<=cg_now())return false;
    if(unbound?(*js(e,"process_path")||!strcmp(js(e,"scope"),"application")||!strcmp(js(e,"source"),"agent")):!cg_exact_executable(js(e,"process_path")))return false;
    if(persistent_only&&(!jb(e,"persistent")||!strcmp(js(e,"source"),"agent")))return false;
    if(!strcmp(js(e,"scope"),"application"))return !strcmp(js(e,"source"),"user_application")&&!strcmp(js(e,"action"),"BYPASS")&&!strcmp(js(e,"host"),"*")&&jn(e,"port",-1)==0&&!strcmp(js(e,"network"),"ALL");
    if(strcmp(js(e,"action"),"DIRECT")&&strcmp(js(e,"action"),"PROXY"))return false;
    char *rule=cg_rule(e);bool ok=rule!=NULL;free(rule);
    if(!strcmp(js(e,"source"),"agent"))ok=ok&&!jb(e,"persistent")&&hex_id(js(e,"lease_id"),32)&&jn(e,"verification_deadline",0)>0;
    return ok;
}
static void add_unique(J *a,const char *s){for(J *v=a->child;v;v=v->next)if(!strcmp(v->valuestring,s))return;cJSON_AddItemToArray(a,cJSON_CreateString(s));}
typedef struct {const char *path;J *identity;bool owned;} IdentityProbe;
typedef struct {
    IdentityProbe items[CG_MAX_LEASES+CG_MAX_APPS];unsigned used;
    J *verified[CG_MAX_APPS];unsigned count;
} RulePass;
static J *pass_identity(Guard *g,RulePass *pass,const char *path){
    /* Reuse only within this synchronous rule build, never across publications
       or a grant decision. Null results are cached too, without guessing owners. */
    for(unsigned i=0;i<pass->used;i++)if(cg_same_path(pass->items[i].path,path)){g->identity_reuses++;return pass->items[i].identity;}
    if(pass->used>=sizeof pass->items/sizeof *pass->items)return NULL;
    bool owned=false;J *identity=cg_rule_identity(g,path,&owned);
    pass->items[pass->used++]=(IdentityProbe){path,identity,owned};
    return identity;
}
/* A newly discovered path must yield to another route already owned by an
   explicit scope. If two migrating permissions contend for a third path,
   neither migration claims it. Rebuild from this same snapshot each time. */
static bool alias_conflicts(const J *leases,const J *lease,const char *path,const char *installation,const J *actual,double now){
    for(const J *other=leases->child;other;other=other->next){
        if(other==lease||cg_deadline(other)<=now||!strcmp(js(other,"action"),js(lease,"action"))||
           strcmp(js(other,"network"),js(lease,"network"))||jn(other,"port",0)!=jn(lease,"port",0)||
           (!cg_host_matches(other,js(lease,"host"))&&!cg_host_matches(lease,js(other,"host"))))continue;
        if(jb(other,"unbound")||cg_same_path(js(other,"process_path"),path))return true;
        if(!cg_follow_updates(other)||!cg_path_identity_matches(jg(other,"executable_identity"),js(other,"process_path"),actual,path))continue;
        char *other_key=cg_installation_key(js(other,"process_path"));
        bool conflict=other_key&&!strcmp(installation,other_key);free(other_key);
        if(conflict)return true;
    }
    return false;
}
static J *verified_paths(Guard *g,RulePass *pass,const J *leases,const J *lease,bool whole_app,double now){
    const char *original=js(lease,"process_path");
    J *expected=jg(lease,whole_app?"application_identity":"executable_identity");
    J *paths=cJSON_CreateArray(),*actual=pass_identity(g,pass,original);
    if(actual&&(!expected||cg_path_identity_matches(expected,original,actual,original)))add_unique(paths,original);
    char *installation=whole_app?NULL:cg_installation_key(original);
    for(unsigned i=0;expected&&i<pass->count;i++){
        J *app=pass->verified[i];
        const char *candidate=js(app,"process_path");
        if(cg_same_path(original,candidate)||!cg_path_identity_matches(expected,original,jg(app,"fingerprint"),candidate))continue;
        if(!whole_app){
            char *key=cg_installation_key(candidate);
            bool matches=installation&&key&&!strcmp(installation,key);free(key);
            if(!matches)continue;
        }
        actual=pass_identity(g,pass,candidate);
        if(!cg_path_identity_matches(expected,original,actual,candidate))continue;
        if(!whole_app&&alias_conflicts(leases,lease,candidate,installation,actual,now))continue;
        add_unique(paths,candidate);
    }
    free(installation);return paths;
}
J *cg_rules(Guard *g,const J *leases,double now){
    RulePass pass;pass.used=pass.count=0;g->rule_builds++;
    /* Keep references only to catalog rows, never to replaceable fingerprints.
       The rule pass does not admit or evict rows. */
    for(J *app=g->catalog?g->catalog->child:NULL;app&&pass.count<CG_MAX_APPS;app=app->next)
        if(jg(app,"fingerprint"))pass.verified[pass.count++]=app;
    J *result=cJSON_CreateArray();for(int i=0;i<3;i++)cJSON_AddItemToArray(result,cJSON_CreateArray());
    for(const J *e=leases?leases->child:NULL;e;e=e->next){
        if(cg_deadline(e)<=now||!cg_lease_valid(e,false))continue;
        bool whole_app=!strcmp(js(e,"scope"),"application");
        int index=whole_app?2:!strcmp(js(e,"action"),"PROXY")?1:0;
        if(whole_app||cg_follow_updates(e)){
            J *paths=verified_paths(g,&pass,leases,e,whole_app,now);
            for(J *path=paths->child;path;path=path->next){
                char *rule=whole_app?cg_app_rule(path->valuestring):cg_rule_for_path(e,path->valuestring);
                if(rule){add_unique(cJSON_GetArrayItem(result,index),rule);free(rule);}
            }
            if(!cJSON_Compare(jg(e,"materialized_paths"),paths,true)){
                jput((J *)e,"materialized_paths",paths);g->state_dirty|=CG_DIRTY_LEASES;
            }else cJSON_Delete(paths);
            continue;
        }
        if(!jb(e,"unbound")){
            const char *path=js(e,"process_path");J *expected=jg(e,"executable_identity");
            if(expected){
                J *actual=pass_identity(g,&pass,path);
                bool same=!strcmp(js(e,"source"),"agent")?actual&&hex_id(js(expected,"sha256"),64)&&!strcmp(js(expected,"sha256"),js(actual,"sha256")):cg_path_identity_matches(expected,path,actual,path);
                if(!same)continue;
            }else if(!cg_has_executable(path))continue;
        }
        char *rule=cg_rule(e);if(rule){add_unique(cJSON_GetArrayItem(result,index),rule);free(rule);}
    }
    for(unsigned i=0;i<pass.used;i++)if(pass.items[i].owned)cJSON_Delete(pass.items[i].identity);
    return result;
}
J *cg_event_parse(const char *s){
    if(!s||strlen(s)>8192)return NULL;const char *network=NULL;
    if(!strncmp(s,"[TCP] ",6))network="TCP";else if(!strncmp(s,"[UDP] ",6))network="UDP";else return NULL;
    const char *arrow=strstr(s+6," --> "),*match=arrow?strstr(arrow+5," match "):NULL;
    if(!arrow||!match)return NULL;const char *suffix=" using ASK-UNKNOWN[REJECT]";size_t n=strlen(s),tail=strlen(suffix);
    if(n<tail||strcmp(s+n-tail,suffix))return NULL;
    const char *colon=NULL,*begin=s+6;
    if(*begin=='['){const char *end=strchr(begin,']');if(end&&end<arrow&&end[1]==':')colon=end+1;}
    else{colon=strchr(begin,':');if(!colon||colon>=arrow)colon=NULL;}
    if(!colon)return NULL;char *endnum;long source=strtol(colon+1,&endnum,10);if(endnum==colon+1||source<1||source>65535)return NULL;
    char process[CG_PATH]={0};if(endnum<arrow){if(*endnum!='('||arrow[-1]!=')')return NULL;size_t len=(size_t)(arrow-endnum-2);if(len>=sizeof process)return NULL;memcpy(process,endnum+1,len);char *uid=strstr(process,", uid=");if(uid)*uid=0;}
    size_t len=(size_t)(match-(arrow+5));if(!len||len>=600)return NULL;char target[600];memcpy(target,arrow+5,len);target[len]=0;
    char *port=strrchr(target,':');if(!port)return NULL;*port++=0;long value=strtol(port,&endnum,10);if(!*port||*endnum||value<1||value>65535)return NULL;
    char host[512];bool ip;if(!canonical_host(target,host,&ip))return NULL;
    size_t source_length=(size_t)(colon-begin);char source_ip[128];if(source_length>=sizeof source_ip)return NULL;memcpy(source_ip,begin,source_length);source_ip[source_length]=0;
    if(source_ip[0]=='['&&source_length>2&&source_ip[source_length-1]==']'){memmove(source_ip,source_ip+1,source_length-2);source_ip[source_length-2]=0;}
    unsigned char source_bytes[16];if(InetPtonA(AF_INET,source_ip,source_bytes)!=1&&InetPtonA(AF_INET6,source_ip,source_bytes)!=1)return NULL;
    J *e=cJSON_CreateObject();jstr(e,"network",network);jstr(e,"host",host);jnum(e,"port",value);jstr(e,"source_ip",source_ip);jnum(e,"source_port",source);jstr(e,"process",process);jstr(e,"target_kind",ip?"IP":"域名");jnum(e,"observed_at",cg_now());return e;
}
