/* Read-only identity and grouping helpers. No controller, rule writes or network I/O. */
#include "guard.h"

/* Keep the existing path/host/port/protocol IDs. Neither display IDs nor
   catalog names can stand in for an observation in the agent interface. */
bool cg_observation_id(const char *app,const J *row,char id[65]){
    char *lower=cg_lower(app);if(!lower)return false;
    char port[16];snprintf(port,sizeof port,"%.0f",jn(row,"port",0));
    const char *parts[]={lower,js(row,"host"),port,js(row,"network")};
    size_t n=3;
    for(unsigned i=0;i<4;i++)n+=strlen(parts[i]);
    char *bytes=malloc(n+1);if(!bytes){free(lower);return false;}
    size_t pos=0;
    for(unsigned i=0;i<4;i++){
        size_t length=strlen(parts[i]);memcpy(bytes+pos,parts[i],length);
        pos+=length;if(i<3)bytes[pos++]=0;
    }
    bool ok=cg_sha256(bytes,n,id);
    free(bytes);free(lower);if(ok)id[24]=0;
    return ok;
}

/* A unique *program* is a permissible manual choice, never proof that the
   program made this connection. Even an unverified second path is ambiguous.
   Missing historical versions from the same installation count as history
   only when the catalog independently confirmed the file is gone. */
J *cg_candidate(const J *catalog,const J *row){
    const char *name=js(row,"process");
    if(*js(row,"process_path")||!*name||strpbrk(name,"/\\:")||jb(row,"can_allow"))return NULL;
    J *only=NULL;
    for(J *e=catalog?catalog->child:NULL;e;e=e->next){
        const char *path=js(e,"process_path");
        if(!cg_same_path(name,cg_basename(path)))continue;
        if(cJSON_IsTrue(jg(e,"missing"))&&!jb(e,"running"))continue;
        if(only&&!cg_same_path(path,js(only,"process_path")))return NULL;
        only=e;
    }
    if(!only||jb(only,"tracking_review")||!hex_id(js(jg(only,"fingerprint"),"sha256"),64)||
       !cg_exact_executable(js(only,"process_path")))return NULL;
    return only;
}

void cg_project_candidates(Guard *g,J *pending){
    for(J *row=pending?pending->child:NULL;row;row=row->next){
        /* View-only keys are rebuilt from trusted in-memory data every pass. */
        cJSON_DeleteItemFromObjectCaseSensitive(row,"candidate_path");
        cJSON_DeleteItemFromObjectCaseSensitive(row,"candidate_sha256");
        cJSON_DeleteItemFromObjectCaseSensitive(row,"candidate_product");
        if(*js(row,"display_parent_id")||!jb(row,"can_allow_target")||!jb(row,"needs_attention"))continue;
        J *e=cg_candidate(g->catalog,row);if(!e)continue;
        J *fp=jg(e,"fingerprint");
        jstr(row,"candidate_path",js(e,"process_path"));
        jstr(row,"candidate_sha256",js(fp,"sha256"));
        jstr(row,"candidate_product",js(fp,"product"));
    }
}

bool cg_same_connection_group(const J *a,const J *b){
    if(!*js(a,"host")||_stricmp(js(a,"host"),js(b,"host"))||
       jb(a,"needs_attention")!=jb(b,"needs_attention")||
       jb(a,"rejected_after_grant")!=jb(b,"rejected_after_grant"))return false;
    const char *p=js(a,"process_path"),*q=js(b,"process_path");
    if(*p||*q)return *p&&*q&&cg_same_path(p,q)&&
        !strcmp(js(jg(a,"executable_identity"),"sha256"),js(jg(b,"executable_identity"),"sha256"));
    const char *x=js(a,"process"),*y=js(b,"process");
    if(!*x)x=js(a,"display_process_hint");
    if(!*y)y=js(b,"display_process_hint");
    return cg_same_path(x,y);
}
