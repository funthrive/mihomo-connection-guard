#include "../src/guard.h"
#include <assert.h>
int main(void){
    assert(cg_suffix_allowed("www.example.co.uk","example.co.uk"));
    assert(!cg_suffix_allowed("abc.github.io","github.io"));
    assert(!cg_suffix_allowed("a.example.org","org"));
    assert(!cg_suffix_allowed("1.2.3.4","2.3.4"));
    J *e=cJSON_CreateObject();
    jstr(e,"host","example.org");jbool(e,"suffix",true);jbool(e,"unbound",true);
    jnum(e,"port",443);jstr(e,"network","TCP");jstr(e,"source","user");
    char *r=cg_rule(e);
    assert(r&&!strcmp(r,"AND,((DOMAIN-SUFFIX,example.org),(DST-PORT,443),(NETWORK,TCP))"));
    free(r);
    assert(cg_host_matches(e,"foo.example.org")&&!cg_host_matches(e,"fooexample.org"));
    jstr(e,"source","agent");assert(!cg_rule(e));
    cJSON_Delete(e);
    J *list=cJSON_CreateArray(),*row=cJSON_CreateObject(),*app=cJSON_CreateObject(),*fp=cJSON_CreateObject();
    jstr(row,"process","demo.exe");jstr(app,"process_path","C:\\Apps\\demo.exe");
    jstr(fp,"sha256","1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    jput(app,"fingerprint",fp);cJSON_AddItemToArray(list,app);
    assert(cg_candidate(list,row)==app&&!jb(row,"can_allow"));
    J *second=cJSON_CreateObject();jstr(second,"process_path","C:\\Other\\demo.exe");
    cJSON_AddItemToArray(list,second);assert(!cg_candidate(list,row));
    cJSON_Delete(row);cJSON_Delete(list);
    Guard *g=calloc(1,sizeof *g);assert(g&&cg_monitor_init(g));
    assert(!g->api&&!g->logs&&!g->lock&&g->monitor_only);
    g->show_sockets=1;cg_update_connections(g);
    assert(g->socket_view&&cJSON_IsArray(jg(g->socket_view,"items")));
    assert(!g->controller_requests&&!g->snapshot_writes);
    g->show_sockets=0;cg_update_connections(g);assert(!g->socket_view);
    cg_backend_destroy(g);free(g);
    puts("scope, candidate and read-only monitor checks passed");
    return 0;
}
