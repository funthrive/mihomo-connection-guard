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
    puts("scope checks passed");
    return 0;
}
