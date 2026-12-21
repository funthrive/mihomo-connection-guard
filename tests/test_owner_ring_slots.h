/* Deterministic owner-table turnover, compiled only into the test runner. */
static bool test_owner_is(J *event,const char *expected){
    jnum(event,"observed_at",cg_now());uint64_t created=0;DWORD pid=0;
    char *actual=ring_lookup(event,&created,&pid);
    bool same=expected?(actual&&cg_same_path(actual,expected)):actual==NULL;free(actual);return same;
}
int cg_test_owner_slots(void){
    const char *a="C:\\test\\first.exe",*b="C:\\test\\second.exe";
    J *event=cg_event_parse("[TCP] 127.0.0.1:51000(test.exe) --> example.test:443 match Match using ASK-UNKNOWN[REJECT]");
    RingEntry row={0};int failed=0;cg_ring_reset();
    if(!event||!ring_parse_event(event,&row)){cJSON_Delete(event);return __LINE__;}
    row.seen=cg_now();row.pid=10;row.created=1;row.owner=store_owner(row.pid,row.created,_strdup(a));
    InetPtonA(AF_INET,"127.0.0.7",row.dst);ring_put(&row);
    if(!test_owner_is(event,a))failed=__LINE__;
    /* Reuse retires the old path even if the numerical slot is identical. */
    store_owner(row.pid,2,_strdup(b));
    if(!test_owner_is(event,NULL))failed=__LINE__;
    for(unsigned i=0;i<PIDMAP_SIZE;i++)store_owner(100+i,1,_strdup(a));
    row.pid=900;row.created=900;row.owner=store_owner(row.pid,row.created,_strdup(b));
    row.sport++;jnum(event,"source_port",row.sport);ring_put(&row);
    if(!test_owner_is(event,b))failed=__LINE__;
    /* Two owners of one domain/port are ambiguous, even if paths agree. */
    RingEntry other=row;other.pid++;other.owner=store_owner(other.pid,other.created,_strdup(b));ring_put(&other);
    if(!test_owner_is(event,NULL))failed=__LINE__;
    cg_ring_reset();jstr(event,"source_ip","::1");jstr(event,"host","::100:0");
    if(!ring_parse_event(event,&row)){cJSON_Delete(event);return __LINE__;}
    row.seen=cg_now();row.pid=10;row.created=2;row.owner=store_owner(row.pid,row.created,_strdup(a));ring_put(&row);
    if(!test_owner_is(event,a))failed=__LINE__;
    jstr(event,"host","::200:0");
    if(!test_owner_is(event,NULL))failed=__LINE__;
    cJSON_Delete(event);cg_ring_reset();return failed;
}
