#ifndef CONNECTION_GUARD_H
#define CONNECTION_GUARD_H
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>
#include "../vendor/cJSON.h"

bool cg_suffix_allowed(const char *host,const char *suffix);
bool cg_host_matches(const cJSON *,const char *);
#define CG_VERSION "1.4.0-c"
#define CG_PATH 32768
#define CG_MAX_JSON (4u*1024u*1024u)
#define CG_MAX_LEASES 500
#define CG_MAX_HISTORY 100
#define CG_MAX_SOCKETS 1024
#define CG_MAX_APPS 512
#define CG_FOREVER 253402300799.0
#define CG_CHANGED (WM_APP+41)
typedef cJSON J;
typedef struct Guard Guard;
typedef struct { char *text; size_t len,cap; bool ok; } Buffer;
typedef struct {
    DWORD volume,index_high,index_low,size_high,size_low;
    LONGLONG changed,written;
} FileStamp;
enum { CG_DIRTY_LEASES=1,CG_DIRTY_HISTORY=2,CG_DIRTY_CATALOG=4,CG_DIRTY_OUTCOMES=8,CG_DIRTY_MUTES=16,CG_DIRTY_ALL=31 };
typedef struct {
    wchar_t app[CG_PATH], config[CG_PATH], provider[3][CG_PATH];
    wchar_t authorization[2048];
    char digest[65]; bool valid;
} Config;
typedef J *(*ApiCall)(void *,const char *,const char *);
typedef struct {
    char *body; char digest[65]; J *metadata,*rules; int count;
    wchar_t path[CG_PATH];
} Published;
typedef struct {
    Published items[3]; ULONGLONG checked; bool verified; J *tracked_scopes;
} Publication;
typedef struct Message { struct Message *next; char *text; } Message;
typedef struct { J *data,*key; char *json[4]; uint64_t revision; } ViewCache;
struct Guard {
    wchar_t root[CG_PATH]; Config config;
    HANDLE stop,wake,lock,worker,logs;
    CRITICAL_SECTION queue_lock; Message *head,*tail; unsigned queued;
    Message *command_head,*command_tail; unsigned commands_queued;
    SRWLOCK snapshot_lock,config_lock,websocket_lock;
    J *snapshot,*leases,*pending,*catalog,*outcomes,*health,*closures,*denials;
    J *uncatalogued_identity;
    J *last_application_result,*last_command_result,*user_command_result,*ui_status;
    ViewCache view;
    Publication publication;
    volatile LONG log_connected,ui_ready,ui_route_visible,show_sockets,show_apps;
    bool monitor_only;
    J *socket_view;uint64_t socket_revision;
    ULONGLONG last_socket_view,probe_after;
    unsigned hint_probes,cold_cursor,discovery_cursor;
    uint64_t discovery_checks,discovery_hashes;
    void *websocket,*http_session,*http_connection; HWND window;
    char instance[33],revision[65],error[160],agent_error[160];
    uint64_t created_filetime; DWORD pid;
    ULONGLONG last_health,last_catalog,last_snapshot,last_state_check,config_checked,last_owner_sample;
    FileStamp config_stamp;
    unsigned state_dirty,view_dirty,catalog_cursor;
    uint64_t rule_builds,identity_probes,identity_reuses,config_reads,config_reuses,state_saves,controller_requests,controller_sessions;
    uint64_t view_builds,view_reuses,snapshot_writes;
    volatile LONG64 ui_tick;
    bool enabled,stopping,headless,config_reviewed,persistence_failed,inspect_routes;
    ApiCall api; void *api_context;
};
extern const char *cg_providers[3];
const char *js(const J *,const char *);
double jn(const J *,const char *,double);
bool jb(const J *,const char *);
J *jg(const J *,const char *);
void jstr(J *,const char *,const char *);
void jnum(J *,const char *,double);
void jbool(J *,const char *,bool);
void jput(J *,const char *,J *);
J *jparse(const char *,size_t);
J *jcopy(const J *);
bool hex_id(const char *,size_t);
double cg_now(void);
uint64_t cg_filetime(FILETIME);
void cg_random(char [33]);
bool cg_sha256(const void *,size_t,char [65]);
wchar_t *cg_wide(const char *);
char *cg_utf8(const wchar_t *);
char *cg_lower(const char *);
bool cg_same_path(const char *,const char *);
const char *cg_basename(const char *);
bool cg_join(wchar_t *,const wchar_t *,const wchar_t *);
bool cg_mkdir(const wchar_t *);
char *cg_read(const wchar_t *,size_t,size_t *);
char *cg_read_handle(HANDLE,size_t,size_t *);
bool cg_file_stamp(HANDLE,FileStamp *);
bool cg_same_stamp(const FileStamp *,const FileStamp *);
bool cg_atomic(const wchar_t *,const void *,size_t);
bool cg_save(const wchar_t *,const J *);
J *cg_load(const wchar_t *);
bool cg_root_save(Guard *,const wchar_t *,const J *);
bool cg_root_status(Guard *,const wchar_t *,const J *);
J *cg_root_load(Guard *,const wchar_t *);
bool cg_exists(const wchar_t *);
bool cg_exact_executable(const char *);
bool cg_has_executable(const char *);
void buf_init(Buffer *);
void buf_add(Buffer *,const char *);
void buf_char(Buffer *,char);
void buf_free(Buffer *);
void cg_error(Guard *,const char *);
void cg_queue(Guard *,const char *);
bool cg_queue_command(Guard *,const char *);
char *cg_pop(Guard *);
void cg_audit(Guard *,const char *,const J *,const char *);
char *cg_clean_text(const char *);

J *cg_fingerprint(const char *path);
J *cg_identity(Guard *,const char *path,bool force);
J *cg_rule_identity(Guard *,const char *path,bool *owned);
J *cg_catalog_admit(Guard *,const char *path,bool discovery);
bool cg_identity_matches(const J *,const J *);
bool cg_path_identity_matches(const J *expected,const char *expected_path,const J *actual,const char *actual_path);
char *cg_installation_key(const char *path);
void cg_refresh_catalog_file(Guard *,J *entry);
bool cg_discovery_needed(Guard *,const J *);
bool cg_follow_updates(const J *lease);
void cg_catalog_observe(Guard *,const char *path);
J *cg_process_catalog(void);
char *cg_socket_path(J *);
void cg_capture_event(J *);
void cg_sample_owners(void);
J *cg_windows_connections(void);
J *cg_candidate(const J *catalog,const J *row);
void cg_project_candidates(Guard *g,J *pending);
bool cg_observation_id(const char *app,const J *row,char id[65]);
bool cg_same_connection_group(const J *,const J *);
J *cg_window_command(Guard *,const J *,double);
DWORD WINAPI cg_monitor_thread(void *);
bool cg_monitor_init(Guard *);
J *cg_ui_connections(Guard *,uint64_t *);
void cg_update_connections(Guard *);
bool cg_prepare_owner_probe(const char *source_ip,unsigned port,unsigned seconds);
void cg_stop_owner_probe(void);
void cg_ring_reset(void);
J *cg_event_parse(const char *);
char *cg_rule(const J *);
char *cg_rule_for_path(const J *lease,const char *path);
bool cg_valid_target(const J *);
char *cg_app_rule(const char *);
double cg_deadline(const J *);
bool cg_lease_valid(const J *,bool);
J *cg_rules(Guard *,const J *,double);
bool cg_load_config(Guard *);
J *cg_http(void *,const char *,const char *);
void cg_http_close(Guard *);
DWORD WINAPI cg_log_thread(void *);
J *cg_verify_core(Guard *);
bool cg_publish(Guard *,const J *,bool);
bool cg_lease_applied(const Guard *,const J *);
void cg_publication_free(Publication *);
bool cg_check_route(Guard *,const char *);
bool cg_close_connections(Guard *,const J *);
bool cg_remove(Guard *,const J *,const char *,const char *);
void cg_expire(Guard *);
void cg_process_event(Guard *,J *);

J *cg_user_command(Guard *,const J *,double);
bool cg_backend_init(Guard *,const wchar_t *,const wchar_t *);
DWORD WINAPI cg_backend_thread(void *);
void cg_backend_destroy(Guard *);
J *cg_snapshot(Guard *);
J *cg_snapshot_for_ui(Guard *,uint64_t);
bool cg_snapshot_update(Guard *,bool);
void cg_post_ui_status(Guard *,J *);
bool cg_flush_ui_status(Guard *);
bool cg_flush_state(Guard *,bool);
int cg_ui(Guard *,bool);
#endif
