#ifndef CONNECTION_GUARD_UI_METRICS_H
#define CONNECTION_GUARD_UI_METRICS_H
#include "guard.h"

#define CG_UI_LAYOUT_VERSION 25
#define CG_UI_DEFAULT_WIDTH 1100
#define CG_UI_DEFAULT_HEIGHT 640
#define CG_UI_MIN_WIDTH 880
#define CG_UI_MIN_HEIGHT 520

typedef struct {int x,y,w,h;} UiRect;
typedef struct {
    UiRect nav,search,control,health,list,detail,notice,pending_only;
    UiRect scope,duration,range,endpoint,identify,direct,proxy,latest;
    UiRect deny,revoke,path,participate,exempt;
    int control_height;
} UiLayout;

typedef struct {
    int page,widths[4][6],client_width,client_height;
    bool maximized,remember;
    RECT bounds;
} UiPreferences;

enum { SEG_APP=300, SEG_ALL, SEG_TEMP, SEG_LONG, SEG_EXACT, SEG_PARENT, SEG_TREE,
       SEG_PREV_DOMAIN, SEG_NEXT_DOMAIN, SEG_PORT_A, SEG_PORT_B, SEG_PREV_PORT, SEG_NEXT_PORT,
       SEG_TOTAL };
#define SEG_COUNT (SEG_TOTAL-SEG_APP)
#define QUICK_WIDTH 132
void cg_segment_rects(const UiLayout *,UiRect out[SEG_COUNT],bool single_app,int domains,int ports);
enum {ID_DIRECT=150,ID_PROXY,ID_LONG_DIRECT,ID_LONG_PROXY,ID_TARGET_DIRECT,ID_TARGET_PROXY,ID_TLONG_D,ID_TLONG_P,ID_RANGE,ID_IDENTIFY,ID_SCOPE,ID_DURATION,ID_ENDPOINT,ID_GRANT_D,ID_GRANT_P};
const char *cg_ui_grant_action(int button,bool bound,bool target,bool *remember);

HFONT cg_ui_font(UINT dpi,int *line_height);
void cg_ui_layout(int width,int height,int line_height,UiLayout *out);
RECT cg_ui_window_bounds(RECT work,const RECT *position,int client_width,int client_height,UINT dpi);
UINT cg_ui_monitor_dpi(HMONITOR monitor);
bool cg_ui_saved_bounds(const J *saved,RECT *bounds);
void cg_ui_preferences(const J *saved,RECT work,UINT dpi,UiPreferences *out);
J *cg_ui_inspect(void);
#endif
