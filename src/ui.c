#include "guard.h"
#include <commctrl.h>
#include <shellapi.h>
#include <windowsx.h>
#include <uxtheme.h>
#include <oleacc.h>
#include "ui_metrics.h"
#include "resources.h"

enum { ID_NAV=101,ID_SEARCH,ID_LIST,ID_DENY,
       ID_REVOKE,ID_PARTICIPATE,ID_EXEMPT,ID_PATH,ID_CONTROL,ID_PENDING_ONLY,
       ID_TRAY_OPEN=200,ID_TRAY_CONTROL,ID_TRAY_EXIT,TRAY_MESSAGE=WM_APP+43 };
typedef struct {MSAAMENUINFO accessible;const wchar_t *label;} TrayItem;
typedef struct {char raw[160],display[160];} RowRef;
typedef struct {RowRef current,below,above;int index;bool in_view;} Selection;
typedef struct {
    Guard *g;HWND window,nav,search,list,health,detail,notice,path,control,pending_only;
    HWND app_scope,target_scope,app_note,direct,proxy,long_direct,long_proxy,target_direct,target_proxy;
    HWND range,identify,td,tp;char scope_id[160],suffix[256];
    HWND deny,revoke,participate,exempt;
    HFONT font,menu_font;HIMAGELIST row_height;NOTIFYICONDATAW tray;J *snapshot;
    HICON icon_large,icon_small,icon_tray;
    J *rows[CG_MAX_APPS+CG_MAX_LEASES];int count,page,dpi,widths[3][6];
    int rendered_page;wchar_t rendered_query[256],queries[3][256];
    Selection selection[3];
    char anchor[3][160],request_id[33],submitted_target[320];
    bool filter_pending,rendered_pending;
    ULONGLONG submitted_at;
    int top_pixel[3],horizontal[3];bool quitting,layout_dirty,updating;
    UINT taskbar_created;RECT normal;bool maximized,changing_dpi;
    int line_height,normal_width,normal_height,normal_dpi,menu_dpi,menu_line;
    TrayItem menu_items[3];
} Ui;
static HICON app_icon(int metric_x,int metric_y,UINT dpi){
    return (HICON)LoadImageW(GetModuleHandleW(NULL),MAKEINTRESOURCEW(CG_ICON_APP),IMAGE_ICON,
        GetSystemMetricsForDpi(metric_x,dpi),GetSystemMetricsForDpi(metric_y,dpi),LR_DEFAULTCOLOR);
}
static void icons(Ui *u,bool tray_exists){
    HICON large=app_icon(SM_CXICON,SM_CYICON,(UINT)u->dpi);
    HICON small=app_icon(SM_CXSMICON,SM_CYSMICON,(UINT)u->dpi);
    HWND taskbar=FindWindowW(L"Shell_TrayWnd",NULL);UINT dpi=taskbar?GetDpiForWindow(taskbar):GetDpiForSystem();
    HICON tray=app_icon(SM_CXSMICON,SM_CYSMICON,dpi?dpi:96);
    if(large){SendMessageW(u->window,WM_SETICON,ICON_BIG,(LPARAM)large);if(u->icon_large)DestroyIcon(u->icon_large);u->icon_large=large;}
    if(small){SendMessageW(u->window,WM_SETICON,ICON_SMALL,(LPARAM)small);if(u->icon_small)DestroyIcon(u->icon_small);u->icon_small=small;}
    if(tray){HICON previous=u->icon_tray;u->icon_tray=tray;u->tray.hIcon=tray;
        if(tray_exists)Shell_NotifyIconW(NIM_MODIFY,&u->tray);if(previous)DestroyIcon(previous);}
}
static void icons_free(Ui *u){
    if(u->icon_large)DestroyIcon(u->icon_large);if(u->icon_small)DestroyIcon(u->icon_small);if(u->icon_tray)DestroyIcon(u->icon_tray);
}
static int px(Ui *u,int v){return MulDiv(v,u->dpi,96);}
static void text(HWND control,const char *value){
    wchar_t *w=cg_wide(value);if(!w)return;wchar_t current[512];
    bool same=wcslen(w)<512&&GetWindowTextLengthW(control)==(int)wcslen(w)&&GetWindowTextW(control,current,512)>=0&&!wcscmp(current,w);
    if(!same)SetWindowTextW(control,w);free(w);
}
static const char *row_id(const J *row){return js(row,"id");}
static const char *display_id(const J *row){return *js(row,"display_id")?js(row,"display_id"):row_id(row);}
static double last_block(const J *row){return jn(row,"display_last_seen",jn(row,"last_seen",0));}
static int recent_first(const void *left,const void *right){
    const J *a=*(J *const *)left,*b=*(J *const *)right;
    double x=last_block(a),y=last_block(b);
    return x>y?-1:x<y?1:strcmp(display_id(a),display_id(b));
}
static void endpoint(const J *row,char *out,size_t size){
    const char *host=js(row,"host");
    if(jb(row,"suffix")){snprintf(out,size,"%s及子域:%.0f",host,jn(row,"port",0));return;}
    snprintf(out,size,strchr(host,':')?"[%s]:%.0f":"%s:%.0f",host,jn(row,"port",0));
}
static J *selected(Ui *u){int i=ListView_GetNextItem(u->list,-1,LVNI_SELECTED);return i>=0&&i<u->count?u->rows[i]:NULL;}
static const J *health(Ui *u){return jg(u->snapshot,"core_health");}
static bool current_sample(Ui *u){
    double age=cg_now()-jn(health(u),"checked_at",0);
    return age>=0&&age<=8;
}
static bool ready(Ui *u){
    return jb(health(u),"healthy")&&current_sample(u)&&!strcmp(js(health(u),"live_mode"),"rule");
}
static bool proxy_ready(Ui *u){return ready(u)&&jb(jg(health(u),"route_preview"),"proxy_verified");}
/* Never label a saved Select policy as a fixed exit, or a non-Rule mode
   as protected by ASK-UNKNOWN. All text derives from bounded categories. */
static const char *status_text(Ui *u){
    const J *h=health(u),*checks=jg(h,"checks"),*route=jg(h,"route_preview");
    const char *mode=js(h,"live_mode"),*end=js(route,"endpoint");
    if(!current_sample(u)||!jb(checks,"controller_reachable"))return "等待 Mihomo 确认 · 暂不能添加许可";
    if(!strcmp(mode,"global"))return "全局模式 · 出口由 Mihomo 的 GLOBAL 决定，切回规则模式后可放行";
    if(!strcmp(mode,"direct"))return "直连模式 · 未使用分流规则，切回规则模式后可放行";
    if(strcmp(mode,"rule"))return "未识别 Mihomo 当前模式 · 暂不能添加许可";
    if(!jb(checks,"unknown_reject")||!jb(checks,"final_rule_unknown")||!jb(checks,"unknown_fallback_unshadowed"))
        return "未确认未知连接由 REJECT 阻断 · 请检查 Mihomo 规则";
    if(!jb(u->snapshot,"enabled"))return "许可控制已暂停 · 设置已保留，可随时重新启用";
    if(!jb(checks,"manual_rules_bound")||!jb(checks,"manual_providers_loaded"))return "许可规则未就绪 · 请检查 Mihomo 是否已加载规则";
    if(!ready(u))return "正在核验后台与规则 · 暂不能添加许可";
    if(!route)return "规则模式 · 未知连接阻断 · 正在读取 Mihomo 的 Select";
    if(!strcmp(end,"direct"))return "规则模式 · Select 为 DIRECT，既有 Select 规则可能直连。请在 Mihomo 改选代理节点";
    if(!strcmp(end,"reject"))return "规则模式 · Select 为 REJECT，既有 Select 规则会拒绝连接。请在 Mihomo 改选代理节点";
    if(!proxy_ready(u))return "规则模式 · 无法确认 Select 的出口，代理许可暂不可用";
    if(jb(route,"via_auto")){
        return "规则模式 · 未知连接阻断 · 直连走本机，代理跟随 Select → Auto";
    }
    return "规则模式 · 未知连接阻断 · 直连走本机，代理跟随 Mihomo 的 Select";
}
static HWND control(Ui *u,const wchar_t *kind,const wchar_t *label,DWORD style,int id){
    HWND h=CreateWindowExW(0,kind,label,WS_CHILD|WS_VISIBLE|style,0,0,0,0,u->window,(HMENU)(INT_PTR)id,GetModuleHandleW(NULL),NULL);
    SendMessageW(h,WM_SETFONT,(WPARAM)u->font,TRUE);return h;
}
static void layout(Ui *u){
    if(!u->nav)return;RECT r;GetClientRect(u->window,&r);UiLayout l;
    cg_ui_layout(MulDiv(r.right,96,u->dpi),MulDiv(r.bottom,96,u->dpi),u->line_height,&l);
    int actions=u->page==1?l.revoke.y:u->page==2?l.path.y:l.direct.y;
    l.detail.y+=actions-l.direct.y;l.list.h+=actions-l.direct.y;
    if(u->page==0)l.search.w=l.pending_only.x-12-l.search.x;
    UiRect td=l.target_direct,tp=l.target_proxy,range=l.detail,identify=l.app_note;
    td.x=tp.x+tp.w+24;tp.x=td.x+td.w+12;
    range.w=l.detail.w/3;range.x=l.detail.x+l.detail.w-range.w;range.h=240;
    identify.w=124;identify.x=l.app_note.x+l.app_note.w-124;
    if(!u->page){l.detail.w-=range.w+12;l.app_note.w-=136;}
    HWND controls[]={u->range,u->identify,u->td,u->tp,u->nav,u->search,u->control,u->health,u->pending_only,u->list,u->detail,u->notice,u->app_scope,u->target_scope,u->app_note,u->direct,u->proxy,u->long_direct,u->long_proxy,u->target_direct,u->target_proxy,u->deny,u->revoke,u->path,u->participate,u->exempt};
    UiRect *rects[]={&range,&identify,&td,&tp,&l.nav,&l.search,&l.control,&l.health,&l.pending_only,&l.list,&l.detail,&l.notice,&l.app_scope,&l.target_scope,&l.app_note,&l.direct,&l.proxy,&l.long_direct,&l.long_proxy,&l.target_direct,&l.target_proxy,&l.deny,&l.revoke,&l.path,&l.participate,&l.exempt};
    const int count=(int)(sizeof controls/sizeof *controls);
    HDWP batch=BeginDeferWindowPos(count);
    for(int i=0;i<count;i++){UiRect *b=rects[i];if(batch)batch=DeferWindowPos(batch,controls[i],NULL,px(u,b->x),px(u,b->y),px(u,b->w),px(u,b->h),SWP_NOZORDER|SWP_NOACTIVATE);}
    if(batch)EndDeferWindowPos(batch);
    else for(int i=0;i<count;i++){UiRect *b=rects[i];SetWindowPos(controls[i],NULL,px(u,b->x),px(u,b->y),px(u,b->w),px(u,b->h),SWP_NOZORDER|SWP_NOACTIVATE);}
    TabCtrl_SetItemSize(u->nav,px(u,(l.nav.w-12)/3),px(u,l.control_height-4));
}
static void font(Ui *u){
    int line;HFONT next=cg_ui_font((UINT)u->dpi,&line);if(!next)return;
    HFONT previous=u->font;u->font=next;u->line_height=(line*96+u->dpi-1)/u->dpi;
    for(HWND child=GetWindow(u->window,GW_CHILD);child;child=GetWindow(child,GW_HWNDNEXT))SendMessageW(child,WM_SETFONT,(WPARAM)u->font,FALSE);
    if(u->list){
        SendMessageW(ListView_GetHeader(u->list),WM_SETFONT,(WPARAM)u->font,FALSE);
        HIMAGELIST rows=ImageList_Create(1,line+px(u,8),ILC_COLOR32,1,0);
        if(rows){ListView_SetImageList(u->list,rows,LVSIL_SMALL);if(u->row_height)ImageList_Destroy(u->row_height);u->row_height=rows;}
    }
    if(u->search)SendMessageW(u->search,EM_SETMARGINS,EC_LEFTMARGIN|EC_RIGHTMARGIN,MAKELPARAM(px(u,8),px(u,8)));
    if(u->path)SendMessageW(u->path,EM_SETMARGINS,EC_LEFTMARGIN|EC_RIGHTMARGIN,MAKELPARAM(px(u,8),px(u,8)));
    if(previous)DeleteObject(previous);
}
static void normal_bounds(Ui *u){
    if(!u->window||u->changing_dpi||IsZoomed(u->window)||IsIconic(u->window))return;
    RECT client;if(GetWindowRect(u->window,&u->normal)&&GetClientRect(u->window,&client)){
        u->normal_width=MulDiv(client.right,96,u->dpi);u->normal_height=MulDiv(client.bottom,96,u->dpi);u->normal_dpi=u->dpi;
    }
}
static void time_text(double epoch,char out[64]){
    if(epoch<=0){strcpy(out,"—");return;}ULARGE_INTEGER value;value.QuadPart=(uint64_t)(epoch*10000000.0)+116444736000000000ULL;
    FILETIME utc={value.LowPart,value.HighPart},local;SYSTEMTIME st;
    if(FileTimeToLocalFileTime(&utc,&local)&&FileTimeToSystemTime(&local,&st))snprintf(out,64,"%02u-%02u %02u:%02u:%02u",st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);else strcpy(out,"—");
}
static void cell(Ui *u,const J *row,int column,char out[4096]){
    out[0]=0;
    if(u->page==0){
        if(column==0)time_text(last_block(row),out);
        else if(column==1){
            const char *hint=js(row,"display_process_hint"),*name=js(row,"process");
            if(*js(row,"process_path"))snprintf(out,4096,"%s",*name?name:cg_basename(js(row,"process_path")));
            else if(*hint||*name)snprintf(out,4096,"%s（线索）",*hint?hint:name);
            else strcpy(out,"未识别应用");
        }
        else if(column==2)endpoint(row,out,4096);
        else if(column==3)snprintf(out,4096,"%s",js(row,"network"));
        else if(column==4)snprintf(out,4096,"%s",*js(row,"policy_status")?js(row,"policy_status"):"已阻断");
        else if(column==5)snprintf(out,4096,"%.0f",jn(row,"display_attempts",jn(row,"attempts",0)));
    }else if(u->page==1){
        if(column==0)snprintf(out,4096,"%s",jb(row,"unbound")?"所有应用":js(row,"process"));
        else if(column==1){if(!strcmp(js(row,"scope"),"application"))strcpy(out,"整个应用");else endpoint(row,out,4096);}
        else if(column==2)snprintf(out,4096,"%s",!strcmp(js(row,"scope"),"application")?"沿用分流":!strcmp(js(row,"action"),"DIRECT")?"直连":"代理 · Select");
        else if(column==3){if(jb(row,"persistent"))strcpy(out,"已记住");else time_text(cg_deadline(row),out);}
        else if(column==4){
            const char *state=!jb(row,"applied")?"已保存":!ready(u)?"待核验":
                !strcmp(js(row,"action"),"PROXY")&&!proxy_ready(u)?"检查 Select":"已加载";
            snprintf(out,4096,"%s · %s",state,!strcmp(js(row,"source"),"agent")?"Agent 临时":"手动");
        }
        else if(column==5)snprintf(out,4096,"%s",jb(row,"unbound")?"（未绑定应用）":js(row,"process_path"));
    }else{
        if(column==0){const char *exe=cg_basename(js(row,"process_path")),*product=js(row,"process");
            snprintf(out,4096,"%s%s%s",exe,_stricmp(exe,product)?" · ":"",_stricmp(exe,product)?product:"");}
        else if(column==1)snprintf(out,4096,"%s",jb(row,"participates")?"参与阻断":jb(row,"applied")&&ready(u)?"不参与阻断":"已设置，待生效");
        else if(column==2)snprintf(out,4096,"%d",cJSON_GetArraySize(jg(row,"paths")));
        else if(column==3)snprintf(out,4096,"%s",js(row,"identity_status"));
        else if(column==4)time_text(jn(row,"last_seen",0),out);
        else if(column==5)snprintf(out,4096,"%s",js(row,"process_path"));
    }
}
static void visible(HWND control,bool show){
    if(((GetWindowLongPtrW(control,GWL_STYLE)&WS_VISIBLE)!=0)!=show)ShowWindow(control,show?SW_SHOWNA:SW_HIDE);
}
static void scope_options(Ui *u,J *row){
    const char *id=row&&!u->page?row_id(row):"";
    if(!strcmp(id,u->scope_id))return;
    snprintf(u->scope_id,sizeof u->scope_id,"%s",id);u->suffix[0]=0;
    SendMessageW(u->range,CB_RESETCONTENT,0,0);
    SendMessageW(u->range,CB_ADDSTRING,0,(LPARAM)L"仅当前目标");
    const char *host=js(row,"host");
    for(const char *p=host;*id&&p&&cg_suffix_allowed(host,p);){
        wchar_t *w=cg_wide(p);if(!w)break;
        wchar_t label[300];swprintf(label,300,L"%ls 及其子域",w);free(w);
        SendMessageW(u->range,CB_ADDSTRING,0,(LPARAM)label);
        p=strchr(p,'.');if(p)p++;
    }
    SendMessageW(u->range,CB_SETCURSEL,0,0);
}
static void buttons(Ui *u){
    J *row=selected(u);
    bool idle=!u->submitted_at&&!u->quitting,live=ready(u)&&idle;
    bool bound=u->page==0&&jb(row,"can_allow");
    bool target=u->page==0&&jb(row,"can_allow_target");
    scope_options(u,row);
    visible(u->identify,target&&!bound&&!strcmp(js(row,"network"),"TCP"));
    EnableWindow(u->identify,live&&target&&!bound);
    EnableWindow(u->range,live&&(bound||target)&&SendMessageW(u->range,CB_GETCOUNT,0,0)>1);
    EnableWindow(u->td,live&&target);EnableWindow(u->tp,live&&target&&proxy_ready(u));
    HWND app_buttons[]={u->direct,u->proxy,u->long_direct,u->long_proxy};
    for(unsigned i=0;i<sizeof app_buttons/sizeof *app_buttons;i++){
        bool via_proxy=app_buttons[i]==u->proxy||app_buttons[i]==u->long_proxy;
        visible(app_buttons[i],bound);EnableWindow(app_buttons[i],live&&bound&&(!via_proxy||proxy_ready(u)));
    }
    visible(u->app_note,u->page==0&&!bound);
    if(u->page==0&&!bound)
        text(u->app_note,target?"无法仅为此应用放行。下方操作对所有应用有效。":row?"当前记录无法按应用放行。":"");
    EnableWindow(u->target_direct,live&&target);EnableWindow(u->target_proxy,live&&target&&proxy_ready(u));
    EnableWindow(u->deny,u->page==0&&row&&idle&&jb(row,"needs_attention"));
    EnableWindow(u->control,idle&&u->snapshot);EnableWindow(u->revoke,row&&idle);
    bool typed=u->page==2&&GetWindowTextLengthW(u->path)>0;
    EnableWindow(u->participate,idle&&(typed||(row&&u->page==2&&!jb(row,"participates"))));
    EnableWindow(u->exempt,live&&proxy_ready(u)&&(typed||(row&&u->page==2&&(jb(row,"participates")||!jb(row,"applied")))));
    if(typed){text(u->detail,"操作对象为输入框中的程序。相同文件或经签名核实的同一组件共享设置。\r\n不参与阻断仍按原规则分流，不等于直连。");return;}
    if(!row){
        const char *hint=u->page==2?"选择应用，或输入完整的 exe 路径。":u->count?"选择一条记录查看详情。":
            *u->rendered_query?"没有匹配的记录。按 Esc 清空搜索。":
            u->page==1?"暂无连接许可。":u->filter_pending?"暂无待处理的连接。":"暂无阻断记录。";
        text(u->detail,hint);return;
    }
    char detail[4096];
    if(u->page==0){
        char destination[320];endpoint(row,destination,sizeof destination);
        if(bound)snprintf(detail,sizeof detail,"%s（%s） · %s\r\n%s",
            destination,js(row,"network"),!ready(u)?"正在核验，暂不能添加许可。":
            proxy_ready(u)?"临时许可 30 分钟。列表中 Ctrl+D 直连、Ctrl+P 代理，仅此应用。":
            "列表中 Ctrl+D 仅为此应用临时直连 30 分钟。",js(row,"process_path"));
        else if(target)snprintf(detail,sizeof detail,"%s（%s） · 所有应用 · 临时 30 分钟，长期可撤销。\r\n%s",
            destination,js(row,"network"),*js(row,"policy_reason")?js(row,"policy_reason"):"未能核实应用身份。");
        else snprintf(detail,sizeof detail,"%s\r\n%s",*js(row,"policy_reason")?js(row,"policy_reason"):js(row,"reason"),js(row,"process_path"));
        size_t used=strlen(detail);
        if(jb(row,"rejected_after_grant"))
            snprintf(detail+used,sizeof detail-used,"\r\n此前已放行该范围，之后核心又记录了拒绝。");
        else if(bound&&jn(row,"display_unattributed_attempts",0)>0)
            snprintf(detail+used,sizeof detail-used,"\r\n另有 %.0f 次尝试未识别到应用，已合并计数。",jn(row,"display_unattributed_attempts",0));
    }
    else if(u->page==1){char destination[320];endpoint(row,destination,sizeof destination);
        const char *context=!strcmp(js(row,"action"),"PROXY")?"跟随 Mihomo 的 Select，不固定出口":"直连，不经过代理";
        snprintf(detail,sizeof detail,"%s（%s） · %s · %s\r\n%s",destination,js(row,"network"),context,
            !jb(row,"applied")?js(row,"application_status"):ready(u)?"规则已加载":"暂不能确认生效",
            jb(row,"unbound")?"适用于所有应用":js(row,"process_path"));}
    else snprintf(detail,sizeof detail,"不参与阻断仍按原规则分流，不等于直连，也不覆盖明确拒绝。\r\n%s\r\n%s%s",js(row,"process_path"),js(row,"identity_status"),
        jb(row,"tracking_review")?" · 此版本需要重新确认许可。":
        jb(row,"tracking_hint")?" · 仅凭安装位置关联的版本需要单独确认许可。":"");
    text(u->detail,detail);
}
static RowRef reference_at(Ui *u,int index){
    RowRef ref={0};
    if(index>=0&&index<u->count){
        snprintf(ref.raw,sizeof ref.raw,"%s",row_id(u->rows[index]));
        snprintf(ref.display,sizeof ref.display,"%s",display_id(u->rows[index]));
    }
    return ref;
}
static int locate(Ui *u,const RowRef *ref){
    if(!*ref->raw&&!*ref->display)return -1;
    int fallback=-1;
    for(int i=0;i<u->count;i++){
        if(*ref->raw&&!strcmp(ref->raw,row_id(u->rows[i])))return i;
        if(*ref->display&&!strcmp(ref->display,display_id(u->rows[i])))fallback=i;
    }
    return fallback;
}
static void capture(Ui *u){
    if(!u->list||u->page<0)return;
    Selection *s=&u->selection[u->page];
    int at=ListView_GetNextItem(u->list,-1,LVNI_SELECTED);
    int top=ListView_GetTopIndex(u->list);RECT r={0};
    *s=(Selection){.index=at,.current=reference_at(u,at)};
    if(at>=0){
        s->below=reference_at(u,at+1);s->above=reference_at(u,at-1);
        s->in_view=at>=top&&at<top+ListView_GetCountPerPage(u->list);
    }
    u->anchor[u->page][0]=0;
    if(top>=0&&top<u->count){snprintf(u->anchor[u->page],160,"%s",display_id(u->rows[top]));ListView_GetItemRect(u->list,top,&r,LVIR_BOUNDS);u->top_pixel[u->page]=r.top;}
    u->horizontal[u->page]=GetScrollPos(u->list,SB_HORZ);
    for(int i=0;i<6;i++)u->widths[u->page][i]=MulDiv(ListView_GetColumnWidth(u->list,i),96,u->dpi);
}
static void restore_view(Ui *u,bool filter_changed){
    ListView_SetItemState(u->list,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
    Selection *s=&u->selection[u->page];
    int anchor=-1,choice=locate(u,&s->current);
    for(int i=0;i<u->count&&*u->anchor[u->page];i++)
        if(!strcmp(display_id(u->rows[i]),u->anchor[u->page])){anchor=i;break;}
    /* New arrivals may reorder the list in the same tick as the receipt.
       Keep the same raw row, then its former neighbors, not the newest row.
       Search and filter changes instead start at the first matching result. */
    bool fallback=choice<0;
    if(fallback&&u->count&&u->page==0){
        if(!filter_changed&&s->index>=0&&(*s->current.raw||*s->current.display)){
            choice=locate(u,&s->below);
            if(choice<0)choice=locate(u,&s->above);
            if(choice<0)choice=s->index<u->count?s->index:u->count-1;
        }
        if(choice<0)choice=0;
    }else if(fallback&&u->count&&!*s->current.display&&!*u->anchor[u->page]&&(u->page!=2||!GetWindowTextLengthW(u->path)))choice=0;
    if(u->page==2&&GetWindowTextLengthW(u->path))choice=-1;
    if(choice>=0)ListView_SetItemState(u->list,choice,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
    ListView_SetSelectionMark(u->list,choice);
    if(anchor>=0&&!filter_changed){
        ListView_EnsureVisible(u->list,anchor,FALSE);RECT r;
        if(ListView_GetItemRect(u->list,anchor,&r,LVIR_BOUNDS))ListView_Scroll(u->list,0,r.top-u->top_pixel[u->page]);
    }
    if(choice>=0&&(fallback||filter_changed||s->in_view))ListView_EnsureVisible(u->list,choice,FALSE);
    ListView_Scroll(u->list,u->horizontal[u->page]-GetScrollPos(u->list,SB_HORZ),0);
}
static const char *result_text(const J *result){
    const char *action=js(result,"action"),*status=js(result,"status"),*error=js(result,"error");
    if(!jb(result,"ok")){
        if(!strcmp(error,"blocked_connection_not_found")||!strcmp(error,"retry_application_to_observe_fresh_connection")||
           !strcmp(error,"exact_observed_scope_required"))
            return "记录已失效或目标信息不足。请在原应用重新连接，再选最新记录。";
        if(!strcmp(error,"application_fingerprint_could_not_be_verified"))
            return "未能核实应用身份。请检查程序路径，在原应用重新连接后重试。";
        if(!strcmp(error,"observed_file_changed_or_unavailable"))
            return "程序文件已变更或暂时无法读取。可重试以核实应用，或选择“所有应用”放行此目标。";
        if(!strcmp(error,"already_covered_by_application"))
            return "这个应用已有豁免。请在原应用重新连接。";
        if(!strcmp(error,"retry_capture_busy_or_unavailable"))return "识别正在进行或当前记录已失效，请稍后重试。";
        if(!strcmp(error,"invalid_parent_domain"))return "无效的域名范围，请重新选择。";
        if(!strcmp(error,"target_only_scope_no_longer_available"))
            return "这条记录的目标范围当前不可用，请查看最新记录。";
        if(!strcmp(error,"permission_capacity_reached"))
            return "许可数量已满。请在连接许可中撤销不再使用的项目后重试。";
        if(!strcmp(error,"route_conflicts_with_existing_permission"))
            return "已有许可使用另一条线路。请到连接许可撤销相冲突的项目后重试。";
        if(!strcmp(error,"existing_permission_must_be_revoked_first"))
            return "这个目标已经有许可。请先在“连接许可”撤销原许可，再更换。";
        if(!strcmp(error,"selected_overseas_route_is_not_verified_proxy"))
            return "Select 未指向可确认的代理。请在 Mihomo 选择代理节点，再重试。";
        if(!strcmp(error,"backend_instance_changed"))
            return "后台已重新启动。请重新选择记录再试。";
        if(!strcmp(error,"permission_publication_not_acknowledged")||!strcmp(error,"live_core_and_permission_health_not_verified")||
           !strcmp(error,"requested_permission_not_applied"))
            return "核心尚未确认规则。请在状态恢复后重试，并在连接许可中核对。";
        if(!strcmp(error,"state_save_pending"))return "保存尚未完成，后台将重试。请到连接许可查看当前状态。";
        return "操作未完成。请检查后台状态并重试。";
    }
    if(!strcmp(status,"state_save_pending")||jb(result,"state_save_pending"))
        return "本次设置已采用，后台正在重试保存。";
    if(!strcmp(status,"existing_persistent_target_applied"))
        return "此目标已有生效的长期许可，适用于所有应用。可在“连接许可”查看或撤销。";
    if(!strcmp(status,"persistent_target_applied"))return "长期许可已生效，适用于所有应用，可在连接许可中撤销。";
    if(!strcmp(status,"identifying"))return "请在 15 秒内重试原操作，捕获新连接以核实应用。";
    if(!strcmp(status,"unbound_exception_applied"))
        return !strncmp(action,"DIRECT",6)?"此目标已临时直连，适用于所有应用，30 分钟后收回。":"此目标已临时代理，适用于所有应用，30 分钟后收回。";
    if(!strcmp(status,"connection_exception_applied"))
        return !strncmp(action,"DIRECT",6)?"直连许可已生效，可以在原应用重新连接。":"代理许可已生效，可以在原应用重新连接。";
    if(!strcmp(status,"kept_blocked"))return "保持阻断，1 天内不再列出这条记录。";
    if(!strcmp(status,"already_absent"))return "这条许可已不存在。";
    if(!strcmp(status,"revoked"))return jb(result,"connections_closed")?"许可已撤销。":"许可已撤销，后台仍在清理已有连接。";
    if(!strcmp(status,"application_participates"))return jb(result,"connections_closed")?"已恢复此应用参与阻断。":"已恢复参与阻断，后台仍在清理已有连接。";
    if(!strcmp(status,"application_exempted"))return "应用已豁免，连接沿用既有分流。";
    if(!strcmp(status,"enabled"))return "已启用许可控制。";
    if(!strcmp(status,"disabled_permissions_withdrawn_preferences_preserved"))return "许可控制已暂停，设置已保留。";
    return "操作已完成。";
}
static void receive_result(Ui *u,const J *snapshot){
    if(!*u->request_id)return;
    J *result=jg(snapshot,"user_command_result");
    if(!result)result=jg(snapshot,"last_command_result");
    if(strcmp(js(result,"request_id"),u->request_id))return;
    char receipt[1024];
    snprintf(receipt,sizeof receipt,"%s%s%s",u->submitted_target,*u->submitted_target?" · ":"",result_text(result));
    text(u->notice,receipt);u->submitted_target[0]=0;u->request_id[0]=0;u->submitted_at=0;
}
static void rebuild(Ui *u){
    if(u->updating)return;
    if(!IsWindowVisible(u->window)){
        if(u->submitted_at){J *latest=cg_snapshot_for_ui(u->g,(uint64_t)jn(u->snapshot,"view_revision",0));receive_result(u,latest);cJSON_Delete(latest);}
        return;
    }
    HWND held=GetCapture();
    if(held&&(held==u->direct||held==u->proxy||held==u->long_direct||held==u->long_proxy||
        held==u->td||held==u->tp||held==u->identify||held==u->target_direct||held==u->target_proxy||held==u->deny||held==u->revoke))return;
    uint64_t revision=(uint64_t)jn(u->snapshot,"view_revision",0);
    J *next=cg_snapshot_for_ui(u->g,revision);if(!next)return;
    bool reused=revision&&revision==(uint64_t)jn(next,"view_revision",0);
    if(reused){const char *names[]={"pending","permissions","configured_permissions","applications"};
        for(unsigned i=0;i<4;i++)jput(next,names[i],cJSON_DetachItemFromObjectCaseSensitive(u->snapshot,names[i]));
    }
    wchar_t query[256];GetWindowTextW(u->search,query,256);
    const char *page=u->page==0?"pending":u->page==1?"configured_permissions":"applications";
    bool filter_changed=u->rendered_page==u->page&&(wcscmp(query,u->rendered_query)||(u->page==0&&u->filter_pending!=u->rendered_pending));
    bool same=u->snapshot&&u->rendered_page==u->page&&!filter_changed&&(reused||cJSON_Compare(jg(u->snapshot,page),jg(next,page),true));
    bool refresh_status=u->page!=0&&(jb(jg(health(u),"route_preview"),"proxy_verified")!=jb(jg(jg(next,"core_health"),"route_preview"),"proxy_verified")||
        jb(health(u),"healthy")!=jb(jg(next,"core_health"),"healthy"));
    if(!same&&u->count)capture(u);u->updating=true;
    J *old=u->snapshot;u->snapshot=next;
    if(!same||!reused){u->count=0;
    char *utf=cg_utf8(query),*filter=utf?cg_lower(utf):NULL;free(utf);
    J *source=jg(next,page);
    for(J *row=source?source->child:NULL;row&&u->count<(int)(sizeof u->rows/sizeof *u->rows);row=row->next){
        if(u->page==0&&(*js(row,"display_parent_id")||(u->filter_pending&&!jb(row,"needs_attention"))))continue;
        if(u->page==1&&!strcmp(js(row,"scope"),"application"))continue;
        bool matches=!filter||!*filter;
        const char *fields[]={js(row,"process"),js(row,"process_path"),js(row,"host"),js(row,"display_process_hint")};
        for(unsigned i=0;i<sizeof fields/sizeof *fields&&!matches;i++){char *lower=cg_lower(fields[i]);matches=lower&&strstr(lower,filter);free(lower);}
        if(u->page==2&&! *query&&!jb(row,"running")&&!jg(row,"fingerprint")&&!jn(row,"blocked_count",0)&&jb(row,"participates")&&!jb(row,"tracking_review"))continue;
        if(matches)u->rows[u->count++]=row;
    }free(filter);
    if(u->page==0&&u->count>1)qsort(u->rows,u->count,sizeof *u->rows,recent_first);}
    if(!same){
        SendMessageW(u->list,WM_SETREDRAW,FALSE,0);
        ListView_SetItemCountEx(u->list,u->count,LVSICF_NOSCROLL|LVSICF_NOINVALIDATEALL);
        restore_view(u,filter_changed);
        SendMessageW(u->list,WM_SETREDRAW,TRUE,0);InvalidateRect(u->list,NULL,FALSE);
    }
    if(same&&refresh_status)InvalidateRect(u->list,NULL,FALSE);
    u->rendered_pending=u->filter_pending;u->rendered_page=u->page;wcscpy(u->rendered_query,query);
    cJSON_Delete(old);u->updating=false;
    if(!u->count&&u->page==0)u->selection[0]=(Selection){.index=-1};
    bool enabled=jb(next,"enabled");text(u->control,enabled?"暂停许可控制":"启用许可控制");
    text(u->health,status_text(u));
    receive_result(u,next);buttons(u);
}
static void columns(Ui *u){
    while(ListView_DeleteColumn(u->list,0)){}
    static const wchar_t *names[3][6]={{L"最近阻断时间",L"软件",L"目标",L"协议",L"状态",L"次数"},
        {L"软件",L"目标 / 范围",L"连接方式",L"有效期",L"状态 / 来源",L"路径"},
        {L"应用",L"参与阻断",L"路径数",L"身份依据",L"最近阻断时间",L"路径"}};
    for(int i=0;i<6;i++){LVCOLUMNW c={0};c.mask=LVCF_TEXT|LVCF_WIDTH|LVCF_SUBITEM;c.pszText=(LPWSTR)names[u->page][i];c.cx=px(u,u->widths[u->page][i]);c.iSubItem=i;ListView_InsertColumn(u->list,i,&c);}
    HWND connection[]={u->td,u->tp,u->range,u->pending_only,u->app_scope,u->target_scope,u->target_direct,u->target_proxy,u->deny};
    for(unsigned i=0;i<sizeof connection/sizeof *connection;i++)visible(connection[i],u->page==0);
    ShowWindow(u->revoke,u->page==1?SW_SHOW:SW_HIDE);
    HWND apps[]={u->participate,u->exempt,u->path};for(unsigned i=0;i<3;i++)ShowWindow(apps[i],u->page==2?SW_SHOW:SW_HIDE);
}
static void switch_page(Ui *u,int page){
    if(page==u->page||page<0||page>=3)return;
    capture(u);GetWindowTextW(u->search,u->queries[u->page],256);
    u->updating=true;u->page=page;u->count=0;
    TabCtrl_SetCurSel(u->nav,page);
    SetWindowTextW(u->search,u->queries[page]);
    ListView_SetItemCountEx(u->list,0,0);columns(u);buttons(u);layout(u);
    u->updating=false;u->layout_dirty=true;rebuild(u);
}
static void command(Ui *u,int id);
/* The only allow shortcuts are temporary, application-bound decisions.
   Never fall back to an all-app target, nor trigger on a held key. */
static bool temporary_key(Ui *u,WPARAM key,bool repeat){
    if(u->page!=0||(key!='D'&&key!='P'))return false;
    if(*u->suffix){text(u->notice,"扩大范围请使用放行按钮。");return true;}
    if(repeat||u->submitted_at||u->quitting)return true;
    int selected_index=ListView_GetNextItem(u->list,-1,LVNI_SELECTED),top=ListView_GetTopIndex(u->list);
    if(selected_index>=0&&(selected_index<top||selected_index>=top+ListView_GetCountPerPage(u->list))){
        ListView_EnsureVisible(u->list,selected_index,FALSE);
        text(u->notice,"已定位到选中的连接。确认后再按一次快捷键。");return true;
    }
    if(!jb(selected(u),"can_allow")){
        text(u->notice,"快捷键仅限已核实的应用，不会自动放行所有应用。");return true;
    }
    command(u,key=='D'?ID_DIRECT:ID_PROXY);return true;
}
static bool shortcut(Ui *u,const MSG *msg){
    if(msg->message!=WM_KEYDOWN||!IsWindowVisible(u->window))return false;
    bool ctrl=(GetKeyState(VK_CONTROL)&0x8000)!=0,shift=(GetKeyState(VK_SHIFT)&0x8000)!=0;
    if(!ctrl&&!shift&&msg->hwnd==u->search&&(msg->wParam==VK_RETURN||msg->wParam==VK_ESCAPE)){
        if(msg->wParam==VK_ESCAPE)SetWindowTextW(u->search,L"");
        SetFocus(u->list);return true;
    }
    if(!ctrl)return false;
    if(!shift&&!(GetKeyState(VK_MENU)&0x8000)&&msg->hwnd==u->list&&GetFocus()==u->list&&
       temporary_key(u,msg->wParam,(msg->lParam&(1L<<30))!=0))return true;
    if(msg->wParam==VK_TAB){
        switch_page(u,(u->page+((GetKeyState(VK_SHIFT)&0x8000)?2:1))%3);
        SetFocus(u->list);return true;
    }
    if(msg->wParam>='1'&&msg->wParam<='3'){switch_page(u,(int)msg->wParam-'1');SetFocus(u->list);return true;}
    if(msg->wParam=='F'){SetFocus(u->search);SendMessageW(u->search,EM_SETSEL,0,-1);return true;}
    return false;
}
static void save_layout(Ui *u){
    if(!u->list)return;capture(u);normal_bounds(u);
    J *j=cJSON_CreateObject();jnum(j,"version",2);jnum(j,"page",u->page);jbool(j,"maximized",u->maximized);jnum(j,"dpi",u->normal_dpi);
    J *size=cJSON_CreateArray();cJSON_AddItemToArray(size,cJSON_CreateNumber(u->normal_width));cJSON_AddItemToArray(size,cJSON_CreateNumber(u->normal_height));jput(j,"client_size_dip",size);
    J *bounds=cJSON_CreateArray();int edges[]={u->normal.left,u->normal.top,u->normal.right,u->normal.bottom};
    for(int i=0;i<4;i++)cJSON_AddItemToArray(bounds,cJSON_CreateNumber(edges[i]));jput(j,"bounds",bounds);J *widths=cJSON_CreateArray();
    for(int p=0;p<3;p++){J *row=cJSON_CreateArray();for(int c=0;c<6;c++)cJSON_AddItemToArray(row,cJSON_CreateNumber(u->widths[p][c]));cJSON_AddItemToArray(widths,row);}jput(j,"columns",widths);
    cg_root_save(u->g,L"native-ui-layout.json",j);cJSON_Delete(j);u->layout_dirty=false;
}
static void ui_state(Ui *u,bool stopped){
    J *j=cJSON_CreateObject();jstr(j,"runtime","native-c-win32");jstr(j,"runtime_version",CG_VERSION);jnum(j,"layout_version",CG_UI_LAYOUT_VERSION);jnum(j,"pid",u->g->pid);jnum(j,"ui_pid",u->g->pid);jnum(j,"heartbeat_epoch",cg_now());
    jnum(j,"dpi",u->dpi);jnum(j,"font_line_dip",u->line_height);jnum(j,"normal_client_width_dip",u->normal_width);jnum(j,"normal_client_height_dip",u->normal_height);
    jstr(j,"icon","shield-route-v1");jbool(j,"icons_loaded",u->icon_large&&u->icon_small&&u->icon_tray);
    SYSTEMTIME now;GetSystemTime(&now);char stamp[64];snprintf(stamp,sizeof stamp,"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",now.wYear,now.wMonth,now.wDay,now.wHour,now.wMinute,now.wSecond,now.wMilliseconds);jstr(j,"heartbeat",stamp);
    char created[32];snprintf(created,sizeof created,"%llu",(unsigned long long)u->g->created_filetime);jstr(j,"ui_created_filetime",created);jstr(j,"instance",u->g->instance);jstr(j,"ui_instance",u->g->instance);jstr(j,"bound_backend_instance",u->g->instance);jbool(j,"ready",!stopped);jbool(j,"ui_exiting",stopped);jbool(j,"visible",IsWindowVisible(u->window));jbool(j,"single_process",true);jbool(j,"automatic_notifications",false);
    /* The UI heartbeat remains in-memory and independent of disk/controller
       stalls. The existing backend writes the latest status, with one bounded
       slot rather than an accumulating message queue. */
    if(stopped){cg_root_status(u->g,L"ui-state.redacted.json",j);cJSON_Delete(j);}else cg_post_ui_status(u->g,j);
}
static void latest_row(Ui *u){
    if(u->page||!u->count)return;
    u->updating=true;u->selection[0]=(Selection){0};u->anchor[0][0]=0;
    restore_view(u,true);u->updating=false;buttons(u);
}
static void show(Ui *u){
    bool reopen=!IsWindowVisible(u->window);
    if(reopen)u->scope_id[0]=u->suffix[0]=0;
    ShowWindow(u->window,u->maximized?SW_SHOWMAXIMIZED:SW_RESTORE);SetForegroundWindow(u->window);rebuild(u);
    if(reopen)latest_row(u);
    if(IsWindowVisible(u->window)&&!InterlockedExchange(&u->g->ui_route_visible,1))SetEvent(u->g->wake);
    if(u->page==0&&GetActiveWindow()==u->window)SetFocus(u->list);
    if(u->count>0&&!selected(u)&&ListView_GetTopIndex(u->list)==0&&(u->page!=2||!GetWindowTextLengthW(u->path))){
        ListView_SetItemState(u->list,0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        ListView_SetSelectionMark(u->list,0);
    }
}
static void send_request(Ui *u,J *request){
    char id[33];cg_random(id);
    jstr(request,"request_id",id);jstr(request,"backend_instance",u->g->instance);jnum(request,"created",cg_now());jnum(request,"version",1);
    char *s=cJSON_PrintUnformatted(request);
    if(s&&cg_queue_command(u->g,s)){
        snprintf(u->request_id,sizeof u->request_id,"%s",id);
        u->submitted_at=GetTickCount64();
        u->submitted_target[0]=0;
        J *row=selected(u);
        if(u->page==0&&row&&*js(request,"id")&&!strcmp(row_id(row),js(request,"id"))){
            endpoint(row,u->submitted_target,sizeof u->submitted_target);
            if(*js(request,"suffix_host"))snprintf(u->submitted_target,sizeof u->submitted_target,"%s 及子域",js(request,"suffix_host"));
            /* Return keyboard ownership before disabling the clicked button.
               A delayed receipt must never steal focus from a new search. */
            if(GetActiveWindow()==u->window&&IsWindowVisible(u->window)&&GetFocus()!=u->list)
                SetFocus(u->list);
        }
        text(u->notice,!strcmp(js(request,"action"),"DENY")?"正在保留阻断并静默 1 天…":"已提交，正在等待后台确认…");
    }else text(u->notice,"操作未能提交，请重试。");
    cJSON_free(s);cJSON_Delete(request);buttons(u);
}
static void command(Ui *u,int id){
    if(id==ID_TRAY_OPEN){show(u);return;}
    if(id==ID_TRAY_EXIT){if(!u->quitting){u->quitting=true;save_layout(u);SetEvent(u->g->stop);text(u->notice,"正在收回许可并退出…");buttons(u);}return;}
    if(u->submitted_at||u->quitting)return;
    J *request=cJSON_CreateObject(),*row=selected(u);
    if(id==ID_CONTROL||id==ID_TRAY_CONTROL){J *live=cg_snapshot(u->g);jstr(request,"action","SET_CONTROL");jbool(request,"enabled",!jb(live,"enabled"));cJSON_Delete(live);}
    else if(u->page==2&&(id==ID_PARTICIPATE||id==ID_EXEMPT)){
        if(id==ID_EXEMPT&&!proxy_ready(u)){cJSON_Delete(request);text(u->notice,"请先在 Mihomo 核实规则模式和 Select 的代理节点。");return;}
        wchar_t path[CG_PATH];GetWindowTextW(u->path,path,CG_PATH);char *utf=cg_utf8(path);const char *target=utf&&*utf?utf:row?js(row,"process_path"):"";
        if(!cg_exact_executable(target)){free(utf);cJSON_Delete(request);text(u->notice,"请选择应用，或输入完整的 exe 路径。");return;}
        jstr(request,"action","SET_APP_PARTICIPATION");jstr(request,"process_path",target);jbool(request,"participates",id==ID_PARTICIPATE);free(utf);
    }else if(row&&!u->page&&id==ID_IDENTIFY){
        jstr(request,"action","IDENTIFY");jstr(request,"id",row_id(row));
    }else if(row&&u->page==0&&id>=ID_DIRECT&&id<=ID_TLONG_P){
        bool remember=false;
        const char *action=cg_ui_grant_action(id,jb(row,"can_allow"),jb(row,"can_allow_target"),&remember);
        if(!ready(u)||!action){
            cJSON_Delete(request);text(u->notice,"此记录当前无法放行，请查看选中记录的说明。");return;
        }
        if(!strncmp(action,"PROXY",5)&&!proxy_ready(u)){
            cJSON_Delete(request);text(u->notice,"请在 Mihomo 的 Select 中选择代理节点，不会改用直连。");return;
        }
        jstr(request,"action",action);
        jstr(request,"id",row_id(row));jbool(request,"remember",remember);if(*u->suffix)jstr(request,"suffix_host",u->suffix);
    }else if(row&&((u->page==0&&id==ID_DENY&&jb(row,"needs_attention"))||(u->page==1&&id==ID_REVOKE))){
        jstr(request,"action",id==ID_DENY?"DENY":"REVOKE");jstr(request,"id",row_id(row));
    }else{cJSON_Delete(request);return;}send_request(u,request);
}
static void tray_menu(Ui *u){
    J *live=cg_snapshot(u->g);bool enabled=jb(live,"enabled");cJSON_Delete(live);
    POINT p;GetCursorPos(&p);u->menu_dpi=(int)cg_ui_monitor_dpi(MonitorFromPoint(p,MONITOR_DEFAULTTONEAREST));u->menu_font=cg_ui_font((UINT)u->menu_dpi,&u->menu_line);
    const wchar_t *labels[]={L"打开阻断器",enabled?L"暂停许可控制":L"启用许可控制",L"收回许可并退出"};UINT ids[]={ID_TRAY_OPEN,ID_TRAY_CONTROL,ID_TRAY_EXIT};
    HMENU menu=CreatePopupMenu();
    if(!menu){if(u->menu_font){DeleteObject(u->menu_font);u->menu_font=NULL;}return;}
    for(int i=0;i<3;i++){
        if(i==2)AppendMenuW(menu,MF_SEPARATOR,0,NULL);
        TrayItem *item=&u->menu_items[i];item->label=labels[i];item->accessible.dwMSAASignature=MSAA_MENU_SIG;item->accessible.cchWText=(DWORD)wcslen(labels[i]);item->accessible.pszWText=(LPWSTR)labels[i];
        AppendMenuW(menu,MF_OWNERDRAW|((i==1&&(u->submitted_at||u->quitting))?MF_GRAYED:0),ids[i],(LPCWSTR)item);
    }
    SetForegroundWindow(u->window);int id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,p.x,p.y,0,u->window,NULL);DestroyMenu(menu);if(u->menu_font){DeleteObject(u->menu_font);u->menu_font=NULL;}PostMessageW(u->window,WM_NULL,0,0);if(id)command(u,id);
}
static LRESULT CALLBACK window_proc(HWND h,UINT m,WPARAM w,LPARAM l){
    Ui *u=(Ui *)GetWindowLongPtrW(h,GWLP_USERDATA);
    if(m==WM_NCCREATE){u=((CREATESTRUCTW *)l)->lpCreateParams;u->window=h;SetWindowLongPtrW(h,GWLP_USERDATA,(LONG_PTR)u);}
    if(!u)return DefWindowProcW(h,m,w,l);
    if(u->taskbar_created&&m==u->taskbar_created){icons(u,false);Shell_NotifyIconW(NIM_ADD,&u->tray);Shell_NotifyIconW(NIM_SETVERSION,&u->tray);return 0;}
    switch(m){
    case WM_CREATE:{
        u->dpi=(int)GetDpiForWindow(h);font(u);
        u->nav=control(u,WC_TABCONTROLW,L"",TCS_BUTTONS|TCS_SINGLELINE|TCS_FIXEDWIDTH|WS_TABSTOP,ID_NAV);
        const wchar_t *tabs[]={L"最近阻断",L"连接许可",L"应用设置"};for(int i=0;i<3;i++){TCITEMW item={0};item.mask=TCIF_TEXT;item.pszText=(LPWSTR)tabs[i];TabCtrl_InsertItem(u->nav,i,&item);}TabCtrl_SetCurSel(u->nav,u->page);
        u->search=control(u,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,ID_SEARCH);SendMessageW(u->search,EM_SETCUEBANNER,TRUE,(LPARAM)L"搜索应用、目标或路径");
        u->pending_only=control(u,L"BUTTON",L"只看待处理",BS_AUTOCHECKBOX|WS_TABSTOP,ID_PENDING_ONLY);
        u->control=control(u,L"BUTTON",L"正在核验",BS_PUSHBUTTON|WS_TABSTOP,ID_CONTROL);
        u->health=control(u,L"STATIC",L"正在连接后台并核验规则…",SS_LEFT|SS_NOPREFIX|SS_ENDELLIPSIS,0);
        u->list=control(u,WC_LISTVIEWW,L"",WS_BORDER|WS_TABSTOP|LVS_REPORT|LVS_OWNERDATA|LVS_SINGLESEL|LVS_SHOWSELALWAYS|LVS_SHAREIMAGELISTS,ID_LIST);
        ListView_SetExtendedListViewStyle(u->list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_INFOTIP);SetWindowTheme(u->list,L"Explorer",NULL);
        u->detail=control(u,L"STATIC",L"",SS_LEFT|SS_NOPREFIX,0);u->notice=control(u,L"STATIC",L"",SS_LEFT|SS_NOPREFIX|SS_ENDELLIPSIS,0);
        u->app_scope=control(u,L"STATIC",L"仅此应用",SS_LEFT|SS_CENTERIMAGE,0);
        u->app_note=control(u,L"STATIC",L"",SS_LEFT|SS_CENTERIMAGE|SS_NOPREFIX,0);
        u->direct=control(u,L"BUTTON",L"临时直连",BS_PUSHBUTTON|WS_TABSTOP,ID_DIRECT);u->proxy=control(u,L"BUTTON",L"临时代理",BS_PUSHBUTTON|WS_TABSTOP,ID_PROXY);
        u->long_direct=control(u,L"BUTTON",L"长期直连",BS_PUSHBUTTON|WS_TABSTOP,ID_LONG_DIRECT);u->long_proxy=control(u,L"BUTTON",L"长期代理",BS_PUSHBUTTON|WS_TABSTOP,ID_LONG_PROXY);
        u->td=control(u,L"BUTTON",L"长期直连",BS_PUSHBUTTON|WS_TABSTOP,ID_TLONG_D);
        u->tp=control(u,L"BUTTON",L"长期代理",BS_PUSHBUTTON|WS_TABSTOP,ID_TLONG_P);
        u->identify=control(u,L"BUTTON",L"重新识别",BS_PUSHBUTTON|WS_TABSTOP,ID_IDENTIFY);
        u->range=control(u,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,ID_RANGE);
        SendMessageW(u->range,CB_SETDROPPEDWIDTH,px(u,500),0);
        u->target_scope=control(u,L"STATIC",L"所有应用",SS_LEFT|SS_CENTERIMAGE,0);
        u->target_direct=control(u,L"BUTTON",L"临时直连",BS_PUSHBUTTON|WS_TABSTOP,ID_TARGET_DIRECT);
        u->target_proxy=control(u,L"BUTTON",L"临时代理",BS_PUSHBUTTON|WS_TABSTOP,ID_TARGET_PROXY);
        u->deny=control(u,L"BUTTON",L"保持阻断",BS_PUSHBUTTON|WS_TABSTOP,ID_DENY);
        u->revoke=control(u,L"BUTTON",L"撤销许可",BS_PUSHBUTTON|WS_TABSTOP,ID_REVOKE);
        u->path=control(u,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,ID_PATH);SendMessageW(u->path,EM_SETCUEBANNER,TRUE,(LPARAM)L"可输入完整 exe 路径，或选择列表中的应用");
        u->participate=control(u,L"BUTTON",L"参与阻断",BS_PUSHBUTTON|WS_TABSTOP,ID_PARTICIPATE);u->exempt=control(u,L"BUTTON",L"不参与阻断",BS_PUSHBUTTON|WS_TABSTOP,ID_EXEMPT);font(u);columns(u);layout(u);buttons(u);
        u->tray.cbSize=sizeof u->tray;u->tray.hWnd=h;u->tray.uID=1;u->tray.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP;u->tray.uCallbackMessage=TRAY_MESSAGE;wcscpy(u->tray.szTip,L"阻断器");icons(u,false);Shell_NotifyIconW(NIM_ADD,&u->tray);u->tray.uVersion=NOTIFYICON_VERSION_4;Shell_NotifyIconW(NIM_SETVERSION,&u->tray);
        SetTimer(h,1,1000,NULL);InterlockedExchange64(&u->g->ui_tick,(LONG64)GetTickCount64());InterlockedExchange(&u->g->ui_ready,1);return 0;
    }
    case WM_SHOWWINDOW:
        if(!InterlockedExchange(&u->g->ui_route_visible,w?1:0)&&w)SetEvent(u->g->wake);
        break;
    case WM_TIMER:{
        InterlockedExchange64(&u->g->ui_tick,(LONG64)GetTickCount64());ui_state(u,false);if(u->layout_dirty)save_layout(u);
        if(IsWindowVisible(h)&&u->snapshot&&!current_sample(u)){
            text(u->health,status_text(u));buttons(u);
        }
        if(u->submitted_at&&GetTickCount64()-u->submitted_at>=30000){
            rebuild(u);
            if(u->submitted_at){u->submitted_at=0;text(u->notice,"尚未收到回执。请先核对连接许可或应用状态，再决定是否重试。");buttons(u);}
        }
        wchar_t path[CG_PATH];cg_join(path,u->g->root,L"show-prompt.request");if(cg_exists(path)){DeleteFileW(path);show(u);}return 0;
    }
    case CG_CHANGED:rebuild(u);return 0;
    case WM_APP+42:DestroyWindow(h);return 0;
    case TRAY_MESSAGE:if(LOWORD(l)==WM_CONTEXTMENU||LOWORD(l)==WM_RBUTTONUP)tray_menu(u);else if(LOWORD(l)==NIN_SELECT||LOWORD(l)==WM_LBUTTONDBLCLK)show(u);return 0;
    case WM_SIZE:if(w==SIZE_MINIMIZED){ShowWindow(h,SW_HIDE);return 0;}u->maximized=w==SIZE_MAXIMIZED;layout(u);normal_bounds(u);u->layout_dirty=true;return 0;
    case WM_MOVE:normal_bounds(u);u->layout_dirty=true;return 0;
    case WM_DPICHANGED:{
        capture(u);int previous=u->dpi;u->updating=true;u->changing_dpi=true;u->dpi=HIWORD(w);
        for(int p=0;p<3;p++){u->top_pixel[p]=MulDiv(u->top_pixel[p],u->dpi,previous);u->horizontal[p]=MulDiv(u->horizontal[p],u->dpi,previous);}
        font(u);icons(u,true);RECT *r=(RECT *)l;SetWindowPos(h,NULL,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOZORDER|SWP_NOACTIVATE);
        for(int c=0;c<6;c++)ListView_SetColumnWidth(u->list,c,px(u,u->widths[u->page][c]));
        layout(u);restore_view(u,false);u->updating=false;u->changing_dpi=false;normal_bounds(u);u->layout_dirty=true;InvalidateRect(h,NULL,FALSE);return 0;
    }
    case WM_SETTINGCHANGE:case WM_FONTCHANGE:
        capture(u);u->updating=true;font(u);icons(u,true);layout(u);restore_view(u,false);u->updating=false;InvalidateRect(h,NULL,FALSE);return 0;
    case WM_GETMINMAXINFO:{
        MINMAXINFO *info=(MINMAXINFO *)l;MONITORINFO monitor={0};monitor.cbSize=sizeof monitor;
        if(GetMonitorInfoW(MonitorFromWindow(h,MONITOR_DEFAULTTONEAREST),&monitor)){
            RECT b=cg_ui_window_bounds(monitor.rcWork,NULL,CG_UI_MIN_WIDTH,CG_UI_MIN_HEIGHT,(UINT)u->dpi);
            info->ptMinTrackSize.x=b.right-b.left;info->ptMinTrackSize.y=b.bottom-b.top;
        }return 0;
    }
    case WM_MEASUREITEM:{
        MEASUREITEMSTRUCT *item=(MEASUREITEMSTRUCT *)l;if(item->CtlType!=ODT_MENU||!item->itemData)break;
        TrayItem *entry=(TrayItem *)item->itemData;HDC dc=CreateCompatibleDC(NULL);SIZE size={0};HGDIOBJ old=SelectObject(dc,u->menu_font?u->menu_font:u->font);GetTextExtentPoint32W(dc,entry->label,(int)wcslen(entry->label),&size);SelectObject(dc,old);DeleteDC(dc);
        item->itemWidth=(UINT)(size.cx+MulDiv(40,u->menu_dpi,96));item->itemHeight=(UINT)(u->menu_line+MulDiv(14,u->menu_dpi,96));return TRUE;
    }
    case WM_DRAWITEM:{
        DRAWITEMSTRUCT *item=(DRAWITEMSTRUCT *)l;if(item->CtlType!=ODT_MENU||!item->itemData)break;
        TrayItem *entry=(TrayItem *)item->itemData;bool selected=(item->itemState&ODS_SELECTED)!=0;
        int saved=SaveDC(item->hDC);FillRect(item->hDC,&item->rcItem,GetSysColorBrush(selected?COLOR_HIGHLIGHT:COLOR_MENU));SetBkMode(item->hDC,TRANSPARENT);
        SetTextColor(item->hDC,GetSysColor((item->itemState&ODS_DISABLED)?COLOR_GRAYTEXT:selected?COLOR_HIGHLIGHTTEXT:COLOR_MENUTEXT));SelectObject(item->hDC,u->menu_font?u->menu_font:u->font);
        RECT text=item->rcItem;text.left+=MulDiv(20,u->menu_dpi,96);DrawTextW(item->hDC,entry->label,-1,&text,DT_SINGLELINE|DT_VCENTER|DT_LEFT|DT_NOPREFIX);
        if((item->itemState&ODS_FOCUS)&&!(item->itemState&ODS_NOFOCUSRECT))DrawFocusRect(item->hDC,&item->rcItem);RestoreDC(item->hDC,saved);return TRUE;
    }
    case WM_COMMAND:
        if(LOWORD(w)==ID_RANGE&&HIWORD(w)==CBN_SELCHANGE){
            int index=(int)SendMessageW(u->range,CB_GETCURSEL,0,0);
            const char *p=js(selected(u),"host");
            for(int i=1;i<index&&p;i++){p=strchr(p,'.');if(p)p++;}
            snprintf(u->suffix,sizeof u->suffix,"%s",index>0&&p?p:"");
            return 0;
        }
        if(HIWORD(w)==EN_CHANGE&&LOWORD(w)==ID_SEARCH)rebuild(u);
        else if(HIWORD(w)==EN_CHANGE&&LOWORD(w)==ID_PATH&&!u->updating){
            if(GetWindowTextLengthW(u->path))ListView_SetItemState(u->list,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
            buttons(u);
        }else if(HIWORD(w)==BN_CLICKED&&LOWORD(w)==ID_PENDING_ONLY){
            u->filter_pending=Button_GetCheck(u->pending_only)==BST_CHECKED;
            rebuild(u);SetFocus(u->list);
        }else if(HIWORD(w)==BN_CLICKED)command(u,LOWORD(w));
        return 0;
    case WM_NOTIFY:{
        NMHDR *n=(NMHDR *)l;
        if(n->hwndFrom==u->nav&&n->code==TCN_SELCHANGE){switch_page(u,TabCtrl_GetCurSel(u->nav));return 0;}
        if(n->hwndFrom==u->list&&n->code==LVN_GETDISPINFOW){NMLVDISPINFOW *d=(NMLVDISPINFOW *)l;if((d->item.mask&LVIF_TEXT)&&d->item.iItem>=0&&d->item.iItem<u->count){char value[4096];cell(u,u->rows[d->item.iItem],d->item.iSubItem,value);wchar_t *v=cg_wide(value);if(v){lstrcpynW(d->item.pszText,v,d->item.cchTextMax);free(v);}}return 0;}
        if(n->hwndFrom==u->list&&n->code==LVN_ITEMCHANGED&&!u->updating){
            if(u->page==2&&selected(u)&&GetWindowTextLengthW(u->path))SetWindowTextW(u->path,L"");
            buttons(u);return 0;
        }
        if(n->hwndFrom==ListView_GetHeader(u->list)&&(n->code==HDN_ENDTRACKW||n->code==HDN_ENDTRACKA)){u->layout_dirty=true;return 0;}
        break;
    }
    case WM_CLOSE:save_layout(u);ShowWindow(h,SW_HIDE);return 0;
    case WM_QUERYENDSESSION:SetEvent(u->g->stop);return TRUE;
    case WM_DESTROY:InterlockedExchange(&u->g->ui_route_visible,0);KillTimer(h,1);InterlockedExchange(&u->g->ui_ready,0);ui_state(u,true);Shell_NotifyIconW(NIM_DELETE,&u->tray);PostQuitMessage(0);return 0;
    }
    return DefWindowProcW(h,m,w,l);
}
int cg_ui(Guard *g,bool visible){
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX common={sizeof common,ICC_LISTVIEW_CLASSES|ICC_TAB_CLASSES};InitCommonControlsEx(&common);
    Ui *u=calloc(1,sizeof *u);if(!u)return 2;u->g=g;u->dpi=96;u->taskbar_created=RegisterWindowMessageW(L"TaskbarCreated");
    J *saved=cg_root_load(g,L"native-ui-layout.json");RECT previous;POINT cursor={0};GetCursorPos(&cursor);
    HMONITOR monitor=cg_ui_saved_bounds(saved,&previous)?MonitorFromRect(&previous,MONITOR_DEFAULTTONEAREST):MonitorFromPoint(cursor,MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO screen={0};screen.cbSize=sizeof screen;GetMonitorInfoW(monitor,&screen);u->dpi=(int)cg_ui_monitor_dpi(monitor);
    UiPreferences preferences;cg_ui_preferences(saved,screen.rcWork,(UINT)u->dpi,&preferences);cJSON_Delete(saved);
    u->page=preferences.page;u->maximized=preferences.maximized;memcpy(u->widths,preferences.widths,sizeof u->widths);
    RECT bounds=preferences.bounds;u->normal=bounds;u->normal_width=preferences.client_width;u->normal_height=preferences.client_height;u->normal_dpi=u->dpi;
    WNDCLASSEXW cls={0};cls.cbSize=sizeof cls;cls.lpfnWndProc=window_proc;cls.hInstance=GetModuleHandleW(NULL);cls.hCursor=LoadCursorW(NULL,IDC_ARROW);cls.hIcon=LoadIconW(cls.hInstance,MAKEINTRESOURCEW(CG_ICON_APP));cls.hIconSm=(HICON)LoadImageW(cls.hInstance,MAKEINTRESOURCEW(CG_ICON_APP),IMAGE_ICON,GetSystemMetricsForDpi(SM_CXSMICON,(UINT)u->dpi),GetSystemMetricsForDpi(SM_CYSMICON,(UINT)u->dpi),LR_SHARED);cls.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);cls.lpszClassName=L"ConnectionGuardNativeC_v1";RegisterClassExW(&cls);
    bool maximized=u->maximized;HWND h=CreateWindowExW(0,cls.lpszClassName,L"阻断器",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,bounds.left,bounds.top,bounds.right-bounds.left,bounds.bottom-bounds.top,NULL,NULL,cls.hInstance,u);u->maximized=maximized;
    if(!h){if(u->row_height)ImageList_Destroy(u->row_height);if(u->font)DeleteObject(u->font);icons_free(u);free(u);return 2;}g->window=h;normal_bounds(u);u->layout_dirty=true;
    g->worker=CreateThread(NULL,0,cg_backend_thread,g,0,NULL);if(!g->worker){DestroyWindow(h);if(u->row_height)ImageList_Destroy(u->row_height);if(u->font)DeleteObject(u->font);icons_free(u);free(u);return 2;}
    if(visible)show(u);MSG message;while(GetMessageW(&message,NULL,0,0)>0){if(!shortcut(u,&message)&&!IsDialogMessageW(h,&message)){TranslateMessage(&message);DispatchMessageW(&message);}}
    SetEvent(g->stop);WaitForSingleObject(g->worker,INFINITE);g->window=NULL;cJSON_Delete(u->snapshot);if(u->row_height)ImageList_Destroy(u->row_height);if(u->font)DeleteObject(u->font);icons_free(u);free(u);return 0;
}
