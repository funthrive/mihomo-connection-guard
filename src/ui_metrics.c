#include "ui_metrics.h"
#include <shellscalingapi.h>

static int larger(int a,int b){return a>b?a:b;}
static int smaller(int a,int b){return a<b?a:b;}
static UiRect box(int x,int y,int w,int h){UiRect r={x,y,larger(0,w),larger(0,h)};return r;}
static int CALLBACK font_found(const LOGFONTW *font,const TEXTMETRICW *metric,DWORD type,LPARAM result){
    (void)font;(void)metric;(void)type;*(bool *)result=true;return 0;
}
HFONT cg_ui_font(UINT dpi,int *line_height){
    if(!dpi)dpi=96;
    NONCLIENTMETRICSW metrics={0};metrics.cbSize=sizeof metrics;
    if(!SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS,sizeof metrics,&metrics,0,dpi)){
        metrics.lfMessageFont.lfHeight=-MulDiv(10,(int)dpi,72);
        lstrcpynW(metrics.lfMessageFont.lfFaceName,L"Segoe UI",LF_FACESIZE);
    }
    LOGFONTW font=metrics.lfMessageFont;
    font.lfHeight=-larger(abs(font.lfHeight),MulDiv(10,(int)dpi,72));
    font.lfWidth=0;font.lfWeight=FW_NORMAL;font.lfItalic=font.lfUnderline=font.lfStrikeOut=0;
    font.lfCharSet=DEFAULT_CHARSET;font.lfQuality=CLEARTYPE_QUALITY;
    HDC dc=CreateCompatibleDC(NULL);bool found=false;
    if(dc){LOGFONTW query={0};query.lfCharSet=DEFAULT_CHARSET;lstrcpynW(query.lfFaceName,L"Microsoft YaHei UI",LF_FACESIZE);EnumFontFamiliesExW(dc,&query,font_found,(LPARAM)&found,0);}
    if(found)lstrcpynW(font.lfFaceName,L"Microsoft YaHei UI",LF_FACESIZE);
    HFONT result=CreateFontIndirectW(&font);TEXTMETRICW measured={0};
    if(dc){HGDIOBJ previous=SelectObject(dc,result?result:GetStockObject(DEFAULT_GUI_FONT));GetTextMetricsW(dc,&measured);SelectObject(dc,previous);DeleteDC(dc);}
    if(line_height)*line_height=measured.tmHeight>0?measured.tmHeight:abs(font.lfHeight)+MulDiv(4,(int)dpi,96);
    return result;
}
UINT cg_ui_monitor_dpi(HMONITOR monitor){
    UINT x=0,y=0;if(monitor&&SUCCEEDED(GetDpiForMonitor(monitor,MDT_EFFECTIVE_DPI,&x,&y))&&x)return x;
    x=GetDpiForSystem();return x?x:96;
}
const char *cg_ui_grant_action(int button,bool bound,bool target,bool *remember){
    *remember=button==ID_LONG_DIRECT||button==ID_LONG_PROXY||button==ID_TLONG_D||button==ID_TLONG_P;
    switch(button){
        case ID_DIRECT:case ID_LONG_DIRECT:return bound?"DIRECT":NULL;
        case ID_PROXY:case ID_LONG_PROXY:return bound?"PROXY":NULL;
        case ID_TLONG_D:case ID_TARGET_DIRECT:return target?"DIRECT_UNBOUND":NULL;
        case ID_TLONG_P:case ID_TARGET_PROXY:return target?"PROXY_UNBOUND":NULL;
        default:return NULL;
    }
}
void cg_ui_layout(int w,int h,int line,UiLayout *o){
    const int margin=16,gap=12;
    line=larger(16,line);int control=larger(32,line+12),nav=larger(350,line*14+64),toggle=larger(160,line*8+24);
    int pending_width=larger(114,line*5+24);
    bool compact=w<margin*2+nav+toggle+gap*3+pending_width+160;
    o->control_height=control;
    o->nav=box(margin,margin,nav,control);
    o->control=box(w-margin-toggle,margin,toggle,control);
    if(compact)o->nav.w=smaller(nav,larger(0,o->control.x-gap-margin));
    int top=margin+control+gap;
    if(compact){o->search=box(margin,top,w-margin*2,control);top+=control+gap;}
    else o->search=box(margin+nav+gap,margin,w-margin*2-nav-toggle-gap*2,control);
    o->pending_only=box(o->search.x+o->search.w-pending_width,o->search.y,pending_width,control);
    o->health=box(margin,top,w-margin*2,larger(24,line+4));top+=o->health.h+gap;
    o->notice=box(margin,h-margin-larger(24,line+4),w-margin*2,larger(24,line+4));
    int inner=w-margin*2,app_button=larger(132,line*7+24);
    bool wrap_path=app_button*2+gap*2+200>inner;
    int bottom=o->notice.y-gap-control,actions=bottom-control-gap;
    int detail=smaller(line*3,larger(line,actions-gap*2-top-96));
    o->detail=box(margin,actions-gap-detail,inner,detail);
    o->list=box(margin,top,inner,o->detail.y-gap-top);
    int endpoint=smaller(inner/3,larger(254,line*10+68));
    int identify=smaller(inner/6,larger(100,line*4+14));
    o->endpoint=box(margin,actions,endpoint,control);
    o->identify=box(w-margin-identify,actions,identify,control);
    o->range=box(margin+endpoint+gap,actions,inner-endpoint-identify-2*gap,control);
    int button=smaller(inner/7,larger(92,line*3+18));
    int mute=smaller(inner/6,larger(100,line*4+14));
    int duration=smaller(inner/4,larger(168,line*7+32));
    o->deny=box(w-margin-mute,bottom,mute,control);
    o->proxy=box(o->deny.x-gap-button,bottom,button,control);
    o->direct=box(o->proxy.x-gap-button,bottom,button,control);
    o->duration=box(o->direct.x-gap-duration,bottom,duration,control);
    o->scope=box(margin,bottom,o->duration.x-gap-margin,control);
    o->latest=box(w-margin-120,o->health.y,120,o->health.h);
    o->revoke=box(margin,bottom,larger(120,button),control);
    o->exempt=box(w-margin-app_button,bottom,app_button,control);
    o->participate=box(o->exempt.x-gap-app_button,bottom,app_button,control);
    o->path=box(margin,bottom-(wrap_path?control+gap:0),wrap_path?w-margin*2:o->participate.x-gap-margin,control);
}
/* Each group has fixed outside edges. A change in endpoint count cannot
   move either grant button or the duration toggle under the pointer. */
static void segment_pair(UiRect *out,int first,UiRect area,bool single){
    int half=(area.w-3)/2;
    out[first-SEG_APP]=box(area.x,area.y,single?area.w:half,area.h);
    if(!single)out[first-SEG_APP+1]=box(area.x+half+3,area.y,area.w-half-3,area.h);
}
static UiRect page_edges(UiRect *out,int first,UiRect area){
    int w=smaller(30,area.w/6);
    out[first-SEG_APP]=box(area.x,area.y,w,area.h);
    out[first-SEG_APP+1]=box(area.x+area.w-w,area.y,w,area.h);
    return box(area.x+w+3,area.y,area.w-2*(w+3),area.h);
}
void cg_segment_rects(const UiLayout *l,UiRect out[SEG_COUNT],bool single_app,int domains,int ports){
    memset(out,0,sizeof(UiRect)*SEG_COUNT);
    segment_pair(out,SEG_APP,l->scope,single_app);
    segment_pair(out,SEG_TEMP,l->duration,false);
    UiRect sockets=l->endpoint;
    if(ports>2)sockets=page_edges(out,SEG_PREV_PORT,sockets);
    segment_pair(out,SEG_PORT_A,sockets,ports<2);
    UiRect area=l->range;
    if(domains>2)area=page_edges(out,SEG_PREV_DOMAIN,area);
    int n=domains>1?3:domains==1?2:1;
    int width=(area.w-(n-1)*3)/n;
    for(int i=0;i<n;i++){
        int x=area.x+(width+3)*i;
        int id=i==0?SEG_EXACT:i==n-1?SEG_TREE:SEG_PARENT;
        out[id-SEG_APP]=box(x,area.y,i==n-1?area.x+area.w-x:width,area.h);
    }
}
RECT cg_ui_window_bounds(RECT work,const RECT *position,int cw,int ch,UINT dpi){
    if(!dpi)dpi=96;
    RECT frame={0,0,MulDiv(larger(CG_UI_MIN_WIDTH,cw),(int)dpi,96),MulDiv(larger(CG_UI_MIN_HEIGHT,ch),(int)dpi,96)};
    AdjustWindowRectExForDpi(&frame,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,FALSE,0,dpi);
    int margin=MulDiv(12,(int)dpi,96),ww=work.right-work.left,wh=work.bottom-work.top;
    margin=smaller(margin,smaller(ww,wh)/10);
    int width=smaller(frame.right-frame.left,ww-margin*2),height=smaller(frame.bottom-frame.top,wh-margin*2);
    int x=position?position->left:work.left+(ww-width)/2,y=position?position->top:work.top+(wh-height)/2;
    x=larger(work.left+margin,smaller(x,work.right-margin-width));y=larger(work.top+margin,smaller(y,work.bottom-margin-height));
    RECT result={x,y,x+width,y+height};return result;
}
bool cg_ui_saved_bounds(const J *saved,RECT *bounds){
    J *items=jg(saved,"bounds");LONG values[4];
    if(cJSON_GetArraySize(items)!=4)return false;
    for(int i=0;i<4;i++){
        J *item=cJSON_GetArrayItem(items,i);double v=cJSON_GetNumberValue(item);
        if(!cJSON_IsNumber(item)||!isfinite(v)||v< -100000||v>100000)return false;
        values[i]=(LONG)v;
    }
    RECT b={values[0],values[1],values[2],values[3]};
    if(b.right-b.left<300||b.bottom-b.top<200||b.right-b.left>16000||b.bottom-b.top>16000)return false;
    *bounds=b;return true;
}
void cg_ui_preferences(const J *saved,RECT work,UINT dpi,UiPreferences *out){
    static const int defaults[4][6]={{148,137,198,64,99,52},{160,240,84,140,140,280},{200,116,66,168,140,340},{164,78,72,184,214,122}};
    static const int prior[6]={148,168,262,80,124,56};
    static const int old_pending[6]={148,160,320,76,240,64};
    static const int legacy[3][6]={{150,170,270,65,180,60},{170,260,95,150,130,350},{190,120,70,170,150,350}};
    memset(out,0,sizeof *out);memcpy(out->widths,defaults,sizeof defaults);
    out->client_width=CG_UI_DEFAULT_WIDTH;out->client_height=CG_UI_DEFAULT_HEIGHT;
    double raw_version=jn(saved,"version",0);int version=raw_version==1?1:raw_version==2?2:0;RECT old;bool has_bounds=false;
    if(version==1||version==2){
        double page=jn(saved,"page",0);if(page>=0&&page<4)out->page=(int)page;
        out->remember=jb(saved,"remember_duration");out->maximized=jb(saved,"maximized");has_bounds=cg_ui_saved_bounds(saved,&old);
        J *columns=jg(saved,"columns");
        for(int p=0;p<4;p++){
            int widths[6];bool complete=true;
            for(int c=0;c<6;c++){
                J *item=cJSON_GetArrayItem(cJSON_GetArrayItem(columns,p),c);double width=cJSON_GetNumberValue(item);
                if(!cJSON_IsNumber(item)||!isfinite(width)||width<50||width>2000){complete=false;break;}
                widths[c]=(int)width;
            }
            if(complete&&(p||(memcmp(widths,old_pending,sizeof widths)&&memcmp(widths,prior,sizeof widths)))&&(version!=1||(p<3&&memcmp(widths,legacy[p],sizeof widths))))memcpy(out->widths[p],widths,sizeof widths);
        }
        if(version==2){
            J *size=jg(saved,"client_size_dip");double width=cJSON_GetNumberValue(cJSON_GetArrayItem(size,0)),height=cJSON_GetNumberValue(cJSON_GetArrayItem(size,1));
            if(isfinite(width)&&isfinite(height)&&width>=300&&width<=8000&&height>=200&&height<=8000){out->client_width=(int)width;out->client_height=(int)height;}
        }else if(has_bounds&&(old.right-old.left!=1120||old.bottom-old.top!=660)){
            RECT frame={0};AdjustWindowRectExForDpi(&frame,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,FALSE,0,dpi);
            out->client_width=MulDiv(old.right-old.left-(frame.right-frame.left),96,(int)dpi);
            out->client_height=MulDiv(old.bottom-old.top-(frame.bottom-frame.top),96,(int)dpi);
        }
    }
    out->bounds=cg_ui_window_bounds(work,has_bounds?&old:NULL,out->client_width,out->client_height,dpi);
}
J *cg_ui_inspect(void){
    J *r=cJSON_CreateObject(),*samples=cJSON_CreateArray();jbool(r,"gui_started",false);jbool(r,"live_network_writes",false);jnum(r,"layout_version",CG_UI_LAYOUT_VERSION);
    UINT dpis[]={96,120,144,168,192,216,240,288};bool valid=true;
    for(unsigned i=0;i<sizeof dpis/sizeof *dpis;i++){
        int line;HFONT font=cg_ui_font(dpis[i],&line);J *sample=cJSON_CreateObject();jnum(sample,"dpi",dpis[i]);jnum(sample,"font_line_pixels",line);
        LOGFONTW spec={0};GetObjectW(font,sizeof spec,&spec);char *name=cg_utf8(spec.lfFaceName);jstr(sample,"face",name?name:"");free(name);jnum(sample,"font_height_pixels",abs(spec.lfHeight));
        UiLayout layout;cg_ui_layout(CG_UI_MIN_WIDTH,CG_UI_MIN_HEIGHT,(line*96+(int)dpis[i]-1)/(int)dpis[i],&layout);
        jnum(sample,"control_height_dip",layout.control_height);jnum(sample,"list_height_dip",layout.list.h);
        HDC dc=CreateCompatibleDC(NULL);SIZE label={0},app_label={0},pending_label={0};
        if(dc&&font){HGDIOBJ previous=SelectObject(dc,font);GetTextExtentPoint32W(dc,L"直连",2,&label);
            GetTextExtentPoint32W(dc,L"所有应用",4,&app_label);
            GetTextExtentPoint32W(dc,L"只看待处理",5,&pending_label);SelectObject(dc,previous);}
        if(dc)DeleteDC(dc);
        bool buttons_fit=pending_label.cx>0&&pending_label.cx<=MulDiv(layout.pending_only.w-24,(int)dpis[i],96)&&
            layout.pending_only.x-layout.search.x-12>=160&&app_label.cx>0&&app_label.cx<=MulDiv(layout.scope.w-36,(int)dpis[i],96)&&
            label.cx>0&&label.cx<=MulDiv(layout.direct.w-16,(int)dpis[i],96)&&
            layout.scope.x+layout.scope.w+12<=layout.duration.x&&
            layout.duration.x+layout.duration.w+12<=layout.direct.x&&
            layout.direct.x+layout.direct.w+12<=layout.proxy.x&&
            layout.proxy.x+layout.proxy.w+12<=layout.deny.x&&
            layout.range.x+layout.range.w+12<=layout.identify.x;
        jbool(sample,"action_labels_fit",buttons_fit);
        bool fits=font&&buttons_fit&&layout.list.h>=96&&layout.deny.x+layout.deny.w<=CG_UI_MIN_WIDTH-16&&layout.path.w>=160;
        jbool(sample,"minimum_layout_fits",fits);valid=valid&&fits;cJSON_AddItemToArray(samples,sample);if(font)DeleteObject(font);
    }
    jput(r,"samples",samples);jbool(r,"valid",valid);return r;
}
