/* atprobe3.c - resolve the AT+CGLA length convention, then measure the cap.
 *
 * atprobe2 got REJ(ERROR) at every size including a 5-byte APDU, which cannot
 * be a real modem limit because lpac reads this card fine. The suspicious part
 * is the <length> argument: Quectel documents it as the number of CHARACTERS in
 * the hex string, but some firmware treats it as BYTES. atprobe3 sent
 * length=chars and got ERROR at every size.
 *
 * atprobe3 settles it with a known-good APDU (SELECT of the ISD-R AID, 21 bytes
 * = 42 hex chars) tried under BOTH conventions. Whatever answers with +CGLA: is
 * the right one; then the size sweep uses that convention.
 *
 * Safety: SELECT only. No STORE DATA, no ENABLE PROFILE. The card store is not
 * touched and no download order is involved, so this costs nothing.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>
#include <time.h>
#include <sys/select.h>

static int fd = -1;
static long long now_ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (long long)t.tv_sec*1000+t.tv_nsec/1000000;}
static void set_raw(int f){struct termios t;tcgetattr(f,&t);cfmakeraw(&t);t.c_cflag|=CLOCAL|CREAD;t.c_cc[VMIN]=1;t.c_cc[VTIME]=0;tcsetattr(f,TCSANOW,&t);}
static void drain(int ms){char b[512];long long e=now_ms()+ms;while(now_ms()<e){fd_set r;FD_ZERO(&r);FD_SET(fd,&r);struct timeval tv={0,100000};if(select(fd+1,&r,0,0,&tv)<=0)continue;if(read(fd,b,sizeof b)<=0)break;}}

static int read_resp(char*out,size_t cap,int tmo){
    size_t u=0;out[0]=0;long long e=now_ms()+tmo;
    while(now_ms()<e){
        fd_set r;FD_ZERO(&r);FD_SET(fd,&r);struct timeval tv={0,200000};
        if(select(fd+1,&r,0,0,&tv)>0){char b[512];int n=read(fd,b,sizeof b);
            if(n>0&&u+(size_t)n<cap-1){memcpy(out+u,b,n);u+=n;out[u]=0;}}
        if(strstr(out,"\r\nOK\r\n")||strstr(out,"\r\nERROR\r\n")||strstr(out,"+CME ERROR"))return 0;
    }
    return -1;
}
static int send_cmd(const char*c,char*r,size_t cap,int tmo){
    if(write(fd,c,strlen(c))<0)return -1;
    if(write(fd,"\r\n",2)<0)return -1;
    return read_resp(r,cap,tmo);
}
static void one(const char*s,char*o,size_t cap){
    size_t k=0;for(size_t i=0;s[i]&&k+1<cap;i++)o[k++]=(s[i]=='\r'||s[i]=='\n')?' ':s[i];
    o[k]=0;while(k>0&&o[k-1]==' ')o[--k]=0;
}

/* A SELECT by DF-name of `aid` padded to n bytes (n>=5+aidlen): Lc=n-5. */
static void build_select(const char*aid,int n,char*hex){
    static char full[600];int k=0;
    for(const char*p=aid;*p;p++)full[k++]=*p;
    full[k]=0;
    int aidbytes=k/2;
    int lc=n-5;
    char out[1024];int o=0;
    const char*hdr="00A40400";
    for(const char*p=hdr;*p;p++)out[o++]=*p;
    char lcb[3];snprintf(lcb,sizeof lcb,"%02X",lc>255?0:lc);
    out[o++]=lcb[0];out[o++]=lcb[1];
    for(int i=0;i<lc&&i<aidbytes;i++){out[o++]=full[i*2];out[o++]=full[i*2+1];}
    for(int i=aidbytes;i<lc;i++){out[o++]='0';out[o++]='0';}  /* filler -> 6A82 */
    out[o]=0;
    strcpy(hex,out);
}

int main(int argc,char**argv){
    static char resp[16384],clean[8192],cmd[8192],hex[2048];
    const char*dev=argc>1?argv[1]:"/dev/ttyUSB2";
    const char*AID="A0000005591010FFFFFFFF8900000100";

    fd=open(dev,O_RDWR|O_NOCTTY);
    if(fd<0){perror("open");return 1;}
    set_raw(fd);usleep(500000);drain(500);
    send_cmd("ATE0",resp,sizeof resp,3000);drain(500);
    if(send_cmd("AT",resp,sizeof resp,8000)<0||!strstr(resp,"OK")){printf("no modem\n");return 1;}
    printf("modem alive\n");

    int ch=-1;
    for(int a=1;a<=3&&ch<0;a++){
        drain(400);
        snprintf(cmd,sizeof cmd,"AT+CCHO=\"%s\"",AID);
        if(send_cmd(cmd,resp,sizeof resp,20000)>=0){
            one(resp,clean,sizeof clean);
            char*p=strstr(clean,"+CCHO:");
            if(p&&sscanf(p+6," %d",&ch)==1&&ch>0)printf("channel %d opened\n",ch);
        }
        if(ch<0){printf("CCHO attempt %d failed: %s\n",a,clean);sleep(4);}
    }
    if(ch<0){printf("no channel\n");close(fd);return 1;}

    /* Known-good 21-byte APDU under both length conventions. */
    build_select(AID,21,hex);
    int chars=(int)strlen(hex);
    printf("\n== length convention probe (APDU=21B, %d hex chars) ==\n",chars);
    static const int conv[2]={-1,-2};   /* -1 => chars, -2 => bytes */
    int good=-1;
    for(int i=0;i<2;i++){
        int lenarg = (conv[i]==-1)?chars:chars/2;
        printf("  length=%d (%s): ",lenarg,(conv[i]==-1)?"chars":"bytes");
        fflush(stdout);
        snprintf(cmd,sizeof cmd,"AT+CGLA=%d,%d,\"%s\"",ch,lenarg,hex);
        drain(300);
        int rc=send_cmd(cmd,resp,sizeof resp,25000);
        one(resp,clean,sizeof clean);
        if(rc>=0&&strstr(resp,"+CGLA:")){printf("ACCEPTED  [%s]\n",clean);if(good<0)good=lenarg==chars?1:2;}
        else printf("rejected  [%s]\n",clean);
        sleep(8);
    }
    if(good<0){printf("\nneither convention accepted; stopping\n");close(fd);return 1;}
    int usechars = (good==1);
    printf("  -> convention: length = %s\n",usechars?"hex characters":"APDU bytes");

    printf("\n== CGLA payload sweep ==\n");
    printf("%8s %9s %10s %s\n","apdu_B","length","modem","card_SW");
    printf("%8s %9s %10s %s\n","------","------","-----","-------");
    static const int sizes[]={21,32,64,128,192,255};
    int n=(int)(sizeof sizes/sizeof sizes[0]);
    int maxok=0;
    for(int i=0;i<n;i++){
        int b=sizes[i];
        build_select(AID,b,hex);
        int lenarg = usechars?(int)strlen(hex):(int)strlen(hex)/2;
        snprintf(cmd,sizeof cmd,"AT+CGLA=%d,%d,\"%s\"",ch,lenarg,hex);
        drain(300);
        int rc=send_cmd(cmd,resp,sizeof resp,25000);
        one(resp,clean,sizeof clean);
        const char*v=(rc<0)?"TIMEOUT":(strstr(resp,"+CGLA:"))?"ACCEPTED":
                     (strstr(resp,"+CME ERROR"))?"REJ(CME)":(strstr(resp,"ERROR"))?"REJ(ERROR)":"?";
        char sw[32]="-";
        char*p=strstr(resp,"+CGLA:");
        if(p){char*q=strchr(p,'"');if(q){char*e=strchr(q+1,'"');
            if(e&&e-q>2){int L=(int)(e-q-1);int st=(L>8)?L-8:0;
                snprintf(sw,sizeof sw,"%.*s",L-st,q+1+st);}}}
        printf("%8d %9d %10s %s\n",b,lenarg,v,sw);
        fflush(stdout);
        if(strstr(resp,"+CGLA:"))maxok=(b>maxok)?b:maxok;
        sleep(8);
    }
    printf("\nlargest accepted APDU: %d bytes\n",maxok);

    snprintf(cmd,sizeof cmd,"AT+CCHC=%d",ch);
    send_cmd(cmd,resp,sizeof resp,10000);
    close(fd);
    printf("channel closed; card store unchanged (SELECT only)\n");
    return 0;
}
