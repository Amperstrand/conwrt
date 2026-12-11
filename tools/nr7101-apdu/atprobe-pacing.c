/* atpace.c - does this modem tolerate back-to-back APDUs?
 *
 * Established so far:
 *   - lpac's default ISD-R AID is correct (opens the channel).
 *   - <length> in AT+CGLA is the hex CHARACTER count, not bytes.
 *   - Short-form APDUs up to 255 bytes are accepted; extended-length ones are not.
 *   - es10x_command() fragments at es10x_mss (default 120), so the 784-byte A1
 *     segment is split into ~7 STORE DATA APDUs, and the 4652-byte A3 segment
 *     into ~39. The load path therefore fires ~46 APDUs in immediate succession.
 *
 * Hypothesis: the AT driver transmits with no inter-APDU pacing, the modem
 * starts returning bare ERROR partway through the burst, at_expect() collapses
 * that to -1, and lpac reports "unknown,unknown". Corroborating hint: in atcap.c
 * a CCHO issued immediately after the previous command came back ERROR, and the
 * SAME command succeeded after a settle.
 *
 * Method: burst N SELECT APDUs with zero delay and record the index of the
 * first failure; then a control burst with 8 s spacing. SELECT writes nothing,
 * so the card store is untouched and no download order is involved.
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
static void drain(int ms){char b[1024];long long e=now_ms()+ms;while(now_ms()<e){fd_set r;FD_ZERO(&r);FD_SET(fd,&r);struct timeval tv={0,50000};if(select(fd+1,&r,0,0,&tv)<=0)continue;if(read(fd,b,sizeof b)<=0)break;}}

static int read_resp(char*out,size_t cap,int tmo){
    size_t u=0;out[0]=0;long long e=now_ms()+tmo;
    while(now_ms()<e){
        fd_set r;FD_ZERO(&r);FD_SET(fd,&r);struct timeval tv={0,100000};
        if(select(fd+1,&r,0,0,&tv)>0){char b[1024];int n=read(fd,b,sizeof b);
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

int main(int argc,char**argv){
    static char resp[16384],clean[8192],cmd[4096];
    const char*dev=argc>1?argv[1]:"/dev/ttyUSB2";
    const char*AID="A0000005591010FFFFFFFF8900000100";
    /* 127-byte APDU = one MSS=120 STORE DATA fragment, size-wise. SELECT form.
     * Built programmatically: a hand-written literal claimed Lc=122 while
     * carrying only 92 bytes, so every APDU was malformed and the first
     * atpace run "proved" a failure that did not exist. */
    static char APDU[512];
    {
        int data = 122;                 /* Lc */
        int k = 0;
        const char *h = "00A404007A";
        for (const char *p = h; *p; p++) APDU[k++] = *p;
        for (int i = 0; i < data; i++) { APDU[k++] = '0'; APDU[k++] = '0'; }
        APDU[k] = 0;
    }

    fd=open(dev,O_RDWR|O_NOCTTY);
    if(fd<0){perror("open");return 1;}
    set_raw(fd);usleep(500000);drain(500);
    send_cmd("ATE0",resp,sizeof resp,3000);drain(500);
    if(send_cmd("AT",resp,sizeof resp,8000)<0||!strstr(resp,"OK")){printf("no modem\n");return 1;}

    int ch=-1;
    for(int a=1;a<=3&&ch<0;a++){
        drain(400);
        snprintf(cmd,sizeof cmd,"AT+CCHO=\"%s\"",AID);
        if(send_cmd(cmd,resp,sizeof resp,20000)>=0){
            one(resp,clean,sizeof clean);
            char*p=strstr(clean,"+CCHO:");
            if(p&&sscanf(p+6," %d",&ch)==1&&ch>0)printf("channel %d\n",ch);
        }
        if(ch<0){printf("CCHO %d: %s\n",a,clean);sleep(4);}
    }
    if(ch<0){close(fd);return 1;}

    int len=(int)strlen(APDU);
    printf("APDU %d bytes, %d hex chars\n\n",len/2,len);

    printf("== burst: 20 APDUs, ZERO delay ==\n");
    int firstfail=-1;
    for(int i=1;i<=20;i++){
        snprintf(cmd,sizeof cmd,"AT+CGLA=%d,%d,\"%s\"",ch,len,APDU);
        int rc=send_cmd(cmd,resp,sizeof resp,25000);
        int ok=(rc>=0&&strstr(resp,"+CGLA:"));
        if(!ok&&firstfail<0){
            firstfail=i;
            one(resp,clean,sizeof clean);
            printf("  #%d FAILED: [%s]\n",i,clean);
            break;
        }
        printf("  #%d ok\n",i);
        fflush(stdout);
    }
    if(firstfail<0)printf("  all 20 accepted back-to-back\n");
    else printf("  -> first failure at APDU #%d with zero pacing\n",firstfail);

    printf("\n== control: 4 APDUs, 8 s spacing ==\n");
    int fails=0;
    for(int i=1;i<=4;i++){
        sleep(8);
        snprintf(cmd,sizeof cmd,"AT+CGLA=%d,%d,\"%s\"",ch,len,APDU);
        int rc=send_cmd(cmd,resp,sizeof resp,25000);
        int ok=(rc>=0&&strstr(resp,"+CGLA:"));
        if(!ok){fails++;one(resp,clean,sizeof clean);printf("  #%d FAILED [%s]\n",i,clean);}
        else printf("  #%d ok\n",i);
        fflush(stdout);
    }
    printf("  spaced failures: %d/4\n",fails);

    snprintf(cmd,sizeof cmd,"AT+CCHC=%d",ch);
    send_cmd(cmd,resp,sizeof resp,10000);
    close(fd);
    printf("\nchannel closed; card store unchanged (SELECT only)\n");
    return 0;
}
