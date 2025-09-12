#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <net/bpf.h>
#include <net/ethernet.h> 
#include <netinet/ip.h>
#include <arpa/inet.h>

#define PKT_SIZE 4096
int main()
{const char*f="/dev/bpf%d";char o[32];int b,h=0;
for(int i=0;i<100;i++){sprintf(o,f,i);b=open(o,
O_RDONLY);if(b>=0){h=1;break;}}if(!h){return 1;}
struct ifreq j;memset(&j,0,sizeof(j));strncpy(j.
ifr_name,"en0",IFNAMSIZ-1);j.ifr_name[IFNAMSIZ-1]
='\0';if(ioctl(b,BIOCSETIF,&j)<0){close(b);return
1;}u_int m=PKT_SIZE;ioctl(b,BIOCSBLEN,&m);char q[
PKT_SIZE];while(1){ssize_t w=read(b,q,PKT_SIZE);
if(w<0){perror("");continue;}struct bpf_hdr*k;
u_char*p;ssize_t o=0;while(o<w){k=(struct
bpf_hdr*)(q+o);p=(u_char*)k+k->bh_hdrlen;struct
ether_header*e=(struct ether_header*)p;if(ntohs(e
->ether_type)!=ETHERTYPE_IP){continue;}struct ip
*z=(struct ip*)(p+sizeof(struct ether_header));
printf("src=%s dst=%s\n",inet_ntoa(z->ip_src),
inet_ntoa(z->ip_dst));o+=BPF_WORDALIGN(k->bh_hdrlen
+k->bh_caplen);}};return 0;}