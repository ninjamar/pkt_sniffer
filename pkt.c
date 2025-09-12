#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <net/bpf.h>

#include <net/ethernet.h> 
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#define PKT_SIZE 4096

int main(){
    // 
    // https://man.freebsd.org/cgi/man.cgi?query=bpf&sektion=4&manpath=FreeBSD+7.1-RELEASE

    const char *device_fmt = "/dev/bpf%d";
    char buf[32];

    int bpf_fd;

    bool has_fd = false;

    for (int i = 0; i < 100; i++){
        
        sprintf(buf, device_fmt, i);

        bpf_fd = open(buf, O_RDONLY);
        if (bpf_fd >= 0){
            has_fd = true;
            break;
        }
    }

    if (!has_fd){
        perror("FILE");
        return 1;
    }

    struct ifreq interface;

    memset(&interface, 0, sizeof(interface));

    strncpy(interface.ifr_name, "en0", IFNAMSIZ - 1); // Array decays into pointer
    interface.ifr_name[IFNAMSIZ - 1] = '\0';

    int status = ioctl(bpf_fd, BIOCSETIF, &interface);

    if (status < 0){
        perror("BIOCSETIF");
        close(bpf_fd);
        return 1;
    }




    u_int pkt_size = PKT_SIZE;
    ioctl(bpf_fd, BIOCSBLEN, &pkt_size);

    char *buffer = malloc(PKT_SIZE);
    if (buffer == NULL){
        perror("Unable to allocate memory");
        return 1;
    }

    while (true){
        ssize_t size = read(bpf_fd, buffer, PKT_SIZE);
        if (size < 0){
            perror("Unable to read from fd");
            continue;
        }
        
        struct bpf_hdr *hdr;
        u_char *pkt;
        size_t pkt_len;

        ssize_t offset = 0;
        while (offset < size){
            // First packet
            hdr = (struct bpf_hdr *)(buffer + offset);

            pkt = (u_char *) hdr + hdr->bh_hdrlen; // Pointer to end of buffer + 1
            pkt_len = hdr->bh_caplen;

            
            // Get IP and stuff
            struct ether_header *eth = (struct ether_header *)pkt;
            if (ntohs(eth->ether_type) != ETHERTYPE_IP){
                // Skip other packets
                continue;
            }
            struct ip *ip_hdr = (struct ip *)(pkt + sizeof(struct ether_header));
            printf("src=%s dst=%s\n", inet_ntoa(ip_hdr->ip_src), inet_ntoa(ip_hdr->ip_dst));
            
            // Next packet
            offset += BPF_WORDALIGN(hdr->bh_hdrlen + hdr->bh_caplen);
        }
    }

    free(buffer);
    return 0;
}