#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>


#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <net/bpf.h>

#include <sys/socket.h>
#include <net/if.h>


#define DEVICE "/dev/bpf0"
#define PKT_SIZE 512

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

    char *buffer = malloc(512);
    while (true){
        status = read(bpf_fd, buffer, PKT_SIZE);
        if (status < 0){
            perror("Unable to read from fd");
        }
        printf("%x", buffer);
    }

    free(buffer);
    return 0;
}