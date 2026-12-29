//go:build linux && !nocapture

// The libpcap functions gopacket calls, each forwarding to the host's libpcap,
// which is opened on first use. See pcapload_linux.go for why.
//
// pcap.h declares every function below, so a wrapper whose signature differs
// from libpcap's does not compile. A libpcap function gopacket starts to call
// that is missing here is resolved by -lpcap instead, which puts a libpcap
// soname back into the binary: TestNoLinkedLibpcap and
// scripts/test-sensor-distros.sh fail on that.

#include <dlfcn.h>
#include <pcap.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "pcapload_linux.h"

// The same library under its two names: libpcap.so.1 is upstream's (Fedora,
// RHEL and its rebuilds, SUSE, Arch), libpcap.so.0.8 is Debian's and Ubuntu's.
static const char *const sonames[] = {"libpcap.so.1", "libpcap.so.0.8"};
#define NSONAMES (sizeof(sonames) / sizeof(sonames[0]))

static pthread_once_t once = PTHREAD_ONCE_INIT;
static const char *loaded; // the soname that loaded; NULL when none did
static char load_error[PCAP_ERRBUF_SIZE];

// X(name): every libpcap function gopacket's pcap package refers to.
#define PCAP_FUNCTIONS(X)                                                      \
  X(pcap_activate) X(pcap_breakloop) X(pcap_can_set_rfmon) X(pcap_close)       \
  X(pcap_compile) X(pcap_create) X(pcap_datalink)                              \
  X(pcap_datalink_name_to_val) X(pcap_datalink_val_to_description)             \
  X(pcap_datalink_val_to_name) X(pcap_findalldevs)                             \
  X(pcap_fopen_offline_with_tstamp_precision) X(pcap_free_datalinks)           \
  X(pcap_free_tstamp_types) X(pcap_freealldevs) X(pcap_freecode)               \
  X(pcap_get_selectable_fd) X(pcap_get_tstamp_precision) X(pcap_geterr)        \
  X(pcap_lib_version) X(pcap_list_datalinks) X(pcap_list_tstamp_types)         \
  X(pcap_lookupnet) X(pcap_next_ex) X(pcap_offline_filter) X(pcap_open_dead)   \
  X(pcap_open_live) X(pcap_open_offline_with_tstamp_precision)                 \
  X(pcap_sendpacket) X(pcap_set_buffer_size) X(pcap_set_datalink)              \
  X(pcap_set_immediate_mode) X(pcap_set_promisc) X(pcap_set_rfmon)             \
  X(pcap_set_snaplen) X(pcap_set_timeout) X(pcap_set_tstamp_precision)         \
  X(pcap_set_tstamp_type) X(pcap_setdirection) X(pcap_setfilter)               \
  X(pcap_setnonblock) X(pcap_snapshot) X(pcap_stats) X(pcap_statustostr)       \
  X(pcap_tstamp_type_name_to_val) X(pcap_tstamp_type_val_to_name)

#define DECLARE(name) static __typeof__(&name) real_##name;
PCAP_FUNCTIONS(DECLARE)

static void load(void) {
  char why[PCAP_ERRBUF_SIZE / 2] = "";
  for (size_t i = 0; i < NSONAMES; i++) {
    void *lib = dlopen(sonames[i], RTLD_NOW | RTLD_LOCAL);
    if (lib == NULL) {
      const char *e = dlerror();
      // Keep the most telling reason: a library that is there and does not
      // load says more than a name that is not there.
      if (e != NULL && (why[0] == '\0' || strstr(e, "No such file") == NULL))
        snprintf(why, sizeof why, "%s", e);
      continue;
    }
    const char *missing = NULL;
#define RESOLVE(name)                                                          \
  if (missing == NULL &&                                                       \
      (real_##name = (__typeof__(&name))dlsym(lib, #name)) == NULL)            \
    missing = #name;
    PCAP_FUNCTIONS(RESOLVE)
    if (missing != NULL) {
      snprintf(why, sizeof why, "%s has no %s (libpcap 1.5 or later is needed)",
               sonames[i], missing);
      dlclose(lib);
      continue;
    }
    loaded = sonames[i];
    return;
  }
  snprintf(load_error, sizeof load_error,
           "cannot load the packet capture library (libpcap.so.1 or "
           "libpcap.so.0.8): %s: install your distribution's libpcap package",
           why);
}

static int ready(void) {
  pthread_once(&once, load);
  return loaded != NULL;
}

static void explain(char *errbuf) {
  if (errbuf != NULL)
    snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", load_error);
}

const char *vista_pcap_soname(void) { return ready() ? loaded : NULL; }
const char *vista_pcap_load_error(void) { return ready() ? "" : load_error; }

// The functions a caller can reach without a handle. When there is no libpcap
// they say so through whatever libpcap gives them to say it with.

pcap_t *pcap_create(const char *dev, char *errbuf) {
  if (ready())
    return real_pcap_create(dev, errbuf);
  explain(errbuf);
  return NULL;
}

pcap_t *pcap_open_live(const char *dev, int snaplen, int promisc, int ms,
                       char *errbuf) {
  if (ready())
    return real_pcap_open_live(dev, snaplen, promisc, ms, errbuf);
  explain(errbuf);
  return NULL;
}

pcap_t *pcap_open_offline_with_tstamp_precision(const char *file, u_int prec,
                                                char *errbuf) {
  if (ready())
    return real_pcap_open_offline_with_tstamp_precision(file, prec, errbuf);
  explain(errbuf);
  return NULL;
}

pcap_t *pcap_fopen_offline_with_tstamp_precision(FILE *f, u_int prec,
                                                 char *errbuf) {
  if (ready())
    return real_pcap_fopen_offline_with_tstamp_precision(f, prec, errbuf);
  explain(errbuf);
  return NULL;
}

int pcap_findalldevs(pcap_if_t **devs, char *errbuf) {
  if (ready())
    return real_pcap_findalldevs(devs, errbuf);
  *devs = NULL;
  explain(errbuf);
  return PCAP_ERROR;
}

int pcap_lookupnet(const char *dev, bpf_u_int32 *net, bpf_u_int32 *mask,
                   char *errbuf) {
  if (ready())
    return real_pcap_lookupnet(dev, net, mask, errbuf);
  explain(errbuf);
  return PCAP_ERROR;
}

pcap_t *pcap_open_dead(int linktype, int snaplen) {
  return ready() ? real_pcap_open_dead(linktype, snaplen) : NULL;
}

const char *pcap_lib_version(void) {
  return ready() ? real_pcap_lib_version() : load_error;
}

const char *pcap_statustostr(int status) {
  return ready() ? real_pcap_statustostr(status) : load_error;
}

const char *pcap_datalink_val_to_name(int dlt) {
  return ready() ? real_pcap_datalink_val_to_name(dlt) : NULL;
}

const char *pcap_datalink_val_to_description(int dlt) {
  return ready() ? real_pcap_datalink_val_to_description(dlt) : NULL;
}

int pcap_datalink_name_to_val(const char *name) {
  return ready() ? real_pcap_datalink_name_to_val(name) : -1;
}

const char *pcap_tstamp_type_val_to_name(int type) {
  return ready() ? real_pcap_tstamp_type_val_to_name(type) : NULL;
}

int pcap_tstamp_type_name_to_val(const char *name) {
  return ready() ? real_pcap_tstamp_type_name_to_val(name) : PCAP_ERROR;
}

int pcap_offline_filter(const struct bpf_program *fp,
                        const struct pcap_pkthdr *hdr, const u_char *pkt) {
  return ready() ? real_pcap_offline_filter(fp, hdr, pkt) : 0;
}

void pcap_freecode(struct bpf_program *fp) {
  if (ready())
    real_pcap_freecode(fp);
}

void pcap_freealldevs(pcap_if_t *devs) {
  if (ready())
    real_pcap_freealldevs(devs);
}

void pcap_free_datalinks(int *list) {
  if (ready())
    real_pcap_free_datalinks(list);
}

void pcap_free_tstamp_types(int *list) {
  if (ready())
    real_pcap_free_tstamp_types(list);
}

// The rest take a handle, which only a loaded libpcap can have made.

#define FORWARD(ret, name, params, args)                                       \
  ret name params { return real_##name args; }

FORWARD(int, pcap_activate, (pcap_t * p), (p))
FORWARD(int, pcap_can_set_rfmon, (pcap_t * p), (p))
FORWARD(int, pcap_compile,
        (pcap_t * p, struct bpf_program *fp, const char *expr, int optimize,
         bpf_u_int32 mask),
        (p, fp, expr, optimize, mask))
FORWARD(int, pcap_datalink, (pcap_t * p), (p))
FORWARD(int, pcap_get_selectable_fd, (pcap_t * p), (p))
FORWARD(int, pcap_get_tstamp_precision, (pcap_t * p), (p))
FORWARD(char *, pcap_geterr, (pcap_t * p), (p))
FORWARD(int, pcap_list_datalinks, (pcap_t * p, int **list), (p, list))
FORWARD(int, pcap_list_tstamp_types, (pcap_t * p, int **list), (p, list))
FORWARD(int, pcap_next_ex,
        (pcap_t * p, struct pcap_pkthdr **hdr, const u_char **pkt),
        (p, hdr, pkt))
FORWARD(int, pcap_sendpacket, (pcap_t * p, const u_char *buf, int size),
        (p, buf, size))
FORWARD(int, pcap_set_buffer_size, (pcap_t * p, int size), (p, size))
FORWARD(int, pcap_set_datalink, (pcap_t * p, int dlt), (p, dlt))
FORWARD(int, pcap_set_immediate_mode, (pcap_t * p, int on), (p, on))
FORWARD(int, pcap_set_promisc, (pcap_t * p, int on), (p, on))
FORWARD(int, pcap_set_rfmon, (pcap_t * p, int on), (p, on))
FORWARD(int, pcap_set_snaplen, (pcap_t * p, int snaplen), (p, snaplen))
FORWARD(int, pcap_set_timeout, (pcap_t * p, int ms), (p, ms))
FORWARD(int, pcap_set_tstamp_precision, (pcap_t * p, int prec), (p, prec))
FORWARD(int, pcap_set_tstamp_type, (pcap_t * p, int type), (p, type))
FORWARD(int, pcap_setdirection, (pcap_t * p, pcap_direction_t d), (p, d))
FORWARD(int, pcap_setfilter, (pcap_t * p, struct bpf_program *fp), (p, fp))
FORWARD(int, pcap_setnonblock, (pcap_t * p, int on, char *errbuf),
        (p, on, errbuf))
FORWARD(int, pcap_snapshot, (pcap_t * p), (p))
FORWARD(int, pcap_stats, (pcap_t * p, struct pcap_stat *ps), (p, ps))

void pcap_breakloop(pcap_t *p) { real_pcap_breakloop(p); }
void pcap_close(pcap_t *p) { real_pcap_close(p); }
