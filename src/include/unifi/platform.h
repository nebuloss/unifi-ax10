/* unifi/platform.h - the hardware-abstraction layer (HAL).
 *
 * Every OS / hardware touch the agent makes goes through this interface: shell
 * command execution, file writes, interface MAC/IP lookup, the inform HTTP
 * transport, and discovery UDP. Two backends implement it:
 *   - platform/ax10 : real device (system(), sockets, ioctl, /sys)
 *   - platform/sim  : records commands, canned MAC/IP, a scripted controller
 * The agent is given one at construction and never knows which. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct unifi_platform unifi_platform;

struct unifi_platform {
	void *ctx;

	/* Run a shell command. Returns 0 on success. */
	int (*run)(unifi_platform *p, const char *cmd);

	/* Write a whole file with the given octal mode. Returns 0 on success. */
	int (*write_file)(unifi_platform *p, const char *path,
	                  const void *data, size_t n, int mode);

	/* Read a whole file. Returns a malloc'd NUL-terminated buffer (caller
	 * frees) with *len (if non-NULL) set to the byte count, or NULL if absent. */
	char *(*read_file)(unifi_platform *p, const char *path, size_t *len);

	/* Read an interface's MAC into mac[6]. Returns 0 on success. */
	int (*get_mac)(unifi_platform *p, const char *iface, uint8_t mac[6]);

	/* An interface's IPv4 (network byte order), or 0 if none. */
	uint32_t (*get_ipv4)(unifi_platform *p, const char *iface);

	/* HTTP POST a body. On success returns 0 with *status set and the reply
	 * body malloc'd into *resp / *resp_n (caller frees). */
	int (*http_post)(unifi_platform *p, const char *url,
	                 const uint8_t *body, size_t n,
	                 int *status, uint8_t **resp, size_t *resp_n);

	/* Send a UDP datagram to dst_ip:port, optionally from src_ip (0 = any).
	 * Returns 0 on success. */
	int (*udp_send)(unifi_platform *p, uint32_t src_ip, const char *dst_ip,
	                int port, const uint8_t *pkt, size_t n);

	/* Run a shell command and capture its stdout. Returns a malloc'd
	 * NUL-terminated buffer (caller frees), or NULL on failure. Optional:
	 * NULL when the backend cannot capture output. */
	char *(*run_capture)(unifi_platform *p, const char *cmd);

	/* Seconds since boot (true device uptime, monotonic across clock steps).
	 * Optional: NULL when the backend cannot tell, and the agent falls back to
	 * wall-clock since start (which an NTP step at boot would corrupt). */
	uint32_t (*uptime)(unifi_platform *p);

	void (*destroy)(unifi_platform *p);
};

/* Null-safe dispatch helpers. unifi_platform_run formats the command. */
int unifi_platform_run(unifi_platform *p, const char *fmt, ...);
int unifi_platform_write_file(unifi_platform *p, const char *path,
                              const void *data, size_t n, int mode);

/* --- backends ------------------------------------------------------------- */

/* Real AX10 hardware. */
unifi_platform *unifi_platform_ax10_new(void);

/* Simulation: records run()/write_file() calls, serves canned MAC/IP, and runs
 * an in-process fake controller that decrypts informs and returns the scripted
 * replies in order (repeating the last). A NULL/zeroed opts uses defaults. */
typedef struct {
	const char  *mac;      /* "aa:bb:cc:dd:ee:ff" (default a test MAC) */
	const char  *ipv4;     /* "10.0.0.154" */
	const char **replies;  /* fake-controller reply JSON documents */
	int          nreplies;
	uint32_t     uptime;   /* reported device uptime, seconds (0 = a large default) */
} unifi_sim_opts;

unifi_platform *unifi_platform_sim_new(const unifi_sim_opts *opts);

/* Simulation introspection (for tests / dry runs). */
int         unifi_sim_command_count(unifi_platform *p);
const char *unifi_sim_command(unifi_platform *p, int i);
/* Decrypted body of the most recent inform the device posted, or NULL. */
const char *unifi_sim_last_inform(unifi_platform *p);

#ifdef __cplusplus
}
#endif
