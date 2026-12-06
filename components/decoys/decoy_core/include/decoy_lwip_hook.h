#pragma once

/*
 * Injected into lwIP via ESP_IDF_LWIP_HOOK_FILENAME (see the project
 * CMakeLists.txt). Included from lwipopts.h, so it must not include lwIP
 * headers itself: forward declarations only.
 *
 * The hook sees every TCP segment matching a PCB. decoy_core uses it to
 * follow handshakes on decoy ports:
 *   - SYN to a decoy listener: a half-open entry opens;
 *   - the ACK that completes the handshake (PCB in SYN_RCVD, ackno == our
 *     ISS + 1): a connection, even if the scanner resets before accept()
 *     can run (nmap -sT). A spoofed source cannot fake it: it would have to
 *     know our initial sequence number;
 *   - an acceptable RST in SYN_RCVD, or no answer to our SYN-ACK: a SYN
 *     probe (nmap -sS). Weaker evidence (the source can be forged on the
 *     LAN), so it is capped at medium severity and rate-limited per source.
 *
 * A second hook (LWIP_ARP_FILTER_NETIF_FN, in ethernet_input) shows every
 * received Ethernet frame to an optional tap (decoy_core_set_eth_tap):
 * hostid reads ARP, DHCP, mDNS and SSDP from it to learn who is who. It
 * never changes the frame or its routing.
 */

#include <stdint.h>

struct tcp_pcb;
struct tcp_hdr;
struct pbuf;
struct netif;

signed char decoy_tcp_inpacket_hook(struct tcp_pcb *pcb, struct tcp_hdr *hdr, uint16_t optlen,
                                    uint16_t opt1len, uint8_t *opt2, struct pbuf *p);

#define LWIP_HOOK_TCP_INPACKET_PCB(pcb, hdr, optlen, opt1len, opt2, p) \
    decoy_tcp_inpacket_hook((pcb), (hdr), (optlen), (opt1len), (opt2), (p))

struct netif *decoy_eth_input_hook(struct pbuf *p, struct netif *netif, uint16_t ethertype);

/* Enabled by LWIP_ARP_FILTER_NETIF=1 on the lwip target (project CMakeLists):
 * it must be set before netif/ethernet.h, which is earlier than this file. */
#define LWIP_ARP_FILTER_NETIF_FN(p, netif, type) decoy_eth_input_hook((p), (netif), (type))
